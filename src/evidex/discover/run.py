"""Run discovery end to end: collectors, classifier, answers, open questions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex._files import load_document
from evidex.discover import Collected
from evidex.discover.build import build_inventory
from evidex.discover.detect import PatternDetector, PresidioDetector, ValueDetector
from evidex.discover.findings import add_findings
from evidex.discover.live.postgres import read_postgres
from evidex.discover.live.site import read_site
from evidex.discover.models import read_models
from evidex.discover.readers import Findings
from evidex.discover.readers.forms import read_forms
from evidex.discover.readers.python_code import read_python
from evidex.discover.readers.terraform import read_terraform
from evidex.discover.sql_ddl import read_ddl
from evidex.discover.sqlite import read_sqlite
from evidex.inventory import validate_inventory
from evidex.scope import Question, apply_answers, apply_answers_carefully, questions


def discover(
    name: str,
    ddl: list[str] = (),
    sqlite: list[str] = (),
    models: list[str] = (),
    code: list[str] = (),
    iac: list[str] = (),
    ui: list[str] = (),
    answers: list[str] = (),
    store: str | None = None,
    sample: int = 0,
    detector: ValueDetector | None = None,
    scanned_on: str | None = None,
    version: str | None = None,
    postgres: list[str] = (),
    postgres_env: list[str] = (),
    records: list[dict[str, Any]] | None = None,
    sites: list[str] = (),
    site_options: dict[str, Any] | None = None,
    answer_notes: list[str] | None = None,
) -> tuple[dict[str, Any], list[Question]]:
    """Return a validated draft inventory and the questions still open.

    `postgres` holds connection strings for running databases (read-only), without a password;
    `postgres_env` holds ones read from the environment, which may hold one. What each live
    reader saw is appended to `records`, for the live record. `sites` holds addresses of
    running websites to check, read with `site_options` (delay, max_pages, cafile).

    With `answer_notes`, answers are applied the careful way `evidex run` needs (see
    `apply_answers_carefully`): an answer that no longer fits is left out and noted there.
    """
    if not (ddl or sqlite or models or code or iac or ui or postgres or postgres_env or sites):
        raise ValueError(
            "give at least one --ddl, --sqlite, --models, --code, --iac, --ui, --postgres or --site source"
        )
    if sample and detector is None:
        detector = PatternDetector()
    collected: list[Collected] = []
    collected += [read_ddl(p, store) for p in ddl]
    collected += [read_sqlite(p, store, sample=sample, detector=detector) for p in sqlite]
    collected += [read_models(p, store) for p in models]
    reads: list[dict[str, Any]] = []
    live_dbs = [(c, False) for c in postgres] + [(c, True) for c in postgres_env]
    for conninfo, from_env in live_dbs:
        got, record = read_postgres(
            conninfo, store, sample=sample, detector=detector, password_allowed=from_env
        )
        collected.append(got)
        reads.append(record)
    site_found = Findings()
    web_checks: list[dict[str, Any]] = []
    for url in sites:
        got_site, web, record = read_site(url, **(site_options or {}))
        site_found.extend(got_site)
        web_checks.append(web)
        reads.append(record)
    inv = build_inventory(name, collected, scanned_on=scanned_on, version=version)
    if code or iac or ui or sites:
        found = Findings()
        tables = {c.table for got in collected for c in got.columns}
        for path in iac:
            found.extend(read_terraform(path))
        for path in code:
            found.extend(read_python(path, tables))
        for path in ui:
            found.extend(read_forms(path))
        found.extend(site_found)
        found.readers_run = sorted(set(found.readers_run))
        inv = add_findings(inv, found)
        inv["system"]["scan_scope"]["repos"] = sorted(
            {*inv["system"]["scan_scope"]["repos"], *code, *iac, *ui}
        )
    if records is not None:
        records.extend(reads)
    if reads:
        # Which reading of each live source this inventory rests on, so `evidex bundle` can
        # tell its live record from an older or newer one.
        inv["system"]["scan_scope"]["live_reads"] = [
            {"target": r["target"], "read_at": r["read_at"]} for r in reads
        ]
    if web_checks:
        inv["web_checks"] = web_checks
        scope = inv["system"]["scan_scope"]
        scope["environments"] = sorted({*scope.get("environments", []), *(w["site"] for w in web_checks)})
    if sample:
        inv["coverage"]["collectors_run"] = sorted(
            {*inv["coverage"]["collectors_run"], f"values:{detector.name}"}
        )
    for path in answers:
        if answer_notes is None:
            inv = apply_answers(inv, load_document(path), Path(path).name)
        else:
            inv = apply_answers_carefully(inv, load_document(path), Path(path).name, answer_notes)
    open_qs = questions(inv)
    inv["coverage"]["open_questions"] = [q.id for q in open_qs]
    validate_inventory(inv)
    return inv, open_qs


def unmatched_databases(inv: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Databases read from tables (SQL, models) and databases seen only in Terraform.

    When both lists have entries, they may be one database seen two ways. The tool cannot
    know, so it does not merge them; `evidex discover` suggests `--store` instead.
    """
    read: list[str] = []
    infra: list[str] = []
    for s in inv.get("stores", []):
        if s.get("type") != "relational_database":
            continue
        source = (s.get("provenance") or {}).get("source")
        (infra if source == "iac" else read).append(s["id"])
    if not (read and infra):
        return [], []
    return read, infra


def make_detector(kind: str, model: str | None = None) -> ValueDetector:
    if kind == "presidio":
        return PresidioDetector(model=model)
    return PatternDetector()
