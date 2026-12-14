"""Run discovery end to end: collectors, classifier, answers, open questions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ltc._files import load_document
from ltc.discover import Collected
from ltc.discover.build import build_inventory
from ltc.discover.detect import PatternDetector, PresidioDetector, ValueDetector
from ltc.discover.findings import add_findings
from ltc.discover.models import read_models
from ltc.discover.readers import Findings
from ltc.discover.readers.forms import read_forms
from ltc.discover.readers.python_code import read_python
from ltc.discover.readers.terraform import read_terraform
from ltc.discover.sql_ddl import read_ddl
from ltc.discover.sqlite import read_sqlite
from ltc.inventory import validate_inventory
from ltc.scope import Question, apply_answers, questions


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
) -> tuple[dict[str, Any], list[Question]]:
    """Return a validated draft inventory and the questions still open."""
    if not (ddl or sqlite or models or code or iac or ui):
        raise ValueError("give at least one --ddl, --sqlite, --models, --code, --iac or --ui source")
    if sample and detector is None:
        detector = PatternDetector()
    collected: list[Collected] = []
    collected += [read_ddl(p, store) for p in ddl]
    collected += [read_sqlite(p, store, sample=sample, detector=detector) for p in sqlite]
    collected += [read_models(p, store) for p in models]
    inv = build_inventory(name, collected, scanned_on=scanned_on, version=version)
    if code or iac or ui:
        found = Findings()
        tables = {c.table for got in collected for c in got.columns}
        for path in iac:
            found.extend(read_terraform(path))
        for path in code:
            found.extend(read_python(path, tables))
        for path in ui:
            found.extend(read_forms(path))
        found.readers_run = sorted(set(found.readers_run))
        inv = add_findings(inv, found)
        inv["system"]["scan_scope"]["repos"] = sorted(
            {*inv["system"]["scan_scope"]["repos"], *code, *iac, *ui}
        )
    if sample:
        inv["coverage"]["collectors_run"] = sorted(
            {*inv["coverage"]["collectors_run"], f"values:{detector.name}"}
        )
    for path in answers:
        inv = apply_answers(inv, load_document(path), Path(path).name)
    open_qs = questions(inv)
    inv["coverage"]["open_questions"] = [q.id for q in open_qs]
    validate_inventory(inv)
    return inv, open_qs


def make_detector(kind: str, model: str | None = None) -> ValueDetector:
    if kind == "presidio":
        return PresidioDetector(model=model)
    return PatternDetector()
