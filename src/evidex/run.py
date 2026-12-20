"""`evidex run`: the whole check in one command, for a schedule or a CI job.

A run reads a settings file (see docs/automatic-runs.md) and does what a person would otherwise
type step by step: discover (files, and running databases and websites when the settings name
them), add the saved answers, evaluate, write the reports and SARIF, put everything in an
evidence bundle (signed when a key is set), and compare with the last run.

A run never guesses. When the system shows something a person has not answered or confirmed,
the run lists it in `answers-needed.yaml`, the rules that rest on it go to review, and the run
exits with status 2 so the job shows that a person is needed. Saved confirmations count only in
the listed form (`confirm: [...]`), so something found after an answer was written is never
confirmed by that answer.

Passwords and keys come only from environment variables (CI secrets). The settings file may
name an environment variable, never hold a secret, and no output repeats one.

Exit status: 0 done and nothing needs a person; 1 the run could not finish; 2 a person needs to
answer or confirm something; 3 the result got worse than the last run (see `fail_on`). When 2 and
3 both apply, the status is 3 and the summary says both.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import textwrap
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from evidex import __version__
from evidex._files import dump_yaml

FORMAT = 1
EXIT_OK, EXIT_ERROR, EXIT_PERSON, EXIT_WORSE = 0, 1, 2, 3
FAIL_ON = ("new-failures", "worse", "any-change", "failures", "never")
QUESTIONS = ("any", "new")
SOURCE_LISTS = ("ddl", "sqlite", "models", "code", "iac", "ui", "postgres", "postgres_env", "sites")
SOURCE_KEYS = (
    *SOURCE_LISTS,
    "store",
    "sample",
    "detector",
    "spacy_model",
    "site_delay",
    "site_pages",
    "site_ca",
)
TOP_KEYS = (
    "evidex_run",
    "system",
    "root",
    "sources",
    "answers",
    "packs",
    "date",
    "output",
    "baseline",
    "fail_on",
    "questions",
    "signing",
    "acceptances",
    "imports",
    "retention",
    "duties",
)
SIGNING_KEYS = ("key_env", "key_file", "required")
_SECRET_NAME = re.compile(r"pass(word|wd|phrase)?$|secret|token|private|credential|api_?key", re.IGNORECASE)
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PASSWORD_IN_CONN = re.compile(r"(^|\s)(password|sslpassword)\s*=|://[^/@\s]*:[^/@\s]*@", re.IGNORECASE)


class RunError(ValueError):
    """The run could not start or finish. The message never holds a secret."""


@dataclass
class RunSettings:
    path: Path
    text: str
    name: str
    version: str | None
    root: Path
    sources: dict[str, Any]
    answers: list[Path]
    acceptances: list[Path]
    imports: Path | None
    packs: list[Path]
    date: dt.date | None
    output: Path
    baseline: Path | None
    fail_on: str
    questions: str
    key_env: str | None
    key_file: Path | None
    sign_required: bool
    retention: Path | None = None
    duties: Path | None = None

    @property
    def live(self) -> list[str]:
        """The live sources, named so a reader can tell them apart, without a secret."""
        s = self.sources
        return (
            [f"PostgreSQL {c}" for c in s["postgres"]]
            + [f"PostgreSQL from ${n}" for n in s["postgres_env"]]
            + [f"website {u}" for u in s["sites"]]
        )


@dataclass
class RunResult:
    status: int
    folder: Path
    summary: dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------------ settings


ACCEPTANCE_STATES = (
    "accepted",
    "expired",
    "lapsed",
    "not_yet_given",
    "not_needed",
    "no_such_rule",
    "duplicate",
)
# Acceptance states that only a person can settle: decide again, or remove a record.
NEEDS_A_PERSON = ("expired", "lapsed", "not_yet_given", "duplicate")


def load_settings(path: str | Path) -> RunSettings:
    """Read and check a run settings file. Every path in it is relative to the file's folder,
    except the sources, which are relative to `root`."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
    except OSError as exc:
        raise RunError(f"{path}: cannot read the run settings ({exc.strerror or exc})") from exc
    except yaml.YAMLError as exc:
        raise RunError(f"{path}: not valid YAML ({exc})") from exc
    if not isinstance(doc, dict):
        raise RunError(f"{path}: the run settings must be a mapping; see docs/automatic-runs.md")
    where = path.name
    _no_secrets(doc, where)
    _known(doc, TOP_KEYS, where)
    if doc.get("evidex_run", FORMAT) != FORMAT:
        raise RunError(f"{where}: evidex_run: this version of Evidex reads settings format {FORMAT}")
    base = path.resolve().parent

    system = doc.get("system")
    if not isinstance(system, dict) or not str(system.get("name") or "").strip():
        raise RunError(f"{where}: system: give the system's name, e.g. system: {{name: HireFlow}}")
    _known(system, ("name", "version"), f"{where}: system")
    version = system.get("version")

    raw = doc.get("sources")
    if not isinstance(raw, dict):
        raise RunError(f"{where}: sources: list at least one source, e.g. sources: {{code: [app]}}")
    _known(raw, SOURCE_KEYS, f"{where}: sources")
    sources: dict[str, Any] = {}
    for key in SOURCE_LISTS:
        sources[key] = _strings(raw.get(key), f"{where}: sources.{key}")
    if not any(sources[k] for k in SOURCE_LISTS):
        raise RunError(f"{where}: sources: list at least one source (ddl, code, iac, ui, postgres, sites...)")
    for conn in sources["postgres"]:
        if _PASSWORD_IN_CONN.search(conn):
            raise RunError(
                f"{where}: sources.postgres: a connection string holds a password. Keep it out of "
                "the settings: use PGPASSWORD, or postgres_env with the name of a secret variable"
            )
    for name in sources["postgres_env"]:
        if not _ENV_NAME.match(name):
            raise RunError(f"{where}: sources.postgres_env: {name!r} is not an environment variable name")
    for url in sources["sites"]:
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            raise RunError(f"{where}: sources.sites: an address holds a user name or password; remove it")
    sources["store"] = raw.get("store")
    sources["sample"] = _int(raw.get("sample", 0), f"{where}: sources.sample", 0, 10_000)
    sources["detector"] = raw.get("detector", "patterns")
    if sources["detector"] not in ("patterns", "presidio"):
        raise RunError(f"{where}: sources.detector: use patterns or presidio")
    sources["spacy_model"] = raw.get("spacy_model")
    sources["site_delay"] = float(raw.get("site_delay", 1.0))
    if not 0.2 <= sources["site_delay"] <= 60:
        raise RunError(f"{where}: sources.site_delay: give a number of seconds from 0.2 to 60")
    sources["site_pages"] = _int(raw.get("site_pages", 20), f"{where}: sources.site_pages", 1, 200)
    root = (base / str(doc.get("root") or ".")).resolve()
    if not root.is_dir():
        raise RunError(f"{where}: root: {root} is not a folder")
    sources["site_ca"] = str((root / raw["site_ca"]).resolve()) if raw.get("site_ca") else None

    answers = [base / p for p in _strings(doc.get("answers"), f"{where}: answers")]
    acceptances = [base / p for p in _strings(doc.get("acceptances"), f"{where}: acceptances")]
    imports = doc.get("imports")
    if imports is not None and (not isinstance(imports, str) or not imports.strip()):
        raise RunError(f"{where}: imports: give the path of one imported findings file")
    retention = doc.get("retention")
    if retention is not None and (not isinstance(retention, str) or not retention.strip()):
        raise RunError(f"{where}: retention: give the path of one retention schedule file")
    duties = doc.get("duties")
    if duties is not None and (not isinstance(duties, str) or not duties.strip()):
        raise RunError(f"{where}: duties: give the path of one periodic duties file")
    packs = [base / p for p in _strings(doc.get("packs"), f"{where}: packs")]
    date = doc.get("date")
    if date is not None:
        try:
            date = dt.date.fromisoformat(str(date))
        except ValueError as exc:
            raise RunError(f"{where}: date: use YYYY-MM-DD, or leave it out to check today's law") from exc
    fail_on = str(doc.get("fail_on", "new-failures"))
    if fail_on not in FAIL_ON:
        raise RunError(f"{where}: fail_on: use one of {', '.join(FAIL_ON)}")
    questions = str(doc.get("questions", "any"))
    if questions not in QUESTIONS:
        raise RunError(f"{where}: questions: use any (every open question needs a person) or new")

    signing = doc.get("signing") or {}
    if not isinstance(signing, dict):
        raise RunError(f"{where}: signing: give key_env or key_file")
    _known(signing, SIGNING_KEYS, f"{where}: signing")
    key_env = signing.get("key_env")
    if key_env is not None and not _ENV_NAME.match(str(key_env)):
        raise RunError(f"{where}: signing.key_env: {key_env!r} is not an environment variable name")
    key_file = base / signing["key_file"] if signing.get("key_file") else None
    if key_env and key_file:
        raise RunError(f"{where}: signing: give key_env or key_file, not both")
    required = signing.get("required", bool(key_env or key_file))
    if not isinstance(required, bool):
        raise RunError(f"{where}: signing.required: use true or false")

    return RunSettings(
        path=path,
        text=text,
        name=str(system["name"]).strip(),
        version=str(version) if version is not None else None,
        root=root,
        sources=sources,
        answers=answers,
        acceptances=acceptances,
        imports=base / imports if imports else None,
        packs=packs,
        date=date,
        output=(base / str(doc.get("output") or "evidex-runs")).resolve(),
        baseline=(base / doc["baseline"]).resolve() if doc.get("baseline") else None,
        fail_on=fail_on,
        questions=questions,
        key_env=str(key_env) if key_env else None,
        key_file=key_file,
        sign_required=required,
        retention=base / retention if retention else None,
        duties=base / duties if duties else None,
    )


def _known(doc: dict[str, Any], keys: tuple[str, ...], where: str) -> None:
    unknown = sorted(set(doc) - set(keys))
    if unknown:
        raise RunError(f"{where}: unknown setting(s) {', '.join(map(str, unknown))}; use {', '.join(keys)}")


def _strings(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise RunError(f"{where}: give a list of text values")
    return [x.strip() for x in value]


def _int(value: Any, where: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RunError(f"{where}: give a whole number from {low} to {high}")
    return value


def _no_secrets(node: Any, where: str, path: str = "") -> None:
    """Refuse a settings file that holds anything named like a secret. Names of environment
    variables (key_env, postgres_env) are fine: they are where the secret is, not the secret."""
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{path}.{k}" if path else str(k)
            if _SECRET_NAME.search(str(k)) and v not in (None, "", []):
                raise RunError(
                    f"{where}: {here}: the run settings must not hold passwords or keys. Put the "
                    "secret in an environment variable (a CI secret) and name the variable instead"
                )
            _no_secrets(v, where, here)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _no_secrets(v, where, f"{path}[{i}]")
    elif isinstance(node, str) and "PRIVATE KEY-----" in node:
        raise RunError(f"{where}: {path}: holds a private key. Put it in a CI secret and use signing.key_env")


# ------------------------------------------------------------------ the run


def run(
    settings_path: str | Path,
    *,
    run_dir: str | Path | None = None,
    baseline: str | Path | None = None,
    files_only: bool = False,
    no_sign: bool = False,
    opa: str | None = None,
    say: Callable[[str], None] = print,
    now: dt.datetime | None = None,
) -> RunResult:
    """Do one whole run and return its exit status. Raises RunError when it cannot finish."""
    from evidex.bundle import BundleError
    from evidex.eval import EvaluationError, find_opa
    from evidex.setup import SetupError

    cfg = load_settings(settings_path)
    started = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    # Check everything that can fail before anything is read or written.
    signer, signer_from = (None, None) if no_sign else _signer(cfg)
    try:
        binary = find_opa(opa)
    except (EvaluationError, SetupError) as exc:
        raise RunError(f"OPA, the program that runs the rules, is missing: {exc}") from exc
    pack_paths = _pack_paths(cfg)
    for a in cfg.answers:
        _check_answers_file(a)
    accepted = _load_acceptances(cfg)
    imported = _load_imports(cfg)
    schedule = _load_retention(cfg)
    duty_log = _load_duties(cfg)
    s = cfg.sources
    if files_only and not any(s[k] for k in ("ddl", "sqlite", "models", "code", "iac", "ui")):
        raise RunError("--files-only: the settings name only live sources, so there is nothing to read")
    env_conns = _env_connections(cfg, files_only)
    base_path = Path(baseline) if baseline else cfg.baseline

    folder, made = _make_folder(cfg, run_dir, started)
    if base_path is None:
        base_path = latest_run(cfg.output, exclude=folder)
    try:
        result = _run_in(
            cfg,
            folder,
            started,
            signer,
            signer_from,
            binary,
            pack_paths,
            env_conns,
            base_path,
            files_only,
            say,
            accepted,
            imported,
            schedule,
            duty_log,
        )
    except (BundleError, EvaluationError, SetupError, OSError, ValueError, RuntimeError) as exc:
        # A run that did not finish leaves nothing behind, so it is never taken as the last run.
        if made:
            shutil.rmtree(folder, ignore_errors=True)
        if isinstance(exc, RunError):
            raise
        raise RunError(str(exc)) from exc
    return result


def _run_in(
    cfg,
    folder,
    started,
    signer,
    signer_from,
    binary,
    pack_paths,
    env_conns,
    base_path,
    files_only,
    say,
    accepted=(),
    imported=None,
    schedule=None,
    duty_log=None,
):
    from evidex.acceptances import acceptance_warnings, apply_acceptances
    from evidex.bundle import _public_hex, make_bundle
    from evidex.discover.live import LiveSourceError, live_record, write_live_record
    from evidex.discover.run import discover, make_detector
    from evidex.eval import evaluate
    from evidex.inventory import validate_inventory
    from evidex.packs import load_pack
    from evidex.report import validate_report
    from evidex.report.html import render_html
    from evidex.report.sarif import to_sarif
    from evidex.scope import AnswerError, questions_document

    s = cfg.sources
    say(f"evidex run: {cfg.name}, settings {cfg.path}, writing to {_show(folder)}")
    (folder / "settings.yaml").write_text(cfg.text, encoding="utf-8")

    # 1. Discover, with the saved answers applied the careful way.
    notes: list[str] = []
    records: list[dict[str, Any]] = []
    detector = make_detector(s["detector"], s["spacy_model"]) if s["sample"] else None
    live_skipped = cfg.live if files_only else []
    try:
        with _cwd(cfg.root):
            inv, open_qs = discover(
                cfg.name,
                ddl=s["ddl"],
                sqlite=s["sqlite"],
                models=s["models"],
                code=s["code"],
                iac=s["iac"],
                ui=s["ui"],
                answers=[str(a) for a in cfg.answers],
                store=s["store"],
                sample=s["sample"],
                detector=detector,
                version=cfg.version,
                postgres=[] if files_only else s["postgres"],
                postgres_env=env_conns,
                records=records,
                sites=[] if files_only else s["sites"],
                site_options={"delay": s["site_delay"], "max_pages": s["site_pages"], "cafile": s["site_ca"]},
                answer_notes=notes,
            )
    except LiveSourceError as exc:
        raise RunError(f"discover: {exc}") from exc
    except AnswerError as exc:
        raise RunError(f"answers: {exc}") from exc
    if live_skipped:
        inv["coverage"].setdefault("not_seen", []).insert(
            0,
            "live sources in the run settings, not read in this run (--files-only): "
            + "; ".join(live_skipped),
        )
        validate_inventory(inv)
    _write_yaml(folder / "inventory.yaml", inv, header="# Inventory written by evidex run.\n")
    _write_yaml(folder / "questions.yaml", questions_document(open_qs))
    if open_qs:
        (folder / "answers-needed.yaml").write_text(
            answers_template(cfg.name, inv, open_qs, started), "utf-8"
        )
    live_files = []
    if records:
        write_live_record(folder / "live-record.json", live_record(cfg.name, records))
        live_files.append(folder / "live-record.json")
    say(
        f"  read: {_count(len(inv['data_categories']), 'kind')} of personal data in "
        f"{_count(len(inv['stores']), 'data store')}"
        + (f"; {len(records)} live source(s)" if records else "")
        + (f"; live sources skipped: {len(live_skipped)}" if live_skipped else "")
    )

    # 2. Evaluate and write the reports.
    packs = [(load_pack(p), str(p)) for p in pack_paths]
    report = evaluate(inv, packs, on=cfg.date, opa=binary)
    if accepted:
        apply_acceptances(report, list(accepted))
        validate_report(report)
    if imported is not None:
        from evidex.imports import apply_imports

        apply_imports(report, imported)
        validate_report(report)
    if schedule is not None:
        from evidex.retention import apply_schedule, summary_lines

        apply_schedule(report, schedule, inv)
        validate_report(report)
        for line in summary_lines(report["retention_schedule"]):
            say(f"  {line}")
    if duty_log is not None:
        from evidex.duties import apply_duties

        apply_duties(report, duty_log)
        validate_report(report)
        for d in report["periodic_duties"]:
            if d["state"] != "on_time":
                say(f"  duty: {d['text']}")
    acceptance_notes = acceptance_warnings(report)
    (folder / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", "utf-8")
    (folder / "report.html").write_text(render_html(report), encoding="utf-8")
    sarif = to_sarif(report, source_root=str(cfg.root))
    (folder / "report.sarif").write_text(json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", "utf-8")
    for law, c in report["summary_by_law"].items():
        say(
            f"  {law}: {c['failed']} rule(s) failed, {c['needs_review']} need a person to review, "
            f"{c['passed']} passed, {c['not_applicable']} do not apply"
        )

    # 3. The evidence bundle.
    manifest = make_bundle(
        folder / "bundle",
        report=folder / "report.json",
        inventory=folder / "inventory.yaml",
        packs=[str(p) for p in pack_paths],
        answers=[str(a) for a in cfg.answers],
        live_records=[str(p) for p in live_files],
        records=[("acceptances", str(p)) for p in cfg.acceptances]
        + ([("imports", str(cfg.imports))] if cfg.imports else [])
        + ([("retention", str(cfg.retention))] if cfg.retention else [])
        + ([("duties", str(cfg.duties))] if cfg.duties else []),
        signer=signer,
        made_on=started.date().isoformat(),
    )
    key_id = _public_hex(signer.public_key()) if signer is not None else None
    say(
        f"  bundle: {_count(len(manifest['files']), 'file')} hashed, "
        + (f"signed with {key_id} (from {signer_from})" if key_id else "not signed")
    )

    # 4. Compare with the last run.
    diff, base_note = _compare(base_path, report, folder)
    if diff is not None:
        from evidex.report.diff import headline

        say(f"  compared with {_show(base_path)}: {headline(diff)}")
    elif base_note:
        say(f"  {base_note}")

    # 5. Decide the exit status.
    open_ids = [q.id for q in open_qs]
    base_open = set(((diff or {}).get("_base_open")) or [])
    new_ids = [q for q in open_ids if q not in base_open] if diff is not None else open_ids
    stale = [a for a in report.get("risk_acceptances") or [] if a["status"] in NEEDS_A_PERSON]
    needs_person = bool(open_ids if cfg.questions == "any" else new_ids) or bool(stale)
    worse, why_worse = _worse(cfg.fail_on, diff, report)
    status = EXIT_WORSE if worse else EXIT_PERSON if needs_person else EXIT_OK
    if diff is not None:
        diff.pop("_base_open", None)

    summary = {
        "format": "evidex-run/1",
        "tool_version": __version__,
        "system": {"name": cfg.name, "version": cfg.version},
        "started_at": started.isoformat().replace("+00:00", "Z"),
        "finished_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "law_date": report["run"]["date"],
        "status": status,
        "status_text": STATUS_TEXT[status],
        "needs_person": needs_person,
        "worse": worse,
        "worse_because": why_worse,
        "fail_on": cfg.fail_on,
        "questions_rule": cfg.questions,
        "summary_by_law": report["summary_by_law"],
        "open_questions": open_ids,
        "new_open_questions": new_ids,
        "answers_not_used": notes,
        "accepted_risks": {
            s: sum(1 for a in report.get("risk_acceptances") or [] if a["status"] == s)
            for s in ACCEPTANCE_STATES
        },
        "acceptance_notes": acceptance_notes,
        "live_sources_read": [r["target"] for r in records],
        "live_sources_skipped": live_skipped,
        "bundle": {"files": len(manifest["files"]), "signed": key_id is not None, "public_key": key_id},
        "baseline": str(base_path) if diff is not None else None,
        "baseline_note": base_note,
        "diff": {"counts": diff["counts"], "worse": diff["worse"]} if diff is not None else None,
    }
    (folder / "summary.md").write_text(summary_markdown(summary, open_qs, diff), encoding="utf-8")
    (folder / "run-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", "utf-8"
    )

    for n in notes:
        say(f"  answer not used: {n}")
    for n in acceptance_notes:
        say(f"  {n}")
    if open_ids:
        newer = f", {len(new_ids)} new since the last run" if diff is not None else ""
        needed = folder / "answers-needed.yaml"
        say(f"  {_count(len(open_ids), 'question')} need a person{newer}: see {_show(needed)}")
    if worse:
        say(f"  worse: {why_worse}")
    result_text = f"{why_worse} (fail_on: {cfg.fail_on})" if worse else STATUS_TEXT[status]
    if worse and needs_person:
        result_text += "; a person also needs to answer or confirm something"
    if stale and not open_ids:
        result_text += (
            f" ({_count(len(stale), 'accepted risk')} need a person: "
            "expired, lapsed, dated after the run or listed twice)"
        )
    say(f"Result: {result_text}. Exit status {status}. Summary: {_show(folder / 'summary.md')}")
    return RunResult(status, folder, summary)


STATUS_TEXT = {
    EXIT_OK: "done, nothing needs a person",
    EXIT_PERSON: "a person needs to answer or confirm something",
    EXIT_WORSE: "stopped by fail_on",
}


def _signer(cfg: RunSettings) -> tuple[Any, str | None]:
    from evidex.bundle import BundleError, load_signing_key

    if cfg.key_env:
        data = os.environ.get(cfg.key_env, "")
        label = f"${cfg.key_env}"
    elif cfg.key_file:
        try:
            data = cfg.key_file.read_text(encoding="utf-8")
        except OSError as exc:
            if cfg.sign_required:
                raise RunError(f"signing.key_file: cannot read {cfg.key_file}") from exc
            data = ""
        label = str(cfg.key_file)
    else:
        return None, None
    if not data.strip():
        if cfg.sign_required:
            raise RunError(
                f"signing: no key in {label}. Set it (a CI secret holding the private key from "
                "`evidex keygen`), set signing.required: false, or run with --no-sign"
            )
        return None, None
    try:
        return load_signing_key(data.encode("utf-8"), label), label
    except BundleError as exc:
        raise RunError(f"signing: {exc}") from exc


def _pack_paths(cfg: RunSettings) -> list[Path]:
    if cfg.packs:
        missing = [str(p) for p in cfg.packs if not p.is_file()]
        if missing:
            raise RunError(f"packs: not found: {', '.join(missing)}")
        return cfg.packs
    from evidex.setup import default_pack

    pack = default_pack()
    if pack is None:
        raise RunError("packs: none given, and no rule pack came with this install")
    return [pack]


def _check_answers_file(path: Path) -> None:
    from evidex._files import load_document

    try:
        doc = load_document(path)
    except (OSError, ValueError) as exc:
        raise RunError(f"answers: cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise RunError(f"answers: {path} must be a mapping with answered_by, answered_on and answers")
    for key in ("answered_by", "answered_on"):
        if not str(doc.get(key) or "").strip():
            raise RunError(
                f"answers: {path} has no {key}. A person fills it in when they answer; until then "
                "leave the file out of answers: in the run settings"
            )


def _env_connections(cfg: RunSettings, files_only: bool) -> list[str]:
    if files_only:
        return []
    out = []
    for name in cfg.sources["postgres_env"]:
        value = os.environ.get(name)
        if not value:
            raise RunError(f"sources.postgres_env: the environment variable {name} is not set")
        out.append(value)
    return out


def _make_folder(cfg: RunSettings, run_dir: str | Path | None, started: dt.datetime) -> tuple[Path, bool]:
    if run_dir is not None:
        folder = Path(run_dir)
        if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
            raise RunError(f"--run-dir: {folder} is not empty; give a new folder")
        existed = folder.exists()
        folder.mkdir(parents=True, exist_ok=True)
        return folder, not existed
    stamp = started.strftime("%Y-%m-%dT%H%M%SZ")
    cfg.output.mkdir(parents=True, exist_ok=True)
    for n in range(1, 100):
        folder = cfg.output / (stamp if n == 1 else f"{stamp}-{n}")
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        return folder, True
    raise RunError(f"output: could not make a new run folder in {cfg.output}")


def latest_run(output: Path, exclude: Path | None = None) -> Path | None:
    """The report of the newest finished run in `output`, by its start time."""
    best: tuple[str, Path] | None = None
    if not output.is_dir():
        return None
    for summary in output.glob("*/run-summary.json"):
        folder = summary.parent
        if exclude is not None and folder.resolve() == exclude.resolve():
            continue
        try:
            started = str(json.loads(summary.read_text(encoding="utf-8")).get("started_at") or "")
        except (OSError, ValueError):
            continue
        report = folder / "report.json"
        if report.is_file() and (best is None or started > best[0]):
            best = (started, report)
    return best[1] if best else None


def _compare(base_path: Path | None, report: dict[str, Any], folder: Path) -> tuple[dict | None, str | None]:
    from evidex._files import ValidationFailed
    from evidex.report import load_report
    from evidex.report.diff import diff_reports, to_markdown

    if base_path is None:
        return None, "no earlier run to compare with: every failed rule counts as new"
    if base_path.is_dir():
        base_path = base_path / "report.json"
    try:
        old = load_report(base_path)
    except (ValidationFailed, OSError, ValueError) as exc:
        why = exc.errors[0] if isinstance(exc, ValidationFailed) and exc.errors else exc
        return None, (
            f"the earlier report {base_path} could not be read ({why}), so nothing was compared: "
            "every failed rule counts as new"
        )
    diff = diff_reports(old, report)
    (folder / "diff.md").write_text(to_markdown(diff), encoding="utf-8")
    (folder / "diff.json").write_text(json.dumps(diff, indent=2, ensure_ascii=False) + "\n", "utf-8")
    diff["_base_open"] = list((old.get("coverage") or {}).get("open_questions") or [])
    return diff, None


def _load_acceptances(cfg: RunSettings) -> list[dict[str, Any]]:
    from evidex._records import RecordError
    from evidex.acceptances import load_acceptances

    try:
        return load_acceptances(list(cfg.acceptances))
    except RecordError as exc:
        raise RunError(f"acceptances: {exc}") from exc


def _load_imports(cfg: RunSettings) -> dict[str, Any] | None:
    from evidex._records import RecordError
    from evidex.imports import load_imports

    if cfg.imports is None:
        return None
    try:
        return load_imports(cfg.imports)
    except RecordError as exc:
        raise RunError(f"imports: {exc}") from exc


def _load_retention(cfg: RunSettings) -> dict[str, Any] | None:
    from evidex._records import RecordError
    from evidex.retention import load_schedule

    if cfg.retention is None:
        return None
    try:
        return load_schedule(cfg.retention)
    except RecordError as exc:
        raise RunError(f"retention: {exc}") from exc


def _load_duties(cfg: RunSettings) -> dict[str, Any] | None:
    from evidex._records import RecordError
    from evidex.duties import load_duties

    if cfg.duties is None:
        return None
    try:
        return load_duties(cfg.duties)
    except RecordError as exc:
        raise RunError(f"duties: {exc}") from exc


def _worse(fail_on: str, diff: dict[str, Any] | None, report: dict[str, Any]) -> tuple[bool, str | None]:
    """Did the run get worse? A row whose risk a person accepted (and whose acceptance still
    holds) does not count; an expired or lapsed acceptance covers nothing."""
    from evidex.acceptances import is_accepted
    from evidex.report.diff import should_fail

    accepted = {f["rule_id"] for f in report.get("findings", []) if is_accepted(f)}
    totals = {"failed": 0, "needs_review": 0}
    for f in report.get("findings", []):
        if f["result"] in totals and f["rule_id"] not in accepted:
            totals[f["result"]] += 1
    if diff is not None and accepted and fail_on in ("new-failures", "worse"):
        diff = {
            **diff,
            "findings": [c for c in diff["findings"] if c["rule_id"] not in accepted],
        }
        diff["counts"] = {**diff["counts"], "new_failure": 0}
        diff["counts"]["new_failure"] = sum(1 for c in diff["findings"] if c["change"] == "new_failure")
        diff["worse"] = sum(1 for c in diff["findings"] if c["direction"] == "worse")
    if fail_on == "never":
        return False, None
    if fail_on == "failures":
        return (True, f"{totals['failed']} rule(s) failed") if totals["failed"] else (False, None)
    if diff is None:
        # With nothing to compare, the run counts against an empty earlier run: every failed
        # rule is new; for `worse`, so is every rule that needs review; for `any-change`, every result.
        if fail_on == "new-failures":
            n, what = totals["failed"], "rule(s) failed"
        elif fail_on == "worse":
            n, what = totals["failed"] + totals["needs_review"], "rule(s) failed or need review"
        else:
            n, what = len(report.get("findings", [])), "rule result(s)"
        return (True, f"{n} {what}, with no earlier run to compare") if n else (False, None)
    if should_fail(diff, fail_on):
        n = diff["counts"]
        if fail_on == "new-failures":
            return True, f"{n['new_failure']} rule(s) newly fail compared with the last run"
        if fail_on == "worse":
            return True, f"{diff['worse']} rule(s) got worse compared with the last run"
        return True, "something changed compared with the last run"
    return False, None


# ------------------------------------------------------------------ what the run writes


def answers_template(name: str, inv: dict[str, Any], open_qs: list, started: dt.datetime) -> str:
    """The open questions as an answers file a person fills in. Every answer is commented out
    and answered_by is empty, so the file counts for nothing until a person has filled it in."""
    from evidex.scope import finding_statements, guess_statements

    lines = [
        f"# Answers a person at the company still needs to give for {name}, from the run of",
        f"# {started.date().isoformat()}. Nothing in this file counts until a person fills it in:",
        "# 1. Write your name and role in answered_by and today's date in answered_on.",
        "# 2. For each question you can answer, remove the # at the start of its answer lines and",
        "#    write the real answer. The example only shows the shape. Leave out what you cannot",
        "#    answer yet: it stays open and the next run asks again.",
        "# 3. Save the file next to your other answers and add it under answers: in the run settings.",
        'answered_by: ""',
        'answered_on: ""',
        "answers:",
    ]
    for q in open_qs:
        lines.append("")
        lines.append(f"  # --- {q.id}")
        listed = q.id in ("confirm_findings", "confirm_categories")
        # The usual note ("answer none if all are right") does not apply: a run uses only the list.
        for para in (q.text, None if listed else q.note):
            if para:
                lines += ["  # " + x for x in textwrap.wrap(para, 94)]
        if listed:
            statements = finding_statements(inv) if q.id == "confirm_findings" else guess_statements(inv)
            lines.append("  # Each item below is confirmed by you as written. Move any item that is wrong")
            lines.append("  # from confirm to reject. Items not listed stay open. A run ignores `none` here.")
            example = {q.id: {"confirm": list(statements), "reject": []}}
        else:
            example = {q.id: q.example}
        dumped = dump_yaml(example, sort_keys=False, allow_unicode=True, width=90)
        lines += ["  # " + x for x in dumped.rstrip("\n").split("\n")]
    return "\n".join(lines) + "\n"


def summary_markdown(summary: dict[str, Any], open_qs: list, diff: dict[str, Any] | None) -> str:
    """A short page for a CI job summary or a pull request: what happened and what needs a person."""
    from evidex.report.diff import headline, md_escape

    e = md_escape
    sys_ = summary["system"]
    lines = [
        f"## Evidex run: {e(sys_['name'])}" + (f" {e(sys_['version'])}" if sys_.get("version") else ""),
        "",
        f"**{e(summary['status_text'].capitalize())}** (exit {summary['status']}). "
        f"Run started {e(summary['started_at'])}; law checked as on {e(summary['law_date'])}.",
        "",
        "| Law | Failed | Need review | Passed | Do not apply |",
        "|---|---|---|---|---|",
    ]
    for law, c in summary["summary_by_law"].items():
        lines.append(
            f"| {e(law)} | {c['failed']} | {c['needs_review']} | {c['passed']} | {c['not_applicable']} |"
        )
    lines.append("")
    if summary["worse"]:
        lines.append(f"- **Worse:** {e(summary['worse_because'])}.")
    if diff is not None:
        lines.append(f"- **Compared with the last run:** {e(headline(diff))} The details are in diff.md.")
    elif summary["baseline_note"]:
        lines.append(f"- **Compared with the last run:** {e(summary['baseline_note'])}.")
    b = summary["bundle"]
    lines.append(
        f"- **Evidence bundle:** {b['files']} files hashed, "
        + (f"signed with key {e(b['public_key'])}." if b["signed"] else "not signed.")
    )
    if summary["live_sources_skipped"]:
        lines.append(
            f"- **Live sources not read in this run:** {e('; '.join(summary['live_sources_skipped']))}."
        )
    if open_qs:
        new = set(summary["new_open_questions"])
        lines += [
            "",
            f"### {len(open_qs)} question(s) a person needs to answer",
            "",
            "Rules that rest on these go to review until a person answers them. Fill in "
            "answers-needed.yaml from this run and add it to the run settings.",
            "",
        ]
        for q in open_qs:
            mark = " (new)" if diff is not None and q.id in new else ""
            lines.append(f"- {e(q.id)}{mark}: {e(q.text)}")
    if summary.get("acceptance_notes"):
        lines += ["", "### Accepted risks to look at", ""]
        lines += [f"- {e(n)}" for n in summary["acceptance_notes"]]
    if summary["answers_not_used"]:
        lines += ["", "### Saved answers not used", ""]
        lines += [f"- {e(n)}" for n in summary["answers_not_used"]]
    lines += [
        "",
        "Evidence for a person to review, not legal advice. Read report.html for the findings and "
        "what this run could not see.",
    ]
    return "\n".join(lines) + "\n"


def _write_yaml(path: Path, doc: object, header: str = "") -> None:
    path.write_text(header + dump_yaml(doc, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")


def _show(path: Path) -> str:
    """A path as short as it can be shown: relative to where the command runs, when inside it."""
    try:
        return str(Path(path).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


@contextlib.contextmanager
def _cwd(path: Path) -> Iterator[None]:
    """Read the sources from `root`, so file names in the reports are relative to it and the
    same on every computer."""
    before = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(before)
