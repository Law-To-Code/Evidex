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

import datetime as dt
import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from evidex import __version__
from evidex.run_compare import _compare, _worse, latest_run
from evidex.run_report import (
    _count,
    _cwd,
    _show,
    _write_yaml,
    answers_template,
    summary_markdown,
)
from evidex.run_settings import (
    _int,
    _known,
    _no_secrets,
    _strings,
    load_settings,
)
from evidex.run_types import (
    _ENV_NAME,
    _PASSWORD_IN_CONN,
    _SECRET_NAME,
    ACCEPTANCE_STATES,
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PERSON,
    EXIT_WORSE,
    FAIL_ON,
    FORMAT,
    NEEDS_A_PERSON,
    QUESTIONS,
    SIGNING_KEYS,
    SOURCE_KEYS,
    SOURCE_LISTS,
    STATUS_TEXT,
    TOP_KEYS,
    RunError,
    RunResult,
    RunSettings,
)

__all__ = [
    "ACCEPTANCE_STATES",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_PERSON",
    "EXIT_WORSE",
    "FAIL_ON",
    "FORMAT",
    "NEEDS_A_PERSON",
    "QUESTIONS",
    "SIGNING_KEYS",
    "SOURCE_KEYS",
    "SOURCE_LISTS",
    "STATUS_TEXT",
    "TOP_KEYS",
    "RunError",
    "RunResult",
    "RunSettings",
    "answers_template",
    "latest_run",
    "load_settings",
    "run",
    "summary_markdown",
    "_ENV_NAME",
    "_PASSWORD_IN_CONN",
    "_SECRET_NAME",
    "_check_answers_file",
    "_compare",
    "_count",
    "_cwd",
    "_env_connections",
    "_int",
    "_known",
    "_load_acceptances",
    "_load_duties",
    "_load_imports",
    "_load_retention",
    "_make_folder",
    "_no_secrets",
    "_pack_paths",
    "_run_in",
    "_show",
    "_signer",
    "_strings",
    "_worse",
    "_write_yaml",
]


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
