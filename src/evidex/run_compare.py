"""Comparing a run with the last one, and deciding whether it got worse."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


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
