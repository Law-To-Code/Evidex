"""Checks on the record files copied into an evidence bundle."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex.bundle_common import BundleError


def _check_records(rep: dict[str, Any], copied: list[tuple[str, Path]]) -> None:
    """The report's accepted risks must come from acceptance files in the bundle, as they are."""
    from evidex._records import RecordError
    from evidex.acceptances import load_acceptances

    listed = {a["record"]: a for a in rep.get("risk_acceptances") or []}
    files = [p for role, p in copied if role == "acceptances"]
    if listed and not files:
        raise BundleError(
            "the report lists accepted risks; add the acceptances file they came from "
            "(--acceptances), so the bundle shows who accepted what"
        )
    try:
        have = {a["id"]: a for a in load_acceptances(files)} if files else {}
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    missing = sorted(set(listed) - set(have))
    if missing:
        raise BundleError(
            f"the report lists accepted risk(s) {', '.join(missing)}, but the acceptances file(s) given "
            "do not hold them; give the file the report was made with"
        )
    for rid, a in listed.items():
        if have[rid]["rule"] != a["rule_id"] or have[rid]["review_by"] != a.get("review_by"):
            raise BundleError(f"accepted risk {rid} differs between the acceptances file and the report")
    _check_imports(rep, [p for role, p in copied if role == "imports"])
    _check_retention(rep, [p for role, p in copied if role == "retention"])
    _check_duties(rep, [p for role, p in copied if role == "duties"])


def _check_signoffs(rep: dict[str, Any], files: list[Path], pack_hashes: set[str]) -> None:
    """Sign-offs the report shows must come from records in the bundle; an approved pack must be
    the very pack file in the bundle."""
    from evidex._records import RecordError
    from evidex.signoff import load_signoff, status

    try:
        loaded = [load_signoff(f) for f in files]
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    shown = rep.get("signoffs") or []
    if shown and not files:
        raise BundleError("the report shows sign-offs; add the sign-off record(s) it used (--signoff)")
    for s in shown:
        so = next(
            (
                x
                for x in loaded
                if (x["subject"]["sha256"], x["subject"]["title"]) == (s["subject_sha256"], s["title"])
            ),
            None,
        )
        if so is None:
            raise BundleError(f"sign-off {s['title']!r}: no sign-off record in the bundle covers it")
        again = status(so, subject_path=Path("/nonexistent"))
        if "steps" not in s or (again["kind"], again["decided"], again["steps"], again["people"]) != (
            s["kind"],
            s["decided"],
            s["steps"],
            s["people"],
        ):
            raise BundleError(f"sign-off {s['title']!r} differs between its record and the report")
        if again["state"] == "subject_missing":
            if s["state"] not in ("approved", "subject_changed", "subject_missing"):
                raise BundleError(f"sign-off {s['title']!r} state differs between its record and the report")
        elif s["state"] != again["state"]:
            raise BundleError(f"sign-off {s['title']!r} state differs between its record and the report")
        if s["state"] == "approved" and s["kind"] == "rule_pack" and s["subject_sha256"] not in pack_hashes:
            raise BundleError(
                f"sign-off {s['title']!r} approves another version of the pack than the one in this bundle"
            )


def _check_duties(rep: dict[str, Any], files: list[Path]) -> None:
    """A report that shows periodic duties must carry the log they came from, giving the same states."""
    import datetime as dt

    from evidex._records import RecordError
    from evidex.duties import check_duties, load_duties

    shown = rep.get("periodic_duties") or []
    if not shown:
        return
    if len(files) != 1:
        raise BundleError("the report shows periodic duties; add the one duties file it used (--duties)")
    try:
        on = dt.date.fromisoformat(shown[0]["checked_on"])
        again = {d["id"]: d for d in check_duties(load_duties(files[0]), on)}
    except (RecordError, ValueError) as exc:
        raise BundleError(str(exc)) from exc
    for d in shown:
        if again.get(d["id"]) != d:
            raise BundleError(f"periodic duty {d['id']} differs between the duties file and the report")


def _history_problems(history: Path, inv: dict[str, Any]) -> list[str]:
    """A history in a bundle must have an unbroken chain and hold the inventory's confirmations."""
    from evidex.history import HistoryError, read_history, unrecorded

    try:
        entries = read_history(history)
    except HistoryError as exc:
        return [str(exc)]
    return [f"confirmation history: {line}" for line in unrecorded(entries, inv)]


def _check_retention(rep: dict[str, Any], files: list[Path]) -> None:
    """A report that compared a retention schedule must carry that schedule, with the same periods."""
    from evidex._records import RecordError
    from evidex.retention import load_schedule

    rows = rep.get("retention_schedule") or []
    if not rows:
        return
    if len(files) != 1:
        raise BundleError(
            "the report compares a retention schedule; add the one schedule file it used (--retention)"
        )
    try:
        periods = {e["category"]: e["period_days"] for e in load_schedule(files[0])["categories"]}
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    for r in rows:
        if r["state"] != "not_scheduled" and periods.get(r["category"]) != r.get("period_days"):
            raise BundleError(
                f"retention schedule: {r['category']} differs between the schedule file and the report"
            )


def _check_imports(rep: dict[str, Any], files: list[Path]) -> None:
    """Linked findings the report shows must come from the imports file in the bundle, as linked."""
    from evidex._records import RecordError
    from evidex.imports import SHOWN, load_imports

    shown = [(f["rule_id"], i) for f in rep.get("findings") or [] for i in f.get("supporting_imports") or []]
    if not shown:
        return
    if not files:
        raise BundleError(
            "the report shows findings imported from other tools; add the imports file they came "
            "from (--imports), so the bundle shows who linked them"
        )
    have: dict[str, dict[str, Any]] = {}
    try:
        for p in files:
            for i in load_imports(p)["items"]:
                if i["status"] == "linked":
                    have[i["id"]] = i
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    wrong: list[str] = []
    for rule_id, entry in shown:
        fid = entry["id"]
        src = have.get(fid)
        if src is None or src["linked_to"] != rule_id:
            wrong.append(fid)
            continue
        expected = {k: src[k] for k in SHOWN if src.get(k) is not None}
        expected["in_last_import"] = src.get("in_last_import") is not False
        if entry != expected:
            wrong.append(fid)
    if wrong:
        raise BundleError(
            f"imported finding(s) {', '.join(sorted(set(wrong)))} are not linked that way in the "
            "imports file given; give the file the report was made with"
        )
