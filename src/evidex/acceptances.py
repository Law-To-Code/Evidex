"""Accepted-risk records: a person's dated decision to live with a failed or open row for now.

An acceptance never changes a result. The row stays *failed* or *needs review* and is shown as
"accepted risk", with who accepted it, why and until when. The counts in summary_by_law never
change because of an acceptance; the report lists acceptances on their own.

An acceptance covers one rule's row as it was when the person accepted it. It is tied to the
row's facts fingerprint (see evidex.report.ids), so it lapses by itself when the facts change:
a new store, a check that now fails differently, a different result. It also expires on its
review date, which may be at most a year after it was given. An expired or lapsed acceptance
covers nothing and the run says so.

File format (acceptances.yaml):

    evidex_acceptances: 1
    acceptances:
      - rule: eu-gdpr/A22
        facts_fingerprint: sha256:...   # copied from the report by `evidex accept`
        accepted_by: Dana Lee
        role: Data protection officer
        reason: Manual review is being added in Q1; until then every rejection is re-read.
        accepted_on: 2026-12-18
        review_by: 2027-03-31

Which laws expect such decisions to be written down, and by whom, is for a lawyer to say; the
tool only keeps the record.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from evidex._canon import sha256_of
from evidex._records import RecordError, date, items, known, read_record_file, text, write_yaml
from evidex.renames import resolve
from evidex.report.ids import facts_fingerprint, with_ids

FMT_KEY, FORMAT = "evidex_acceptances", 1
ENTRY_KEYS = ("id", "rule", "facts_fingerprint", "accepted_by", "role", "reason", "accepted_on", "review_by")
MAX_DAYS = 365
SOON_DAYS = 30
ACCEPTABLE = ("failed", "needs_review")


def record_id(entry: dict[str, Any]) -> str:
    if entry.get("id"):
        return str(entry["id"])
    digest = sha256_of({k: str(entry.get(k)) for k in ("rule", "facts_fingerprint", "accepted_on")})
    return "ar-" + digest.split(":", 1)[1][:12]


def check_entry(entry: dict[str, Any], where: str) -> dict[str, Any]:
    known(entry, ENTRY_KEYS, where)
    out: dict[str, Any] = {
        "rule": text(entry, "rule", where),
        "facts_fingerprint": text(entry, "facts_fingerprint", where),
        "accepted_by": text(entry, "accepted_by", where),
        "role": text(entry, "role", where),
        "reason": text(entry, "reason", where),
    }
    if not str(out["facts_fingerprint"]).startswith("sha256:"):
        raise RecordError(
            f"{where}: facts_fingerprint: copy it from the report (it starts with sha256:), "
            "or use `evidex accept`, which copies it for you"
        )
    if len(str(out["reason"])) < 10:
        raise RecordError(f"{where}: reason: say why the risk is accepted, in a sentence")
    on = date(entry, "accepted_on", where)
    by = date(entry, "review_by", where)
    if on is None or by is None:  # date() raises for a missing required date; this is for type checkers
        raise RecordError(f"{where}: give accepted_on and review_by")
    if by <= on:
        raise RecordError(f"{where}: review_by ({by}) must be after accepted_on ({on})")
    if (by - on).days > MAX_DAYS:
        raise RecordError(
            f"{where}: review_by is {(by - on).days} days after accepted_on; an acceptance lasts "
            f"at most {MAX_DAYS} days, then a person decides again"
        )
    out["accepted_on"], out["review_by"] = on.isoformat(), by.isoformat()
    out["id"] = record_id({**out, "id": entry.get("id")})
    return out


def load_acceptances(paths: list[str | Path]) -> list[dict[str, Any]]:
    """Read and check every acceptances file. Two records for the same rule are refused."""
    out: list[dict[str, Any]] = []
    seen: dict[str, str] = {}
    seen_ids: dict[str, str] = {}
    for path in paths:
        doc = read_record_file(path, FMT_KEY, FORMAT)
        known(doc, (FMT_KEY, "acceptances"), str(path))
        for n, raw in enumerate(items(doc, "acceptances", str(path)), 1):
            entry = check_entry(raw, f"{path}: acceptances[{n}]")
            if entry["rule"] in seen:
                raise RecordError(
                    f"{path}: acceptances[{n}]: {entry['rule']} already has an acceptance in "
                    f"{seen[entry['rule']]}; keep one record per rule"
                )
            if entry["id"] in seen_ids:
                raise RecordError(
                    f"{path}: acceptances[{n}]: id {entry['id']} is already used in "
                    f"{seen_ids[entry['id']]}; each acceptance needs a unique id"
                )
            seen[entry["rule"]] = str(path)
            seen_ids[entry["id"]] = str(path)
            entry["file"] = str(path)
            out.append(entry)
    return out


def apply_acceptances(report: dict[str, Any], acceptances: list[dict[str, Any]]) -> dict[str, Any]:
    """Mark accepted rows in the report (in place, and returned). Results and counts stay as
    they are. On the report's own date: accepted, expired (review date passed) or lapsed (the
    facts changed since the acceptance)."""
    with_ids(report)
    on = dt.date.fromisoformat(report["run"]["date"])
    rows = {f["rule_id"]: f for f in report["findings"]}
    listed = []
    covered: dict[str, str] = {}
    for a in acceptances:
        rid, renamed = resolve(report, a["rule"])
        f = rows.get(rid)
        item: dict[str, Any] = {"record": a["id"], "rule_id": a["rule"], "review_by": a["review_by"]}
        if renamed:
            item["renamed_to"] = rid
        if f is not None and rid in covered:
            # An old id and its new id can both have a record; only the first one counts.
            item.update(
                finding_id=f["finding_id"],
                status="duplicate",
                note=f"Record {covered[rid]} already covers this row (the rule was renamed). "
                "Keep one record per rule and remove this one.",
            )
            listed.append(item)
            continue
        if f is not None:
            covered[rid] = a["id"]
        if f is None:
            item.update(
                finding_id=None,
                status="no_such_rule",
                note="No row in this report has this rule, so the acceptance covers nothing.",
            )
            listed.append(item)
            continue
        item["finding_id"] = f["finding_id"]
        if f["result"] not in ACCEPTABLE:
            item.update(
                status="not_needed",
                note=f"The row is {f['result'].replace('_', ' ')} now, so there is no risk to accept. "
                "Remove the record.",
            )
            listed.append(item)
            continue
        review_by = dt.date.fromisoformat(a["review_by"])
        # The fingerprint was taken under the id the record names, so compare it under that id.
        seen = facts_fingerprint({**f, "rule_id": a["rule"]}) if renamed else f["facts_fingerprint"]
        if seen != a["facts_fingerprint"]:
            status = "lapsed"
            note = (
                "The facts behind this row changed after the risk was accepted, so the acceptance "
                "no longer covers it. A person must look again and accept it anew if it still holds."
            )
        elif on < dt.date.fromisoformat(a["accepted_on"]):
            status = "not_yet_given"
            note = (
                f"The report's date is before the decision ({a['accepted_on']}), so the acceptance "
                "did not cover the row on that date."
            )
        elif on > review_by:
            status = "expired"
            note = f"The review date {a['review_by']} has passed. A person must decide again."
        else:
            status = "accepted"
            left = (review_by - on).days
            note = f"Accepted until {a['review_by']}."
            if left <= SOON_DAYS:
                note += f" Due for review in {left} day(s)."
        f["accepted_risk"] = {
            "status": status,
            "record": a["id"],
            "accepted_by": a["accepted_by"],
            "role": a["role"],
            "reason": a["reason"],
            "accepted_on": a["accepted_on"],
            "review_by": a["review_by"],
            "note": note,
        }
        if renamed:
            note += f" The record uses the old id {a['rule']}; update it to {rid}."
            f["accepted_risk"]["note"] = note
        item.update(status=status, note=note)
        listed.append(item)
    report["risk_acceptances"] = listed
    return report


def acceptance_warnings(report: dict[str, Any], soon_days: int = SOON_DAYS) -> list[str]:
    """Lines for a run's output: every acceptance that no longer covers its row, or is due soon."""
    out = []
    on = dt.date.fromisoformat(report["run"]["date"])
    for a in report.get("risk_acceptances") or []:
        if a.get("renamed_to"):
            out.append(
                f"accepted risk {a['record']}: rule {a['rule_id']} is now {a['renamed_to']}; "
                "update the record"
            )
        if a["status"] != "accepted":
            out.append(
                f"accepted risk {a['record']} ({a['rule_id']}): {a['status'].replace('_', ' ')}. {a['note']}"
            )
        elif (dt.date.fromisoformat(a["review_by"]) - on).days <= soon_days:
            out.append(f"accepted risk {a['record']} ({a['rule_id']}): due for review by {a['review_by']}")
    return out


def is_accepted(finding: dict[str, Any]) -> bool:
    return (finding.get("accepted_risk") or {}).get("status") == "accepted"


def new_acceptance(
    report: dict[str, Any],
    rule: str,
    *,
    accepted_by: str,
    role: str,
    reason: str,
    review_by: dt.date,
    accepted_on: dt.date | None = None,
) -> dict[str, Any]:
    """A checked acceptance record for one row of a report, with its fingerprint copied in."""
    with_ids(report)
    rows = {f["rule_id"]: f for f in report["findings"]}
    if rule not in rows:
        raise RecordError(f"the report has no row for {rule}; use a rule id from the report")
    f = rows[rule]
    if f["result"] not in ACCEPTABLE:
        raise RecordError(
            f"{rule} is {f['result'].replace('_', ' ')} in this report; only failed or needs-review "
            "rows can be accepted"
        )
    raw = {
        "rule": rule,
        "facts_fingerprint": f["facts_fingerprint"],
        "accepted_by": accepted_by,
        "role": role,
        "reason": reason,
        "accepted_on": (accepted_on or dt.date.today()).isoformat(),
        "review_by": review_by.isoformat(),
    }
    entry = check_entry(raw, "the new acceptance")
    return {k: entry[k] for k in ("id", *ENTRY_KEYS[1:])}


def add_to_file(path: str | Path, entry: dict[str, Any]) -> None:
    """Add a record to an acceptances file, making the file if it is not there."""
    path = Path(path)
    if path.exists():
        doc = read_record_file(path, FMT_KEY, FORMAT)
        known(doc, (FMT_KEY, "acceptances"), str(path))
        current = items(doc, "acceptances", str(path))
    else:
        current = []
    if any(e.get("rule") == entry["rule"] for e in current):
        raise RecordError(
            f"{path} already has an acceptance for {entry['rule']}; remove the old record first, "
            "so it is clear which decision holds"
        )
    current.append(entry)
    write_yaml(
        path,
        {FMT_KEY: FORMAT, "acceptances": current},
        header="# Accepted risks. Each covers one row until its review date or until its facts change.\n",
    )
