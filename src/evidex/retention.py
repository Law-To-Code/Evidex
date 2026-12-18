"""A confirmed retention schedule, compared with what the storage really does.

GDPR Article 5(1)(e) sets no fixed period, so Evidex cannot say how long data may be kept. A
person can. This module reads the schedule that a person confirmed (one period per data
category, with the reason and who confirmed it) and compares it with what discovery saw on each
store that holds the category: the expiry rule (ttl_days) and any lock that refuses deletion
(an S3 object lock, a locked Cloud Storage retention policy, a legal hold).

It never changes a result. It adds what it saw to the storage limitation row as review notes,
and lists every comparison in the report under `retention_schedule`.

File format (YAML):

    evidex_retention: 1
    categories:
      - category: cv_document        # a data category id from the inventory
        period_days: 180
        starts: collection           # collection (the default) or words such as "after the job closes"
        basis: "Kept for six months after the application in case of a discrimination claim."
        erasure_exceptions:          # reasons to refuse an erasure request for this data, if any
          - "Art 17(3)(e): establishment, exercise or defence of legal claims"
        confirmed_by: "Dana Lee, DPO"
        confirmed_on: 2026-12-01

States of each comparison, per category and store:

    matches            the store deletes after the period
    expiry_longer      the store keeps data longer than the period
    expiry_shorter     the store deletes earlier than the period
    no_expiry_seen     no expiry rule was found on the store
    different_start    the period does not count from collection, so a person compares
    not_scheduled      the inventory holds the category but the schedule has no entry
    not_in_inventory   the schedule names a category the inventory does not hold

A lock is reported beside the state: within_period, longer_than_period, legal_hold, or
length_unknown (a lock was found but its length could not be read, so a person checks). A lock
longer than the period, or a legal hold, means an erasure request cannot be met in time unless
the schedule names an exception that covers it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex._records import RecordError, date, items, known, read_record_file, text

FMT_KEY, FORMAT = "evidex_retention", 1
TOP_KEYS = (FMT_KEY, "categories", "notes")
ENTRY_KEYS = (
    "category",
    "period_days",
    "starts",
    "basis",
    "erasure_exceptions",
    "confirmed_by",
    "confirmed_on",
)
STATES = (
    "matches",
    "expiry_longer",
    "expiry_shorter",
    "no_expiry_seen",
    "different_start",
    "not_scheduled",
    "not_in_inventory",
)
CONCERNS = ("expiry_longer", "no_expiry_seen", "not_scheduled")


def load_schedule(path: str | Path) -> dict[str, Any]:
    doc = read_record_file(path, FMT_KEY, FORMAT)
    where = str(path)
    known(doc, TOP_KEYS, where)
    out, seen = [], set()
    for i, e in enumerate(items(doc, "categories", where)):
        at = f"{where}: categories[{i}]"
        known(e, ENTRY_KEYS, at)
        cat = text(e, "category", at)
        if cat in seen:
            raise RecordError(f"{at}: category {cat} is listed twice; keep one period per category")
        seen.add(cat)
        days = e.get("period_days")
        if not isinstance(days, int) or isinstance(days, bool) or days < 0:
            raise RecordError(f"{at}: period_days: give a whole number of days, 0 or more")
        exceptions = e.get("erasure_exceptions") or []
        if not isinstance(exceptions, list) or not all(isinstance(x, str) and x.strip() for x in exceptions):
            raise RecordError(f"{at}: erasure_exceptions: give a list of short texts")
        by, on = text(e, "confirmed_by", at, required=False), date(e, "confirmed_on", at, required=False)
        if bool(by) != bool(on):
            raise RecordError(f"{at}: confirmed_by and confirmed_on go together; give both or neither")
        out.append(
            {
                "category": cat,
                "period_days": days,
                "starts": (text(e, "starts", at, required=False) or "collection"),
                "basis": text(e, "basis", at),
                "erasure_exceptions": [x.strip() for x in exceptions],
                "confirmed_by": by,
                "confirmed_on": on.isoformat() if on else None,
            }
        )
    if not out:
        raise RecordError(f"{where}: categories: the schedule lists no category")
    return {"categories": out, "path": where}


def _lock_state(lock: dict[str, Any] | None, period: int) -> str | None:
    if not lock:
        return None
    if lock.get("legal_hold"):
        return "legal_hold"
    days = lock.get("days")
    if not isinstance(days, int) or isinstance(days, bool):
        return "length_unknown"
    if days > period:
        return "longer_than_period"
    return "within_period"


def compare(schedule: dict[str, Any], inv: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per category and store, plus rows for categories on one side only."""
    stores = {s["id"]: s for s in inv.get("stores", [])}
    cats = {c["id"]: c for c in inv.get("data_categories", [])}
    entries = {e["category"]: e for e in schedule["categories"]}
    rows: list[dict[str, Any]] = []
    for cid, cat in cats.items():
        e = entries.get(cid)
        if e is None:
            rows.append({"category": cid, "store": None, "state": "not_scheduled", "period_days": None})
            continue
        for sid in cat.get("stores") or [None]:
            s = stores.get(sid) if sid else None
            ttl = s.get("ttl_days") if s else None
            lock = s.get("erasure_lock") if s else None
            if e["starts"] != "collection":
                state = "different_start"
            elif ttl is None:
                state = "no_expiry_seen"
            elif ttl == e["period_days"]:
                state = "matches"
            else:
                state = "expiry_longer" if ttl > e["period_days"] else "expiry_shorter"
            ls = _lock_state(lock, e["period_days"])
            rows.append(
                {
                    "category": cid,
                    "store": sid,
                    "state": state,
                    "period_days": e["period_days"],
                    "starts": e["starts"],
                    "ttl_days": ttl,
                    "lock": ls,
                    "lock_days": (lock or {}).get("days"),
                    "erasure_conflict": ls in ("longer_than_period", "legal_hold"),
                    "exceptions_named": bool(e["erasure_exceptions"]),
                    "confirmed": bool(e["confirmed_by"]),
                    "text": _say(cid, sid, state, e, ttl, ls, lock),
                }
            )
    for cid, e in entries.items():
        if cid not in cats:
            rows.append(
                {
                    "category": cid,
                    "store": None,
                    "state": "not_in_inventory",
                    "period_days": e["period_days"],
                    "text": f"The schedule names {cid}, but the inventory holds no such data category.",
                }
            )
    for r in rows:
        r.setdefault("text", f"{r['category']} has no period in the confirmed schedule.")
    return rows


def _say(cid, sid, state, e, ttl, ls, lock) -> str:
    where = f"{cid} in {sid}" if sid else f"{cid} (no store named)"
    p = e["period_days"]
    out = {
        "matches": f"{where}: the store deletes after {ttl} days, as the schedule says.",
        "expiry_longer": f"{where}: the store keeps data {ttl} days, longer than the {p} days scheduled.",
        "expiry_shorter": f"{where}: the store deletes after {ttl} days, sooner than the {p} days scheduled.",
        "no_expiry_seen": f"{where}: the schedule says {p} days, but no expiry rule was seen on the store.",
        "different_start": (
            f"{where}: the schedule counts {p} days from {e['starts']}; the store's expiry counts from "
            "when each object is written, so a person compares the two."
        ),
    }[state]
    if ls == "legal_hold":
        out += " A legal hold stops deletion until someone releases it."
    elif ls == "longer_than_period":
        out += f" A lock refuses deletion for {lock.get('days')} days, longer than the period."
    elif ls == "length_unknown":
        out += " A lock refuses deletion, but its length could not be read; a person checks it."
    if ls in ("legal_hold", "longer_than_period"):
        out += (
            " The schedule names an exception for erasure requests; a lawyer checks that it covers this."
            if e["erasure_exceptions"]
            else " The schedule names no exception, so an erasure request could not be met in time."
        )
    if not e["confirmed_by"]:
        out += " This period is not confirmed by anyone."
    return out


def apply_schedule(report: dict[str, Any], schedule: dict[str, Any], inv: dict[str, Any]) -> dict[str, Any]:
    """Add the comparison to the report. Results never change."""
    rows = compare(schedule, inv)
    report["retention_schedule"] = rows
    notes = [
        r["text"]
        for r in rows
        if r["state"] in CONCERNS or r.get("erasure_conflict") or r.get("lock") == "length_unknown"
    ]
    for f in report["findings"]:
        if f.get("core_obligation") == "retention" and notes:
            f.setdefault("review_reasons", [])
            f["review_reasons"].extend(n for n in notes if n not in f["review_reasons"])
    return report


def summary_lines(rows: list[dict[str, Any]]) -> list[str]:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    line = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in counts.items())
    out = [f"retention schedule: {line}"]
    conflicts = sum(1 for r in rows if r.get("erasure_conflict"))
    if conflicts:
        out.append(f"retention schedule: {conflicts} store(s) refuse deletion longer than the period")
    return out
