"""The breach clock: how many hours have passed against each law's breach-notice deadline.

This is a measurement, not legal advice. It counts hours between events that a person records
in an incident file, against the deadline in hours that each rule pack records (for the GDPR,
72 hours after becoming aware, Art 33(1)). Whether a breach must be notified at all, and
whether a later notice is justified, is for a lawyer to decide.

The clock reports one of four states, never a guess:

- computed: the hours could be counted.
- events_unresolved: an event the clock needs has no time yet, or is recorded twice with
  different times.
- events_reversed: the events are in an impossible order (for example a notice before the
  organisation became aware).
- source_incomplete: the incident file or the pack lacks what the clock needs (no start event,
  nobody who confirmed it, no deadline in hours in the pack).

Every result carries the hash of the clock's definition (start event, stop event, hours and
the pack's citation), so a reader can tell whether two clocks were counted the same way.

Incident file (incident.yaml):

    evidex_incident: 1
    id: INC-2026-07
    title: Laptop with candidate CVs lost
    events:
      - {kind: detected, at: 2026-12-18T08:10:00+07:00, by: Service desk ticket 4411}
      - {kind: aware, at: 2026-12-18T10:00:00+07:00, by: Dana Lee, confirmed_by: Dana Lee (DPO)}
      - {kind: notified_regulator, at: 2026-12-20T09:00:00+07:00, by: Dana Lee}
    readiness:                      # optional: is the organisation ready for the next one?
      contact: Dana Lee, data protection officer
      runbook: docs/breach-runbook.md
      last_tested: 2026-10-01

Every time needs its time zone. `at: unknown` records that an event happened but its time is
not known yet.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from evidex._canon import sha256_of
from evidex._records import RecordError, items, known, moment, read_record_file, text

FMT_KEY, FORMAT = "evidex_incident", 1
TOP_KEYS = (FMT_KEY, "id", "title", "events", "readiness", "notes")
EVENT_KEYS = ("kind", "at", "by", "confirmed_by", "note")
KINDS = ("detected", "aware", "contained", "notified_regulator", "notified_people", "decided_no_notice")
STOP = {"regulator": "notified_regulator", "people": "notified_people"}
READINESS_KEYS = ("contact", "runbook", "last_tested", "test_every_days")
NOTE = (
    "A measurement of hours between recorded events, not legal advice. Whether a notice is "
    "needed, and whether a later one is justified, is for a lawyer to decide."
)


def load_incident(path: str | Path) -> dict[str, Any]:
    doc = read_record_file(path, FMT_KEY, FORMAT)
    where = str(path)
    known(doc, TOP_KEYS, where)
    text(doc, "id", where)
    events = []
    for n, e in enumerate(items(doc, "events", where), 1):
        at_ = f"{where}: events[{n}]"
        known(e, EVENT_KEYS, at_)
        kind = e.get("kind")
        if kind not in KINDS:
            raise RecordError(f"{at_}: kind: use one of {', '.join(KINDS)}")
        raw_at = e.get("at")
        when = None if str(raw_at).strip().lower() in ("unknown", "none", "") else moment(e, "at", at_)
        events.append(
            {
                "kind": kind,
                "at": when,
                "by": text(e, "by", at_, required=False),
                "confirmed_by": text(e, "confirmed_by", at_, required=False),
                "note": text(e, "note", at_, required=False),
            }
        )
    doc["events"] = events
    if doc.get("readiness") is not None and not isinstance(doc["readiness"], dict):
        raise RecordError(f"{where}: readiness: give contact, runbook and last_tested")
    if doc.get("readiness"):
        known(doc["readiness"], READINESS_KEYS, f"{where}: readiness")
        every = doc["readiness"].get("test_every_days")
        if every is not None and (isinstance(every, bool) or not isinstance(every, int) or every < 1):
            raise RecordError(f"{where}: readiness: test_every_days: give a whole number of days, 1 or more")
    doc["_path"] = str(path)
    return doc


def clock_definition(pack: dict[str, Any], to: str) -> dict[str, Any] | None:
    """What a clock counts: from which event, to which event, for how many hours, citing what."""
    regime = pack.get("regime") or {}
    fact = (regime.get("breach_notification") or {}).get(f"to_{to}")
    if not fact:
        return None
    return {
        "pack": pack["pack"]["id"],
        "version_of_text": pack["pack"]["version_of_text"],
        "notice_to": to,
        "start_event": fact.get("clock_starts") or "aware",
        "stop_event": STOP[to],
        "deadline_hours": fact.get("deadline_hours"),
        "required": fact.get("required"),
        "citation": fact.get("citation"),
    }


def _hours(a: dt.datetime, b: dt.datetime) -> float:
    return round((b - a).total_seconds() / 3600, 2)


def _iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


def run_clock(incident: dict[str, Any], definition: dict[str, Any], as_of: dt.datetime) -> dict[str, Any]:
    """One clock: its state and, when computed, the hours and whether the deadline was met."""
    out: dict[str, Any] = {
        "pack": definition["pack"],
        "notice_to": definition["notice_to"],
        "deadline_hours": definition["deadline_hours"],
        "clock_definition_sha256": sha256_of(definition),
        "start_event": definition["start_event"],
        "stop_event": definition["stop_event"],
        "problems": [],
    }
    problems = out["problems"]
    events = incident["events"]
    starts = [e for e in events if e["kind"] == definition["start_event"]]
    stops = [e for e in events if e["kind"] == definition["stop_event"]]
    if definition["deadline_hours"] is None:
        out["state"] = "source_incomplete"
        problems.append(
            f"The pack {definition['pack']} records no deadline in hours for notice to the "
            f"{definition['notice_to']}, so there is nothing to count against."
        )
        return out
    if not starts:
        out["state"] = "source_incomplete"
        problems.append(
            f"The incident file has no {definition['start_event']} event, so the clock has no start."
        )
        return out
    unresolved = [e for e in starts + stops if e["at"] is None]
    if unresolved:
        out["state"] = "events_unresolved"
        problems += [f"The {e['kind']} event has no time yet (at: unknown)." for e in unresolved]
        return out
    for group in (starts, stops):
        times = sorted({e["at"] for e in group})
        if len(times) > 1:
            out["state"] = "events_unresolved"
            problems.append(
                f"The {group[0]['kind']} event is recorded {len(group)} times with different times "
                f"({', '.join(t.isoformat() for t in times)}); a person must say which holds."
            )
            return out
    start = starts[0]
    if not start.get("confirmed_by"):
        out["state"] = "source_incomplete"
        problems.append(
            f"Nobody is recorded as confirming the {start['kind']} time (confirmed_by), so the "
            "start of the clock is not confirmed."
        )
        return out
    detected = [e for e in events if e["kind"] == "detected" and e["at"] is not None]
    if definition["start_event"] == "aware" and detected and min(e["at"] for e in detected) > start["at"]:
        out["state"] = "events_reversed"
        problems.append("The organisation is recorded as aware before the breach was first detected.")
        return out
    stop = stops[0] if stops else None
    if stop and stop["at"] < start["at"]:
        out["state"] = "events_reversed"
        problems.append(f"The {stop['kind']} event is before the {start['kind']} event.")
        return out
    if as_of < start["at"] and stop is None:
        out["state"] = "events_reversed"
        problems.append("The time asked about (--as-of) is before the clock starts.")
        return out

    deadline = start["at"] + dt.timedelta(hours=definition["deadline_hours"])
    end = stop["at"] if stop else as_of
    out.update(
        state="computed",
        started_at=_iso(start["at"]),
        confirmed_by=start["confirmed_by"],
        stopped_at=_iso(stop["at"]) if stop else None,
        deadline_at=deadline.isoformat(),
        elapsed_hours=_hours(start["at"], end),
    )
    if stop:
        out["met"] = stop["at"] <= deadline
        out["summary"] = (
            f"Notice to the {definition['notice_to']} {_hours(start['at'], stop['at'])} hours after "
            f"{start['kind']}: {'within' if out['met'] else 'after'} the {out['deadline_hours']} hours."
        )
    else:
        out["met"] = None
        left = _hours(as_of, deadline)
        out["hours_left"] = left
        if left >= 0:
            out["summary"] = f"No notice to the {definition['notice_to']} recorded yet; {left} hours left."
        else:
            out["summary"] = (
                f"No notice to the {definition['notice_to']} recorded, and the "
                f"{definition['deadline_hours']} hours passed {-left} hours ago."
            )
    if any(e["kind"] == "decided_no_notice" for e in events):
        out["problems"].append(
            "A decision that no notice is needed is recorded; whether that holds is for a lawyer."
        )
    return out


def readiness(incident: dict[str, Any], on: dt.date) -> dict[str, Any] | None:
    """Is the organisation ready to report a breach: a contact, a runbook that exists, a recent test?"""
    r = incident.get("readiness")
    if not r:
        return None
    base = Path(incident["_path"]).resolve().parent
    out: dict[str, Any] = {}
    out["contact"] = "found" if str(r.get("contact") or "").strip() else "missing"
    book = str(r.get("runbook") or "").strip()
    out["runbook"] = "missing" if not book else "found" if (base / book).is_file() else "unclear"
    every = int(r.get("test_every_days") or 365)
    tested = r.get("last_tested")
    if not tested:
        out["last_tested"] = "missing"
    else:
        try:
            day = dt.date.fromisoformat(str(tested))
        except ValueError:
            out["last_tested"] = "unclear"
        else:
            out["last_tested"] = "found" if 0 <= (on - day).days <= every else "unclear"
    out["note"] = (
        "found: present; missing: not recorded; unclear: named but not found next to the incident "
        f"file, or not tested in the last {every} days."
    )
    return out


def breach_clock(
    incident: dict[str, Any], packs: list[dict[str, Any]], as_of: dt.datetime | None = None
) -> dict[str, Any]:
    as_of = as_of or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if as_of.tzinfo is None:
        raise RecordError("--as-of needs a time zone, e.g. 2026-12-20T09:00:00+07:00")
    clocks = []
    for p in packs:
        for to in ("regulator", "people"):
            d = clock_definition(p, to)
            if d is not None:
                clocks.append(run_clock(incident, d, as_of))
    return {
        "format": "evidex-breach-clock/1",
        "incident": incident["id"],
        "title": incident.get("title"),
        "as_of": as_of.isoformat(),
        "clocks": clocks,
        "readiness": readiness(incident, as_of.date()),
        "note": NOTE,
    }


def to_text(result: dict[str, Any]) -> str:
    lines = [
        f"Breach clock for {result['incident']}" + (f": {result['title']}" if result.get("title") else "")
    ]
    lines.append(f"As of {result['as_of']}. {result['note']}")
    for c in result["clocks"]:
        head = f"{c['pack']}, notice to the {c['notice_to']}"
        if c["state"] == "computed":
            lines.append(f"- {head}: {c['summary']}")
        else:
            lines.append(f"- {head}: {c['state'].replace('_', ' ')}. " + " ".join(c["problems"]))
            continue
        lines += [f"  note: {p}" for p in c["problems"]]
    r = result.get("readiness")
    if r:
        lines.append(
            f"Readiness: contact {r['contact']}, runbook {r['runbook']}, last tested {r['last_tested']}."
        )
    return "\n".join(lines) + "\n"
