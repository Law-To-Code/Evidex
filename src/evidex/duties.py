"""Periodic duties: acts a company repeats, checked against how often they are due.

Some duties are not about the system at one moment but about keeping something up to date:
reviewing an impact assessment, reviewing the records of processing, training staff, running a
deletion job. A small dated log of each act is compared with the period a person set for it.

Each duty is reported as one of four states, and never as "compliant":

    on_time    every gap between acts, and the time since the last act, is within the period
    gapped     the duty is not late now, but at least one gap was longer than the period
    overdue    the time since the last act is longer than the period
    unknown    no act is logged that can be counted, so nothing can be said

An act with no person named, or dated after the day of the check, is left out and counted, so
a log cannot look better than its evidence.

File format (YAML):

    evidex_duties: 1
    duties:
      - id: ropa_review
        title: Review the records of processing
        every_days: 365
        basis: "Our own policy; GDPR Art 30 sets no review period."   # where the period comes from
        law: eu-gdpr                  # optional: the law and article the duty serves
        article: "30"
        since: 2025-01-01             # optional: when the duty started; the first gap counts from it
        owner: "Sam Ortiz"
        done:
          - {date: 2025-11-02, by: "Sam Ortiz", evidence: "minutes 2025-11"}
          - {date: 2026-11-10, by: "Sam Ortiz"}
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from evidex._records import RecordError, date, items, known, read_record_file, text

FMT_KEY, FORMAT = "evidex_duties", 1
TOP_KEYS = (FMT_KEY, "duties", "notes")
DUTY_KEYS = ("id", "title", "every_days", "basis", "law", "article", "since", "owner", "done")
ACT_KEYS = ("date", "by", "evidence", "note")  # not "on": YAML reads a bare on as true
STATES = ("on_time", "gapped", "overdue", "unknown")
WORDS = {
    "on_time": "on time",
    "gapped": "not late now, but done late before",
    "overdue": "overdue",
    "unknown": "unknown: no act that can be counted is logged",
}


def load_duties(path: str | Path) -> dict[str, Any]:
    doc = read_record_file(path, FMT_KEY, FORMAT)
    where = str(path)
    known(doc, TOP_KEYS, where)
    out, seen = [], set()
    for i, d in enumerate(items(doc, "duties", where)):
        at = f"{where}: duties[{i}]"
        known(d, DUTY_KEYS, at)
        did = text(d, "id", at)
        if did in seen:
            raise RecordError(f"{at}: duty {did} is listed twice")
        seen.add(did)
        every = d.get("every_days")
        if not isinstance(every, int) or isinstance(every, bool) or every < 1:
            raise RecordError(f"{at}: every_days: give a whole number of days, 1 or more")
        acts = []
        for j, a in enumerate(items(d, "done", at)):
            aw = f"{at}: done[{j}]"
            known(a, ACT_KEYS, aw)
            acts.append(
                {
                    "on": date(a, "date", aw),
                    "by": text(a, "by", aw, required=False),
                    "evidence": text(a, "evidence", aw, required=False),
                }
            )
        out.append(
            {
                "id": did,
                "title": text(d, "title", at),
                "every_days": every,
                "basis": text(d, "basis", at),
                "law": text(d, "law", at, required=False),
                "article": text(d, "article", at, required=False),
                "since": date(d, "since", at, required=False),
                "owner": text(d, "owner", at, required=False),
                "done": sorted(acts, key=lambda a: a["on"]),
            }
        )
    if not out:
        raise RecordError(f"{where}: duties: the file lists no duty")
    return {"duties": out, "path": where}


def check_duty(duty: dict[str, Any], on: dt.date) -> dict[str, Any]:
    counted = [a for a in duty["done"] if a["by"] and a["on"] <= on]
    no_person = sum(1 for a in duty["done"] if not a["by"])
    future = sum(1 for a in duty["done"] if a["by"] and a["on"] > on)
    every = duty["every_days"]
    row: dict[str, Any] = {
        "id": duty["id"],
        "title": duty["title"],
        "every_days": every,
        "basis": duty["basis"],
        "law": duty["law"],
        "article": duty["article"],
        "owner": duty["owner"],
        "acts_counted": len(counted),
        "left_out_no_person": no_person,
        "left_out_after_check_date": future,
        "checked_on": on.isoformat(),
    }
    if not counted:
        last, longest = None, None
        due = duty["since"] + dt.timedelta(days=every) if duty["since"] else None
        # A duty that started long enough ago and was never done is overdue, not unknown.
        state = "overdue" if due and on > due else "unknown"
        if state == "unknown":
            due = None
    else:
        days = [a["on"] for a in counted]
        starts = ([duty["since"]] if duty["since"] and duty["since"] < days[0] else []) + days
        gaps = [(b - a).days for a, b in zip(starts, starts[1:], strict=False)]
        last = days[-1]
        due = last + dt.timedelta(days=every)
        longest = max(gaps) if gaps else None
        if on > due:
            state = "overdue"
        elif any(g > every for g in gaps):
            state = "gapped"
        else:
            state = "on_time"
    row.update(
        {
            "state": state,
            "last_done": last.isoformat() if last else None,
            "next_due": due.isoformat() if due else None,
            "longest_gap_days": longest,
            "text": _say(duty, state, last, due, longest, no_person, future, on),
        }
    )
    return row


def _say(duty, state, last, due, longest, no_person, future, on) -> str:
    out = f"{duty['title']}: {WORDS[state]}"
    if state == "overdue" and last is None:
        out += (
            f"; no act is logged since it started on {duty['since'].isoformat()}, and the first was due by "
            f"{due.isoformat()} ({(on - due).days} days late)"
        )
    elif state == "overdue":
        out += f"; last done {last.isoformat()}, due again by {due.isoformat()} ({(on - due).days} days late)"
    elif state in ("on_time", "gapped"):
        out += f"; last done {last.isoformat()}, due again by {due.isoformat()}"
    if state == "gapped":
        out += f"; the longest gap was {longest} days against a period of {duty['every_days']}"
    left = []
    if no_person:
        left.append(f"{no_person} with no person named")
    if future:
        left.append(f"{future} dated after {on.isoformat()}")
    if left:
        out += f". Left out: {' and '.join(left)}"
    return out + "."


def check_duties(doc: dict[str, Any], on: dt.date | None = None) -> list[dict[str, Any]]:
    on = on or dt.date.today()
    return [check_duty(d, on) for d in doc["duties"]]


def apply_duties(report: dict[str, Any], doc: dict[str, Any], on: dt.date | None = None) -> dict[str, Any]:
    """Add each duty's state to the report. Results never change."""
    when = on or dt.date.fromisoformat(report["run"]["date"])
    report["periodic_duties"] = check_duties(doc, when)
    return report
