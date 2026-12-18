"""The fix plan: one item per rule that failed or needs review, kept from run to run.

A person gives each item an owner, a reviewer (a different person) and a due date. Evidex
keeps the rest: when the item opened, what each run showed, and when it closed. An item closes
only when a later report shows its rule passed or not applicable, so nobody can close an item
by editing the file: a run that still shows the problem reopens it and says so. A rule that is
missing from a report (the law was not checked, or the rule was renamed) leaves its item open.

Each item's id is the finding id from the report (see evidex.report.ids), so it is the same
in every run, in the CSV export and in GitHub issues, and a new run updates the same issue.

File format (fix-plan.yaml), written by `evidex plan update`:

    evidex_plan: 1
    system: HireFlow
    updated_on: 2026-12-18
    updated_from: {report_date: 2026-12-18, inventory_hash: sha256:...}
    items:
      - id: f-0123456789abcdef
        rule: eu-gdpr/A22
        title: "Regulation (EU) 2016/679 Art. 22: automated decisions"
        state: open            # open, closed or reopened; set only by Evidex
        result: failed         # what the last report showed
        owner: Sam Ortiz       # filled in by a person
        reviewer: Dana Lee     # a different person
        due: 2027-01-31
        opened_on: 2026-12-18
        closed_on: null
        closed_by: null        # the report that closed it
        history:
          - {on: 2026-12-18, event: "opened: failed"}
"""

from __future__ import annotations

import csv
import datetime as dt
import io
from pathlib import Path
from typing import Any

from evidex._records import RecordError, date, items, known, read_record_file, text, write_yaml
from evidex.renames import resolve
from evidex.report.ids import with_ids

FMT_KEY, FORMAT = "evidex_plan", 1
TOP_KEYS = (FMT_KEY, "system", "updated_on", "updated_from", "items")
ITEM_KEYS = (
    "id",
    "rule",
    "title",
    "state",
    "result",
    "owner",
    "reviewer",
    "due",
    "opened_on",
    "closed_on",
    "closed_by",
    "accepted_until",
    "history",
)
STATES = ("open", "closed", "reopened")
OPEN_RESULTS = ("failed", "needs_review")
DONE_RESULTS = ("passed", "not_applicable")
MARKER = "<!-- evidex-plan-item: {id} -->"


def new_plan(system: str) -> dict[str, Any]:
    return {FMT_KEY: FORMAT, "system": system, "updated_on": None, "updated_from": None, "items": []}


def same_person(a: str | None, b: str | None) -> bool:
    return bool(a and b and " ".join(a.split()).casefold() == " ".join(b.split()).casefold())


def check_plan(doc: dict[str, Any], where: str = "fix plan") -> dict[str, Any]:
    """Check a plan's shape and the rules a person must keep: the reviewer is not the owner."""
    known(doc, TOP_KEYS, where)
    seen: set[str] = set()
    for n, item in enumerate(items(doc, "items", where), 1):
        at = f"{where}: items[{n}]"
        known(item, ITEM_KEYS, at)
        iid = text(item, "id", at)
        if iid in seen:
            raise RecordError(f"{at}: id {iid} is listed twice")
        seen.add(str(iid))
        text(item, "rule", at)
        if item.get("state") not in STATES:
            raise RecordError(f"{at}: state: must be one of {', '.join(STATES)}")
        owner = text(item, "owner", at, required=False)
        reviewer = text(item, "reviewer", at, required=False)
        if same_person(owner, reviewer):
            raise RecordError(
                f"{at}: the reviewer ({reviewer}) is the owner; a fix is checked by someone other "
                "than the person who made it"
            )
        due = date(item, "due", at, required=False)
        item["due"] = due.isoformat() if due else None
        if not isinstance(item.get("history") or [], list):
            raise RecordError(f"{at}: history: must be a list")
    return doc


def load_plan(path: str | Path) -> dict[str, Any]:
    return check_plan(read_record_file(path, FMT_KEY, FORMAT), str(path))


def _title(f: dict[str, Any]) -> str:
    from evidex.core import obligation_types

    t = obligation_types().get(f["core_obligation"])
    topic = t.name if t and t.name else f["core_obligation"].replace("_", " ")
    return f"{f['law']} {f['article']}: {topic}"


def _note(item: dict[str, Any], on: str, event: str) -> None:
    hist = item.setdefault("history", [])
    if hist and hist[-1].get("event") == event:
        return  # the same thing again: say it once
    hist.append({"on": on, "event": event})


def _follow_renames(
    plan: dict[str, Any], report: dict[str, Any], rows: dict[str, Any], on: str, changes: list[str]
) -> None:
    """Move an item made under an old rule id to the rule that replaced it, keeping its history."""
    new_ids = {f["rule_id"]: fid for fid, f in rows.items()}
    taken = {i["id"] for i in plan["items"]}
    for item in plan["items"]:
        if item["id"] in rows:
            continue
        rid, entry = resolve(report, item["rule"])
        if not entry:
            continue
        fid = new_ids[rid]
        if fid in taken:
            _note(item, on, f"rule {item['rule']} was renamed to {rid}, which already has its own item")
            continue
        old_id = item["id"]
        taken.discard(old_id)
        taken.add(fid)
        item.update(id=fid, rule=rid)
        _note(item, on, f"rule {entry['from']} was renamed to {rid} on {entry['date']}; item moved to it")
        changes.append(f"{old_id} {entry['from']}: now {fid} {rid} (rule renamed)")


def update_plan(plan: dict[str, Any], report: dict[str, Any]) -> list[str]:
    """Bring the plan up to date with a report (in place). Returns what changed, one line each."""
    with_ids(report)
    on = report["run"]["date"]
    last = plan.get("updated_on")
    if last and str(last) > on:
        raise RecordError(
            f"the plan was last updated from a report of {last}, and this report is of {on}; "
            "update a plan only with newer reports, so it never goes back in time"
        )
    rows = {f["finding_id"]: f for f in report["findings"]}
    changes: list[str] = []
    _follow_renames(plan, report, rows, on, changes)
    by_id = {i["id"]: i for i in plan["items"]}
    stamp = {"report_date": on, "inventory_hash": report["run"]["inventory_hash"]}

    for fid, f in rows.items():
        item = by_id.get(fid)
        res = f["result"]
        accepted = f.get("accepted_risk") or {}
        if item is None:
            if res not in OPEN_RESULTS:
                continue
            item = {
                "id": fid,
                "rule": f["rule_id"],
                "title": _title(f),
                "state": "open",
                "result": res,
                "owner": None,
                "reviewer": None,
                "due": None,
                "opened_on": on,
                "closed_on": None,
                "closed_by": None,
                "history": [{"on": on, "event": f"opened: {res.replace('_', ' ')}"}],
            }
            plan["items"].append(item)
            by_id[fid] = item
            changes.append(f"{fid} {f['rule_id']}: opened ({res.replace('_', ' ')})")
        else:
            state, was = item["state"], item.get("result")
            item["result"] = res
            item["title"] = _title(f)
            if res in DONE_RESULTS:
                if state != "closed":
                    item.update(state="closed", closed_on=on, closed_by=stamp)
                    _note(item, on, f"closed: the run of {on} shows it {res.replace('_', ' ')}")
                    changes.append(f"{fid} {f['rule_id']}: closed ({res.replace('_', ' ')})")
                elif not item.get("closed_by"):
                    item.update(closed_on=on, closed_by=stamp)
                    _note(item, on, f"closed: the run of {on} shows it {res.replace('_', ' ')}")
            else:
                if state == "closed":
                    hand = not item.get("closed_by")
                    item.update(state="reopened", closed_on=None, closed_by=None)
                    why = (
                        "it was closed by hand, and only a run that shows the rule passing closes an item"
                        if hand
                        else "the problem is back"
                    )
                    _note(item, on, f"reopened: {res.replace('_', ' ')} in the run of {on}; {why}")
                    changes.append(f"{fid} {f['rule_id']}: reopened ({why})")
                elif was != res:
                    _note(item, on, f"now {res.replace('_', ' ')} (was {str(was).replace('_', ' ')})")
                    changes.append(f"{fid} {f['rule_id']}: now {res.replace('_', ' ')}")
        if accepted.get("status") == "accepted":
            if item.get("accepted_until") != accepted["review_by"]:
                item["accepted_until"] = accepted["review_by"]
                _note(item, on, f"risk accepted by {accepted['accepted_by']} until {accepted['review_by']}")
        elif item.get("accepted_until"):
            item["accepted_until"] = None
            _note(item, on, "the accepted risk no longer covers this item")

    for item in plan["items"]:
        if item["id"] in rows:
            continue
        if item["state"] == "closed" and not item.get("closed_by"):
            item.update(state="reopened", closed_on=None)
            _note(
                item,
                on,
                "reopened: it was closed by hand, and only a run that shows the rule passing closes an item",
            )
            changes.append(f"{item['id']} {item['rule']}: reopened (closed by hand)")
        elif item["state"] != "closed":
            _note(item, on, f"not in the report of {on}; stays open until a run shows the rule passing")

    plan["updated_on"] = on
    plan["updated_from"] = stamp
    check_plan(plan)
    return changes


def is_open(item: dict[str, Any]) -> bool:
    return item["state"] != "closed"


def overdue(item: dict[str, Any], on: dt.date) -> bool:
    return bool(is_open(item) and item.get("due") and dt.date.fromisoformat(str(item["due"])) < on)


def summary(plan: dict[str, Any], on: dt.date) -> dict[str, int]:
    open_ = [i for i in plan["items"] if is_open(i)]
    return {
        "open": len(open_),
        "closed": sum(1 for i in plan["items"] if not is_open(i)),
        "overdue": sum(1 for i in open_ if overdue(i, on)),
        "no_owner": sum(1 for i in open_ if not i.get("owner")),
        "no_reviewer": sum(1 for i in open_ if not i.get("reviewer")),
        "no_due_date": sum(1 for i in open_ if not i.get("due")),
    }


def save_plan(plan: dict[str, Any], path: str | Path) -> None:
    write_yaml(
        Path(path),
        plan,
        header=(
            "# Fix plan kept by `evidex plan update`. Fill in owner, reviewer (a different person) and\n"
            "# due. Do not change state: an item closes only when a later run shows its rule passing.\n"
        ),
    )


def set_fields(plan: dict[str, Any], item_id: str, *, on: str, **fields: str | None) -> dict[str, Any]:
    """Set owner, reviewer or due on one item, with a dated history line."""
    item = next((i for i in plan["items"] if i["id"] == item_id or i["rule"] == item_id), None)
    if item is None:
        raise RecordError(f"the plan has no item {item_id}; use an id or rule from `evidex plan list`")
    for key, value in fields.items():
        if value is None:
            continue
        if key == "due":
            value = dt.date.fromisoformat(value).isoformat()
        old = item.get(key)
        item[key] = value or None
        if old != item[key]:
            _note(item, on, f"{key}: {value or 'removed'}" + (f" (was {old})" if old else ""))
    check_plan(plan)
    return item


# ------------------------------------------------------------------ exports

CSV_COLUMNS = (
    "id",
    "rule",
    "title",
    "state",
    "result",
    "owner",
    "reviewer",
    "due",
    "overdue",
    "accepted_until",
    "opened_on",
    "closed_on",
    "last_event",
)


def _cell(value: Any) -> str:
    """A CSV cell that a spreadsheet will not run as a formula."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(plan: dict[str, Any], on: dt.date) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for i in plan["items"]:
        hist = i.get("history") or []
        row = {
            **i,
            "overdue": "yes" if overdue(i, on) else "",
            "last_event": f"{hist[-1]['on']}: {hist[-1]['event']}" if hist else "",
        }
        w.writerow([_cell(row.get(c)) for c in CSV_COLUMNS])
    return out.getvalue()


def issue_payloads(plan: dict[str, Any], on: dt.date, label: str = "evidex-plan") -> list[dict[str, Any]]:
    """One GitHub issue per item: title, body with the item's id marker, labels, open or closed."""
    out = []
    for i in plan["items"]:
        lines = [
            MARKER.format(id=i["id"]),
            f"**Rule:** `{i['rule']}`",
            f"**State in the fix plan:** {i['state']}; last result: {str(i.get('result')).replace('_', ' ')}",
            f"**Owner:** {i.get('owner') or 'not set'}; **reviewer:** {i.get('reviewer') or 'not set'}",
            f"**Due:** {i.get('due') or 'not set'}" + (" (overdue)" if overdue(i, on) else ""),
        ]
        if i.get("accepted_until"):
            lines.append(f"**Risk accepted until:** {i['accepted_until']}")
        lines += ["", "History:"]
        lines += [f"- {h['on']}: {h['event']}" for h in i.get("history") or []]
        lines += [
            "",
            "Kept by Evidex from the fix plan. It closes when a later run shows the rule passing. "
            "Evidence for a person to review, not legal advice.",
        ]
        labels = [label] + (["overdue"] if overdue(i, on) else [])
        out.append(
            {
                "id": i["id"],
                "title": f"[Evidex] {i['title']}",
                "body": "\n".join(lines),
                "labels": labels,
                "state": "closed" if i["state"] == "closed" else "open",
            }
        )
    return out
