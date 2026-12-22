"""An append-only history of confirmations, chained by hashes across runs.

A finding that rests on "Dara confirmed this on 3 March" is only as good as the proof that
nobody changed that confirmation later. Answer files can be edited between runs. This history
cannot be edited without it showing: each entry carries the hash of the entry before it, and
`evidex history verify` checks every link.

The history is a JSON Lines file, one entry per line:

    {"seq": 1, "at": "2026-12-18T09:30:00Z", "action": "confirmed",
     "fact": "stores/s3_cvs/confirmed", "value_sha256": "sha256:...",
     "confirmed_by": "Dara", "confirmed_on": "2026-03-03", "recorded_by": "Sam",
     "prev": null, "hash": "sha256:..."}

`action` is confirmed (first time), changed (the confirmed value or the person changed) or
withdrawn (the fact is no longer confirmed). `value_sha256` is the hash of what was confirmed,
so the history holds no confirmed values, only proof of them. It does hold the names of the
people who confirmed and recorded each fact. `hash` is the hash of
the entry without its own `hash` key.

The chain proves order and that no entry was changed or removed from the middle. It does not
prove who wrote an entry or when: a person with the file can rewrite the whole chain. Put the
history in a signed evidence bundle, or keep it in version control, so the end of the chain is
held somewhere else too.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from evidex._canon import sha256_of
from evidex.bundle import _WHO_ON, _is_fact_record

ACTIONS = ("confirmed", "changed", "withdrawn")
ENTRY_KEYS = (
    "seq",
    "at",
    "action",
    "fact",
    "value_sha256",
    "confirmed_by",
    "confirmed_on",
    "recorded_by",
    "prev",
    "hash",
)
_RECORD_KEYS = {"confirmed_by", "source", "locator", "collector", "confidence", "note"}


class HistoryError(ValueError):
    """The history file cannot be read, or its chain is broken. The message says where."""


def _step(node: Any, key: Any) -> str:
    if isinstance(node, dict) and isinstance(node.get("id"), str):
        return node["id"]
    return str(key)


def _is_record_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(v, dict) and _is_fact_record(v) for v in value)
    )


def _plain(node: dict[str, Any]) -> dict[str, Any]:
    """The confirmed object without its own fact records, so one record's change moves no other."""
    return {
        k: v
        for k, v in node.items()
        if not (isinstance(v, dict) and _is_fact_record(v)) and not _is_record_list(v)
    }


def _collect(node: Any, path: str, out: dict[str, dict[str, Any]]) -> None:
    if isinstance(node, dict):
        confirmed = node.get("confirmed")
        superseded = isinstance(confirmed, dict) and bool(confirmed.get("confirmed_by"))
        for key, value in node.items():
            if superseded and key == "provenance":
                continue
            at = f"{path}/{key}".lstrip("/")
            if isinstance(value, dict) and _is_fact_record(value):
                if value.get("confirmed_by"):
                    _add(out, at, _plain(node), value)
            elif _is_record_list(value):
                for i, rec in enumerate(value):
                    if rec.get("confirmed_by"):
                        _add(out, f"{at}/{i}", _plain(node), rec)
            elif isinstance(value, (dict, list)):
                _collect(value, f"{path}/{key}", out)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _collect(value, f"{path}/{_step(value, i)}", out)


def _add(out: dict[str, dict[str, Any]], fact: str, value: Any, record: dict[str, Any]) -> None:
    m = _WHO_ON.match(str(record["confirmed_by"]))
    who, on = (m.group(1), m.group(2)) if m else (str(record["confirmed_by"]), None)
    extra = {k: v for k, v in record.items() if k not in _RECORD_KEYS}
    out[fact] = {
        "value_sha256": sha256_of({"value": value, "record": extra}),
        "confirmed_by": who,
        "confirmed_on": on,
    }


def facts(inv: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every confirmed fact in an inventory, keyed by a path that uses ids where there are ids."""
    out: dict[str, dict[str, Any]] = {}
    _collect(inv, "", out)
    return dict(sorted(out.items()))


def read_history(path: str | Path) -> list[dict[str, Any]]:
    """Read the entries and check every link in the chain. A missing file is an empty history."""
    path = Path(path)
    if not path.exists():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise HistoryError(f"{path}: cannot be read ({exc.strerror or exc})") from exc
    entries, prev = [], None
    for n, line in enumerate(lines, 1):
        if not line.strip():
            raise HistoryError(f"{path}: line {n} is empty; an entry was removed or the file was edited")
        try:
            e = json.loads(line)
        except ValueError as exc:
            raise HistoryError(f"{path}: line {n} is not a JSON entry") from exc
        if not isinstance(e, dict) or set(e) != set(ENTRY_KEYS):
            raise HistoryError(f"{path}: line {n} does not have the keys of a history entry")
        if isinstance(e["seq"], bool) or not isinstance(e["seq"], int) or e["seq"] != n:
            raise HistoryError(f"{path}: line {n} has number {e['seq']}; an entry was removed or moved")
        if e["action"] not in ACTIONS:
            raise HistoryError(f"{path}: line {n}: unknown action {e['action']!r}")
        if e["prev"] != prev:
            raise HistoryError(f"{path}: line {n} does not follow the entry before it; the chain is broken")
        body = {k: v for k, v in e.items() if k != "hash"}
        if sha256_of(body) != e["hash"]:
            raise HistoryError(f"{path}: line {n} was changed after it was written")
        entries.append(e)
        prev = e["hash"]
    return entries


def state(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the history says is confirmed now: the last entry for each fact, unless withdrawn."""
    out: dict[str, dict[str, Any]] = {}
    for e in entries:
        if e["action"] == "withdrawn":
            out.pop(e["fact"], None)
        else:
            out[e["fact"]] = {k: e[k] for k in ("value_sha256", "confirmed_by", "confirmed_on")}
    return out


def changes(
    entries: list[dict[str, Any]], inv: dict[str, Any]
) -> list[tuple[str, str, dict[str, Any] | None]]:
    """What would be appended to bring the history up to the inventory: (action, fact, now)."""
    was, now = state(entries), facts(inv)
    out: list[tuple[str, str, dict[str, Any] | None]] = []
    for fact, f in now.items():
        if fact not in was:
            out.append(("confirmed", fact, f))
        elif was[fact] != f:
            out.append(("changed", fact, f))
    out.extend(("withdrawn", fact, None) for fact in was if fact not in now)
    return out


def record(
    path: str | Path,
    inv: dict[str, Any],
    *,
    recorded_by: str | None = None,
    at: dt.datetime | None = None,
) -> list[dict[str, Any]]:
    """Append an entry for each confirmation that is new, changed or withdrawn. Returns them."""
    path = Path(path)
    entries = read_history(path)  # refuses to add to a broken chain
    when = (at or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    stamp = when.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    if entries and stamp < entries[-1]["at"]:
        raise HistoryError(f"{path}: the time {stamp} is before the last entry ({entries[-1]['at']})")
    prev = entries[-1]["hash"] if entries else None
    new = []
    for action, fact, f in changes(entries, inv):
        body = {
            "seq": len(entries) + len(new) + 1,
            "at": stamp,
            "action": action,
            "fact": fact,
            "value_sha256": f["value_sha256"] if f else None,
            "confirmed_by": f["confirmed_by"] if f else None,
            "confirmed_on": f["confirmed_on"] if f else None,
            "recorded_by": recorded_by,
            "prev": prev,
        }
        entry = {**body, "hash": sha256_of(body)}
        new.append(entry)
        prev = entry["hash"]
    if new:
        ends_open = path.exists() and path.stat().st_size > 0 and not path.read_bytes().endswith(b"\n")
        with path.open("a", encoding="utf-8") as out:
            if ends_open:
                out.write("\n")  # the last entry lost its line end; keep each entry on its own line
            for e in new:
                out.write(json.dumps(e, ensure_ascii=False, sort_keys=False) + "\n")
    return new


def unrecorded(entries: list[dict[str, Any]], inv: dict[str, Any]) -> list[str]:
    """Plain lines for each confirmation in the inventory that the history does not hold as it is."""
    words = {
        "confirmed": "is confirmed in the inventory but not in the history",
        "changed": "differs from the last confirmation in the history",
        "withdrawn": "is confirmed in the history but not in the inventory",
    }
    return [f"{fact} {words[action]}" for action, fact, _ in changes(entries, inv)]
