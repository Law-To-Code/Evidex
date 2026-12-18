"""Renamed rule ids: an old id keeps working, with a warning, after a rule pack renames a rule.

A pack lists its renames under `renamed_rules`:

    renamed_rules:
      - from: eu-gdpr/A44
        to: eu-gdpr/A44-46
        date: 2026-12-01
        reason: "The rule now covers Articles 44 to 46."

The evaluator copies them into the report. Accepted risks, the fix plan, imported findings and
`evidex diff` then match a record written with the old id to the row with the new id, and say
so, so nobody's record silently stops counting. The old id is never reused for another rule.
See docs/rule-ids.md.
"""

from __future__ import annotations

from typing import Any

RENAME_KEYS = ("from", "to", "date", "reason")


def pack_renames(pack: dict[str, Any]) -> list[dict[str, Any]]:
    """The pack's renames, as the report keeps them."""
    out = []
    for r in pack.get("renamed_rules") or []:
        entry = {"law": pack["pack"]["id"], "from": r["from"], "to": r["to"], "date": str(r["date"])}
        if r.get("reason"):
            entry["reason"] = r["reason"]
        out.append(entry)
    return out


def rename_errors(pack: dict[str, Any]) -> list[str]:
    """A rename points from an id no rule has any more to a rule the pack has, once."""
    pid = pack["pack"]["id"]
    current = {r["id"] for r in pack["rules"]}
    errors, seen = [], set()
    for r in pack.get("renamed_rules") or []:
        old, new = r["from"], r["to"]
        for which, rid in (("from", old), ("to", new)):
            if not rid.startswith(pid + "/"):
                errors.append(f"renamed_rules: {which} {rid!r} must start with {pid}/")
        if old in current:
            errors.append(
                f"renamed_rules: {old} is still a rule, so it cannot be renamed; never reuse an old id"
            )
        if new not in current:
            errors.append(f"renamed_rules: {old} is renamed to {new}, which is not a rule in this pack")
        if old in seen:
            errors.append(f"renamed_rules: {old} is renamed twice")
        seen.add(old)
    return errors


def renames_in(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Old id -> rename entry, for the renames the report carries."""
    return {r["from"]: r for r in report.get("renamed_rules") or []}


def warning(entry: dict[str, Any]) -> str:
    return (
        f"rule {entry['from']} was renamed to {entry['to']} on {entry['date']}; "
        f"the record still uses the old id, so update it to {entry['to']}"
    )


def resolve(report: dict[str, Any], rule_id: str) -> tuple[str, dict[str, Any] | None]:
    """The id to use in this report, and the rename entry if the id is an old one."""
    rows = {f["rule_id"] for f in report["findings"]}
    if rule_id in rows:
        return rule_id, None
    entry = renames_in(report).get(rule_id)
    if entry and entry["to"] in rows:
        return entry["to"], entry
    return rule_id, None
