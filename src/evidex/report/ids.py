"""Stable ids for report rows, made only from stable inputs.

- `finding_id`: the same rule of the same law always has the same id, run after run. Fix-plan
  items, accepted risks and issue trackers use it to find "the same row" again.
- `facts_fingerprint`: changes when what the row rests on changes (its result, the facts it
  cites, the outcomes of its checks). It ignores wording and line numbers, so a reworded gap or
  a file that moved by a few lines does not count as new facts. An accepted risk is tied to it
  and lapses when it changes.

Reports written before these fields existed get them computed on demand (`with_ids`).
"""

from __future__ import annotations

import re
from typing import Any

from evidex._canon import sha256_of

_LINE = re.compile(r":\d+(?=$|\s)")


def finding_id(finding: dict[str, Any]) -> str:
    """'f-' and 16 hex letters, from the law and the rule id only."""
    digest = sha256_of({"law": finding["law"], "rule_id": finding["rule_id"]})
    return "f-" + digest.split(":", 1)[1][:16]


def _fact_key(e: dict[str, Any]) -> str:
    if e.get("fact_id"):
        return "fact:" + str(e["fact_id"])
    return "at:" + _LINE.sub("", str(e.get("locator", "")))


def facts_fingerprint(finding: dict[str, Any]) -> str:
    """A hash of the row's result, the facts it cites and its check outcomes."""
    data = {
        "rule_id": finding["rule_id"],
        "result": finding["result"],
        "facts": sorted({_fact_key(e) for e in finding.get("evidence") or []}),
        "checks": sorted((c["id"], c["outcome"]) for c in finding.get("checks") or []),
    }
    return sha256_of(data)


def add_ids(finding: dict[str, Any]) -> dict[str, Any]:
    """The finding with its two ids filled in (in place, and returned)."""
    finding["finding_id"] = finding_id(finding)
    finding["facts_fingerprint"] = facts_fingerprint(finding)
    return finding


def with_ids(report: dict[str, Any]) -> dict[str, Any]:
    """The report with ids on every finding, computing any that an older report lacks."""
    for f in report.get("findings") or []:
        if not f.get("finding_id"):
            f["finding_id"] = finding_id(f)
        if not f.get("facts_fingerprint"):
            f["facts_fingerprint"] = facts_fingerprint(f)
    return report
