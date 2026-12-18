"""SARIF 2.1.0 view of a report, so code findings show up in a developer's code-scanning tools.

The JSON report stays the source of truth. This view carries only the rows a developer can act
on: *failed* and *needs review*. Each row becomes one SARIF result, located at the files and
lines its evidence points to. Evidence that is not a file line (an answer, a web address) is
named in the message instead.

How the four results map:

- failed: `kind: fail`, `level: error`.
- needs review: `kind: review` (SARIF's own word for "a person must look at this"). SARIF then
  requires `level: none`, so some viewers show these as notes, or not at all. The HTML and
  JSON reports always list them.
- passed and does not apply: left out. They are in the JSON and HTML reports.

Paths under `source_root` are written relative to it (base id SRCROOT), which is what code
scanning on GitHub and GitLab expects. Other absolute paths keep a file URI.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from evidex import __version__
from evidex.core import obligation_types
from evidex.report.ids import finding_id

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/Law-To-Code/Evidex"
_LAW_NAMES = {"eu-gdpr": "GDPR"}
# "path/to/file.py:12" with an optional "(table.column)" or "(form x.y)" note after it.
_FILE_LINE = re.compile(r"^(?P<path>[^\s#?]+?):(?P<line>\d+)(?:\s+\((?P<note>[^)]*)\))?\s*$")
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)

DISCLAIMER = (
    "Evidence for a person to review, not legal advice. A lawyer or privacy officer decides what "
    "it means for compliance."
)


def _topic(obligation: str) -> str:
    t = obligation_types().get(obligation)
    return t.name if t and t.name else obligation.replace("_", " ")


def _law(pack_id: str) -> str:
    return _LAW_NAMES.get(pack_id, pack_id)


def _location(locator: str, root: Path | None) -> dict[str, Any] | None:
    """A SARIF location for a 'file:line' locator, or None for anything else."""
    if _URL.match(locator):
        return None
    m = _FILE_LINE.match(locator)
    if not m:
        return None
    path, line = m.group("path"), int(m.group("line"))
    if line < 1:
        return None
    artifact: dict[str, Any]
    p = Path(path)
    if p.is_absolute():
        resolved = p.resolve()
        if root is not None and resolved.is_relative_to(root):
            artifact = {"uri": quote(resolved.relative_to(root).as_posix(), safe="/"), "uriBaseId": "SRCROOT"}
        else:
            artifact = {"uri": resolved.as_uri()}
    else:
        # A URI reference: spaces, % and non-ASCII letters in a path must be percent-encoded.
        artifact = {"uri": quote(PurePosixPath(*p.parts).as_posix(), safe="/"), "uriBaseId": "SRCROOT"}
    loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": artifact, "region": {"startLine": line}}}
    if m.group("note"):
        loc["message"] = {"text": m.group("note")}
    return loc


def _rule(finding: dict[str, Any]) -> dict[str, Any]:
    law = _law(finding["law"])
    article = finding["article"]
    name = f"{law} Art {article}: {_topic(finding['core_obligation'])}"
    status = finding["citation_status"].replace("_", " ")
    signed = "signed off by a lawyer" if finding["pack_signed_off"] else "not yet signed off by a lawyer"
    return {
        "id": finding["rule_id"],
        "name": finding["rule_id"].replace("/", "-"),
        "shortDescription": {"text": name},
        "fullDescription": {"text": f"{name}. Citation checked: {status}. Rule pack {signed}. {DISCLAIMER}"},
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "law": finding["law"],
            "article": article,
            "core_obligation": finding["core_obligation"],
            "citation_status": finding["citation_status"],
            "pack_signed_off": finding["pack_signed_off"],
            "tags": ["privacy", "data-protection", finding["law"]],
        },
    }


def _message(finding: dict[str, Any], other: list[str]) -> str:
    law = _law(finding["law"])
    head = f"{law} Art {finding['article']} ({_topic(finding['core_obligation'])})"
    if finding["result"] == "failed":
        text = f"{head}: failed. {finding.get('gap') or ''}".strip()
    else:
        text = f"{head}: needs review by a lawyer or privacy officer. {finding.get('review_question') or ''}"
        if finding.get("gap"):
            text += f" Gap the tool saw: {finding['gap']}"
    if other:
        text += " Also based on: " + "; ".join(other) + "."
    unconfirmed = [e for e in finding["evidence"] if not e.get("confirmed_by")]
    if unconfirmed and finding["result"] == "needs_review":
        text += " Some of the facts are not confirmed by a person yet."
    return text.strip()


def _fingerprint(finding: dict[str, Any]) -> str:
    """A hash of the rule and the evidence locators: the same finding gives the same value."""
    key = "\n".join([finding["rule_id"], *sorted({e["locator"] for e in finding["evidence"]})])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def to_sarif(report: dict[str, Any], source_root: str | Path | None = None) -> dict[str, Any]:
    """The report's failed and needs-review rows as a SARIF 2.1.0 log."""
    root = Path(source_root).resolve() if source_root else None
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    without_location = 0
    for f in report["findings"]:
        if f["result"] not in ("failed", "needs_review"):
            continue
        if f["rule_id"] not in rules:
            rules[f["rule_id"]] = _rule(f)
        locations, other = [], []
        for e in f["evidence"]:
            loc = _location(e["locator"], root)
            if loc is None:
                other.append(e["locator"])
            elif loc not in locations:
                locations.append(loc)
        result: dict[str, Any] = {
            "ruleId": f["rule_id"],
            "ruleIndex": list(rules).index(f["rule_id"]),
            "message": {"text": _message(f, other)},
            # Stable across runs, so code scanning matches a result with the same one next time.
            "partialFingerprints": {"evidexEvidence/v1": _fingerprint(f)},
            "properties": {"evidex_result": f["result"]},
        }
        if f["result"] == "failed":
            result.update(kind="fail", level="error")
        else:
            result.update(kind="review", level="none")
        accepted = f.get("accepted_risk") or {}
        result["properties"]["evidex_finding_id"] = f.get("finding_id") or finding_id(f)
        if accepted:
            result["properties"]["evidex_accepted_risk"] = accepted["status"]
        if accepted.get("status") == "accepted":
            # Code scanning shows a suppressed result as dismissed, with the person's reason.
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"Accepted risk by {accepted['accepted_by']} ({accepted['role']}) "
                    f"until {accepted['review_by']}: {accepted['reason']}",
                }
            ]
        if locations:
            result["locations"] = locations
        else:
            without_location += 1
        results.append(result)

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "evidex",
                "version": report["run"]["tool_version"] or __version__,
                "informationUri": INFO_URI,
                "rules": list(rules.values()),
            }
        },
        "results": results,
        "properties": {
            "disclaimer": DISCLAIMER,
            "report_date": report["run"]["date"],
            "inventory_hash": report["run"]["inventory_hash"],
            "packs": report["run"]["packs"],
            "not_seen": report["coverage"].get("not_seen", []),
            # GitHub code scanning does not show a result that has no file location.
            "results_without_location": without_location,
        },
    }
    if root is not None:
        run["originalUriBaseIds"] = {"SRCROOT": {"uri": root.as_uri() + "/"}}
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
