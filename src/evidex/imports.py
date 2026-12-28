"""Findings from other tools (SARIF), kept as candidates until a person links them to a rule.

Security scanners, secret scanners and dependency checkers already find things that bear on an
article such as GDPR Art 32. Evidex can carry their findings as evidence, under one rule: an
imported finding supports a rule only after a person links it, with their name and the date,
and it never changes a result on its own. A row that fails still fails; a row that passes
still passes; a linked finding only shows next to it.

Each imported finding's id comes from the source tool's own fingerprint when it gives one
(SARIF partialFingerprints or fingerprints), so importing the next scan finds the same items
and keeps their links. A finding that is not in the newest scan of its tool keeps its link but
is marked as not seen in the last import.

The import never takes a field that would set Evidex's own metadata: a status, a link, an
Evidex id or property. A file of Evidex's own SARIF is refused, so a report cannot support
itself.

File format (imports.yaml), written by `evidex import-findings`:

    evidex_imports: 1
    items:
      - id: imp-0123456789abcdef
        tool: Semgrep
        tool_rule: python.lang.security.audit.insecure-transport
        message: Insecure HTTP request
        location: app/clients.py:12
        level: warning
        status: candidate          # candidate or linked; set only by `evidex import-findings link`
        linked_to: null            # a rule id, e.g. eu-gdpr/A32
        linked_by: null
        role: null
        linked_on: null
        first_seen_on: 2026-12-18
        last_seen_on: 2026-12-18
        in_last_import: true
"""

from __future__ import annotations

import datetime as dt
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from evidex._canon import sha256_of
from evidex._records import RecordError, date, items, known, read_record_file, text, write_yaml
from evidex.renames import resolve

FMT_KEY, FORMAT = "evidex_imports", 1
TOP_KEYS = (FMT_KEY, "items")
ITEM_KEYS = (
    "id",
    "tool",
    "tool_rule",
    "message",
    "location",
    "level",
    "status",
    "linked_to",
    "linked_by",
    "role",
    "linked_on",
    "note",
    "first_seen_on",
    "last_seen_on",
    "in_last_import",
    "failure_mode",
    "introducing_commit",
    "skeptic_note",
    "proposer_id",
    "skeptic_id",
    "recheck_status",
)
MAX_TEXT = 500
RECHECK_STATUSES = ("reproduced", "unverified", "disputed")
OPTIONAL_RECHECK_KEYS = ("proposer_id", "skeptic_id", "recheck_status")
META_LIMITS = (
    ("failure_mode", 120),
    ("introducing_commit", 64),
    ("skeptic_note", MAX_TEXT),
    ("proposer_id", 120),
    ("skeptic_id", 120),
    ("recheck_status", 32),
)
LEVELS = ("error", "warning", "note", "none")
_CONTROL = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
_RULE = re.compile(r"^[a-z]{2}-[a-z0-9-]+/[A-Za-z0-9._-]+$")
_HOMOGLYPHS = str.maketrans(
    {"а": "a", "е": "e", "і": "i", "о": "o", "у": "y", "р": "p", "с": "c", "х": "x", "д": "d"}
)


def _clean(value: Any, limit: int = MAX_TEXT) -> str:
    raw = "" if value is None else str(value)
    out = _CONTROL.sub(" ", raw).strip()
    return out if len(out) <= limit else out[: limit - 1] + "…"


def _is_evidex_name(value: Any) -> bool:
    norm = unicodedata.normalize("NFKC", "" if value is None else str(value))
    stripped = _CONTROL.sub("", norm).strip().lower().translate(_HOMOGLYPHS)
    return stripped.startswith("evidex")


def _d(value: Any) -> dict[str, Any]:
    """A SARIF object, or an empty one when the file holds something else there."""
    return value if isinstance(value, dict) else {}


def read_sarif(path: str | Path) -> tuple[list[dict[str, Any]], list[str]]:
    """The results of a SARIF 2.1 file as candidate findings, and warnings about what was left out."""
    path = Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RecordError(f"{path}: cannot be read ({exc.strerror or exc})") from exc
    except ValueError as exc:
        raise RecordError(f"{path}: not valid JSON ({exc})") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise RecordError(f"{path}: not a SARIF file (no runs list)")
    found: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for r, run in enumerate(doc["runs"]):
        driver = _d(_d(_d(run).get("tool")).get("driver"))
        tool = _clean(driver.get("name"), 100) or "unknown tool"
        if _is_evidex_name(driver.get("name")):
            raise RecordError(
                f"{path}: run {r} is Evidex's own output; import findings from other tools only, "
                "so a report never supports itself"
            )
        results = _d(run).get("results")
        for i, res in enumerate(results if isinstance(results, list) else []):
            if not isinstance(res, dict):
                continue
            where = f"run {r} result {i}"
            props = _d(res.get("properties"))
            own = sorted(str(k) for k in props if _is_evidex_name(k))
            if own:
                warnings.append(
                    f"{where}: left out field(s) that would set Evidex's own data: {', '.join(own)}"
                )
            rule = _clean(res.get("ruleId") or _d(res.get("rule")).get("id"), 200) or "unknown rule"
            message = _clean(_d(res.get("message")).get("text"))
            location = _location(res)
            level = res.get("level") if res.get("level") in LEVELS else "warning"
            prints = res.get("partialFingerprints") or res.get("fingerprints") or {}
            if isinstance(prints, dict) and prints:
                key: Any = sorted((str(k), str(v)) for k, v in prints.items())
            else:
                key = [rule, location, message]
            fid = "imp-" + sha256_of({"tool": tool, "rule": rule, "key": key}).split(":", 1)[1][:16]
            meta: dict[str, str] = {}
            for prop, limit in META_LIMITS:
                val = props.get(prop)
                if prop == "recheck_status":
                    if val is None:
                        continue
                    if (
                        not isinstance(val, str)
                        or _CONTROL.search(val)
                        or val.strip() not in RECHECK_STATUSES
                    ):
                        warnings.append(
                            f"{where}: left out invalid recheck_status "
                            "(must be reproduced, unverified, or disputed)"
                        )
                        continue
                    meta[prop] = val.strip()
                    continue
                if isinstance(val, str):
                    cleaned = _clean(val, limit)
                    if cleaned:
                        meta[prop] = cleaned
            if fid in found:
                for prop, val in meta.items():
                    if prop == "recheck_status":
                        rank = {"reproduced": 1, "unverified": 2, "disputed": 3}
                        if rank.get(val, 0) > rank.get(str(found[fid].get(prop)), 0):
                            found[fid][prop] = val
                    else:
                        found[fid].setdefault(prop, val)
                continue
            item = {
                "id": fid,
                "tool": tool,
                "tool_rule": rule,
                "message": message,
                "location": location,
                "level": level,
            }
            item.update(meta)
            found[fid] = item
    return list(found.values()), warnings


def _location(res: dict[str, Any]) -> str:
    locs = res.get("locations")
    for loc in locs if isinstance(locs, list) else []:
        phys = _d(_d(loc).get("physicalLocation"))
        uri = _d(phys.get("artifactLocation")).get("uri") or ""
        line = _d(phys.get("region")).get("startLine")
        if uri:
            with_line = isinstance(line, int) and not isinstance(line, bool)
            return _clean(f"{uri}:{line}" if with_line else uri, 300)
    return ""


def new_file() -> dict[str, Any]:
    return {FMT_KEY: FORMAT, "items": []}


def load_imports(path: str | Path) -> dict[str, Any]:
    doc = read_record_file(path, FMT_KEY, FORMAT)
    known(doc, TOP_KEYS, str(path))
    seen: set[str] = set()
    out = []
    for n, raw in enumerate(items(doc, "items", str(path))):
        where = f"{path}: items[{n}]"
        known(raw, ITEM_KEYS, where)
        item = {k: raw.get(k) for k in ITEM_KEYS if k not in OPTIONAL_RECHECK_KEYS or k in raw}
        item["id"] = text(raw, "id", where)
        if not str(item["id"]).startswith("imp-"):
            raise RecordError(f"{where}: id: an imported finding's id starts with imp-")
        if item["id"] in seen:
            raise RecordError(f"{where}: id {item['id']} is listed twice")
        seen.add(item["id"])
        for prop, limit in META_LIMITS:
            val = raw.get(prop)
            if val is None:
                continue
            if not isinstance(val, str):
                raise RecordError(f"{where}: {prop}: must be text")
            if _CONTROL.search(val):
                raise RecordError(f"{where}: {prop}: control or bidi characters are not allowed")
            if len(val) > limit:
                raise RecordError(f"{where}: {prop}: must be at most {limit} characters")
            if prop == "recheck_status":
                if val.strip() not in RECHECK_STATUSES:
                    raise RecordError(f"{where}: recheck_status: use reproduced, unverified, or disputed")
                item[prop] = val.strip()
                continue
            item[prop] = val.strip() or None
        if item["status"] not in ("candidate", "linked"):
            raise RecordError(f"{where}: status: use candidate or linked")
        if item["status"] == "linked":
            for key in ("linked_to", "linked_by", "role"):
                text(raw, key, where)
            item["linked_on"] = date(raw, "linked_on", where).isoformat()
            if not _RULE.match(str(item["linked_to"])):
                raise RecordError(f"{where}: linked_to: give a rule id, e.g. eu-gdpr/A32")
        elif any(raw.get(k) for k in ("linked_to", "linked_by", "linked_on")):
            raise RecordError(f"{where}: a candidate has no link; use `evidex import-findings link`")
        out.append(item)
    return {FMT_KEY: FORMAT, "items": out}


def merge(doc: dict[str, Any], found: list[dict[str, Any]], on: dt.date) -> dict[str, int]:
    """Add one scan's findings: new ones as candidates; known ones keep their status and link."""
    by_id = {i["id"]: i for i in doc["items"]}
    tools = {f["tool"] for f in found}
    counts = {"new": 0, "seen_again": 0, "not_in_this_scan": 0}
    ids = {f["id"] for f in found}
    rank = {"reproduced": 1, "unverified": 2, "disputed": 3}
    for f in found:
        item = by_id.get(f["id"])
        if item is None:
            item = {k: None for k in ITEM_KEYS if k not in OPTIONAL_RECHECK_KEYS}
            item.update(f, status="candidate", first_seen_on=on.isoformat())
            doc["items"].append(item)
            by_id[f["id"]] = item
            counts["new"] += 1
        else:
            item.update({k: f[k] for k in ("message", "location", "level")})
            for k in ("failure_mode", "introducing_commit", "skeptic_note", *OPTIONAL_RECHECK_KEYS):
                if f.get(k) is not None:
                    if k == "recheck_status":
                        new_rank = rank.get(str(f[k]), 0)
                        if new_rank > 0 and new_rank >= rank.get(str(item.get(k)), 0):
                            item[k] = f[k]
                    else:
                        item[k] = f[k]
            counts["seen_again"] += 1
        item["last_seen_on"] = on.isoformat()
        item["in_last_import"] = True
    for item in doc["items"]:
        if item["tool"] in tools and item["id"] not in ids and item.get("in_last_import") is not False:
            item["in_last_import"] = False
            counts["not_in_this_scan"] += 1
    return counts


def link(doc: dict[str, Any], fid: str, rule: str, by: str, role: str, on: dt.date, note: str | None) -> dict:
    if not _RULE.match(rule):
        raise RecordError(f"--rule: {rule!r} is not a rule id; use e.g. eu-gdpr/A32")
    if not by.strip() or not role.strip():
        raise RecordError("a link needs the name and role of the person who makes it")
    item = next((i for i in doc["items"] if i["id"] == fid), None)
    if item is None:
        raise RecordError(f"no imported finding has the id {fid}")
    item.update(
        status="linked", linked_to=rule, linked_by=by.strip(), role=role.strip(), linked_on=on.isoformat()
    )
    item["note"] = note.strip() if note and note.strip() else item.get("note")
    return item


def unlink(doc: dict[str, Any], fid: str) -> dict:
    item = next((i for i in doc["items"] if i["id"] == fid), None)
    if item is None:
        raise RecordError(f"no imported finding has the id {fid}")
    item.update(status="candidate", linked_to=None, linked_by=None, role=None, linked_on=None)
    return item


def save(path: str | Path, doc: dict[str, Any]) -> None:
    write_yaml(
        Path(path),
        doc,
        "# Findings imported from other tools. Written by `evidex import-findings`; a person links\n"
        "# each one to a rule before it supports that rule. It never changes a result.\n",
    )


SHOWN = (
    "id",
    "tool",
    "tool_rule",
    "message",
    "location",
    "level",
    "linked_by",
    "role",
    "linked_on",
    "note",
    "failure_mode",
    "introducing_commit",
    "skeptic_note",
)


def apply_imports(report: dict[str, Any], doc: dict[str, Any]) -> dict[str, Any]:
    """Show linked findings next to their rule's row (in place, and returned). Results never change."""
    rows = {f["rule_id"]: f for f in report["findings"]}
    unmatched, renamed, linked = [], [], 0
    for item in doc["items"]:
        if item["status"] != "linked":
            continue
        rid, entry = resolve(report, item["linked_to"])
        if entry:
            renamed.append(item["id"])
        row = rows.get(rid)
        if row is None:
            unmatched.append(item["id"])
            continue
        linked += 1
        entry = {k: item[k] for k in SHOWN if item.get(k) is not None}
        entry["in_last_import"] = item.get("in_last_import") is not False
        row.setdefault("supporting_imports", []).append(entry)
    candidates = sum(1 for i in doc["items"] if i["status"] == "candidate")
    note = (
        f"{linked} imported finding(s) are linked to a row and shown with it; they never change a result. "
        f"{candidates} more wait for a person to link them."
    )
    if unmatched:
        note += f" {len(unmatched)} are linked to a rule that is not in this report."
    if renamed:
        note += (
            f" {len(renamed)} are linked to an old rule id that the pack renamed; they are shown with "
            "the new rule. Link them again to the new id."
        )
    report["imported_findings"] = {
        "linked": linked,
        "candidates": candidates,
        "linked_to_missing_rule": unmatched,
        "linked_to_renamed_rule": renamed,
        "note": note,
    }
    return report
