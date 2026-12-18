"""Write what the readers found into a draft inventory, as unconfirmed facts.

Every finding keeps the file and line it rests on and `confirmed_by: null`. A person confirms
or rejects findings with the `confirm_findings` question; until then a failure that rests on
one goes to review. Merging never clears a fact: a reader only fills what is still unknown.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from evidex.discover import Column
from evidex.discover.build import NOT_SEEN_ALWAYS
from evidex.discover.classify import by_name
from evidex.discover.readers import Findings

UNRESOLVED_CALL = "an outside call whose address the reader could not work out"

# What each reader still cannot see, replacing the matching line of NOT_SEEN_ALWAYS.
_LIMITS: dict[str, list[tuple[int, str]]] = {
    "code-python": [
        (
            0,
            "outside calls whose address is set only when the system runs (settings files, "
            "environment variables) or passes through more than four calls, code in languages "
            "other than Python, and network traffic (no traffic capture yet)",
        )
    ],
    "iac-terraform": [
        (
            1,
            "infrastructure outside the Terraform resources the reader knows (AWS S3 and RDS, "
            "Google Cloud Storage and Cloud SQL, Azure Storage), Terraform modules and state, "
            "and settings changed by hand",
        )
    ],
    "ui-templates": [
        (
            2,
            "pages built in the browser by JavaScript, consent boxes, and links worded in ways the reader "
            "does not recognise (templates are read, not rendered)",
        )
    ],
    "site-live": [
        (
            2,
            "on the site that was checked: what scripts do in the browser (no script was run), what happens "
            "after someone accepts or refuses cookies, pages behind a login, and pages no link leads to",
        )
    ],
}
# The table in "(table.column)" or, for a table named with its schema, "(schema.table.column)".
_TABLE_IN_LOCATOR = re.compile(r"\((?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)\.[A-Za-z0-9_]+\)\s*$")


def _prov(source: str, locator: str, collector: str, confidence: str) -> dict[str, Any]:
    return {
        "source": source,
        "locator": locator,
        "collector": collector,
        "confidence": confidence,
        "confirmed_by": None,
    }


def _categories(names: list[str]) -> list[str]:
    out: list[str] = []
    for name in names:
        for cat, _ in by_name(Column("payload", name.split(".")[-1], "", "", "", "", "")):
            if cat not in out:
                out.append(cat)
    return out


def tables_by_category(inv: dict[str, Any]) -> dict[str, set[str]]:
    """Table name -> data categories found in its columns, from the evidence locators."""
    out: dict[str, set[str]] = {}
    for cat in inv.get("data_categories", []):
        for ev in cat.get("evidence", []):
            m = _TABLE_IN_LOCATOR.search(ev.get("locator", ""))
            if m and ev.get("source") in ("schema", "code"):
                out.setdefault(m.group(1).lower(), set()).add(cat["id"])
    return out


def add_findings(inv: dict[str, Any], found: Findings) -> dict[str, Any]:
    """Return a copy of the inventory with the readers' findings added."""
    inv = copy.deepcopy(inv)
    stores = {s["id"]: s for s in inv.setdefault("stores", [])}
    for f in found.stores:
        fields = {
            "region": f.region,
            "country": f.country,
            "public": f.public,
            "encryption_at_rest": f.encryption_at_rest,
            "ttl_days": f.ttl_days,
            "erasure_lock": f.erasure_lock,
        }
        store = stores.get(f.id)
        if store is None:
            store = {
                "id": f.id,
                "type": f.type,
                "provenance": _prov("iac", f.locator, "iac-terraform", f.confidence),
                "holds_personal_data": None,
            }
            inv["stores"].append(store)
            stores[f.id] = store
        found_fields = store.setdefault("found_fields", {})
        for key, value in fields.items():
            if value is not None and store.get(key) is None:  # fill what is unknown, never overwrite
                store[key] = value
                found_fields[key] = f.notes.get(key) or (
                    f"{f.locator}: country of region {f.region}" if key == "country" else f.locator
                )
        if not found_fields:
            store.pop("found_fields")

    flows = inv.setdefault("flows", [])
    taken = {fl["id"] for fl in flows}
    for f in found.flows:
        if f.id in taken:
            continue
        flows.append(
            {
                "id": f.id,
                "from": "app",
                "to": f.host,
                "data_categories": _categories(f.fields),
                "provenance": _prov(f.source, f.locator, f.collector, f.confidence),
            }
        )
        taken.add(f.id)

    decisions = inv.setdefault("automated_decisions", [])
    taken = {d["id"] for d in decisions}
    for f in found.decisions:
        if f.id in taken:
            continue
        taken.add(f.id)
        decisions.append(
            {
                "id": f.id,
                "component": f.component,
                "inputs": _categories([f.score]),
                "output": f.output,
                "human_review_step": f.human_review_step,
                "contest_channel": None,
                "significant_effect": None,
                "provenance": _prov("code", f.locator, "code-python", f.confidence),
            }
        )

    by_table = tables_by_category(inv)
    for f in found.deletions:
        cats = sorted({c for t in f.tables for c in by_table.get(t, set())})
        inv.setdefault("deletion_jobs", []).append(
            {
                "id": f.id,
                "deletes": f.tables,
                "data_categories": cats,
                "after_days": f.after_days,
                "provenance": _prov("code", f.locator, "code-python", f.confidence),
            }
        )

    cats = {c["id"]: c for c in inv.setdefault("data_categories", [])}
    used: set[str] = set()
    for f in found.forms:
        fid, n = f.id, 2
        while fid in used:
            fid, n = f"{f.id}_{n}", n + 1
        used.add(fid)
        seen = True if f.notice_link else (False if f.page_complete else None)
        form_cats: list[str] = []
        path = f.locator.rsplit(":", 1)[0]
        for name, line in f.fields:
            for cat_id, conf in by_name(Column(fid, name, "", "", "", "", "")):
                cat = cats.setdefault(cat_id, {"id": cat_id, "stores": [], "evidence": []})
                if cat_id not in [c["id"] for c in inv["data_categories"]]:
                    inv["data_categories"].append(cat)
                cat.setdefault("evidence", []).append(
                    _prov("ui", f"{path}:{line} (form {fid}.{name})", f.collector, conf)
                )
                if cat_id not in form_cats:
                    form_cats.append(cat_id)
        inv.setdefault("collection_points", []).append(
            {
                "id": fid,
                "kind": "web_form",
                "fields": [n for n, _ in f.fields],
                "data_categories": form_cats,
                "notice_link": f.notice_link,
                "notice_link_seen": seen,
                "provenance": _prov("ui", f.locator, f.collector, f.confidence),
            }
        )
    inv["data_categories"] = sorted(inv["data_categories"], key=lambda c: c["id"])

    cov = inv.setdefault("coverage", {})
    cov["collectors_run"] = sorted({*cov.get("collectors_run", []), *found.readers_run})
    not_seen = list(cov.get("not_seen", []))
    for reader in found.readers_run:
        for idx, text in _LIMITS[reader]:
            old = NOT_SEEN_ALWAYS[idx]
            if old in not_seen:
                not_seen = [text if line == old else line for line in not_seen]
            elif text not in not_seen:
                not_seen.append(text)
    not_seen += found.not_seen
    not_seen += [f"a file a reader could not parse: {u}" for u in found.unreadable]
    not_seen += [f"{UNRESOLVED_CALL}: {u}" for u in found.unresolved]
    cov["not_seen"] = not_seen
    cov["scans"] = [*cov.get("scans", []), *found.scans]
    cov["read_failures"] = [*cov.get("read_failures", []), *found.failures]
    for key in ("flows", "automated_decisions", "deletion_jobs", "collection_points"):
        if not inv.get(key):
            inv.pop(key, None)
    return inv
