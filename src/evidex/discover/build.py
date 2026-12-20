"""Assemble collector output into a draft data inventory.

Every data category carries the columns it was found in as evidence, each with its provenance.
Merging never drops evidence: a later collector can add a fact, never clear one.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from evidex.discover import Collected
from evidex.discover._ids import slug
from evidex.discover.classify import classify, unclassified
from evidex.discover.readers import scan_entry

# What this version of discovery cannot see. The evaluator copies these into the report.
NOT_SEEN_ALWAYS = [
    "data flows to outside services in code or network traffic (no code-flow or traffic collector yet)",
    "storage regions, encryption, backups and lifecycle rules in infrastructure code (no IaC collector yet)",
    "notices, consent boxes and rights links in the user interface (no UI capture yet)",
    "documents such as the privacy notice, records of processing, DPIA and contracts (not read yet)",
    "batch jobs, vendor-side processing, paper records and code outside the scanned paths",
]


def build_inventory(
    system_name: str,
    collected: list[Collected],
    scanned_on: str | None = None,
    version: str | None = None,
) -> dict[str, Any]:
    stores: dict[str, dict[str, Any]] = {}
    cats: dict[str, dict[str, Any]] = {}
    unclassified_cols: list[str] = []
    sampled_any = False
    classified: list[list[Any]] = []

    for found in collected:
        store = stores.setdefault(
            found.store_id,
            {
                "id": slug(found.store_id),
                "type": found.store_type,
                "region": None,
                "encryption_at_rest": None,
                "ttl_days": None,
                "provenance": {
                    "source": found.source,
                    "locator": found.store_locator,
                    "collector": found.collector,
                    "confidence": "medium",
                    "confirmed_by": None,
                },
            },
        )
        if store["type"] == "relational_database" and found.store_type != "relational_database":
            store["type"] = found.store_type
        sampled_any = sampled_any or bool(found.sampled)
        matches = classify(found)
        classified.append(matches)
        for m in matches:
            cat = cats.setdefault(m.category, {"id": m.category, "stores": [], "evidence": []})
            if store["id"] not in cat["stores"]:
                cat["stores"].append(store["id"])
            locator = m.column.locator
            if ":" in locator and not locator.rsplit(":", 1)[-1].isdigit():
                where = locator
            else:
                where = f"{locator} ({m.column.table}.{m.column.name})"
            collector = found.collector if m.basis == "name" else f"{found.collector}+values"
            cat["evidence"].append(
                {
                    "source": m.column.source,
                    "locator": where,
                    "collector": collector,
                    "confidence": m.confidence,
                    "confirmed_by": None,
                }
            )
        unclassified_cols += [f"{c.table}.{c.name}" for c in unclassified(found, matches)]

    system: dict[str, Any] = {"name": system_name, "scanned_at": scanned_on or date.today().isoformat()}
    if version:
        system["version"] = version
    scope: dict[str, Any] = {"repos": sorted({f.store_locator for f in collected if not f.live})}
    live = sorted({f.store_locator for f in collected if f.live})
    if live:
        scope["environments"] = live
    system["scan_scope"] = scope

    not_seen = list(NOT_SEEN_ALWAYS)
    if not sampled_any:
        not_seen.insert(
            0, "values stored in columns (no samples were read, so only column names were checked)"
        )
    failures: list[dict[str, str]] = []
    scans: list[dict[str, Any]] = []
    for found, matches in zip(collected, classified, strict=True):
        failures += found.failures
        failures += [
            {
                "reader": found.collector,
                "target": f"{found.store_locator} (table {t})",
                "problem": "could not be read",
            }
            for t in sorted(found.unreadable)
        ]
        not_seen += found.not_seen
        not_seen += [f"a file a reader could not read: {f['target']}" for f in found.failures]
        tables = sorted({c.table for c in found.columns})
        held = {m.column.table for m in matches}
        scans.append(
            scan_entry(found.collector, "tables", tables, held, len(found.unreadable) + len(found.failures))
        )
        scans[-1]["source"] = found.store_locator
        if found.not_sampled:
            cols = "; ".join(found.not_sampled)
            not_seen.insert(
                0, f"values in columns of {found.store_locator} that could not be sampled: {cols}"
            )
        if found.unreadable:
            tables = ", ".join(sorted(found.unreadable))
            not_seen.insert(0, f"tables in {found.store_locator} that could not be read: {tables}")
    return {
        "system": system,
        "data_categories": sorted(cats.values(), key=lambda c: c["id"]),
        "stores": sorted(stores.values(), key=lambda s: s["id"]),
        "coverage": {
            "collectors_run": sorted({f.collector for f in collected}),
            "columns_seen": sum(len(f.columns) for f in collected),
            "unclassified_columns": sorted(set(unclassified_cols)),
            "not_seen": not_seen,
            "open_questions": [],
            "answered": [],
            "scans": scans,
            "read_failures": failures,
        },
    }
