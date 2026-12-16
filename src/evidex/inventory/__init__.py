"""Data inventory: schema, references between facts, provenance.

Merging collector output into one inventory comes with discovery (step 3).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex._files import ValidationFailed, load_document, schema_errors


def reference_errors(inv: dict[str, Any]) -> list[str]:
    """Check that ids are unique and that every reference points at something that exists."""
    errors: list[str] = []
    for section in ("data_subjects", "data_categories", "stores", "flows", "purposes", "automated_decisions"):
        seen: set[str] = set()
        for item in inv.get(section, []) or []:
            if item.get("id") in seen:
                errors.append(f"{section}: duplicate id {item['id']!r}")
            seen.add(item.get("id"))
    stores = {s["id"] for s in inv.get("stores", []) or []}
    categories = {c["id"] for c in inv.get("data_categories", []) or []}
    for cat in inv.get("data_categories", []) or []:
        for sid in cat.get("stores", []) or []:
            if sid not in stores:
                errors.append(f"data_categories/{cat['id']}: unknown store {sid!r}")
    for flow in inv.get("flows", []) or []:
        for cid in flow.get("data_categories", []) or []:
            if cid not in categories:
                errors.append(f"flows/{flow['id']}: unknown data category {cid!r}")
    for purpose in inv.get("purposes", []) or []:
        for cid in purpose.get("data_categories", []) or []:
            if cid not in categories:
                errors.append(f"purposes/{purpose['id']}: unknown data category {cid!r}")
    return errors


def validate_inventory(inv: Any) -> None:
    """Raise ValidationFailed if the inventory breaks the schema or its own references."""
    errors = schema_errors("inventory", inv)
    if not errors:
        errors = reference_errors(inv)
    if errors:
        raise ValidationFailed("inventory", errors)


def load_inventory(path: str | Path) -> dict[str, Any]:
    inv = load_document(path)
    validate_inventory(inv)
    return inv
