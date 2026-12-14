"""Rule packs: loading, validation and binding to the core.

Selecting the version in force on a run date, and reading citation status
into findings, come with the evaluator (step 4).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ltc._files import ValidationFailed, load_document, schema_errors
from ltc.core import obligation_types


def binding_errors(pack: dict[str, Any]) -> list[str]:
    """Check that a pack only binds existing core types and names its rules after itself."""
    errors: list[str] = []
    known = obligation_types()
    pack_id = pack["pack"]["id"]
    seen: set[str] = set()
    for rule in pack.get("rules", []):
        rid = rule["id"]
        if not rid.startswith(f"{pack_id}/"):
            errors.append(f"rule {rid}: id must start with the pack id {pack_id!r}")
        if rid in seen:
            errors.append(f"rule {rid}: duplicate id")
        seen.add(rid)
        if rule["core_obligation"] not in known:
            errors.append(f"rule {rid}: unknown core obligation {rule['core_obligation']!r}")
    return errors


def validate_pack(pack: Any) -> None:
    errors = schema_errors("rule-pack", pack)
    if not errors:
        errors = binding_errors(pack)
    if errors:
        raise ValidationFailed("rule pack", errors)


def load_pack(path: str | Path) -> dict[str, Any]:
    pack = load_document(path)
    validate_pack(pack)
    return pack


def is_signed_off(pack: dict[str, Any]) -> bool:
    return pack["pack"].get("sign_off") is not None
