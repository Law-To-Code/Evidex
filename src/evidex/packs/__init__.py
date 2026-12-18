"""Rule packs: loading, validation and binding to the core.

Selecting the version in force on a run date, and reading citation status
into findings, come with the evaluator (step 4).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex._files import ValidationFailed, load_document, schema_errors
from evidex.core import checks, data_categories, not_assessed_items, notice_items, obligation_types
from evidex.renames import rename_errors


def binding_errors(pack: dict[str, Any]) -> list[str]:
    """Check that a pack binds only existing core types and checks, and names its rules after itself.

    A rule that always goes to review (needs_review_if is "true") may not also say when it passes.
    """
    errors: list[str] = []
    known = obligation_types()
    catalogue = checks()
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
        for cid in rule.get("checks", []):
            if cid not in catalogue:
                errors.append(f"rule {rid}: unknown check {cid!r}")
        for item in (rule.get("parameters") or {}).get("required_items") or []:
            if item["id"] not in notice_items():
                errors.append(f"rule {rid}: unknown notice item {item['id']!r}")
        for item in rule.get("does_not_assess") or []:
            if item not in not_assessed_items():
                errors.append(f"rule {rid}: unknown does_not_assess item {item!r}")
        langs = [c["language"] for c in rule.get("cards") or []]
        if len(langs) != len(set(langs)):
            errors.append(f"rule {rid}: two cards in the same language")
        for c in rule.get("cards") or []:
            if bool(c.get("reviewed_by")) != bool(c.get("reviewed_on")):
                errors.append(f"rule {rid}: card {c['language']}: reviewed_by and reviewed_on go together")
        evaluate = rule.get("evaluate", {})
        if evaluate.get("needs_review_if", "").strip() == "true" and "passed_if" in evaluate:
            errors.append(f"rule {rid}: always goes to review, so it cannot have passed_if")
    errors.extend(rename_errors(pack))
    status = pack["pack"].get("law_status") or {}
    if status.get("status") == "repealed" and not status.get("repealed_on"):
        errors.append("law_status: a repealed law needs repealed_on")
    if status.get("status") == "draft" and status.get("adopted_on"):
        errors.append("law_status: a draft has no adopted_on; use enacted or in_force")
    known_categories = data_categories()
    for name, cls in (pack.get("category_classes") or {}).items():
        for cid in cls["categories"]:
            if cid not in known_categories:
                errors.append(f"category class {name}: unknown data category {cid!r}")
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


def rego_path(pack: dict[str, Any], pack_path: str | Path) -> Path | None:
    """The pack's Rego file, which sits beside the pack file."""
    name = pack["pack"].get("rego")
    if not name:
        return None
    if Path(name).name != name or name in (".", ".."):
        raise ValueError(f"pack.rego must be a file name in the pack's folder, got {name!r}")
    return Path(pack_path).parent / name
