"""Build an offline review pack for external privacy-review agents (Evidex calls no AI).

The pack holds inventory structure (never sampled values), coverage gaps, core checks,
law-neutral failure modes, optional pack quotes, optional deterministic git blame metadata,
prompt templates, and the SARIF 2.1 contract for importing candidates back via
`evidex import-findings add`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex.core import blind_spots_for, checks, failure_modes_for
from evidex.eval import inventory_hash
from evidex.git_blame import blame_locators

FORMAT = 1

PROMPTS: dict[str, str] = {
    "testable_definitions": (
        "Review the inventory summary, open questions, and rule quotes. For each rule, propose "
        "concrete, system-specific testable requirements (for example what counts as deletion "
        "across primary tables, object stores, backups, logs, and derived copies). List every "
        "ambiguous term or open question a person must clarify before assessing the code."
    ),
    "control_map": (
        "For each testable requirement, map the technical controls that exist in the codebase "
        "and those that appear expected but missing (upstream checks, enforcement points, "
        "downstream propagation, failure handling, monitoring, and cross-system dependencies). "
        "Treat missing mechanisms as hypotheses to verify, not confirmed violations."
    ),
    "failure_mode_hunt": (
        "Using `failure_modes`, search the repository for candidate instances where a control "
        "could fail (silent fail-open, partial modality delete, unwired store, swallowed "
        "downstream error, timeout fallback to auto-reject, env-overridden destination, etc.). "
        "For each candidate, record file:line, expected behavior, failure_mode id, and the "
        "relevant rule or check."
    ),
    "skeptic_disproof": (
        "Act as an independent skeptic given each candidate finding and the same codebase. "
        "Try to disprove the finding: check up and down the stack for compensating controls, "
        "verify reachability and enabled defaults, check tests/docs/config for intended behavior, "
        "and record a concise `skeptic_note`. Never mark a rule compliant from absence of bugs; "
        "output remaining high-signal candidates as SARIF 2.1 for human review."
    ),
}

SARIF_CONTRACT: dict[str, Any] = {
    "format": "SARIF 2.1.0",
    "import_command": "evidex import-findings add <file.sarif> --imports imports.yaml",
    "rules": [
        "Set `tool.driver.name` to the external tool or agent name — never starting with 'Evidex'.",
        "Do NOT include any result property whose key starts with 'evidex'.",
        "Optional non-authoritative properties accepted by Evidex: `failure_mode`, "
        "`introducing_commit`, `skeptic_note`.",
        "Every imported finding stays a candidate until a person links it; it never changes a result.",
    ],
}


def _collect_locators(inv: dict[str, Any]) -> list[str]:
    locs: list[str] = []
    for c in inv.get("data_categories") or []:
        for ev in c.get("evidence") or []:
            if ev.get("locator"):
                locs.append(str(ev["locator"]))
        ret_loc = ((c.get("retention") or {}).get("provenance") or {}).get("locator")
        if ret_loc:
            locs.append(str(ret_loc))
    for key in ("stores", "flows", "automated_decisions", "deletion_jobs", "collection_points"):
        for item in inv.get(key) or []:
            loc = (item.get("provenance") or {}).get("locator")
            if loc:
                locs.append(str(loc))
    return locs


def _inventory_summary(inv: dict[str, Any]) -> dict[str, Any]:
    return {
        "data_categories": [
            {
                "id": c["id"],
                "stores": list(c.get("stores") or []),
                "retention_period": (c.get("retention") or {}).get("period"),
                "deleted_by": (c.get("retention") or {}).get("deleted_by"),
                "confirmed": bool(((c.get("retention") or {}).get("provenance") or {}).get("confirmed_by")),
            }
            for c in inv.get("data_categories") or []
        ],
        "stores": [
            {
                "id": s["id"],
                "type": s.get("type"),
                "country": s.get("country"),
                "public": s.get("public"),
                "encryption_at_rest": s.get("encryption_at_rest"),
                "ttl_days": s.get("ttl_days"),
                "holds_personal_data": s.get("holds_personal_data"),
                "locator": (s.get("provenance") or s.get("confirmed") or {}).get("locator"),
            }
            for s in inv.get("stores") or []
        ],
        "flows": [
            {
                "id": f["id"],
                "from": f.get("from"),
                "to": f.get("to"),
                "destination_country": f.get("destination_country"),
                "data_categories": list(f.get("data_categories") or []),
                "mechanism": f.get("mechanism"),
                "locator": (f.get("provenance") or {}).get("locator"),
            }
            for f in inv.get("flows") or []
        ],
        "automated_decisions": [
            {
                "id": d["id"],
                "component": d.get("component"),
                "inputs": list(d.get("inputs") or []),
                "human_review_step": d.get("human_review_step"),
                "contest_channel": d.get("contest_channel"),
                "locator": (d.get("provenance") or {}).get("locator"),
            }
            for d in inv.get("automated_decisions") or []
        ],
        "deletion_jobs": [
            {
                "id": j["id"],
                "data_categories": list(j.get("data_categories") or []),
                "after_days": j.get("after_days"),
                "locator": (j.get("provenance") or {}).get("locator"),
            }
            for j in inv.get("deletion_jobs") or []
        ],
        "collection_points": [
            {
                "id": p["id"],
                "kind": p.get("kind"),
                "fields": list(p.get("fields") or []),
                "notice_link_seen": p.get("notice_link_seen"),
                "locator": (p.get("provenance") or {}).get("locator"),
            }
            for p in inv.get("collection_points") or []
        ],
    }


def _pack_rules(pack: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in pack.get("rules") or []:
        citation = r.get("citation") or {}
        quotes = citation.get("quotes") or []
        out.append(
            {
                "id": r["id"],
                "article": citation.get("article"),
                "obligation_type": r.get("obligation_type"),
                "checks": list(r.get("checks") or []),
                "review_question": r.get("review_question"),
                "quotes": quotes,
            }
        )
    return out


def build_review_pack(
    inventory: dict[str, Any],
    *,
    pack: dict[str, Any] | None = None,
    source_root: str | Path | None = None,
    with_git: bool = False,
) -> dict[str, Any]:
    """Assemble a strictly offline review pack with no sampled values."""
    cov = inventory.get("coverage") or {}
    readers = list(cov.get("collectors_run") or [])
    pack_rules = _pack_rules(pack) if pack is not None else []
    wanted_checks = {cid for r in pack_rules for cid in r["checks"]} or None
    all_checks = checks()
    selected_checks = [
        {
            "id": c.id,
            "obligation_type": c.obligation_type,
            "ask": c.ask,
            "can_settle": c.can_settle,
        }
        for c in all_checks.values()
        if wanted_checks is None or c.id in wanted_checks or c.id == "dsr.deletion_reaches_all_stores"
    ]
    out: dict[str, Any] = {
        "evidex_review_pack": FORMAT,
        "notice": (
            "Generated offline with no AI calls and no sampled data values. "
            "Any external agent output is a candidate lead for human review, never legal advice "
            "and never a pass/fail verdict."
        ),
        "system": inventory.get("system") or {},
        "inventory_hash": inventory_hash(inventory),
        "inventory_summary": _inventory_summary(inventory),
        "coverage": {
            "not_seen": list(cov.get("not_seen") or []),
            "unclassified_columns": list(cov.get("unclassified_columns") or []),
            "open_questions": list(cov.get("open_questions") or []),
            "blind_spots": blind_spots_for(readers),
        },
        "checks": selected_checks,
        "failure_modes": failure_modes_for(
            None if wanted_checks is None else wanted_checks | {"dsr.deletion_reaches_all_stores"}
        ),
        "pack_rules": pack_rules,
        "sarif_contract": SARIF_CONTRACT,
        "prompts": dict(PROMPTS),
    }
    if with_git and source_root is not None:
        out["git_commits"] = blame_locators(source_root, _collect_locators(inventory))
    return out
