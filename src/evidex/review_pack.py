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


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _lst(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _safe_system(inv: dict[str, Any]) -> dict[str, Any]:
    """Allowlist safe system metadata; never copy scan_scope paths, DSNs, or extra keys."""
    sys_info = _d(inv.get("system"))
    out: dict[str, Any] = {}
    for key in ("name", "version", "scanned_at"):
        if sys_info.get(key) is not None:
            out[key] = sys_info[key]
    return out


def _collect_locators(inv: dict[str, Any]) -> list[str]:
    locs: list[str] = []
    for raw in _lst(inv.get("data_categories")):
        c = _d(raw)
        for ev in _lst(c.get("evidence")):
            loc = _d(ev).get("locator")
            if loc:
                locs.append(str(loc))
        ret_loc = _d(_d(c.get("retention")).get("provenance")).get("locator")
        if ret_loc:
            locs.append(str(ret_loc))
    for key in (
        "stores",
        "flows",
        "automated_decisions",
        "deletion_jobs",
        "collection_points",
        "documents",
        "consents",
    ):
        for raw in _lst(inv.get(key)):
            item = _d(raw)
            for meta in (_d(item.get("provenance")), _d(item.get("confirmed"))):
                loc = meta.get("locator")
                if loc:
                    locs.append(str(loc))
            if key == "stores":
                for found in _d(item.get("found_fields")).values():
                    if isinstance(found, str) and found:
                        locs.append(found.partition(": ")[0])
    return locs


def _inventory_summary(inv: dict[str, Any]) -> dict[str, Any]:
    return {
        "data_categories": [
            {
                "id": c.get("id"),
                "stores": _lst(c.get("stores")),
                "retention_period": _d(c.get("retention")).get("period"),
                "deleted_by": _d(c.get("retention")).get("deleted_by"),
                "confirmed": bool(_d(_d(c.get("retention")).get("provenance")).get("confirmed_by")),
            }
            for c in (_d(x) for x in _lst(inv.get("data_categories")))
            if c.get("id")
        ],
        "stores": [
            {
                "id": s.get("id"),
                "type": s.get("type"),
                "country": s.get("country"),
                "public": s.get("public"),
                "encryption_at_rest": s.get("encryption_at_rest"),
                "ttl_days": s.get("ttl_days"),
                "erasure_lock": s.get("erasure_lock"),
                "holds_personal_data": s.get("holds_personal_data"),
                "locator": _d(s.get("provenance")).get("locator") or _d(s.get("confirmed")).get("locator"),
                "found_fields": sorted(_d(s.get("found_fields")).keys()),
            }
            for s in (_d(x) for x in _lst(inv.get("stores")))
            if s.get("id")
        ],
        "flows": [
            {
                "id": f.get("id"),
                "from": f.get("from"),
                "to": f.get("to"),
                "destination_country": f.get("destination_country"),
                "data_categories": _lst(f.get("data_categories")),
                "mechanism": f.get("mechanism"),
                "locator": _d(f.get("provenance")).get("locator"),
            }
            for f in (_d(x) for x in _lst(inv.get("flows")))
            if f.get("id")
        ],
        "purposes": [
            {
                "id": p.get("id"),
                "data_categories": _lst(p.get("data_categories")),
                "lawful_basis_claimed": p.get("lawful_basis_claimed"),
            }
            for p in (_d(x) for x in _lst(inv.get("purposes")))
            if p.get("id")
        ],
        "consents": [
            {
                "purpose": c.get("purpose"),
                "capture_point": c.get("capture_point"),
                "record_table": c.get("record_table"),
                "locator": _d(c.get("provenance")).get("locator"),
            }
            for c in (_d(x) for x in _lst(inv.get("consents")))
        ],
        "documents": [
            {
                "kind": d.get("kind"),
                "path_or_url": d.get("path_or_url"),
                "version": d.get("version"),
                "shown_before_submit": d.get("shown_before_submit"),
                "items_present": _lst(d.get("items_present")),
                "locator": _d(d.get("provenance")).get("locator"),
            }
            for d in (_d(x) for x in _lst(inv.get("documents")))
        ],
        "automated_decisions": [
            {
                "id": d.get("id"),
                "component": d.get("component"),
                "inputs": _lst(d.get("inputs")),
                "human_review_step": d.get("human_review_step"),
                "contest_channel": d.get("contest_channel"),
                "locator": _d(d.get("provenance")).get("locator"),
            }
            for d in (_d(x) for x in _lst(inv.get("automated_decisions")))
            if d.get("id")
        ],
        "deletion_jobs": [
            {
                "id": j.get("id"),
                "deletes": _lst(j.get("deletes")),
                "data_categories": _lst(j.get("data_categories")),
                "after_days": j.get("after_days"),
                "locator": _d(j.get("provenance")).get("locator"),
            }
            for j in (_d(x) for x in _lst(inv.get("deletion_jobs")))
            if j.get("id")
        ],
        "collection_points": [
            {
                "id": p.get("id"),
                "kind": p.get("kind"),
                "fields": _lst(p.get("fields")),
                "notice_link": p.get("notice_link"),
                "notice_link_seen": p.get("notice_link_seen"),
                "locator": _d(p.get("provenance")).get("locator"),
            }
            for p in (_d(x) for x in _lst(inv.get("collection_points")))
            if p.get("id")
        ],
    }


def _pack_rules(pack: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in _lst(pack.get("rules")):
        r = _d(raw)
        if not r.get("id"):
            continue
        citation = _d(r.get("citation"))
        raw_quotes = _lst(citation.get("quotes"))
        if raw_quotes:
            quotes = [
                {"ref": q.get("ref"), "text": q.get("text")}
                for q in (_d(x) for x in raw_quotes)
                if q.get("text")
            ]
        elif isinstance(citation.get("quote"), str) and citation["quote"].strip():
            quotes = [{"ref": citation.get("article"), "text": citation["quote"]}]
        else:
            quotes = []
        ev = _d(r.get("evaluate"))
        out.append(
            {
                "id": r["id"],
                "article": citation.get("article"),
                "obligation_type": r.get("core_obligation"),
                "checks": _lst(r.get("checks")),
                "review_question": ev.get("review_question"),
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
    if with_git and source_root is None:
        raise ValueError("with_git=True requires source_root")
    cov = _d(inventory.get("coverage"))
    readers = [str(r) for r in _lst(cov.get("collectors_run"))]
    pack_rules = _pack_rules(pack) if pack is not None else []
    wanted_checks: set[str] | None = (
        {str(cid) for r in pack_rules for cid in r["checks"]} if pack is not None else None
    )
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
    scans = [
        {
            "reader": s.get("reader"),
            "unit": s.get("unit"),
            "read": s.get("read"),
            "held_nothing": s.get("held_nothing"),
            "failed": s.get("failed"),
        }
        for s in (_d(x) for x in _lst(cov.get("scans")))
    ]
    read_failures = [
        {"reader": f.get("reader"), "target": f.get("target"), "problem": f.get("problem")}
        for f in (_d(x) for x in _lst(cov.get("read_failures")))
    ]
    out: dict[str, Any] = {
        "evidex_review_pack": FORMAT,
        "notice": (
            "Generated offline with no AI calls and no sampled data values. "
            "Any external agent output is a candidate lead for human review, never legal advice "
            "and never a pass/fail verdict."
        ),
        "system": _safe_system(inventory),
        "inventory_hash": inventory_hash(inventory),
        "inventory_summary": _inventory_summary(inventory),
        "coverage": {
            "not_seen": _lst(cov.get("not_seen")),
            "unclassified_columns": _lst(cov.get("unclassified_columns")),
            "open_questions": _lst(cov.get("open_questions")),
            "scans": scans,
            "read_failures": read_failures,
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
