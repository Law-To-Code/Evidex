"""Reports for tests that need no OPA: the HireFlow sample, made to look as evaluate writes it."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from evidex.report import validate_report

FIXTURES = Path(__file__).resolve().parent / "fixtures"

PASSED_ROW = {
    "rule_id": "eu-gdpr/A13",
    "law": "eu-gdpr",
    "article": "13",
    "core_obligation": "notice_at_collection",
    "result": "passed",
    "evidence": [{"locator": "answers.yaml#notice", "fact_id": "notice", "confirmed_by": "DPO (2026-12-14)"}],
    "citation_status": "text_extraction",
    "pack_signed_off": False,
}


def sample_report(date: str = "2026-12-18") -> dict:
    report = json.loads((FIXTURES / "reports" / "hireflow-sample.json").read_text(encoding="utf-8"))
    report["system"] = {"name": "HireFlow", "version": "1.0"}
    report["run"]["date"] = date
    for f in report["findings"]:
        f["law"] = "eu-gdpr"
    report["findings"].append(copy.deepcopy(PASSED_ROW))
    return recount(report)


def recount(report: dict) -> dict:
    summary: dict = {}
    for f in report["findings"]:
        c = summary.setdefault(f["law"], {"passed": 0, "failed": 0, "needs_review": 0, "not_applicable": 0})
        c[f["result"]] += 1
    report["summary_by_law"] = summary
    validate_report(report)
    return report


def row(report: dict, rule: str) -> dict:
    return next(f for f in report["findings"] if f["rule_id"] == rule)


def set_result(report: dict, rule: str, result: str, **fields) -> dict:
    r = row(report, rule)
    r["result"] = result
    for k in ("gap", "review_question", "not_applicable_reason", "facts_fingerprint"):
        r.pop(k, None)
    defaults = {
        "failed": {"gap": "Still wrong."},
        "needs_review": {"review_question": "What does a lawyer say?"},
        "not_applicable": {"not_applicable_reason": "Does not apply."},
        "passed": {},
    }
    r.update({**defaults[result], **fields})
    if result == "passed" and not r.get("evidence"):
        r["evidence"] = [{"locator": "answers.yaml#x", "fact_id": "x"}]
    return recount(report)


def write(report: dict, path: Path) -> Path:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
