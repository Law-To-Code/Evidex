"""Reports: JSON as the source of truth, with HTML and SARIF views (step 4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ltc._files import ValidationFailed, load_document, schema_errors

READING_RULES = (
    "A passed result means the tool found evidence of the control. "
    "It is not legal advice and does not mean the system complies.",
    "A needs_review result is a question for a lawyer, not a soft failure.",
    "A finding from a pack that is not signed off, or a clause whose text was not "
    "checked against the official version, says so on its row.",
)


def validate_report(report: Any) -> None:
    errors = schema_errors("report", report)
    if not errors:
        missing = [r for r in READING_RULES if r not in report["reading_rules"]]
        if missing:
            errors = [f"reading_rules: missing {m!r}" for m in missing]
    if errors:
        raise ValidationFailed("report", errors)


def load_report(path: str | Path) -> dict[str, Any]:
    report = load_document(path)
    validate_report(report)
    return report
