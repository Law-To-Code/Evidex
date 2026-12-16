"""Reports: JSON as the source of truth, with HTML and SARIF views (step 4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex._files import ValidationFailed, load_document, schema_errors

READING_RULES = (
    "This report is evidence for a person to review. It is not legal advice.",
    "Passed means the tool found evidence that the control is in place. "
    "It does not prove that the system complies with the law.",
    "Needs review is a question for a lawyer or privacy officer to answer. "
    "It is not a softer kind of failure.",
    "If a rule pack has not been checked by a lawyer, or a quote from the law has not been "
    "checked against the official text, the row says so.",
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
