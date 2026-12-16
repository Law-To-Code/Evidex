"""Facts about a law as a whole (the pack's `regime` block), for reports and side-by-side views.

The regime block is kept apart from the rules: it says who the regulator is, how fast a breach
must be reported, which rights people have and so on. It never decides a result. Each fact
carries its citation and how that citation was checked, and every view here says so.
"""

from __future__ import annotations

import re
from typing import Any

# The facts in the order people read them, with a plain label for each.
FACTS: tuple[tuple[str, str], ...] = (
    ("jurisdiction", "Where it applies"),
    ("applicability_thresholds", "Size or volume thresholds"),
    ("regulator", "Regulator"),
    ("subject_rights", "People's rights"),
    ("breach_notification.to_regulator", "Breach notice to the regulator"),
    ("breach_notification.to_people", "Breach notice to the people affected"),
    ("dpo", "Data protection officer"),
    ("impact_assessment", "Impact assessment"),
    ("records_of_processing", "Records of processing"),
    ("local_representative", "Local representative"),
    ("fines", "Fines"),
)

RIGHT_NAMES = {
    "informed": "to be informed",
    "access": "access",
    "rectification": "correction",
    "erasure": "erasure",
    "restriction": "restriction",
    "portability": "portability",
    "objection": "to object",
    "automated_decision": "about automated decisions",
    "withdraw_consent": "to withdraw consent",
    "complaint": "to complain to the regulator",
}

STATUS_WORDS = {
    "official_text": "checked against the official text",
    "unofficial_translation": "checked against an unofficial translation",
    "text_extraction": "compared by a computer, not yet by a person",
    "unverified": "not yet checked by a lawyer",
}


def article_ref(citation: dict[str, Any]) -> str:
    """'Art 33(1)', 'Art 2(2)(c)', 'Art 30(1, 5)' from a citation's article and clause."""
    where = f"Art {citation['article']}"
    clause = citation.get("clause")
    if not clause:
        return where
    nested = re.match(r"^(\d+)(\(.+)$", clause)
    if nested:
        return f"{where}({nested.group(1)}){nested.group(2)}"
    return f"{where}({clause})"


def cite(citation: dict[str, Any]) -> str:
    """'Art 33(1), not yet checked by a lawyer'."""
    return f"{article_ref(citation)}, {STATUS_WORDS.get(citation['verified'], citation['verified'])}"


def _get(regime: dict[str, Any], key: str) -> Any:
    value: Any = regime
    for part in key.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def fact_lines(regime: dict[str, Any] | None) -> list[tuple[str, str]]:
    """(label, text) for each fact the regime has, in reading order. Empty without a regime."""
    if not regime:
        return []
    out: list[tuple[str, str]] = []
    for key, label in FACTS:
        value = _get(regime, key)
        if value is None:
            continue
        if key == "jurisdiction":
            out.append((label, str(value)))
        elif key == "subject_rights":
            rights = ", ".join(
                f"{RIGHT_NAMES.get(r['right'], r['right'])} ({article_ref(r['citation'])})" for r in value
            )
            statuses = {r["citation"]["verified"] for r in value}
            note = (
                STATUS_WORDS.get(next(iter(statuses)), "")
                if len(statuses) == 1
                else "citations checked to different levels"
            )
            out.append((label, f"{rights}; {note}"))
        else:
            out.append((label, f"{value['summary']} ({cite(value['citation'])})"))
    return out


def regime_summary(pack: dict[str, Any]) -> dict[str, Any] | None:
    """The regime as it goes into a report: the block itself, unchanged, or None."""
    return pack.get("regime")


def compare_text(packs: list[dict[str, Any]]) -> str:
    """A plain-text view of several laws, one fact at a time, for `evidex laws`."""
    lines: list[str] = []
    lines.append(
        "Facts about each law, from the rule packs. These are summaries, not quotes and not legal advice."
    )
    missing = [p["pack"]["id"] for p in packs if not p.get("regime")]
    for _key, label in FACTS:
        rows = []
        for p in packs:
            facts = dict(fact_lines(p.get("regime")))
            if label in facts:
                rows.append(f"  {p['pack']['id']}: {facts[label]}")
            elif p.get("regime"):
                rows.append(f"  {p['pack']['id']}: not recorded in the pack")
        if rows:
            lines.append("")
            lines.append(label)
            lines.extend(rows)
    if missing:
        lines.append("")
        lines.append("No facts recorded for: " + ", ".join(missing))
    return "\n".join(lines) + "\n"
