"""Where a pack's law stands: a draft, adopted but not yet applying, in force, or repealed.

The report header says it in plain words. A pack built on a draft can never give "passed",
only "needs review" or "failed against the draft text" (enforced in evidex.eval.combine), because
a draft can change before it is adopted.

A pack that does not record its status says so; it is treated like a law in force, the way packs
were read before this field existed.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

DRAFT_REASON = (
    "This pack is built on a draft law, which may change before it is adopted, so nothing can "
    "pass against it. Read this row as where the system stands against the draft text."
)


def _day(v: Any) -> dt.date | None:
    if v in (None, ""):
        return None
    return v if isinstance(v, dt.date) else dt.date.fromisoformat(str(v))


def is_draft(pack: dict[str, Any]) -> bool:
    return (pack["pack"].get("law_status") or {}).get("status") == "draft"


def law_status(pack: dict[str, Any], on: dt.date) -> dict[str, Any]:
    """The pack's law status for the report, with a sentence that says what it means on `on`."""
    raw = pack["pack"].get("law_status")
    if not raw:
        return {
            "status": "not_recorded",
            "plain": "The pack does not say whether its law is a draft or in force; it is read as in force.",
        }
    status = raw["status"]
    adopted, applies, repealed = (_day(raw.get(k)) for k in ("adopted_on", "applies_from", "repealed_on"))
    out: dict[str, Any] = {"status": status}
    for key, value in (("adopted_on", adopted), ("applies_from", applies), ("repealed_on", repealed)):
        if value:
            out[key] = value.isoformat()
    if status == "draft":
        plain = (
            "A draft law, not adopted yet. Nothing can pass against a draft; "
            "failures are against the draft text."
        )
    elif repealed and repealed <= on:
        out["status"] = "repealed"  # the date has passed, whatever the pack still calls it
        plain = f"Repealed on {repealed.isoformat()}."
    elif applies and on < applies:
        plain = (
            f"Adopted{' on ' + adopted.isoformat() if adopted else ''}, but it applies only from "
            f"{applies.isoformat()}. The results show where the system stands before then."
        )
        if repealed:
            plain += f" It is repealed from {repealed.isoformat()}."
    elif repealed:
        if status == "repealed":
            out["status"] = "in_force"
        plain = f"Still applies, but it is repealed from {repealed.isoformat()}."
    elif status == "repealed":
        plain = "Repealed."
    else:
        since = f" since {applies.isoformat()}" if applies else ""
        plain = f"In force and applying{since}."
        if status == "enacted":
            plain += " The pack still calls it enacted; check that the pack is up to date."
    out["plain"] = plain
    return out
