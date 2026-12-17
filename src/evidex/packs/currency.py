"""Is a rule pack still current? Warnings for a pack whose law may have moved on.

A pack is a copy of a law taken on a date. Laws change, and a pack does not notice. This
module compares what the pack itself records with the date of the run and says, in plain
words, when a person should check the pack against the law again:

- the newest source was read longer ago than the pack's review period (or the default);
- the pack stops applying soon (its effective_to is near);
- the pack lists a change to the law that is already in force, or coming, or proposed;
- another file in the same folder holds a newer version of the same pack.

It works offline from the pack's own fields. It cannot see a change nobody has written into
a pack, so "current" means only that nothing the pack knows of says otherwise.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

# How old the newest source of a pack may be before Evidex says it is out of date, when the
# pack does not set review_every_days. Laws in Southeast Asia change often, so half a year.
DEFAULT_MAX_SOURCE_AGE_DAYS = 180
# A pack whose effective_to is this close gets a warning before it stops applying.
ENDS_SOON_DAYS = 90

OUT_OF_DATE = "out_of_date"
NOTICE = "notice"
CURRENT = "current"


def _date(value: Any) -> dt.date | None:
    if value in (None, ""):
        return None
    return value if isinstance(value, dt.date) else dt.date.fromisoformat(str(value))


def newest_retrieval(pack: dict[str, Any]) -> dt.date | None:
    """The latest retrieved_on among the pack's sources, or None if no source has one."""
    dates = [d for d in (_date(s.get("retrieved_on")) for s in pack["pack"].get("sources", [])) if d]
    return max(dates) if dates else None


def max_source_age(pack: dict[str, Any], override: int | None = None) -> int:
    """Days a source may age: the override, else the pack's review_every_days, else the default."""
    if override is not None:
        return override
    return int(pack["pack"].get("review_every_days") or DEFAULT_MAX_SOURCE_AGE_DAYS)


def _warn(level: str, code: str, message: str) -> dict[str, str]:
    return {"level": level, "code": code, "message": message}


def pack_currency(
    pack: dict[str, Any],
    on: dt.date,
    *,
    max_age_days: int | None = None,
    other_versions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """How current a pack is on a date. The result goes into the report as run.packs[].currency.

    status is out_of_date when at least one warning says the pack may no longer match the law,
    notice when there is only something to keep an eye on, and current otherwise.
    """
    meta = pack["pack"]
    pid = meta["id"]
    limit = max_source_age(pack, max_age_days)
    warnings: list[dict[str, str]] = []

    newest = newest_retrieval(pack)
    if newest is None:
        warnings.append(
            _warn(
                OUT_OF_DATE,
                "source_date_unknown",
                f"No source of {pid} says when it was read, so nobody can tell how old the copy of "
                "the law is.",
            )
        )
    else:
        age = (on - newest).days
        plural = "" if limit == 1 else "s"
        if age > limit:
            warnings.append(
                _warn(
                    OUT_OF_DATE,
                    "source_old",
                    f"The law text in {pid} was last read on {newest.isoformat()}, {age} days before "
                    f"{on.isoformat()}, which is more than the {limit} day{plural} allowed. "
                    "Check the law for changes and read its sources again.",
                )
            )

    end = _date(meta.get("effective_to"))
    if end is not None:
        days_left = (end - on).days
        if days_left < 0:
            warnings.append(
                _warn(
                    OUT_OF_DATE,
                    "no_longer_in_force",
                    f"{pid} stopped applying on {end.isoformat()}. Use the pack for the version in force.",
                )
            )
        elif days_left <= ENDS_SOON_DAYS:
            warnings.append(
                _warn(
                    NOTICE,
                    "ends_soon",
                    f"{pid} stops applying on {end.isoformat()}, in {days_left} days. A newer pack "
                    "will be needed from then.",
                )
            )

    for change in meta.get("known_changes") or []:
        when = _date(change.get("effective_from"))
        what = change["summary"]
        if change["status"] == "adopted":
            if when is not None and when <= on:
                warnings.append(
                    _warn(
                        OUT_OF_DATE,
                        "change_in_force",
                        f"A change to the law has applied since {when.isoformat()} and {pid} does not "
                        f"include it yet: {what}",
                    )
                )
            else:
                since = f" from {when.isoformat()}" if when else ""
                warnings.append(
                    _warn(
                        NOTICE, "change_coming", f"A change to the law is adopted and applies{since}: {what}"
                    )
                )
        else:
            checked = _date(change.get("checked_on"))
            note = f" (status last checked {checked.isoformat()})" if checked else ""
            warnings.append(
                _warn(
                    NOTICE, "change_proposed", f"A change to the law is proposed, not law yet{note}: {what}"
                )
            )

    for other in other_versions or []:
        if other is pack or other["pack"]["id"] != pid:
            continue
        start, mine = _date(other["pack"].get("effective_from")), _date(meta.get("effective_from"))
        if start is None or (mine is not None and start <= mine):
            continue
        level, code = (OUT_OF_DATE, "newer_version_in_force") if start <= on else (NOTICE, "newer_version")
        verb = "has applied since" if start <= on else "applies from"
        warnings.append(
            _warn(
                level,
                code,
                f"A newer version of {pid} {verb} {start.isoformat()} "
                f"({other['pack'].get('version_of_text', 'version not named')}).",
            )
        )

    levels = {w["level"] for w in warnings}
    status = OUT_OF_DATE if OUT_OF_DATE in levels else NOTICE if levels else CURRENT
    return {
        "status": status,
        "checked_on": on.isoformat(),
        "newest_source_read_on": newest.isoformat() if newest else None,
        "max_source_age_days": limit,
        "warnings": warnings,
    }


def other_versions(pack_path: str | Path) -> list[dict[str, Any]]:
    """Valid packs with the same id in the same folder: other versions of the same law."""
    from evidex.packs import load_pack

    path = Path(pack_path)
    found = []
    for candidate in sorted(path.parent.glob("*.yaml")):
        if candidate.resolve() == path.resolve():
            continue
        try:
            found.append(load_pack(candidate))
        except Exception:  # nosec B112 - a broken neighbour is not this pack's problem
            continue
    return found


def summary_line(pack_id: str, currency: dict[str, Any]) -> str:
    """One line for the command line."""
    if currency["status"] == CURRENT:
        read, days = currency["newest_source_read_on"], currency["max_source_age_days"]
        return f"{pack_id}: current (law text read on {read}; check again within {days} days)"
    word = "OUT OF DATE" if currency["status"] == OUT_OF_DATE else "note"
    return f"{pack_id}: {word}: " + " ".join(w["message"] for w in currency["warnings"])
