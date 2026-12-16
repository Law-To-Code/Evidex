"""Live readers: a running database and a running website, read-only.

Each live reader returns what it found for the inventory and a *record* of what it saw: the
structure, settings and headers, with no personal data and no secrets. `live_record()` puts the
records of one `evidex discover` run in one document, the live record, which
`evidex bundle --live-record` keeps with the report as evidence. See docs/live-sources.md.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from evidex import __version__

FORMAT = "evidex-live-record/1"
# Collector ids of live readers; their sources go in scan_scope.environments, not repos.
LIVE_COLLECTORS = ("postgres", "site-live")


class LiveSourceError(RuntimeError):
    """A live source could not be read, or was refused for safety. The message is safe to print."""


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def live_record(system: str, sources: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "format": FORMAT,
        "tool_version": __version__,
        "system": system,
        "made_at": now_utc(),
        "note": (
            "What evidex saw on the live systems it read, read-only: structure, settings and headers. "
            "It holds no values from the database and no cookie values or passwords. Evidence for a "
            "person to review, not legal advice."
        ),
        "sources": sources,
    }


def load_live_record(path: str | Path) -> dict[str, Any]:
    """Read a live record and check its shape. Raises ValueError with a plain message."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not a live record (not JSON: {exc.msg})") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ValueError(f"{path}: not a live record written by evidex discover")
    sources = doc.get("sources")
    if not isinstance(sources, list) or not all(
        isinstance(s, dict) and isinstance(s.get("target"), str) for s in sources
    ):
        raise ValueError(f"{path}: the live record has no usable list of sources")
    return doc


def write_live_record(path: str | Path, doc: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
