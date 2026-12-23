"""Deterministic introducing-commit lookup using local git history (offline, read-only)."""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - fixed git executable and argument list, no shell
from pathlib import Path
from typing import Any

from evidex.discover.readers import inside

_LOCATOR = re.compile(r"^(?P<path>.+?):(?P<line>[1-9][0-9]*)$")
_SHA = re.compile(r"^[0-9a-f]{40}$")


def parse_locator(locator: str) -> tuple[str, int] | None:
    """Split a `path:line` locator; return None for URLs, answers, or non-line locators."""
    if not locator or "://" in locator or " (" in locator:
        return None
    m = _LOCATOR.match(locator.strip())
    if not m:
        return None
    return m.group("path"), int(m.group("line"))


def blame_locator(source_root: str | Path, locator: str, *, timeout: float = 5.0) -> dict[str, str] | None:
    """Return commit metadata for one `file:line` locator inside `source_root`, or None."""
    parsed = parse_locator(locator)
    if parsed is None:
        return None
    rel_or_abs, line = parsed
    git = shutil.which("git")
    if git is None:
        return None
    root = Path(source_root).resolve()
    candidate = Path(rel_or_abs)
    target = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if not inside(root, target) or not target.is_file():
        return None
    rel = target.relative_to(root).as_posix()
    try:
        proc = subprocess.run(  # nosec B603 - fixed git executable and argument list, no shell
            [git, "-C", str(root), "blame", "--porcelain", "-L", f"{line},{line}", "--", rel],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    lines = proc.stdout.splitlines()
    sha = lines[0].split(" ", 1)[0]
    if not _SHA.match(sha) or sha == "0" * 40:
        return None
    summary = ""
    author_date = ""
    for item in lines[1:]:
        if item.startswith("summary "):
            summary = item[len("summary ") :].strip()
        elif item.startswith("author-time "):
            import datetime as dt

            try:
                ts = int(item[len("author-time ") :].strip())
                author_date = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).date().isoformat()
            except (ValueError, OSError, OverflowError):
                author_date = ""
    out = {"commit": sha[:12], "file": rel, "line": str(line)}
    if author_date:
        out["date"] = author_date
    if summary:
        out["summary"] = summary[:160]
    return out


def blame_locators(source_root: str | Path, locators: list[str]) -> dict[str, dict[str, Any]]:
    """Map each resolvable unique locator in `locators` to its git blame metadata."""
    out: dict[str, dict[str, Any]] = {}
    for loc in sorted(set(locators)):
        info = blame_locator(source_root, loc)
        if info is not None:
            out[loc] = info
    return out
