"""Deterministic introducing-commit lookup using local git history (offline, read-only)."""

from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import subprocess  # nosec B404 - fixed git executable and argument list, no shell
import time
from pathlib import Path
from typing import Any

from evidex.discover.readers import inside

_LOCATOR = re.compile(r"^(?P<path>.+?):(?P<line>[1-9][0-9]{0,8})$")
_COL_SUFFIX = re.compile(r":[0-9]+$")
_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
MAX_LOCATORS = 100
TOTAL_TIMEOUT = 15.0


def _git_on_path() -> str | None:
    """`git` from PATH, never from the current folder unless PATH lists it."""
    found = shutil.which("git")
    if not found:
        return None
    folder = Path(found).resolve().parent
    on_path = {Path(p).resolve() for p in os.environ.get("PATH", "").split(os.pathsep) if p}
    if folder == Path.cwd().resolve() and folder not in on_path:
        return None
    return found


def _clean_text(value: str, limit: int = 160) -> str:
    cleaned = _UNSAFE.sub(" ", _ANSI.sub("", value)).strip()
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def _safe_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _is_repo_root(git: str, root: Path, timeout: float) -> bool:
    try:
        proc = subprocess.run(  # nosec B603 - fixed git executable and argument list, no shell
            [git, "-C", str(root), "-c", "core.fsmonitor=false", "rev-parse", "--show-toplevel"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            env=_safe_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    top = proc.stdout.strip()
    return bool(top) and Path(top).resolve() == root


def _is_shallow_repo(git: str, root: Path, timeout: float) -> bool:
    try:
        proc = subprocess.run(  # nosec B603 - fixed git executable and argument list, no shell
            [git, "-C", str(root), "-c", "core.fsmonitor=false", "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            env=_safe_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return True
    if proc.returncode != 0:
        return True
    return proc.stdout.strip() != "false"


def parse_locator(locator: str) -> tuple[str, int] | None:
    """Split a `path:line` locator; return None for URLs, columns, or non-line locators."""
    if not locator or "://" in locator:
        return None
    raw = locator.strip()
    m = _LOCATOR.match(raw)
    if not m:
        return None
    path = m.group("path")
    # Reject `file:line:col` so the column number is never misparsed as a line number.
    if _COL_SUFFIX.search(path):
        return None
    return path, int(m.group("line"))


def _resolve_target(root: Path, rel_or_abs: str) -> tuple[Path, str] | None:
    candidate = Path(rel_or_abs)
    target = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if not inside(root, target) or not target.is_file():
        return None
    return target, target.relative_to(root).as_posix()


def blame_locator(
    source_root: str | Path,
    locator: str,
    *,
    timeout: float = 5.0,
    _git: str | None = None,
    _root_checked: bool = False,
    _shallow: bool | None = None,
) -> dict[str, Any] | None:
    """Return commit metadata for one `file:line` locator inside `source_root`, or None."""
    parsed = parse_locator(locator)
    if parsed is None:
        return None
    rel_or_abs, line = parsed
    git = _git or _git_on_path()
    if git is None:
        return None
    root = Path(source_root).resolve()
    resolved = _resolve_target(root, rel_or_abs)
    if resolved is None:
        return None
    _, rel = resolved
    if not _root_checked and not _is_repo_root(git, root, timeout):
        return None
    is_shallow = _shallow if _shallow is not None else _is_shallow_repo(git, root, timeout)
    try:
        proc = subprocess.run(  # nosec B603 - fixed git executable and argument list, no shell
            [
                git,
                "-C",
                str(root),
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.pager=cat",
                "blame",
                "--porcelain",
                "--no-textconv",
                "-M",
                "-L",
                f"{line},{line}",
                "--",
                rel,
            ],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            env=_safe_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    lines = proc.stdout.split("\n")
    sha = lines[0].split(" ", 1)[0]
    if not _SHA.match(sha) or set(sha) == {"0"}:
        return None
    summary = ""
    author_date = ""
    for item in lines[1:]:
        # Stop scanning headers as soon as the blamed source line begins.
        if item.startswith("\t"):
            break
        if item == "boundary" and is_shallow:
            # Shallow clone cutoff commit is not the true introducing commit.
            return None
        if item.startswith("summary "):
            summary = _clean_text(item[len("summary ") :])
        elif item.startswith("author-time "):
            try:
                ts = int(item[len("author-time ") :].strip())
                author_date = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).date().isoformat()
            except (ValueError, OSError, OverflowError):
                author_date = ""
    out: dict[str, Any] = {"commit": sha[:12], "file": rel, "line": line}
    if author_date:
        out["date"] = author_date
    if summary:
        out["summary"] = summary
    return out


def blame_locators(
    source_root: str | Path,
    locators: list[str],
    *,
    max_locators: int = MAX_LOCATORS,
    total_timeout: float = TOTAL_TIMEOUT,
) -> dict[str, dict[str, Any]]:
    """Map each resolvable unique locator in `locators` to its git blame metadata."""
    git = _git_on_path()
    if git is None:
        return {}
    root = Path(source_root).resolve()
    if not _is_repo_root(git, root, 5.0):
        return {}
    is_shallow = _is_shallow_repo(git, root, 5.0)
    deadline = time.monotonic() + total_timeout
    cache: dict[tuple[str, int], dict[str, Any] | None] = {}
    out: dict[str, dict[str, Any]] = {}
    for loc in sorted(set(locators)):
        parsed = parse_locator(loc)
        if parsed is None:
            continue
        resolved = _resolve_target(root, parsed[0])
        if resolved is None:
            continue
        key = (resolved[1], parsed[1])
        if key not in cache:
            if len(cache) >= max_locators or time.monotonic() >= deadline:
                break
            remaining = max(0.1, min(5.0, deadline - time.monotonic()))
            cache[key] = blame_locator(
                source_root, loc, timeout=remaining, _git=git, _root_checked=True, _shallow=is_shallow
            )
        info = cache[key]
        if info is not None:
            out[loc] = info
    return out
