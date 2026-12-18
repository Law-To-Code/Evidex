"""Readers for what a database schema does not show: infrastructure, code and forms.

Each reader returns findings with the file and line they rest on. A finding is a lead for a
person to confirm, never a confirmed fact: `evidex.discover.findings` writes it into the inventory
with `confirmed_by: null`, and a failure that rests on it goes to review until a person
confirms it. A reader can raise a fact but never clear one: finding nothing proves nothing.

- `terraform`: storage buckets and databases in Terraform (AWS, Google Cloud, Azure)
- `python_code`: outside services called over HTTP, decisions made from a score with no
  human step, and jobs that delete data (Python source, read with `ast`, never imported)
- `forms`: HTML and server-side templates: what a form collects and whether the page links
  to a privacy notice

The live site check (`evidex.discover.live.site`) returns the same findings for pages it read.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "site-packages",
    ".terraform",
    "dist",
    "build",
}


def walk(root: str | Path, suffixes: tuple[str, ...], errors: list[str] | None = None) -> list[Path]:
    """Files under root with one of the suffixes, sorted, skipping vendored and build folders.

    A folder that cannot be listed (no permission, for example) would otherwise be skipped
    without a word; with `errors`, each one is added there, so the run can say it failed.
    """
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix.lower() in suffixes else []
    if errors is not None:
        if not root.is_dir():
            errors.append(f"{root}: the folder does not exist or cannot be opened")
        for _ in os.walk(root, onerror=lambda e: errors.append(f"{e.filename}: {_problem(e)}")):
            pass
    out = []
    for p in sorted(root.rglob("*")):
        if (
            p.is_file()
            and p.suffix.lower() in suffixes
            and not (set(p.relative_to(root).parts) & SKIP_DIRS)
            and inside(root, p)
        ):
            out.append(p)
    return out


def _problem(exc: OSError) -> str:
    return f"could not be read ({exc.strerror or type(exc).__name__})"


def problem(exc: Exception) -> str:
    """A short reason a file could not be read, with no file contents in it."""
    if isinstance(exc, OSError):
        return _problem(exc)
    return f"could not be parsed ({type(exc).__name__})"


def inside(root: Path, path: Path) -> bool:
    """True when path, after following links, is still inside root.

    A link inside the folder that points elsewhere (say to a file in your home folder) is
    skipped, so the report never quotes files you did not point the tool at.
    """
    return path.resolve().is_relative_to(root.resolve())


@dataclass
class StoreFinding:
    id: str
    type: str
    locator: str
    provider: str
    region: str | None = None
    country: str | None = None
    public: bool | None = None
    encryption_at_rest: bool | None = None
    ttl_days: int | None = None
    # Storage that refuses to delete: an object lock or locked retention policy, or a legal hold.
    erasure_lock: dict[str, Any] | None = None
    confidence: str = "medium"
    notes: dict[str, str] = field(default_factory=dict)  # field -> where and why


@dataclass
class FlowFinding:
    id: str
    host: str
    locator: str
    fields: list[str] = field(default_factory=list)  # payload keys and parameter names sent
    confidence: str = "medium"
    source: str = "code"  # where it was seen: code, or traffic for a page a site check read
    collector: str = "code-python"


@dataclass
class DecisionFinding:
    id: str
    locator: str
    component: str
    score: str  # the value compared with a threshold
    output: str  # what the branch sets, such as the status
    human_review_step: bool | None  # False: no human step seen in the branch; None: one may exist
    confidence: str = "low"


@dataclass
class DeletionFinding:
    id: str
    locator: str
    tables: list[str]
    after_days: int | None = None
    confidence: str = "medium"


@dataclass
class FormFinding:
    id: str
    locator: str
    fields: list[tuple[str, int]]  # (field name, line)
    notice_link: str | None  # the link to a privacy notice on the page, if one was seen
    page_complete: bool  # False when the page includes or extends a file that was not found
    confidence: str = "medium"
    collector: str = "ui-templates"


@dataclass
class Findings:
    stores: list[StoreFinding] = field(default_factory=list)
    flows: list[FlowFinding] = field(default_factory=list)
    decisions: list[DecisionFinding] = field(default_factory=list)
    deletions: list[DeletionFinding] = field(default_factory=list)
    forms: list[FormFinding] = field(default_factory=list)
    readers_run: list[str] = field(default_factory=list)
    files_read: int = 0
    unreadable: list[str] = field(default_factory=list)  # files a reader could not parse
    unresolved: list[str] = field(default_factory=list)  # outside calls whose address is unknown
    not_seen: list[str] = field(default_factory=list)  # other things a reader could not look at
    # lookups that went wrong (a file it could not open or parse, a page that gave an error):
    # each is {reader, target, problem}. A rule that would pass on what such a reader saw
    # goes to review instead (see evidex.eval).
    failures: list[dict[str, str]] = field(default_factory=list)
    # one entry per reader run: what it read and what held nothing (see scan_entry)
    scans: list[dict[str, Any]] = field(default_factory=list)

    def extend(self, other: Findings) -> None:
        for name in (
            "stores",
            "flows",
            "decisions",
            "deletions",
            "forms",
            "readers_run",
            "unreadable",
            "unresolved",
            "not_seen",
            "failures",
            "scans",
        ):
            getattr(self, name).extend(getattr(other, name))
        self.files_read += other.files_read


HELD_NOTHING_SHOWN = 20


def scan_entry(reader: str, unit: str, read: list[str], held_something: set[str], failed: int) -> dict:
    """What one reader read: how many items, which held nothing it looks for, and how many failed.

    "Held nothing" means the reader looked and found none of what it looks for, which is not the
    same as never looking (the blind spots) or failing to look (the failures).
    """
    empty = [r for r in read if r not in held_something]
    return {
        "reader": reader,
        "unit": unit,
        "read": len(read),
        "held_nothing": len(empty),
        "held_nothing_examples": empty[:HELD_NOTHING_SHOWN],
        "failed": failed,
    }


def finish_files(
    found: Findings, reader: str, read: list[Path], bad: list[tuple[Path, Exception]], errors: list[str]
) -> Findings:
    """Record a file reader's scan and its failures. Call it once, at the end of the reader.

    `read` are the files it opened, `bad` the ones it could not read or parse, `errors` the
    folders it could not list.
    """
    locators = _locators(found)
    failed = {str(p) for p, _ in bad}
    names = [str(p) for p in read if str(p) not in failed]
    hit = {n for n in names if any(loc == n or loc.startswith(n + ":") for loc in locators)}
    found.failures += [{"reader": reader, "target": str(p), "problem": problem(e)} for p, e in bad]
    for e in errors:
        target, _, why = e.partition(": ")
        found.failures.append({"reader": reader, "target": target, "problem": why or "could not be read"})
    found.not_seen += [f"a folder a reader could not list: {e}" for e in errors]
    found.scans.append(scan_entry(reader, "files", names, hit, len(bad) + len(errors)))
    return found


def _locators(found: Findings) -> list[str]:
    out = []
    for name in ("stores", "flows", "decisions", "deletions", "forms"):
        for item in getattr(found, name):
            out.append(str(item.locator))
            out += [str(v) for v in (getattr(item, "notes", None) or {}).values()]
    return out
