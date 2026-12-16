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

from dataclasses import dataclass, field
from pathlib import Path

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


def walk(root: str | Path, suffixes: tuple[str, ...]) -> list[Path]:
    """Files under root with one of the suffixes, sorted, skipping vendored and build folders."""
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix.lower() in suffixes else []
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
        ):
            getattr(self, name).extend(getattr(other, name))
        self.files_read += other.files_read
