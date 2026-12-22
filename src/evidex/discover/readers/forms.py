"""Read HTML and server-side templates for forms that collect data, and privacy links.

For each `<form>` it lists the fields a person fills in (not hidden fields or buttons), and
whether the same page links to a privacy notice. A page that extends or includes other
templates (Jinja, Django, Twig, Nunjucks) is read together with them; if one of them is not
found, the page is incomplete and the link is left unknown rather than absent.

It reads the template source, not the page a browser shows: pages built in the browser by
JavaScript, and links added by a shared layout the reader cannot find, are not seen. A link
is recognised by its address or its text (privacy, data protection and a few translations);
a link worded differently is missed.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

from evidex.discover._ids import slug
from evidex.discover.readers import Findings, FormFinding, finish_files, inside, problem, walk

MAX_INCLUDE_DEPTH = 16
MAX_INCLUDE_FILES = 64
MAX_TEMPLATE_BYTES = 2_000_000

TEMPLATE_SUFFIXES = (
    ".html",
    ".htm",
    ".jinja",
    ".jinja2",
    ".j2",
    ".njk",
    ".twig",
    ".hbs",
    ".mustache",
    ".liquid",
)
PRIVACY = re.compile(
    r"privacy|data[-_ ]?protection|datenschutz|confidentialit|privacidad|privacit|personal[-_ ]data"
    r"|ឯកជន",
    re.I,
)
SKIP_INPUT_TYPES = {"hidden", "submit", "button", "reset", "image"}
SKIP_FIELD_NAMES = re.compile(r"csrf|token|honeypot|captcha|^_", re.I)
INCLUDE = re.compile(r"{%-?\s*(?:extends|include|import|embed)\s+[\"']([^\"']+)[\"']")


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.open_form: dict | None = None
        self.links: list[tuple[str, str]] = []
        self.link_href: str | None = None
        self.link_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        line = self.getpos()[0]
        if tag == "form":
            self.open_form = {
                "line": line,
                "name": a.get("id") or a.get("name") or "",
                "action": a.get("action", ""),
                "fields": [],
            }
            self.forms.append(self.open_form)
        elif tag in ("input", "select", "textarea") and self.open_form is not None:
            name = a.get("name", "")
            if (
                name
                and a.get("type", "text").lower() not in SKIP_INPUT_TYPES
                and not SKIP_FIELD_NAMES.search(name)
            ):
                self.open_form["fields"].append((name, line))
        elif tag == "a":
            self.link_href, self.link_text = a.get("href", ""), []

    def handle_data(self, data: str) -> None:
        if self.link_href is not None:
            self.link_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.open_form = None
        elif tag == "a" and self.link_href is not None:
            self.links.append((self.link_href, " ".join(self.link_text).strip()))
            self.link_href = None


def _parse(text: str) -> _Page:
    page = _Page()
    page.feed(text)
    page.close()
    return page


def _privacy_link(page: _Page) -> str | None:
    for href, text in page.links:
        if PRIVACY.search(href) or PRIVACY.search(text):
            return href or text
    return None


def _read_template(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEMPLATE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _has_symlink_component(root: Path, candidate: Path) -> bool:
    cur = root
    try:
        rel = candidate.relative_to(root)
    except ValueError:
        return True
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _find(ref: str, roots: list[Path]) -> Path | None:
    if Path(ref).is_absolute():
        return None
    for root in roots:
        candidate = root / ref
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if inside(root, resolved) and resolved.is_file() and not _has_symlink_component(root, candidate):
            return resolved
    return None


def _related(
    refs: list[str],
    roots: list[Path],
    seen: set[Path],
    parsed: dict[Path, tuple[str | None, list[str]] | None],
    reported_bad: set[Path],
    not_seen: list[str],
    depth: int = 0,
) -> tuple[list[str | None], bool]:
    """Privacy links found in included templates (recursively) and whether all were read."""
    if not refs:
        return [], True
    if depth >= MAX_INCLUDE_DEPTH:
        return [], False
    links: list[str | None] = []
    complete = True
    for ref in refs:
        other = _find(ref, roots)
        if other is None:
            complete = False
            continue
        if other in seen:
            continue
        if len(seen) >= MAX_INCLUDE_FILES:
            return links, False
        seen.add(other)
        if other not in parsed:
            other_text = _read_template(other)
            if other_text is None:
                parsed[other] = None
            else:
                try:
                    other_page = _parse(other_text)
                    parsed[other] = (_privacy_link(other_page), INCLUDE.findall(other_text))
                except (AssertionError, RecursionError):
                    parsed[other] = None
        entry = parsed[other]
        if entry is None:
            if other not in reported_bad:
                reported_bad.add(other)
                not_seen.append(f"included template {other}: too large or could not be parsed")
            complete = False
            continue
        other_link, other_refs = entry
        if other_link:
            links.append(other_link)
        more, ok = _related(other_refs, roots, seen, parsed, reported_bad, not_seen, depth + 1)
        links += more
        complete = complete and ok
    return links, complete


def read_forms(root: str | Path) -> Findings:
    """Read every template under root for forms and privacy links."""
    found = Findings(readers_run=["ui-templates"])
    root_path = Path(root)
    base = (root_path if root_path.is_dir() else root_path.parent).resolve()
    roots = [base]
    errors: list[str] = []
    paths = walk(root, TEMPLATE_SUFFIXES, errors)
    bad: list[tuple[Path, Exception]] = []
    parsed: dict[Path, tuple[str | None, list[str]] | None] = {}
    reported_bad: set[Path] = set()
    for path in paths:
        found.files_read += 1
        try:
            if path.stat().st_size > MAX_TEMPLATE_BYTES:
                raise OSError(f"larger than {MAX_TEMPLATE_BYTES} bytes")
            text = path.read_text(encoding="utf-8")
            page = _parse(text)
        except (UnicodeDecodeError, AssertionError, RecursionError, OSError) as exc:
            found.unreadable.append(f"{path}: {problem(exc) if isinstance(exc, OSError) else exc}")
            bad.append((path, exc))
            continue
        forms = [f for f in page.forms if f["fields"]]
        if not forms:
            continue
        resolved = path.resolve()
        page_link = _privacy_link(page)
        refs = INCLUDE.findall(text)
        parsed[resolved] = (page_link, refs)
        related_links, complete = _related(refs, roots, {resolved}, parsed, reported_bad, found.not_seen)
        link = page_link or next((x for x in related_links if x), None)
        for i, form in enumerate(forms):
            name = form["name"] or (path.stem if len(forms) == 1 else f"{path.stem}_{i + 1}")
            found.forms.append(
                FormFinding(
                    id=slug(name),
                    locator=f"{path}:{form['line']}",
                    fields=form["fields"],
                    notice_link=link,
                    page_complete=complete or link is not None,
                )
            )
    return finish_files(found, "ui-templates", paths, bad, errors)
