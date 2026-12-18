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
from evidex.discover.readers import Findings, FormFinding, finish_files, problem, walk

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


def _find(ref: str, roots: list[Path]) -> Path | None:
    for root in roots:
        candidate = root / ref
        if candidate.is_file():
            return candidate
    return None


def _related(path: Path, roots: list[Path], seen: set[Path]) -> tuple[list[_Page], bool]:
    """Pages this template extends or includes, recursively, and whether all were found."""
    pages: list[_Page] = []
    complete = True
    for ref in INCLUDE.findall(path.read_text(encoding="utf-8", errors="replace")):
        other = _find(ref, roots)
        if other is None:
            complete = False
            continue
        if other in seen:
            continue
        seen.add(other)
        pages.append(_parse(other.read_text(encoding="utf-8", errors="replace")))
        more, ok = _related(other, roots, seen)
        pages += more
        complete = complete and ok
    return pages, complete


def read_forms(root: str | Path) -> Findings:
    """Read every template under root for forms and privacy links."""
    found = Findings(readers_run=["ui-templates"])
    base = Path(root) if Path(root).is_dir() else Path(root).parent
    roots = [base, *base.parents[:2]]
    errors: list[str] = []
    paths = walk(root, TEMPLATE_SUFFIXES, errors)
    bad: list[tuple[Path, Exception]] = []
    for path in paths:
        found.files_read += 1
        try:
            page = _parse(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, AssertionError, OSError) as exc:
            found.unreadable.append(f"{path}: {problem(exc) if isinstance(exc, OSError) else exc}")
            bad.append((path, exc))
            continue
        forms = [f for f in page.forms if f["fields"]]
        if not forms:
            continue
        related, complete = _related(path, roots, {path})
        link = _privacy_link(page) or next((x for x in map(_privacy_link, related) if x), None)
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
