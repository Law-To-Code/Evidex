"""Check what a running website shows a first-time visitor, by reading its pages.

Given the address of a site the user runs, it reads the pages a visitor without an account
can reach by following links, and records:

- cookies the site sets before anyone has accepted or refused them (names, domain, lifetime
  and flags; never the values)
- whether each page with a form links to a privacy notice, and what the forms ask for
- security headers, HTTPS and its certificate
- content the pages load from other hosts (scripts, frames, images, style sheets), which tells
  those hosts that someone visited

It only reads. Every request is a GET with no cookies sent back, so it never signs in, never
fills or submits a form, and never accepts or refuses cookies. It stays on the host it was
given: links and redirects to other hosts are recorded and not followed, and Python's network
block stays on for every other address. It follows the site's robots.txt, waits between
requests, reads at most a set number of pages and a set size per page, and runs no scripts.

Findings are leads for a person to confirm, like the template reader's.
"""

from __future__ import annotations

import http.client
import posixpath
import re
import ssl
import time
import urllib.error
import urllib.request
import urllib.robotparser
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit

from evidex import __version__
from evidex.discover._ids import slug
from evidex.discover.live import now_utc
from evidex.discover.live.site_parts import _CONTROL as _CONTROL
from evidex.discover.live.site_parts import _SCRIPT_TYPES as _SCRIPT_TYPES
from evidex.discover.live.site_parts import _TRACKING as _TRACKING
from evidex.discover.live.site_parts import SECURITY_HEADERS as SECURITY_HEADERS
from evidex.discover.live.site_parts import (
    _cookie,
    _headers,
    _host_of,
    _not_read_lines,
    _Origin,
    _origin_of,
    _personal,
    _Refs,
    _sends_to_https,
    _short,
    _tls,
    check_url,
)
from evidex.discover.readers import Findings, FlowFinding, FormFinding, scan_entry
from evidex.discover.readers.forms import _Page, _privacy_link
from evidex.offline import only_to

COLLECTOR = "site-live"
USER_AGENT = f"evidex/{__version__} (read-only site check)"
ROBOTS_AGENT = "evidex"
DELAY = 1.0  # seconds between requests
MAX_PAGES = 20
MAX_BYTES = 2_000_000
TIMEOUT = 10.0
# Links that may do something when opened, on a site that acts on GET; never followed.
_ACTION_LINK = re.compile(r"log-?out|sign-?out|log-?off|delete|remove|unsubscribe|cancel|confirm|/api/", re.I)
# Files, not pages: not read.
_NOT_PAGE = re.compile(
    r"\.(pdf|zip|gz|tar|png|jpe?g|gif|svg|webp|ico|css|js|mjs|json|xml|txt|mp4|mp3|woff2?|ttf|"
    r"docx?|xlsx?|pptx?|csv)$",
    re.I,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D102
        return None


@dataclass
class _Fetch:
    url: str
    status: int | None
    headers: Any = None
    body: bytes = b""
    too_big: bool = False
    error: str | None = None


@dataclass
class _Reader:
    origin: _Origin
    delay: float
    max_bytes: int
    timeout: float
    context: ssl.SSLContext | None
    sleep: Callable[[float], None] = time.sleep
    last: float | None = None
    requests: int = 0
    log: list[str] = field(default_factory=list)

    def opener(self) -> urllib.request.OpenerDirector:
        handlers: list[Any] = [urllib.request.ProxyHandler({}), _NoRedirect()]
        if self.context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self.context))
        return urllib.request.build_opener(*handlers)

    def get(self, url: str) -> _Fetch:
        if self.last is not None:
            wait = self.delay - (time.monotonic() - self.last)
            if wait > 0:
                self.sleep(wait)
        self.last = time.monotonic()
        self.requests += 1
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"}, method="GET"
        )
        deadline = time.monotonic() + self.timeout
        try:
            resp = self.opener().open(req, timeout=self.timeout)  # noqa: S310 (http/https only)
        except urllib.error.HTTPError as exc:  # 3xx (not followed), 4xx, 5xx
            exc.close()  # the body of an error page is not needed
            return _Fetch(url, exc.code, exc.headers)
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            return _Fetch(url, None, error=_short(reason))
        try:
            with resp:
                body, slow = _read_until(resp, self.max_bytes + 1, deadline)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            return _Fetch(url, None, error=_short(exc))
        if slow:
            return _Fetch(url, None, error=f"the page took longer than {self.timeout:g} seconds")
        return _Fetch(url, resp.status, resp.headers, body[: self.max_bytes], len(body) > self.max_bytes)


def _read_until(resp: Any, limit: int, deadline: float) -> tuple[bytes, bool]:
    """Up to limit bytes, stopping at the deadline. A server that sends slowly cannot hold the
    check longer than the time allowed for one page."""
    chunks: list[bytes] = []
    size = 0
    while size < limit:
        if time.monotonic() > deadline:
            return b"".join(chunks), True
        chunk = resp.read1(min(65536, limit - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks), False


def _robots(reader: _Reader) -> tuple[urllib.robotparser.RobotFileParser, str]:
    """robots.txt as RFC 9309 asks: 4xx means no rules; a server error or no answer means read
    nothing; redirects on the same site are followed up to five times."""
    rp = urllib.robotparser.RobotFileParser()
    url = reader.origin.text + "/robots.txt"
    for _ in range(6):
        got = reader.get(url)
        if got.status is None or not 300 <= got.status < 400:
            break
        loc = (got.headers or {}).get("Location", "").strip()
        if not loc:
            break
        nxt = _page_url(urljoin(url, loc))
        if not reader.origin.same(nxt):
            break
        url = nxt
    if got.status == 200:
        rp.parse(got.body.decode("utf-8", errors="replace").splitlines())
        return rp, "followed"
    if got.status in (401, 403):
        rp.disallow_all = True
        return rp, f"robots.txt refused ({got.status}), so no page was read"
    if got.status is not None and 400 <= got.status < 500:
        rp.allow_all = True
        return rp, "none found"
    rp.disallow_all = True
    why = got.error if got.status is None else got.status
    return rp, f"robots.txt could not be read ({why}), so no page was read"


def _page_url(url: str) -> str:
    return urldefrag(url)[0]


def read_site(
    url: str,
    *,
    delay: float = DELAY,
    max_pages: int = MAX_PAGES,
    max_bytes: int = MAX_BYTES,
    timeout: float = TIMEOUT,
    cafile: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[Findings, dict[str, Any], dict[str, Any]]:
    """Read a site. Returns findings, its web_checks entry, and its live record entry."""
    origin, start = check_url(url)
    context: ssl.SSLContext | None = None
    if origin.scheme == "https":
        context = ssl.create_default_context(cafile=cafile)
    reader = _Reader(origin, delay, max_bytes, timeout, context, sleep)
    found = Findings(readers_run=[COLLECTOR])
    read_at = now_utc()
    check: dict[str, Any] = {
        "site": origin.text,
        "read_at": read_at,
        "https": origin.scheme == "https",
    }
    pages: list[dict[str, Any]] = []
    not_read: list[dict[str, str]] = []
    cookies: dict[tuple[str, str, str], dict[str, Any]] = {}
    other_hosts: dict[str, dict[str, Any]] = {}
    left_site: list[dict[str, str]] = []
    seen_forms: dict[tuple[str, tuple[str, ...]], str] = {}
    first_headers: Any = None

    targets = [(origin.host, origin.port)]
    probe_http = origin.scheme == "https" and origin.port == 443
    if probe_http:
        targets.append((origin.host, 80))
    with only_to(targets):
        if context is not None:
            check["tls"] = _tls(origin, context, timeout)
            if not check["tls"]["trusted"]:
                found.failures.append(
                    {
                        "reader": COLLECTOR,
                        "target": origin.text,
                        "problem": "its certificate could not be checked, so no page was read",
                    }
                )
                found.scans.append(scan_entry(COLLECTOR, "pages", [], set(), 1))
                found.not_seen.append(
                    f"pages of {origin.text}: its certificate could not be checked "
                    f"({check['tls'].get('problem', 'no connection')}), so no page was read"
                )
                web = _finish(check, pages, not_read, cookies, other_hosts, left_site, None)
                return found, web, _record(web, pages, reader)
        robots, robots_note = _robots(reader)
        check["robots_txt"] = robots_note
        asked = robots.crawl_delay(ROBOTS_AGENT)
        if asked:
            try:
                reader.delay = max(reader.delay, min(float(asked), 60.0))
            except (TypeError, ValueError):
                pass
        queue: deque[str] = deque([start])
        queued = {start}
        max_queued = max(max_pages * 20, 500)
        queue_capped = False
        tried = 0  # every page asked for counts, also one that fails or redirects
        while queue:
            page = queue.popleft()
            if tried >= max_pages:
                not_read.append({"page": page, "why": f"page limit of {max_pages} reached"})
                continue
            if not robots.can_fetch(ROBOTS_AGENT, page):
                not_read.append({"page": page, "why": "robots.txt asks tools not to read it"})
                continue
            got = reader.get(page)
            tried += 1
            for header in (got.headers.get_all("Set-Cookie") or []) if got.headers else []:
                c = _cookie(header, origin.host)
                if c is not None:
                    key = (c["name"], c["domain"], c["path"])
                    if key not in cookies:
                        cookies[key] = {**c, "first_seen_on": page}
            if got.status is not None and 300 <= got.status < 400:
                target = _page_url(urljoin(page, (got.headers or {}).get("Location", "")))
                if origin.same(target):
                    if target not in queued:
                        if len(queued) < max_queued:
                            queued.add(target)
                            queue.append(target)
                        elif not queue_capped:
                            queue_capped = True
                            not_read.append(
                                {"page": target, "why": f"queued link limit of {max_queued} reached"}
                            )
                else:
                    left_site.append({"from": page, "to": _host_of(target) or target})
                    if page == start:
                        check["start_redirects_to"] = _host_of(target) or target
                        found.not_seen.append(
                            f"{origin.text}: the address given sends visitors to "
                            f"{_origin_of(target)}, which the check does not follow; "
                            "check that address instead"
                        )
                pages.append({"page": page, "status": got.status, "redirects_to": target})
                continue
            if got.status != 200:
                not_read.append({"page": page, "why": _why(got)})
                if got.status is None or got.status >= 500 or got.status == 429:
                    found.failures.append({"reader": COLLECTOR, "target": page, "problem": _why(got)})
                continue
            if first_headers is None:
                first_headers = got.headers
            ctype = (got.headers.get("Content-Type") or "").lower()
            if "html" not in ctype:
                pages.append({"page": page, "status": got.status, "kind": ctype or "unknown"})
                continue
            try:
                text = got.body.decode(got.headers.get_content_charset() or "utf-8", errors="replace")
            except LookupError:  # a character set Python does not know
                text = got.body.decode("utf-8", errors="replace")
            entry = _read_page(page, text, origin, found, other_hosts, seen_forms)
            if got.too_big:
                entry["cut_at_bytes"] = max_bytes
                found.not_seen.append(
                    f"the end of {page}: it is larger than {max_bytes} bytes, so only the start was read"
                )
            pages.append(entry)
            for link in entry.pop("_links"):
                if len(queued) >= max_queued:
                    if not queue_capped:
                        queue_capped = True
                        not_read.append({"page": page, "why": f"queued link limit of {max_queued} reached"})
                    break
                target = _page_url(urljoin(page, link))
                if target in queued or not target.startswith(("http://", "https://")):
                    continue
                if not origin.same(target):
                    continue
                parts = urlsplit(target)
                if _ACTION_LINK.search(f"{parts.path}?{parts.query}") or _NOT_PAGE.search(parts.path):
                    continue
                queued.add(target)
                queue.append(target)
        if probe_http and robots.can_fetch(ROBOTS_AGENT, origin.text + "/"):
            probe_host = f"[{origin.host}]" if ":" in origin.host else origin.host
            plain = reader.get(f"http://{probe_host}/")
            location = (plain.headers.get("Location") or "") if plain.headers else ""
            to_https = _sends_to_https(location, origin.host)
            check["http_redirects_to_https"] = (
                plain.status is not None and 300 <= plain.status < 400 and to_https
            )
            if plain.status is None:
                check["http_redirects_to_https"] = None
                check["http_problem"] = plain.error
    found.not_seen += _not_read_lines(not_read)
    web = _finish(check, pages, not_read, cookies, other_hosts, left_site, first_headers)
    found.flows += site_flows(web)
    found.scans.append(_scan(found, pages))
    return found, web, _record(web, pages, reader)


def _scan(found: Findings, pages: list[dict[str, Any]]) -> dict[str, Any]:
    read = [p["page"] for p in pages if p.get("status") == 200]
    locs = [str(x.locator) for x in (*found.forms, *found.flows)]
    hit = {p for p in read if any(loc.startswith((p + ":", p + " ")) for loc in locs)}
    return scan_entry(COLLECTOR, "pages", read, hit, len(found.failures))


def _why(got: _Fetch) -> str:
    if got.status is None:
        return f"could not be read ({got.error})"
    return f"the site answered {got.status}"


def _read_page(
    page: str,
    text: str,
    origin: _Origin,
    found: Findings,
    other_hosts: dict[str, dict[str, Any]],
    seen_forms: dict[tuple[str, tuple[str, ...]], str] | None = None,
) -> dict[str, Any]:
    seen_forms = {} if seen_forms is None else seen_forms
    forms_page = _Page()
    refs = _Refs()
    try:
        forms_page.feed(text)
        forms_page.close()
        refs.feed(text)
        refs.close()
    except AssertionError as exc:  # a page the HTML parser gives up on
        found.not_seen.append(f"{page}: its HTML could not be read ({exc})")
        return {"page": page, "status": 200, "_links": []}
    link = _privacy_link(forms_page)
    privacy = urljoin(page, link) if link and not link.startswith(("http:", "https:")) else link
    for kind, address, _line in refs.embeds:
        target = urljoin(page, address)
        host = _host_of(target)
        if not host or origin.same(target) or not target.startswith(("http://", "https://")):
            continue
        entry = other_hosts.setdefault(host, {"host": host, "kinds": [], "pages": []})
        if kind not in entry["kinds"]:
            entry["kinds"].append(kind)
        if page not in entry["pages"]:
            entry["pages"].append(page)
    forms = [f for f in forms_page.forms if f["fields"]]
    stem = posixpath.basename(urlsplit(page).path.rstrip("/")) or "home"
    no_personal: list[list[str]] = []
    repeated: list[str] = []
    for i, form in enumerate(forms):
        fields = [n for n, _ in form["fields"]]
        action = urljoin(page, form["action"] or page)
        if not _personal(fields):  # a search box, a language picker: not a collection point
            no_personal.append(fields)
            continue
        key = (_page_url(action), tuple(fields))
        if key in seen_forms:  # the same form in a shared footer or sidebar, already listed
            repeated.append(seen_forms[key])
            continue
        seen_forms[key] = f"{page}:{form['line']}"
        name = form["name"] or (stem if len(forms) == 1 else f"{stem}_{i + 1}")
        found.forms.append(
            FormFinding(
                id=slug(f"site_{name}"),
                locator=f"{page}:{form['line']}",
                fields=form["fields"],
                notice_link=privacy,
                # Scripts can add a link after the page loads; without running them the
                # absence of a link is unknown, not seen.
                page_complete=refs.scripts == 0,
                collector=COLLECTOR,
            )
        )
        host = _host_of(action)
        if host and action.startswith(("http://", "https://")) and not origin.same(action):
            found.flows.append(
                FlowFinding(
                    id=slug(f"form_to_{host}"),
                    host=host,
                    locator=f"{page}:{form['line']}",
                    fields=fields,
                    source="traffic",
                    collector=COLLECTOR,
                )
            )
    entry: dict[str, Any] = {
        "page": page,
        "status": 200,
        "forms": len(forms),
        "privacy_link": privacy,
        "scripts": refs.scripts,
        "_links": refs.links,
    }
    if no_personal:
        entry["forms_without_personal_fields"] = no_personal
    if repeated:
        entry["forms_listed_on_another_page"] = repeated
    return entry


def _finish(
    check: dict[str, Any],
    pages: list[dict[str, Any]],
    not_read: list[dict[str, str]],
    cookies: dict[tuple[str, str, str], dict[str, Any]],
    other_hosts: dict[str, dict[str, Any]],
    left_site: list[dict[str, str]],
    headers: Any,
) -> dict[str, Any]:
    check["pages_read"] = sum(1 for p in pages if p.get("status") == 200)
    if headers is not None:
        check["security_headers"] = _headers(headers, check["https"])
    check["cookies_before_consent"] = sorted(cookies.values(), key=lambda c: (c["domain"], c["name"]))
    check["other_hosts"] = sorted(other_hosts.values(), key=lambda h: h["host"])
    if left_site:
        check["links_off_site"] = left_site
    if not_read:
        check["pages_not_read"] = not_read[:100]
        if len(not_read) > 100:
            check["pages_not_read_total"] = len(not_read)
    check["provenance"] = {
        "source": "traffic",
        "locator": check["site"],
        "collector": COLLECTOR,
        "confidence": "high",
        "confirmed_by": None,
    }
    return check


def _record(check: dict[str, Any], pages: list[dict[str, Any]], reader: _Reader) -> dict[str, Any]:
    rec = {k: v for k, v in check.items() if k != "provenance"}
    rec = {"kind": "site", "target": check["site"], **rec}
    rec["pages"] = pages
    rec["requests_made"] = reader.requests
    rec["request_delay_seconds"] = reader.delay
    rec["user_agent"] = USER_AGENT
    return rec


def site_flows(web: dict[str, Any]) -> list[FlowFinding]:
    """Each other host a page loads content from, as a flow (what it receives is unknown)."""
    out = []
    for h in web.get("other_hosts", []):
        out.append(
            FlowFinding(
                id=slug(f"site_to_{h['host']}"),
                host=h["host"],
                locator=f"{h['pages'][0]} ({', '.join(h['kinds'])} from {h['host']})",
                source="traffic",
                collector=COLLECTOR,
            )
        )
    return out
