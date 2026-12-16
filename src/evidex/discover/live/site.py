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

import posixpath
import re
import ssl
import time
import urllib.error
import urllib.request
import urllib.robotparser
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit

from evidex import __version__
from evidex.discover._ids import slug
from evidex.discover.live import LiveSourceError, now_utc
from evidex.discover.readers import Findings, FlowFinding, FormFinding
from evidex.discover.readers.forms import _Page, _privacy_link
from evidex.offline import only_to

COLLECTOR = "site-live"
USER_AGENT = f"evidex/{__version__} (read-only site check)"
ROBOTS_AGENT = "evidex"
DELAY = 1.0  # seconds between requests
MAX_PAGES = 20
MAX_BYTES = 2_000_000
TIMEOUT = 10.0
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
# Links that may do something when opened, on a site that acts on GET; never followed.
_ACTION_LINK = re.compile(r"log-?out|sign-?out|log-?off|delete|remove|unsubscribe|cancel|confirm|/api/", re.I)
# Files, not pages: not read.
_NOT_PAGE = re.compile(
    r"\.(pdf|zip|gz|tar|png|jpe?g|gif|svg|webp|ico|css|js|mjs|json|xml|txt|mp4|mp3|woff2?|ttf|"
    r"docx?|xlsx?|pptx?|csv)$",
    re.I,
)


@dataclass
class _Origin:
    scheme: str
    host: str
    port: int

    @property
    def text(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    def same(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return False
        return (
            parts.scheme == self.scheme and (parts.hostname or "").lower() == self.host and port == self.port
        )


def check_url(url: str) -> tuple[_Origin, str]:
    """The site's origin and the first page to read. Raises LiveSourceError for a bad address."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise LiveSourceError(f"--site: not a web address ({exc})") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise LiveSourceError("--site: give a full address that starts with https:// or http://")
    if parts.username or parts.password:
        raise LiveSourceError(
            "--site: the address holds a user name or password. The site check never signs in; "
            "give the address without them."
        )
    origin = _Origin(parts.scheme, parts.hostname.lower(), port or (443 if parts.scheme == "https" else 80))
    start = urldefrag(urljoin(origin.text + "/", parts.path or "/"))[0]
    if parts.query:
        start += "?" + parts.query
    return origin, start


class _Refs(HTMLParser):
    """Links, embedded content and scripts on a page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.embeds: list[tuple[str, str, int]] = []  # (kind, address, line)
        self.scripts = 0
        self.forms: list[tuple[str, int]] = []  # (action, line)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        line = self.getpos()[0]
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            self.scripts += 1
            if a.get("src"):
                self.embeds.append(("script", a["src"], line))
        elif tag in ("iframe", "frame") and a.get("src"):
            self.embeds.append(("frame", a["src"], line))
        elif tag in ("img", "audio", "video", "source") and a.get("src"):
            self.embeds.append(("image" if tag == "img" else "media", a["src"], line))
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower().split()
            if "stylesheet" in rel:
                self.embeds.append(("style sheet", a["href"], line))
            elif {"preconnect", "dns-prefetch", "prefetch", "preload"} & set(rel):
                self.embeds.append(("early connection", a["href"], line))
        elif tag == "form":
            self.forms.append((a.get("action", ""), line))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D102
        return None


def _cookie(header: str, host: str) -> dict[str, Any] | None:
    """Name, domain, lifetime and flags of a Set-Cookie header. The value is dropped here."""
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    flags: set[str] = set()
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        elif p:
            flags.add(p.lower())
    lifetime: str
    days: float | None = None
    if "max-age" in attrs:
        try:
            days = int(attrs["max-age"]) / 86400
        except ValueError:
            days = None
    elif "expires" in attrs:
        from email.utils import parsedate_to_datetime

        try:
            when = parsedate_to_datetime(attrs["expires"])
            days = (when.timestamp() - time.time()) / 86400
        except (TypeError, ValueError):
            days = None
    if days is None:
        lifetime = "until the browser closes" if not ({"max-age", "expires"} & set(attrs)) else "unknown"
    elif days <= 0:
        lifetime = "deletes the cookie"
    else:
        lifetime = f"{round(days, 1):g} days"
    return {
        "name": name,
        "domain": attrs.get("domain", host).lstrip(".").lower() or host,
        "path": attrs.get("path", "/"),
        "lifetime": lifetime,
        "lifetime_days": None if days is None else round(days, 1),
        "secure": "secure" in flags,
        "http_only": "httponly" in flags,
        "same_site": attrs.get("samesite"),
    }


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
        try:
            resp = self.opener().open(req, timeout=self.timeout)  # noqa: S310 (http/https only)
        except urllib.error.HTTPError as exc:  # 3xx (not followed), 4xx, 5xx
            body = exc.read(self.max_bytes) if exc.code < 300 or exc.code >= 400 else b""
            return _Fetch(url, exc.code, exc.headers, body)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            return _Fetch(url, None, error=_short(reason))
        with resp:
            body = resp.read(self.max_bytes + 1)
            return _Fetch(url, resp.status, resp.headers, body[: self.max_bytes], len(body) > self.max_bytes)


def _short(reason: object) -> str:
    text = str(reason).strip() or type(reason).__name__
    return text.splitlines()[0][:200]


def _tls(origin: _Origin, context: ssl.SSLContext, timeout: float) -> dict[str, Any]:
    """Whether the certificate is trusted, its expiry and the TLS version agreed."""
    import socket

    out: dict[str, Any] = {"trusted": None, "tls_version": None, "certificate_expires": None}
    try:
        with socket.create_connection((origin.host, origin.port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=origin.host) as tls:
                out["trusted"] = True
                out["tls_version"] = tls.version()
                cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        out["trusted"] = False
        out["problem"] = _short(exc.verify_message or exc)
        return out
    except (OSError, ssl.SSLError) as exc:
        out["problem"] = _short(exc)
        return out
    if cert.get("notAfter"):
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        out["certificate_expires"] = time.strftime("%Y-%m-%d", time.gmtime(expires))
        out["certificate_days_left"] = int((expires - time.time()) // 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    if issuer:
        out["issued_by"] = issuer.get("organizationName") or issuer.get("commonName")
    return out


def _robots(reader: _Reader) -> tuple[urllib.robotparser.RobotFileParser, str]:
    rp = urllib.robotparser.RobotFileParser()
    got = reader.get(reader.origin.text + "/robots.txt")
    if got.status == 200:
        rp.parse(got.body.decode("utf-8", errors="replace").splitlines())
        return rp, "followed"
    if got.status in (401, 403):
        rp.disallow_all = True
        return rp, f"robots.txt refused ({got.status}), so no page was read"
    rp.allow_all = True
    return rp, "none found" if got.status == 404 else f"could not be read ({got.status or got.error})"


def _headers(headers: Any, https: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    csp = headers.get("Content-Security-Policy") or "" if headers else ""
    for name in SECURITY_HEADERS:
        value = headers.get(name) if headers else None
        if name == "Strict-Transport-Security" and not https:
            out[name] = "not applicable over plain HTTP"
        elif name == "X-Frame-Options" and not value and "frame-ancestors" in csp:
            out[name] = "set through Content-Security-Policy frame-ancestors"
        else:
            out[name] = value[:300] if value else None
    return out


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
    first_headers: Any = None

    targets = [(origin.host, origin.port)]
    probe_http = origin.scheme == "https" and origin.port == 443
    if probe_http:
        targets.append((origin.host, 80))
    with only_to(targets):
        if context is not None:
            check["tls"] = _tls(origin, context, timeout)
            if not check["tls"]["trusted"]:
                found.not_seen.append(
                    f"pages of {origin.text}: its certificate could not be checked "
                    f"({check['tls'].get('problem', 'no connection')}), so no page was read"
                )
                web = _finish(check, pages, not_read, cookies, other_hosts, left_site, None)
                return found, web, _record(web, pages, reader)
        robots, robots_note = _robots(reader)
        check["robots_txt"] = robots_note
        queue: list[str] = [start]
        queued = {start}
        while queue:
            page = queue.pop(0)
            if len(pages) >= max_pages:
                not_read.append({"page": page, "why": f"page limit of {max_pages} reached"})
                continue
            if not robots.can_fetch(ROBOTS_AGENT, page):
                not_read.append({"page": page, "why": "robots.txt asks tools not to read it"})
                continue
            got = reader.get(page)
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
                        queued.add(target)
                        queue.append(target)
                else:
                    left_site.append({"from": page, "to": _host_of(target) or target})
                pages.append({"page": page, "status": got.status, "redirects_to": target})
                continue
            if got.status != 200:
                not_read.append({"page": page, "why": _why(got)})
                continue
            if first_headers is None:
                first_headers = got.headers
            ctype = (got.headers.get("Content-Type") or "").lower()
            if "html" not in ctype:
                pages.append({"page": page, "status": got.status, "kind": ctype or "unknown"})
                continue
            charset = got.headers.get_content_charset() or "utf-8"
            text = got.body.decode(charset, errors="replace")
            entry = _read_page(page, text, origin, found, other_hosts)
            if got.too_big:
                entry["cut_at_bytes"] = max_bytes
                found.not_seen.append(
                    f"the end of {page}: it is larger than {max_bytes} bytes, so only the start was read"
                )
            pages.append(entry)
            for link in entry.pop("_links"):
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
        if probe_http:
            plain = reader.get(f"http://{origin.host}/")
            location = (plain.headers or {}).get("Location", "") if plain.headers else ""
            check["http_redirects_to_https"] = (
                plain.status is not None
                and 300 <= plain.status < 400
                and location.lower().startswith(f"https://{origin.host}")
            )
            if plain.status is None:
                check["http_redirects_to_https"] = None
                check["http_problem"] = plain.error
    found.not_seen += [f"{x['page']}: {x['why']}" for x in not_read]
    web = _finish(check, pages, not_read, cookies, other_hosts, left_site, first_headers)
    found.flows += site_flows(web)
    return found, web, _record(web, pages, reader)


def _host_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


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
) -> dict[str, Any]:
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
    for i, form in enumerate(forms):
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
        action = urljoin(page, form["action"] or page)
        host = _host_of(action)
        if host and action.startswith(("http://", "https://")) and not origin.same(action):
            found.flows.append(
                FlowFinding(
                    id=slug(f"form_to_{host}"),
                    host=host,
                    locator=f"{page}:{form['line']}",
                    fields=[n for n, _ in form["fields"]],
                    source="traffic",
                    collector=COLLECTOR,
                )
            )
    return {
        "page": page,
        "status": 200,
        "forms": len(forms),
        "privacy_link": privacy,
        "scripts": refs.scripts,
        "_links": refs.links,
    }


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
        check["pages_not_read"] = not_read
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
