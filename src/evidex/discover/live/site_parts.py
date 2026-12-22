"""Helpers for the live website check: addresses, page links, cookies, TLS and headers.

Kept apart from `site.py` so each module stays small.
"""

from __future__ import annotations

import re
import ssl
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit

from evidex.discover.live import LiveSourceError

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


# Fields that hold nothing about a person; a form made only of these is not a collection point.
_CONTROL = re.compile(
    r"^(q|s|query|search|search_?term|keywords?|term|lang|language|locale|hl|sort|sort_?by|order|"
    r"page|per_?page|limit|filter|category|currency|view|tab|format|theme)(\[\])?$",
    re.I,
)


# Script types a browser runs. Others (application/ld+json, text/template) are data.
_SCRIPT_TYPES = {
    "",
    "module",
    "text/javascript",
    "application/javascript",
    "application/ecmascript",
    "text/ecmascript",
    "text/jscript",
}


# Names of common analytics and advertising cookies. A match is a lead, not proof of purpose.
_TRACKING = re.compile(
    r"^(_ga($|_)|_gid$|_gat|_gcl_|__utm[abcz]$|_fbp$|_fbc$|fr$|_hj|_clck$|_clsk$|ajs_|mp_|"
    r"_pk_(id|ses)|_ttp$|_uetsid$|_uetvid$|IDE$|test_cookie$|li_|bcookie$|_tt_|__hs|hubspotutk$)",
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
            parts.scheme == self.scheme
            and (parts.hostname or "").lower() == self.host
            and port == self.port
            and not (parts.username or parts.password)  # never sign in, even if a link says so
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
            kind = a.get("type", "").split(";")[0].strip().lower()
            if kind in _SCRIPT_TYPES:  # data blocks such as JSON-LD run nothing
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
        except (ValueError, OverflowError):
            days = None
    elif "expires" in attrs:
        from email.utils import parsedate_to_datetime

        try:
            when = parsedate_to_datetime(attrs["expires"])
            days = (when.timestamp() - time.time()) / 86400
        except (TypeError, ValueError, OverflowError, OSError):
            days = None
    if days is None:
        lifetime = "until the browser closes" if not ({"max-age", "expires"} & set(attrs)) else "unknown"
    else:
        lifetime = f"{round(days, 1):g} days"
    if days is not None and days <= 0:
        return None  # a cookie being deleted, not set
    out = {
        "name": name,
        "domain": attrs.get("domain", host).lstrip(".").lower() or host,
        "path": attrs.get("path", "/"),
        "lifetime": lifetime,
        "lifetime_days": None if days is None else round(days, 1),
        "secure": "secure" in flags,
        "http_only": "httponly" in flags,
        "same_site": attrs.get("samesite"),
    }
    if _TRACKING.match(name):
        out["name_suggests"] = "a common analytics or advertising cookie"
    return out


def _sends_to_https(location: str, host: str) -> bool:
    """Whether a redirect goes to HTTPS on the same host (not to a host that only starts the same)."""
    try:
        moved = urlsplit(location)
        port = moved.port
        return (
            moved.scheme == "https"
            and (moved.hostname or "").lower() == host.lower()
            and "@" not in moved.netloc
            and port in (None, 443)
        )
    except ValueError:
        return False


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


def _headers(headers: Any, https: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    csp = (headers.get("Content-Security-Policy") or "").lower() if headers else ""
    for name in SECURITY_HEADERS:
        value = headers.get(name) if headers else None
        if name == "Strict-Transport-Security" and not https:
            out[name] = "not applicable over plain HTTP"
        elif name == "X-Frame-Options" and not value and "frame-ancestors" in csp:
            out[name] = "set through Content-Security-Policy frame-ancestors"
        else:
            out[name] = value[:300] if value else None
    return out


def _not_read_lines(not_read: list[dict[str, str]]) -> list[str]:
    """One line for each reason, with a few of the pages, so a large site does not flood the
    report."""
    by_why: dict[str, list[str]] = {}
    for x in not_read:
        by_why.setdefault(x["why"], []).append(x["page"])
    out = []
    for why, pages in by_why.items():
        shown = ", ".join(pages[:3]) + (f" and {len(pages) - 3} more" if len(pages) > 3 else "")
        out.append(f"{len(pages)} page(s) not read ({why}): {shown}")
    return out


def _origin_of(url: str) -> str:
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}"
    except ValueError:
        return url


def _host_of(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _personal(fields: list[str]) -> bool:
    """False only for a form whose every field is a known control that holds nothing about a
    person (a search box, a language or sort picker). Any other form is kept as a lead."""
    return not all(_CONTROL.match(name) for name in fields)
