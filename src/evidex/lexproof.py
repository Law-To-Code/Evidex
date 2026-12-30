"""Export an Evidex rule pack as a Lexproof release directory.

`evidex lexproof export` turns the quotes in a rule pack into Lexproof citation records and
writes the other files a Lexproof release needs (`release.json`, empty `reviews.json` and
`keys.json`). It never signs and never reviews: a person (or `lexproof review sign`) does that.

The source text comes from `--source-file` (read offline) or `--online` (fetches only the
source URL's host, inside Evidex's network block). Quotes not found after `lp-norm-v1`
normalisation are skipped with a warning; if none are found the command fails and writes
nothing.

Evidence for a human to check. Not legal advice, not a certification.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from evidex import __version__
from evidex.packs import load_pack


def _jcs_format_float(value: float) -> str:
    """Format a finite float per RFC 8785 §3.2.2.3 (ECMA-262 Number::toString)."""
    import math

    if not math.isfinite(value):
        raise ValueError(f"RFC 8785 JCS does not allow non-finite number: {value!r}")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    s = repr(abs(value))
    if "e" in s or "E" in s:
        mant, exp_str = s.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mant, exp = s, 0
    if "." in mant:
        int_part, frac_part = mant.split(".", 1)
        digits = int_part + frac_part
        exp -= len(frac_part)
    else:
        digits = mant
    digits = digits.lstrip("0")
    # Now value = int(digits) * 10**exp; strip trailing zeros while updating exp.
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = exp + k  # decimal point sits n places after the start of digits
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    elif k == 1:
        e = n - 1
        body = f"{digits}e{'+' if e >= 0 else '-'}{abs(e)}"
    else:
        e = n - 1
        body = f"{digits[0]}.{digits[1:]}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + body


def _jcs_write(value: Any, parts: list[str]) -> None:
    if value is None:
        parts.append("null")
    elif isinstance(value, bool):
        parts.append("true" if value else "false")
    elif isinstance(value, int):
        parts.append(str(value))
    elif isinstance(value, float):
        parts.append(_jcs_format_float(value))
    elif isinstance(value, str):
        parts.append(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
    elif isinstance(value, (list, tuple)):
        parts.append("[")
        for i, item in enumerate(value):
            if i:
                parts.append(",")
            _jcs_write(item, parts)
        parts.append("]")
    elif isinstance(value, dict):
        parts.append("{")
        items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        for i, (k, v) in enumerate(items):
            if i:
                parts.append(",")
            parts.append(json.dumps(str(k), ensure_ascii=False, separators=(",", ":")))
            parts.append(":")
            _jcs_write(v, parts)
        parts.append("}")
    else:
        raise TypeError(f"unsupported JSON value for RFC 8785 JCS: {type(value).__name__}")


def jcs_bytes(value: Any) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme bytes (UTF-8, UTF-16 code-unit key order)."""
    parts: list[str] = []
    _jcs_write(value, parts)
    return "".join(parts).encode("utf-8")


LEXPROOF_VERSION = "0.1"
EXPORT_TOOL = "evidex lexproof export"
MAX_SOURCE_BYTES = 20 * 1024 * 1024
INSTRUMENT = {
    "jurisdiction": "EU",
    "title": "Regulation (EU) 2016/679 (General Data Protection Regulation)",
    "official_id": "CELEX:32016R0679",
    "language": "en",
}
LAW_TITLE = "Regulation (EU) 2016/679 (GDPR)"


def _non_empty_str(mapping: Any, key: str) -> str | None:
    if not isinstance(mapping, dict):
        return None
    val = mapping.get(key)
    if isinstance(val, str):
        s = val.strip()
        if s:
            return s
    return None


def _instrument_and_law(pack: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Derive citation `instrument` and release `law.title` from pack metadata.

    Keeps the canonical EU GDPR defaults for `eu-gdpr` when fields are omitted;
    for every other pack, derives values strictly from pack metadata without
    leaking GDPR fields.
    """
    pack_meta = pack.get("pack") or {}
    regime = pack.get("regime") or {}
    pack_id = _non_empty_str(pack_meta, "id") or "eu-gdpr"
    is_gdpr = pack_id == "eu-gdpr"

    jurisdiction = _non_empty_str(pack_meta, "jurisdiction")
    if jurisdiction is None and is_gdpr:
        jurisdiction = INSTRUMENT["jurisdiction"]
    if jurisdiction is None:
        rj = _non_empty_str(regime, "jurisdiction")
        if rj:
            jurisdiction = rj.split(",", 1)[0].strip()
    if not jurisdiction:
        prefix = pack_id.split("-", 1)[0].strip()
        jurisdiction = prefix.upper() if prefix else "unknown"

    title = _non_empty_str(pack_meta, "instrument") if not is_gdpr else None
    if title is None:
        title = _non_empty_str(pack_meta, "title")
    if title is None and is_gdpr:
        title = INSTRUMENT["title"]
    if not title:
        title = pack_id

    official_id = _non_empty_str(pack_meta, "official_id")
    if official_id is None and is_gdpr:
        official_id = INSTRUMENT["official_id"]

    language = _non_empty_str(pack_meta, "language_of_source")
    if language is None and is_gdpr:
        language = INSTRUMENT["language"]

    law_title = _non_empty_str(pack_meta, "law_title")
    if law_title is None and is_gdpr:
        law_title = LAW_TITLE
    if not law_title:
        law_title = title

    instrument: dict[str, Any] = {
        "jurisdiction": jurisdiction,
        "title": title,
    }
    if official_id is not None:
        instrument["official_id"] = official_id
    if language is not None:
        instrument["language"] = language
    return instrument, law_title


DEFAULT_SOURCE_URL = "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng"
_CITATION_ID = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
_REF = re.compile(r"^(\d+[A-Za-z]?)(?:\(([^()]+)\))?(?:\(([^()]+)\))?$")
_CLAUSE = re.compile(r"^([^()]+)\(([^()]+)\)$")


def utc_now() -> str:
    """RFC 3339 UTC to the second: YYYY-MM-DDTHH:MM:SSZ."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalise_text(text: str) -> str:
    """`lp-norm-v1`: NFKC; strip soft hyphen and zero-width characters; collapse whitespace."""
    nfkc = unicodedata.normalize("NFKC", text)
    out: list[str] = []
    pending_space = False
    for ch in nfkc:
        if ch in "\u00ad\u200b\u200c\u200d\ufeff":
            continue
        if ch.isspace():
            pending_space = True
            continue
        if pending_space and out:
            out.append(" ")
        pending_space = False
        out.append(ch)
    return "".join(out)


def find_quote(source: str, quote: str) -> tuple[int, int] | None:
    """`(byte offset, occurrences)` of the first non-overlapping match in normalised text.

    The offset is in UTF-8 bytes of the normalised source text, as Lexproof defines it.
    """
    haystack = normalise_text(source)
    needle = normalise_text(quote)
    if not needle:
        return None
    first: int | None = None
    occurrences = 0
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos < 0:
            break
        if first is None:
            first = len(haystack[:pos].encode("utf-8"))
        occurrences += 1
        start = pos + len(needle)
    return None if first is None else (first, occurrences)


class _TextCollector(HTMLParser):
    """Collect text from HTML, breaking lines at block elements and skipping scripts/styles."""

    _SKIP = {"script", "style", "template", "noscript"}
    _BLOCK = {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "td",
        "th",
        "tr",
        "ul",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        tag = tag.lower()
        if tag in self._SKIP:
            self._skip += 1
        elif tag in self._BLOCK:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        if tag.lower() in self._BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        elif tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)

    def text(self) -> str:
        return "".join(self.parts)


def html_to_text(raw: bytes) -> str:
    parser = _TextCollector()
    parser.feed(raw.decode("utf-8", errors="replace"))
    parser.close()
    return parser.text()


def _content_type_from_path(path: Path) -> str | None:
    return {
        "html": "text/html",
        "htm": "text/html",
        "txt": "text/plain",
        "md": "text/plain",
    }.get(path.suffix.lower().lstrip("."))


def extract_text(raw: bytes, extract: str, content_type: str | None) -> tuple[str, str]:
    """Return `(text, method)`, where method is `html_text` or `plain_text`."""
    looks_html = bool(content_type and "html" in content_type.lower())
    how = extract
    if how == "auto":
        how = "html" if looks_html else "text"
    if how == "html":
        return html_to_text(raw), "html_text"
    if how == "text":
        return raw.decode("utf-8", errors="replace"), "plain_text"
    raise ValueError(f"unknown extract mode {extract!r} (use auto, html or text)")


def fetch_source(url: str, timeout: float = 30.0) -> tuple[int, str | None, bytes]:
    """Fetch one URL: timeout, 20 MiB cap, HTTP status. Callers open only this URL's host."""
    import urllib.error
    import urllib.request

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"not an http(s) URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": f"evidex/{__version__} ({EXPORT_TOOL})"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - http(s) checked above
            status = int(getattr(response, "status", None) or response.getcode())
            content_type = response.headers.get("Content-Type")
            body = response.read(MAX_SOURCE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"{url}: HTTP {exc.code}; nothing written") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise ValueError(f"{url}: could not fetch: {exc}") from exc
    if len(body) > MAX_SOURCE_BYTES:
        raise ValueError(f"{url}: source is larger than {MAX_SOURCE_BYTES} bytes")
    if not 200 <= status < 300:
        raise ValueError(f"{url}: HTTP {status}; nothing written")
    return status, content_type, body


def pack_source_url(pack: dict[str, Any]) -> str:
    """The EUR-Lex URL recorded in the pack's sources, or the fallback."""
    sources = (pack.get("pack") or {}).get("sources") or []
    urls = [str(s.get("url")) for s in sources if isinstance(s, dict) and s.get("url")]
    for url in urls:
        if "eur-lex.europa.eu" in url:
            return url
    return urls[0] if urls else DEFAULT_SOURCE_URL


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")


def _provision_for(citation: dict[str, Any], ref: str | None) -> dict[str, str]:
    """Article/paragraph/point from a ref like `13(1)(a)`, else from citation fields."""
    provision: dict[str, str] = {}
    match = _REF.match((ref or "").strip())
    if match:
        article, paragraph, point = match.groups()
        provision["article"] = article
        if paragraph:
            provision["paragraph"] = paragraph
        if point:
            provision["point"] = point
        return provision
    article = str(citation.get("article") or "").strip()
    if article:
        provision["article"] = article.split(",")[0].strip()
    clause = str(citation.get("clause") or "").strip()
    clause_match = _CLAUSE.match(clause)
    if clause_match:
        provision["paragraph"] = clause_match.group(1).strip()
        provision["point"] = clause_match.group(2).strip()
    return provision


def _quotes(pack: dict[str, Any]):
    """Yield `(rule_id, citation, ref, text)` for every quote in every rule."""
    for rule in pack.get("rules") or []:
        rid = str(rule.get("id") or "")
        citation = rule.get("citation") or {}
        entries = citation.get("quotes")
        if entries:
            for entry in entries:
                if isinstance(entry, dict):
                    yield rid, citation, entry.get("ref"), entry.get("text")
        elif citation.get("quote"):
            yield rid, citation, None, citation.get("quote")


def export_citations(
    pack: dict[str, Any],
    source_text: str,
    *,
    source_url: str,
    status: int | None,
    content_type: str | None,
    content_sha256: str,
    method: str,
    now: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Build citation records for the quotes found in `source_text`, plus warnings."""
    pack_id = str((pack.get("pack") or {}).get("id") or "eu-gdpr")
    instrument, _ = _instrument_and_law(pack)
    quote_lang = instrument.get("language")
    citations: list[dict[str, Any]] = []
    warnings: list[str] = []
    used: set[str] = set()
    for rid, citation, ref, text in _quotes(pack):
        if not isinstance(text, str) or not text.strip():
            warnings.append(f"{rid}: empty quote; skipped")
            continue
        found = find_quote(source_text, text)
        if found is None:
            where = f" {ref}" if ref else ""
            warnings.append(f"{rid}{where}: quote not found in the source text; skipped")
            continue
        offset, occurrences = found
        provision = _provision_for(citation, ref)
        if not provision.get("article"):
            warnings.append(f"{rid}: could not tell the article; skipped")
            continue
        rule_short = _slug(rid.split("/", 1)[-1]) or "rule"
        slug = _slug(str(ref or citation.get("clause") or "")) or "quote"
        base = f"{pack_id}/{rule_short}/{slug}"
        cid = base[:128]
        suffix = 2
        while cid in used:
            tail = f"-{suffix}"
            cid = base[: 128 - len(tail)] + tail
            suffix += 1
        if not _CITATION_ID.match(cid):
            warnings.append(f"{rid}: citation id {cid!r} is not valid; skipped")
            continue
        used.add(cid)
        source: dict[str, Any] = {
            "url": source_url,
            "retrieved_at": now,
            "content_sha256": content_sha256,
            "extraction": {"method": method, "tool": EXPORT_TOOL},
        }
        if status is not None:
            source["http_status"] = status
        quote_doc: dict[str, Any] = {
            "text": text,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        }
        if quote_lang is not None:
            quote_doc["language"] = quote_lang
        citations.append(
            {
                "lexproof_version": LEXPROOF_VERSION,
                "kind": "citation",
                "id": cid,
                "instrument": dict(instrument),
                "provision": provision,
                "quote": quote_doc,
                "source": source,
                "match": {
                    "type": "exact" if text in source_text else "normalised",
                    "normalisation": "lp-norm-v1",
                    "offset": offset,
                    "occurrences": occurrences,
                },
                "checked": {"by": "tool", "at": now, "tool": EXPORT_TOOL},
                "notes": "",
            }
        )
    citations.sort(key=lambda c: c["id"])
    return citations, warnings


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def build_release(
    pack: dict[str, Any], citations: list[dict[str, Any]], version: str, now: str
) -> dict[str, Any]:
    pack_id = str((pack.get("pack") or {}).get("id") or "eu-gdpr")
    instrument, law_title = _instrument_and_law(pack)
    law_status = (pack.get("pack") or {}).get("law_status") or {}
    law: dict[str, Any] = {
        "id": pack_id,
        "jurisdiction": instrument["jurisdiction"],
        "title": law_title,
        "status": str(law_status.get("status") or "in_force"),
        "checked_by": "computer",
    }
    for key in ("adopted_on", "applies_from", "checked_on"):
        if law_status.get(key) is not None:
            law[key] = _iso(law_status[key])
    if law_status.get("repealed_on") is not None:
        law["repealed_on"] = _iso(law_status["repealed_on"])
    ordered = sorted(citations, key=lambda c: c["id"])
    digest = hashlib.sha256(jcs_bytes(ordered)).hexdigest()
    rules = sorted(str(r["id"]) for r in pack.get("rules") or [] if isinstance(r, dict) and r.get("id"))
    return {
        "lexproof_version": LEXPROOF_VERSION,
        "kind": "release",
        "pack": pack_id,
        "version": version,
        "created_at": now,
        "rules": rules,
        "law": law,
        "digests": {"citations_sha256": digest},
        "changelog": f"Exported from Evidex pack {pack_id}",
        "licences": {"code": "MIT", "pack": "CC-BY-4.0"},
        "compatibility": {"lexproof": "0.1", "evidex_pack_schema": "1"},
    }


def release_id(release: dict[str, Any]) -> str:
    """SHA-256 of the RFC 8785 JCS bytes of the release without `signature`."""
    body = {k: v for k, v in release.items() if k != "signature"}
    return hashlib.sha256(jcs_bytes(body)).hexdigest()


def write_release(out: Path, citations: list[dict[str, Any]], release: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, value in (
        ("citations.json", citations),
        ("release.json", release),
        ("reviews.json", []),
        ("keys.json", []),
    ):
        (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _online_source(url: str) -> tuple[int, str | None, bytes]:
    """Fetch the pack's source URL; the network block opens only for that host and port."""
    from evidex.offline import no_network, only_to

    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        raise ValueError(f"not an http(s) URL: {url}")
    with no_network(), only_to([(host, port)]):
        return fetch_source(url)


def export_command(args: Any) -> int:
    """The `evidex lexproof export` command. Returns a process exit code."""
    from evidex.setup import default_pack

    pack_path = Path(args.pack) if args.pack else default_pack()
    if pack_path is None:
        raise ValueError(
            "no rule pack given, and none came with this install. "
            "Pass --pack FILE, for example --pack packs/eu-gdpr.yaml."
        )
    pack = load_pack(pack_path)
    if args.source_file and args.online:
        raise ValueError("give --source-file or --online, not both")
    if not args.source_file and not args.online:
        raise ValueError("a source is needed: give --source-file FILE (offline) or --online")
    if args.source_file:
        source_path = Path(args.source_file)
        raw = source_path.read_bytes()
        status = None
        content_type = _content_type_from_path(source_path)
    else:
        url = pack_source_url(pack)
        status, content_type, raw = _online_source(url)
    source_url = pack_source_url(pack)
    source_text, method = extract_text(raw, args.extract, content_type)
    now = utc_now()
    citations, warnings = export_citations(
        pack,
        source_text,
        source_url=source_url,
        status=status,
        content_type=content_type,
        content_sha256=hashlib.sha256(raw).hexdigest(),
        method=method,
        now=now,
    )
    for warning in warnings:
        print(f"warning: {warning}")
    if not citations:
        raise ValueError("no quote in the pack was found in the source text; nothing written")
    release = build_release(pack, citations, args.release_version, now)
    out = Path(args.out)
    write_release(out, citations, release)
    rid = release_id(release)
    print(f"{out}: {len(citations)} citation(s) written, {len(warnings)} skipped; release id {rid}; unsigned")
    print(f"next: lexproof review sign / lexproof pack verify {out}")
    return 0
