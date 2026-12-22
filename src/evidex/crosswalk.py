"""Crosswalks: how the articles of one law relate to the articles of another.

A crosswalk is the regional offer (GDPR to Vietnam, Thailand, Cambodia), and one wrong link or
one wrong direction misleads every report built on it. So a crosswalk file here:

- uses one fixed list of relationships, including "no_counterpart" and "stricter";
- names a reviewer and a date for each link; a link without both is shown as not reviewed;
- turns each relationship the right way round when read in reverse (subset becomes superset,
  stricter becomes less_strict) and keeps the confidence;
- is refused when an article it names does not exist in the law it says it belongs to.

File format (YAML):

    evidex_crosswalk: 1
    from: {law: eu-gdpr, articles: "1-99"}
    to:
      law: xx-pdpl
      instrument: "Law No ... on Personal Data Protection"
      articles: "1-40"           # every article id of that law: ranges and single ids
      source: {url: https://..., read_on: 2026-12-18}
    links:
      - from: "13"
        to: "11"                 # null with relationship no_counterpart
        relationship: equivalent
        confidence: medium       # high, medium or low
        note: "Both require information at collection."
        reviewed_by: null        # the lawyer who checked this link
        reviewed_on: null

Read a link as "<from article> is <relationship> <to article>". A no_counterpart link has one
side only: the article on that side has nothing like it in the other law.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from evidex._records import RecordError, date, items, known, read_record_file, text

FMT_KEY, FORMAT = "evidex_crosswalk", 1
TOP_KEYS = (FMT_KEY, "from", "to", "links", "notes")
SIDE_KEYS = ("law", "instrument", "articles", "source")
LINK_KEYS = ("from", "to", "relationship", "confidence", "note", "reviewed_by", "reviewed_on")
CONFIDENCE = ("high", "medium", "low")
# Each relationship and what it becomes when the crosswalk is read the other way round.
REVERSE = {
    "equivalent": "equivalent",
    "related": "related",
    "intersects": "intersects",
    "subset": "superset",
    "superset": "subset",
    "stricter": "less_strict",
    "less_strict": "stricter",
    "no_counterpart": "no_counterpart",
}
PLAIN = {
    "equivalent": "says the same as",
    "related": "is related to",
    "intersects": "overlaps with",
    "subset": "covers part of what is in",
    "superset": "covers all of, and more than,",
    "stricter": "asks more than",
    "less_strict": "asks less than",
    "no_counterpart": "has no counterpart in",
}
_LAW = re.compile(r"^[a-z]{2}-[a-z0-9-]+$")
_ARTICLE = re.compile(r"^(\d+)([A-Za-z]?)(\(.+\))*$")
_RANGE = re.compile(r"^(\d+)\s*-\s*(\d+)$")


def _catalogue(spec: Any, where: str) -> set[str]:
    """Article ids from a spec like "1-99", or a list of ids and ranges ("1-10", "12a")."""
    parts = spec if isinstance(spec, list) else str(spec or "").split(",")
    out: set[str] = set()
    for raw in parts:
        part = str(raw).strip()
        if not part:
            continue
        m = _RANGE.match(part)
        if m:
            low, high = int(m.group(1)), int(m.group(2))
            if low > high or high - low > 2000:
                raise RecordError(f"{where}: articles: {part!r} is not a usable range")
            out |= {str(n) for n in range(low, high + 1)}
        elif _ARTICLE.match(part) and "(" not in part:
            out.add(part)
        else:
            raise RecordError(f"{where}: articles: {part!r} is not an article id or a range")
    if not out:
        raise RecordError(f'{where}: articles: list every article id of the law, e.g. "1-99"')
    return out


def article_base(ref: str) -> str:
    """The article a reference names: "5(1)(e)" -> "5", "12a" -> "12a"."""
    m = _ARTICLE.match(ref.strip())
    if not m:
        raise ValueError(ref)
    return m.group(1) + m.group(2)


def _side(doc: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    raw = doc.get(key)
    if not isinstance(raw, dict):
        raise RecordError(f"{where}: {key}: give law and articles")
    known(raw, SIDE_KEYS, f"{where}: {key}")
    law = text(raw, "law", f"{where}: {key}")
    if not _LAW.match(law):
        raise RecordError(f"{where}: {key}.law: {law!r} is not a pack id like eu-gdpr")
    return {**raw, "law": law, "_articles": _catalogue(raw.get("articles"), f"{where}: {key}")}


def load_crosswalk(path: str | Path) -> dict[str, Any]:
    where = str(path)
    doc = read_record_file(path, FMT_KEY, FORMAT)
    known(doc, TOP_KEYS, where)
    src, dst = _side(doc, "from", where), _side(doc, "to", where)
    if src["law"] == dst["law"]:
        raise RecordError(f"{where}: from and to are the same law")
    links, seen = [], set()
    for n, raw in enumerate(items(doc, "links", where)):
        w = f"{where}: links[{n}]"
        known(raw, LINK_KEYS, w)
        rel = raw.get("relationship")
        if rel not in REVERSE:
            raise RecordError(f"{w}: relationship: use one of {', '.join(REVERSE)}")
        conf = raw.get("confidence")
        if conf not in CONFIDENCE:
            raise RecordError(f"{w}: confidence: use high, medium or low")
        a = text(raw, "from", w, required=False)
        b = text(raw, "to", w, required=False)
        if rel == "no_counterpart":
            if (a is None) == (b is None):
                raise RecordError(f"{w}: a no_counterpart link names one side only, from or to")
        elif a is None or b is None:
            raise RecordError(f"{w}: name both articles, or use relationship no_counterpart")
        for ref, side, name in ((a, src, "from"), (b, dst, "to")):
            if ref is None:
                continue
            try:
                base = article_base(ref)
            except ValueError:
                raise RecordError(f"{w}: {name}: {ref!r} is not an article reference like 5(1)(e)") from None
            if base not in side["_articles"]:
                raise RecordError(f"{w}: {name}: article {base} does not exist in {side['law']}")
        by = text(raw, "reviewed_by", w, required=False)
        on = date(raw, "reviewed_on", w, required=False)
        if (by is None) != (on is None):
            raise RecordError(f"{w}: give reviewed_by and reviewed_on together, or neither")
        key = (a, b, rel)
        if key in seen:
            raise RecordError(f"{w}: this link is listed twice")
        seen.add(key)
        links.append(
            {
                "from": a,
                "to": b,
                "relationship": rel,
                "confidence": conf,
                "note": text(raw, "note", w, required=False),
                "reviewed_by": by,
                "reviewed_on": on.isoformat() if on else None,
            }
        )
    return {"from": src, "to": dst, "links": links}


def reverse(cw: dict[str, Any]) -> dict[str, Any]:
    """The same crosswalk read the other way round: sides swapped, relationships turned."""
    return {
        "from": cw["to"],
        "to": cw["from"],
        "links": [
            {**link, "from": link["to"], "to": link["from"], "relationship": REVERSE[link["relationship"]]}
            for link in cw["links"]
        ],
    }


def counterparts(cw: dict[str, Any], article: str) -> list[dict[str, Any]]:
    """Every link from an article reference (for example "5(1)(e)" or "44-46") of the from law."""
    wanted = set(_bases(article))
    return [link for link in cw["links"] if link["from"] and article_base(link["from"]) in wanted]


def _bases(article: str) -> list[str]:
    out = []
    for part in str(article).split(","):
        part = part.strip()
        m = _RANGE.match(part)
        if m:
            low, high = int(m.group(1)), int(m.group(2))
            if low > high or high - low > 2000:
                continue
            out += [str(n) for n in range(low, high + 1)]
        elif part:
            try:
                out.append(article_base(part))
            except ValueError:
                continue
    return out


def summary(cw: dict[str, Any]) -> dict[str, int]:
    links = cw["links"]
    return {
        "links": len(links),
        "reviewed": sum(1 for x in links if x["reviewed_by"]),
        "not_reviewed": sum(1 for x in links if not x["reviewed_by"]),
        "no_counterpart": sum(1 for x in links if x["relationship"] == "no_counterpart"),
    }


def line(cw: dict[str, Any], link: dict[str, Any]) -> str:
    a = f"{cw['from']['law']} Art {link['from']}" if link["from"] else None
    b = f"{cw['to']['law']} Art {link['to']}" if link["to"] else None
    if link["relationship"] == "no_counterpart":
        head = (
            f"{a} has no counterpart in {cw['to']['law']}"
            if a
            else f"{b} has no counterpart in {cw['from']['law']}"
        )
    else:
        head = f"{a} {PLAIN[link['relationship']]} {b}"
    seal = (
        f"reviewed by {link['reviewed_by']} on {link['reviewed_on']}"
        if link["reviewed_by"]
        else "NOT reviewed by a lawyer"
    )
    return f"{head} (confidence {link['confidence']}; {seal})"


def apply_crosswalk(report: dict[str, Any], cw: dict[str, Any]) -> dict[str, Any]:
    """Show, for each row of the from law, its counterparts in the other law. Results never change."""
    for f in report["findings"]:
        if f["law"] != cw["from"]["law"]:
            continue
        found = counterparts(cw, f["article"])
        if found:
            f.setdefault("counterparts", []).extend(
                {
                    "law": cw["to"]["law"],
                    "article": link["to"],
                    "relationship": link["relationship"],
                    "confidence": link["confidence"],
                    "reviewed": bool(link["reviewed_by"]),
                    "text": line(cw, link),
                }
                for link in found
            )
    s = summary(cw)
    report.setdefault("crosswalks", []).append(
        {
            "from": cw["from"]["law"],
            "to": cw["to"]["law"],
            **s,
            "note": (
                f"{s['reviewed']} of {s['links']} link(s) were checked by a lawyer. A link not "
                "reviewed is a lead, not a legal opinion. Counterparts never change a result."
            ),
        }
    )
    return report
