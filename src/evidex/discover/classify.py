"""Turn column names and sampled-value hits into law-neutral data categories.

Names are split into tokens and matched against the catalogue in `evidex/core/data_categories.yaml`.
The longest matching token sequence wins, so `tax_id` is a government ID, not financial data,
and `contact_name` is a name. A name match is a lead: medium confidence, or low for generic
words such as `notes` or `score`. Sampled values raise confidence where a detector agrees.
"""

from __future__ import annotations

from dataclasses import dataclass

from evidex.core import data_categories
from evidex.discover import Collected, Column
from evidex.discover._ids import tokens

# One-word names that often mean something else; a match on these alone is low confidence.
WEAK = {
    "notes", "comments", "remarks", "feedback", "score", "rating", "location", "geo", "contact", "age",
    "grade", "experience", "references", "decision", "outcome", "tax", "belief", "faith", "orientation",
    "school", "cookie", "login", "sex", "lat", "lon", "lng", "tel", "zip", "city", "photo", "video",
}  # fmt: skip

# Tables whose rows are people: a bare `name` column there is a person's name.
PEOPLE_TABLES = {
    "candidate", "candidates", "applicant", "applicants", "employee", "employees", "user", "users",
    "customer", "customers", "person", "people", "persons", "member", "members", "contact", "contacts",
    "patient", "patients", "student", "students", "staff", "profile", "profiles", "account", "accounts",
}  # fmt: skip

# Entity types from NER models that are noisy on their own; they need most sampled values to agree.
NOISY_ENTITIES = {"PERSON", "LOCATION", "NRP"}


@dataclass(frozen=True)
class Match:
    category: str
    column: Column
    confidence: str  # high | medium | low
    basis: str  # "name" or "name+values" or "values"


def _contains(seq: list[str], pattern: tuple[str, ...]) -> bool:
    n = len(pattern)
    return any(tuple(seq[i : i + n]) == pattern for i in range(len(seq) - n + 1))


def by_name(column: Column) -> list[tuple[str, str]]:
    """Return (category, confidence) pairs for a column, from its name and its table's name."""
    toks = tokens(column.name)
    best_len = 0
    best: list[tuple[str, tuple[str, ...]]] = []
    for cat in data_categories().values():
        for pattern in cat.names:
            if _contains(toks, pattern):
                if len(pattern) > best_len:
                    best_len, best = len(pattern), [(cat.id, pattern)]
                elif len(pattern) == best_len and all(c != cat.id for c, _ in best):
                    best.append((cat.id, pattern))
    out = []
    for cat_id, pattern in best:
        weak = len(pattern) == 1 and pattern[0] in WEAK
        out.append((cat_id, "low" if weak else "medium"))
    if not out and toks == ["name"] and set(tokens(column.table)) & PEOPLE_TABLES:
        out.append(("name", "medium"))
    return out


def _value_categories(hits: dict[str, int], sampled: int) -> list[tuple[str, str]]:
    out: dict[str, str] = {}
    entity_to_cat = {e: c.id for c in data_categories().values() for e in c.entities}
    for entity, count in hits.items():
        cat = entity_to_cat.get(entity)
        if cat is None or sampled <= 0:
            continue
        share = count / sampled
        if entity in NOISY_ENTITIES and share < 0.5:
            continue
        conf = "high" if share >= 0.5 else "medium" if share >= 0.1 else "low"
        if _rank(conf) > _rank(out.get(cat, "")):
            out[cat] = conf
    return sorted(out.items())


def _rank(conf: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(conf, 0)


def classify(collected: Collected) -> list[Match]:
    matches: list[Match] = []
    for col in collected.columns:
        named = dict(by_name(col))
        key = (col.table, col.name)
        valued = dict(_value_categories(collected.entity_hits.get(key, {}), collected.sampled.get(key, 0)))
        for cat in sorted(set(named) | set(valued)):
            if cat in named and cat in valued:
                conf = "high" if _rank(valued[cat]) >= 2 else named[cat]
                matches.append(Match(cat, col, conf, "name+values"))
            elif cat in named:
                matches.append(Match(cat, col, named[cat], "name"))
            else:
                matches.append(Match(cat, col, valued[cat], "values"))
    return matches


def unclassified(collected: Collected, matches: list[Match]) -> list[Column]:
    """Columns no rule matched, leaving out keys and timestamps. They are not proven harmless."""
    hit = {(m.column.table, m.column.name, m.column.locator) for m in matches}
    skip_tokens = {"id", "uuid", "created", "updated", "deleted", "at", "version", "pk", "fk"}
    out = []
    for col in collected.columns:
        if (col.table, col.name, col.locator) in hit:
            continue
        toks = tokens(col.name)
        if toks and (toks[-1] in {"id", "uuid", "pk"} or set(toks) <= skip_tokens):
            continue
        out.append(col)
    return out
