"""The jurisdiction-neutral core.

Obligation types are defined by what a system must show, never by one law's
wording. Rule packs bind these types to articles; they cannot add new types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache

from evidex._files import load_yaml


def _resource_text(package: str, name: str) -> str:
    """Read one of the YAML/JSON files bundled with the package."""
    from importlib import resources

    return resources.files(package).joinpath(name).read_text(encoding="utf-8")


class Result(str, Enum):
    """The four results a rule can end in. There is no yes/no."""

    PASSED = "passed"  # evidence of the control was found; not a statement of compliance
    FAILED = "failed"  # the article and the exact gap
    NEEDS_REVIEW = "needs_review"  # a question for a lawyer, not a soft failure
    NOT_APPLICABLE = "not_applicable"  # with the reason it does not apply


class CheckOutcome(str, Enum):
    """What a single check returns. Only FOUND and MISSING can drive passed or failed."""

    FOUND = "found"
    MISSING = "missing"
    UNCLEAR = "unclear"
    NOT_RUN = "not_run"


class CitationStatus(str, Enum):
    """How the text a rule cites was checked."""

    OFFICIAL_TEXT = "official_text"
    UNOFFICIAL_TRANSLATION = "unofficial_translation"
    TEXT_EXTRACTION = "text_extraction"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class ObligationType:
    id: str
    question: str
    evidence_kinds: tuple[str, ...]
    parameters: tuple[str, ...] = field(default_factory=tuple)
    name: str = ""


@lru_cache(maxsize=1)
def obligation_types() -> dict[str, ObligationType]:
    """Load the core obligation types bundled with the package."""
    raw = _resource_text("evidex.core", "obligation_types.yaml")
    data = load_yaml(raw)
    types: dict[str, ObligationType] = {}
    for item in data["obligation_types"]:
        if item["id"] in types:
            raise ValueError(f"duplicate obligation type: {item['id']}")
        types[item["id"]] = ObligationType(
            id=item["id"],
            question=item["question"],
            evidence_kinds=tuple(item.get("evidence_kinds", [])),
            parameters=tuple(item.get("parameters", [])),
            name=item.get("name", ""),
        )
    return types


@dataclass(frozen=True)
class Check:
    """A law-neutral check. It turns artifacts into evidence and knows nothing about any law."""

    id: str
    obligation_type: str
    technique: str
    can_settle: bool  # False: a found/missing result still needs a person's judgement
    ask: str = ""  # the check as a plain question; found reads as yes, missing as no


@lru_cache(maxsize=1)
def checks() -> dict[str, Check]:
    """Load the check catalogue bundled with the package."""
    raw = _resource_text("evidex.core", "checks.yaml")
    data = load_yaml(raw)
    known = obligation_types()
    out: dict[str, Check] = {}
    for item in data["checks"]:
        cid = item["id"]
        if cid in out:
            raise ValueError(f"duplicate check: {cid}")
        if item["obligation_type"] not in known:
            raise ValueError(f"check {cid}: unknown obligation type {item['obligation_type']!r}")
        out[cid] = Check(
            id=cid,
            obligation_type=item["obligation_type"],
            technique=item["technique"],
            can_settle=bool(item["can_settle"]),
            ask=item.get("ask", ""),
        )
    return out


# How each check outcome reads as the answer to the check's question.
ANSWERS = {"found": "Yes", "missing": "No", "unclear": "Not sure", "not_run": "Not checked in this version"}


def check_question(check_id: str) -> str:
    """The plain question a check answers, or its id if the catalogue has none."""
    c = checks().get(check_id)
    return c.ask if c and c.ask else check_id


def describe_check(check_id: str, outcome: str) -> str:
    """A check and its outcome as a question and its answer, for people to read."""
    return f"{check_question(check_id)} {ANSWERS.get(outcome, outcome)}."


@dataclass(frozen=True)
class DataCategory:
    """A law-neutral kind of personal data. Packs decide which categories are sensitive."""

    id: str
    question_hint: str
    names: tuple[tuple[str, ...], ...]
    entities: tuple[str, ...]


@lru_cache(maxsize=1)
def data_categories() -> dict[str, DataCategory]:
    """Load the data category catalogue bundled with the package."""
    raw = _resource_text("evidex.core", "data_categories.yaml")
    data = load_yaml(raw)
    out: dict[str, DataCategory] = {}
    for item in data["categories"]:
        if item["id"] in out:
            raise ValueError(f"duplicate data category: {item['id']}")
        out[item["id"]] = DataCategory(
            id=item["id"],
            question_hint=item["question_hint"],
            names=tuple(tuple(str(t) for t in seq) for seq in item.get("names", [])),
            entities=tuple(item.get("entities", [])),
        )
    return out


@dataclass(frozen=True)
class NoticeItem:
    id: str
    text: str


@lru_cache(maxsize=1)
def notice_items() -> dict[str, NoticeItem]:
    """Law-neutral items a notice can contain; a pack's required_items must use these ids."""
    raw = _resource_text("evidex.core", "notice_items.yaml")
    data = load_yaml(raw)
    return {i["id"]: NoticeItem(i["id"], i["text"]) for i in data["notice_items"]}


@lru_cache(maxsize=1)
def regions() -> dict[str, dict[str, str]]:
    """Cloud region to country, per provider (aws, gcp, azure). Missing regions are asked about."""
    raw = _resource_text("evidex.core", "regions.yaml")
    data = load_yaml(raw)
    return {p: {str(k): str(v) for k, v in data[p].items()} for p in ("aws", "gcp", "azure")}


@lru_cache(maxsize=1)
def country_names() -> dict[str, str]:
    """English names for the country codes the tool shows; codes with no entry show as the code."""
    raw = _resource_text("evidex.core", "countries.yaml")
    return dict(load_yaml(raw)["countries"])


def country_label(code: str) -> str:
    """'India (IN)' for a known code, else the code itself."""
    name = country_names().get(code)
    return f"{name} ({code})" if name else code


@dataclass(frozen=True)
class ReaderBlindSpots:
    """What one reader cannot see. Every report lists these for the readers that ran."""

    reader: str
    name: str
    cannot_see: tuple[str, ...]
    if_it_fails: tuple[str, ...] = ("*",)


UNKNOWN_READER_NOTE = (
    "This reader has no published list of what it cannot see, so treat anything it did not "
    "report as unknown, not as absent."
)
NO_READER = {
    "reader": "none",
    "name": "No reader ran",
    "cannot_see": [
        "anything in the system's files: no reader looked at code, schemas, databases or "
        "infrastructure, so every fact comes from the inventory as it was written by hand"
    ],
}


@lru_cache(maxsize=1)
def reader_blind_spots() -> dict[str, ReaderBlindSpots]:
    """Load the per-reader blind-spot lists bundled with the package."""
    raw = _resource_text("evidex.core", "blind_spots.yaml")
    data = load_yaml(raw)
    out: dict[str, ReaderBlindSpots] = {}
    for item in data["readers"]:
        if item["id"] in out:
            raise ValueError(f"duplicate reader in blind_spots.yaml: {item['id']}")
        if not item.get("cannot_see"):
            raise ValueError(f"reader {item['id']} lists nothing it cannot see")
        out[item["id"]] = ReaderBlindSpots(
            item["id"], item["name"], tuple(item["cannot_see"]), tuple(item.get("if_it_fails") or ("*",))
        )
    return out


def blind_spots_for(readers: list[str]) -> list[dict[str, object]]:
    """The blind-spot list for each reader that ran, in a stable order, for the report.

    A reader with no list still gets an entry, which says so, so a new reader can never
    leave the report silent about its limits.
    """
    known = reader_blind_spots()
    if not readers:
        return [{**NO_READER, "cannot_see": list(NO_READER["cannot_see"])}]
    out: list[dict[str, object]] = []
    for reader in sorted(set(readers)):
        spots = known.get(reader)
        if spots is None:
            out.append({"reader": reader, "name": reader, "cannot_see": [UNKNOWN_READER_NOTE]})
        else:
            out.append({"reader": reader, "name": spots.name, "cannot_see": list(spots.cannot_see)})
    return out


def checks_a_failure_touches(reader: str) -> set[str]:
    """The checks that rest on what `reader` reads, so a failed read makes them uncertain.

    An unknown reader touches every check: the safe answer when the tool cannot say.
    """
    spots = reader_blind_spots().get(reader)
    patterns = spots.if_it_fails if spots else ("*",)
    every = checks()
    out: set[str] = set()
    for pat in patterns:
        if pat == "*":
            return set(every)
        out |= {c for c in every if c == pat or (pat.endswith(".") and c.startswith(pat))}
    return out


@lru_cache(maxsize=1)
def not_assessed_items() -> dict[str, str]:
    """The fixed list of questions of law a rule may leave open, id -> plain question."""
    raw = _resource_text("evidex.core", "not_assessed.yaml")
    out: dict[str, str] = {}
    for item in load_yaml(raw)["not_assessed"]:
        if item["id"] in out:
            raise ValueError(f"duplicate id in not_assessed.yaml: {item['id']}")
        out[item["id"]] = item["text"]
    return out


@dataclass(frozen=True)
class FailureMode:
    """A law-neutral way a technical control can fail, tied to one core check."""

    id: str
    check_id: str
    obligation_type: str
    title: str
    how_it_fails: str
    evidence_to_look_for: tuple[str, ...]
    skeptic_checks: tuple[str, ...]
    question: str


@lru_cache(maxsize=1)
def failure_modes() -> dict[str, FailureMode]:
    """Load the law-neutral failure-mode library bundled with the package."""
    raw = _resource_text("evidex.core", "failure_modes.yaml")
    data = load_yaml(raw)
    known_checks = checks()
    known_types = obligation_types()
    out: dict[str, FailureMode] = {}
    for item in data["failure_modes"]:
        fid = item["id"]
        if fid in out:
            raise ValueError(f"duplicate failure mode: {fid}")
        if item["check_id"] not in known_checks:
            raise ValueError(f"failure mode {fid}: unknown check {item['check_id']!r}")
        if item["obligation_type"] not in known_types:
            raise ValueError(f"failure mode {fid}: unknown obligation type {item['obligation_type']!r}")
        if item["obligation_type"] != known_checks[item["check_id"]].obligation_type:
            raise ValueError(
                f"failure mode {fid}: obligation_type {item['obligation_type']!r} does not match "
                f"check {item['check_id']!r} ({known_checks[item['check_id']].obligation_type!r})"
            )
        for field_name in ("evidence_to_look_for", "skeptic_checks"):
            vals = item.get(field_name)
            if (
                not isinstance(vals, list)
                or not vals
                or not all(isinstance(v, str) and v.strip() for v in vals)
            ):
                raise ValueError(f"failure mode {fid}: {field_name} must be a non-empty list of strings")
        out[fid] = FailureMode(
            id=fid,
            check_id=item["check_id"],
            obligation_type=item["obligation_type"],
            title=item["title"],
            how_it_fails=item["how_it_fails"],
            evidence_to_look_for=tuple(item["evidence_to_look_for"]),
            skeptic_checks=tuple(item["skeptic_checks"]),
            question=item.get("question", ""),
        )
    return out


def failure_modes_for(check_ids: set[str] | list[str] | tuple[str, ...] | None = None) -> list[dict]:
    """Return failure modes as plain dicts, optionally filtered to a set of check ids."""
    wanted = set(check_ids) if check_ids is not None else None
    out: list[dict] = []
    for fm in failure_modes().values():
        if wanted is not None and fm.check_id not in wanted:
            continue
        out.append(
            {
                "id": fm.id,
                "check_id": fm.check_id,
                "obligation_type": fm.obligation_type,
                "title": fm.title,
                "how_it_fails": fm.how_it_fails,
                "evidence_to_look_for": list(fm.evidence_to_look_for),
                "skeptic_checks": list(fm.skeptic_checks),
                "question": fm.question,
            }
        )
    return out
