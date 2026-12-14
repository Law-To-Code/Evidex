"""The jurisdiction-neutral core.

Obligation types are defined by what a system must show, never by one law's
wording. Rule packs bind these types to articles; they cannot add new types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from importlib import resources

import yaml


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


@lru_cache(maxsize=1)
def obligation_types() -> dict[str, ObligationType]:
    """Load the core obligation types bundled with the package."""
    raw = resources.files("ltc.core").joinpath("obligation_types.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    types: dict[str, ObligationType] = {}
    for item in data["obligation_types"]:
        if item["id"] in types:
            raise ValueError(f"duplicate obligation type: {item['id']}")
        types[item["id"]] = ObligationType(
            id=item["id"],
            question=item["question"],
            evidence_kinds=tuple(item.get("evidence_kinds", [])),
            parameters=tuple(item.get("parameters", [])),
        )
    return types


@dataclass(frozen=True)
class Check:
    """A law-neutral check. It turns artifacts into evidence and knows nothing about any law."""

    id: str
    obligation_type: str
    technique: str
    can_settle: bool  # False: a found/missing result still needs a person's judgement


@lru_cache(maxsize=1)
def checks() -> dict[str, Check]:
    """Load the check catalogue bundled with the package."""
    raw = resources.files("ltc.core").joinpath("checks.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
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
        )
    return out
