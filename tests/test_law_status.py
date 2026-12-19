"""Where a pack's law stands (Evidentia part 2, idea 7): nothing passes against a draft law."""

from __future__ import annotations

import copy
import datetime as dt

import pytest
from test_read_failures import _passing

from evidex.eval import combine
from evidex.packs import binding_errors, load_pack
from evidex.packs.law_status import DRAFT_REASON, is_draft, law_status

PACK = "packs/eu-gdpr.yaml"


@pytest.fixture(scope="module")
def pack():
    return load_pack(PACK)


def _with(pack, **status):
    p = copy.deepcopy(pack)
    p["pack"]["law_status"] = status
    return p


def test_gdpr_pack_records_that_it_is_in_force(pack):
    s = law_status(pack, dt.date(2026, 12, 18))
    assert s["status"] == "in_force" and s["applies_from"] == "2018-05-25"
    assert s["plain"].startswith("In force and applying since 2018-05-25")


def test_before_it_applies_the_header_says_so(pack):
    s = law_status(pack, dt.date(2018, 1, 1))
    assert "applies only from 2018-05-25" in s["plain"]


def test_a_pack_without_status_is_not_recorded(pack):
    p = copy.deepcopy(pack)
    p["pack"].pop("law_status")
    assert law_status(p, dt.date(2026, 1, 1))["status"] == "not_recorded"
    assert not is_draft(p)


def test_a_repeal_counts_from_its_date(pack):
    p = _with(pack, status="in_force", applies_from=dt.date(2018, 5, 25), repealed_on=dt.date(2030, 1, 1))
    before = law_status(p, dt.date(2026, 12, 18))
    assert before["status"] == "in_force" and "repealed from 2030-01-01" in before["plain"]
    after = law_status(p, dt.date(2030, 6, 1))
    assert after["status"] == "repealed" and after["plain"] == "Repealed on 2030-01-01."
    early = law_status(_with(pack, status="repealed", repealed_on=dt.date(2030, 1, 1)), dt.date(2026, 1, 1))
    assert early["plain"].startswith("Still applies")


def test_repealed_needs_a_date_and_a_draft_has_no_adoption(pack):
    assert any("repealed_on" in e for e in binding_errors(_with(pack, status="repealed")))
    errs = binding_errors(_with(pack, status="draft", adopted_on=dt.date(2026, 1, 1)))
    assert any("draft has no adopted_on" in e for e in errs)


def test_nothing_passes_against_a_draft(pack):
    rule, decision, checks = _passing(pack, "eu-gdpr/A13")
    row = combine(rule, decision, checks, "eu-gdpr", False, draft=True)
    assert row["result"] == "needs_review" and row["against_draft"] is True
    assert DRAFT_REASON in row["review_reasons"]


def test_a_failure_against_a_draft_says_so(pack):
    rule, decision, checks = _passing(pack, "eu-gdpr/A13")
    decision = {**decision, "failed_on": [rule["checks"][0]], "gaps": ["No notice."]}
    row = combine(rule, decision, checks, "eu-gdpr", False, draft=True)
    assert row["result"] == "failed" and row["gap"].startswith("Against the draft text: ")


def test_a_review_against_a_draft_adds_the_reason(pack):
    rule, decision, checks = _passing(pack, "eu-gdpr/A32")
    row = combine(rule, decision, checks, "eu-gdpr", False, draft=True)
    assert row["result"] == "needs_review" and row["review_reasons"][-1] == DRAFT_REASON
