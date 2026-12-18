"""Plain-language rule cards: in the pack, copied to the row, shown in the HTML, never a result."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from _reports import recount, row, sample_report
from test_eval import base

from evidex._files import ValidationFailed
from evidex.eval import combine
from evidex.eval.facts import build_facts, run_checks
from evidex.packs import binding_errors, load_pack
from evidex.report import validate_report
from evidex.report.html import render_html

ROOT = Path(__file__).resolve().parent.parent

CARD = {
    "language": "en",
    "plain_english": "Tell people what you do with their data when you collect it.",
    "why_it_matters": "People cannot use their rights if they do not know.",
    "what_to_do": ["Show the notice before the form is sent."],
    "effort": {"size": "small", "note": "An afternoon."},
    "misconceptions": ["A link in the footer alone is often not enough."],
    "written_by": "Test author",
    "reviewed_by": None,
    "reviewed_on": None,
}


@pytest.fixture(scope="module")
def pack():
    return load_pack(ROOT / "packs" / "eu-gdpr.yaml")


def test_every_gdpr_rule_has_a_draft_english_card(pack):
    for rule in pack["rules"]:
        cards = rule.get("cards") or []
        assert [c["language"] for c in cards] == ["en"], rule["id"]
        assert cards[0]["reviewed_by"] is None and cards[0]["reviewed_on"] is None
        assert cards[0]["what_to_do"]


def test_two_cards_in_one_language_are_refused(pack):
    p = copy.deepcopy(pack)
    p["rules"][0]["cards"] = [dict(CARD), dict(CARD)]
    assert any("two cards in the same language" in e for e in binding_errors(p))


def test_reviewer_and_date_go_together(pack):
    p = copy.deepcopy(pack)
    p["rules"][0]["cards"] = [dict(CARD, reviewed_by="A lawyer")]
    assert any("go together" in e for e in binding_errors(p))
    p["rules"][0]["cards"] = [dict(CARD, reviewed_by="A lawyer", reviewed_on="2026-12-18")]
    assert not [e for e in binding_errors(p) if "card" in e]


def test_the_card_never_changes_the_result(pack):
    rule = next(r for r in pack["rules"] if r["id"] == "eu-gdpr/A32")
    bare = copy.deepcopy(rule)
    bare.pop("cards")
    checks = run_checks(build_facts(base()), {})
    decision = {"applies": True, "not_applicable_reason": "", "failed_on": [], "gaps": [], "review": [],
                "passed_on": ["sec.encryption_at_rest"]}  # fmt: skip
    with_card = combine(rule, decision, copy.deepcopy(checks), "eu-gdpr", False)
    without = combine(bare, decision, copy.deepcopy(checks), "eu-gdpr", False)
    assert with_card.pop("cards") == rule["cards"]
    assert with_card == without


def test_a_report_row_with_a_card_validates_and_shows_it():
    r = sample_report()
    row(r, "eu-gdpr/A13")["cards"] = [dict(CARD)]
    validate_report(recount(r))
    html = render_html(r)
    assert "In plain words" in html
    assert "Tell people what you do with their data" in html
    assert "A lawyer has not reviewed this card yet" in html
    assert "Common mistakes" in html and "Small. An afternoon." in html


def test_a_reviewed_card_names_the_reviewer():
    r = sample_report()
    row(r, "eu-gdpr/A13")["cards"] = [dict(CARD, reviewed_by="Jane Lawyer", reviewed_on="2026-12-18")]
    html = render_html(recount(r))
    assert "reviewed by Jane Lawyer on 2026-12-18" in html
    assert "has not reviewed this card" not in html


def test_card_text_is_escaped():
    r = sample_report()
    row(r, "eu-gdpr/A13")["cards"] = [dict(CARD, plain_english="<script>x</script>")]
    html = render_html(recount(r))
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html


def test_a_card_with_an_unknown_field_is_refused():
    r = sample_report()
    row(r, "eu-gdpr/A13")["cards"] = [dict(CARD, ai_written=True)]
    with pytest.raises(ValidationFailed):
        validate_report(recount(r))
