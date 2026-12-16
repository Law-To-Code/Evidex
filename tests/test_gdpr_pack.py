"""The GDPR pack (step 2): five rules, each quoting its article, none signed off."""

from pathlib import Path

import pytest

from evidex.core import checks
from evidex.packs import is_signed_off, load_pack

EXPECTED = {
    "eu-gdpr/A5-1-e": "retention",
    "eu-gdpr/A13": "notice",
    "eu-gdpr/A22": "automated_decision_making",
    "eu-gdpr/A32": "security",
    "eu-gdpr/A44-46": "cross_border_transfer",
}


ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def pack():
    return load_pack(ROOT / "packs" / "eu-gdpr.yaml")


def rules(pack):
    return {r["id"]: r for r in pack["rules"]}


def test_exactly_the_five_rules(pack):
    assert {rid: r["core_obligation"] for rid, r in rules(pack).items()} == EXPECTED


def test_not_signed_off(pack):
    assert not is_signed_off(pack)
    assert pack["pack"]["sign_off"] is None


def test_every_rule_quotes_its_text_and_says_how_it_was_checked(pack):
    for rid, rule in rules(pack).items():
        cit = rule["citation"]
        assert cit.get("quote") or cit.get("quotes"), rid
        # Compared by machine, not yet by a person: never claim official_text before sign-off.
        assert cit["verified"] == "text_extraction", rid
        assert cit["verified_on"] == "2026-12-14", rid


def test_article_13_quotes_every_point(pack):
    refs = [q["ref"] for q in rules(pack)["eu-gdpr/A13"]["citation"]["quotes"]]
    points = [f"13(1)({x})" for x in "abcdef"] + [f"13(2)({x})" for x in "abcdef"]
    for ref in ["13(1)", "13(2)", "13(4)", *points]:
        assert ref in refs
    items = {i["ref"] for i in rules(pack)["eu-gdpr/A13"]["parameters"]["required_items"]}
    assert items == set(points)


def test_only_article_13_can_pass(pack):
    """Retention, automated decisions, security and transfers all turn on a legal judgement."""
    for rid, rule in rules(pack).items():
        if rid == "eu-gdpr/A13":
            assert "passed_if" in rule["evaluate"]
        else:
            assert "passed_if" not in rule["evaluate"], rid
        assert rule["evaluate"]["review_question"].endswith("?"), rid


def test_storage_limitation_never_fails(pack):
    """Art 5(1)(e) sets no fixed period, so the tool cannot decide data is kept too long."""
    ev = rules(pack)["eu-gdpr/A5-1-e"]["evaluate"]
    assert "failed_if" not in ev
    assert ev["needs_review_if"] == "true"


def test_a_passing_rule_relies_only_on_checks_that_can_settle(pack):
    catalogue = checks()
    for rule in pack["rules"]:
        if "passed_if" in rule.get("evaluate", {}):
            for cid in rule["checks"]:
                assert catalogue[cid].can_settle, f"{rule['id']}: {cid}"


def test_checks_match_the_rule_obligation(pack):
    catalogue = checks()
    for rule in pack["rules"]:
        for cid in rule["checks"]:
            assert catalogue[cid].obligation_type == rule["core_obligation"], f"{rule['id']}: {cid}"


def test_transfer_lists(pack):
    params = rules(pack)["eu-gdpr/A44-46"]["parameters"]
    eea = params["eea_countries"]
    assert len(eea) == len(set(eea)) == 30
    assert {"IS", "LI", "NO"} <= set(eea)
    adequacy = params["adequacy"]
    assert adequacy["verified"] == "text_extraction"
    assert "BR" in adequacy["countries"]
    assert not set(adequacy["countries"]) & set(eea)
