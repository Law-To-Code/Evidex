"""The regime block: facts about a law as a whole, kept apart from the rules."""

import copy
from pathlib import Path

import pytest

from evidex._files import ValidationFailed
from evidex.cli import main
from evidex.packs import load_pack, validate_pack
from evidex.packs.regime import article_ref, compare_text, fact_lines

ROOT = Path(__file__).resolve().parent.parent
GDPR = ROOT / "packs" / "eu-gdpr.yaml"


@pytest.fixture(scope="module")
def gdpr():
    return load_pack(GDPR)


def test_every_shipped_pack_has_a_regime(root):
    for path in sorted((root / "packs").glob("*.yaml")):
        assert load_pack(path).get("regime"), f"{path.name} has no regime block"


def test_gdpr_regime_facts(gdpr):
    regime = gdpr["regime"]
    assert regime["breach_notification"]["to_regulator"]["deadline_hours"] == 72
    assert regime["breach_notification"]["to_regulator"]["citation"]["article"] == "33"
    assert {r["right"] for r in regime["subject_rights"]} >= {"access", "erasure", "portability", "complaint"}


def test_regime_facts_do_not_claim_the_official_text(gdpr):
    """The regime was compared with a reproduction of the text by a computer, not read by a person
    in the Official Journal, so no citation may claim `official_text`."""
    regime = gdpr["regime"]
    citations = [r["citation"] for r in regime["subject_rights"]]
    for value in regime.values():
        if isinstance(value, dict) and "citation" in value:
            citations.append(value["citation"])
    citations += [v["citation"] for v in regime["breach_notification"].values()]
    assert citations and all(c["verified"] == "text_extraction" for c in citations)
    assert all(str(c["verified_on"]) == "2026-12-16" for c in citations)


@pytest.mark.parametrize(
    "breakage",
    [
        lambda r: r.pop("regulator"),
        lambda r: r["subject_rights"].append(
            {"right": "to_be_happy", "citation": {"article": "1", "verified": "unverified"}}
        ),
        lambda r: r["fines"].update(summary=""),
        lambda r: r["fines"]["citation"].update(verified="probably"),
        lambda r: r["breach_notification"]["to_regulator"].update(deadline_hours=-1),
        lambda r: r.update(favourite_colour="blue"),
    ],
)
def test_bad_regimes_are_rejected(gdpr, breakage):
    pack = copy.deepcopy(gdpr)
    breakage(pack["regime"])
    with pytest.raises(ValidationFailed):
        validate_pack(pack)


def test_article_refs():
    assert article_ref({"article": "33", "clause": "1"}) == "Art 33(1)"
    assert article_ref({"article": "2", "clause": "2(c)"}) == "Art 2(2)(c)"
    assert article_ref({"article": "30", "clause": "1, 5"}) == "Art 30(1, 5)"
    assert article_ref({"article": "77"}) == "Art 77"


def test_fact_lines_say_how_each_citation_was_checked(gdpr):
    lines = dict(fact_lines(gdpr["regime"]))
    assert "72 hours" in lines["Breach notice to the regulator"]
    assert "Art 33(1), compared by a computer, not yet by a person" in lines["Breach notice to the regulator"]
    assert fact_lines(None) == []


def test_compare_names_packs_without_facts(gdpr, fixtures):
    other = load_pack(fixtures / "packs" / "xx-example.yaml")
    text = compare_text([gdpr, other])
    assert "eu-gdpr: Without undue delay" in text
    assert "No facts recorded for: xx-example" in text
    assert "not legal advice" in text


def test_laws_command(capsys):
    assert main(["laws", str(GDPR)]) == 0
    out = capsys.readouterr().out
    assert "Breach notice to the regulator" in out and "eu-gdpr" in out


def test_report_carries_the_regime(opa, gdpr):
    from evidex.discover.run import discover
    from evidex.eval import evaluate
    from evidex.report.html import render_html

    inv, _ = discover("Demo", ddl=[str(ROOT / "tests" / "fixtures" / "discover" / "hr_schema.sql")])
    report = evaluate(inv, [(gdpr, GDPR)], opa=opa)
    assert report["laws"]["eu-gdpr"] == gdpr["regime"]
    html = render_html(report)
    assert "About the law" in html and "72 hours" in html


def test_gdpr_regime_matches_the_text_on_points_found_in_review(gdpr):
    """Points corrected on 2026-12-16 after comparing each summary with the text as adopted."""
    r = gdpr["regime"]
    assert "One or more" in r["regulator"]["summary"] and "56(1)" in r["regulator"]["summary"]
    assert "courts acting in their judicial capacity" in r["dpo"]["summary"]
    assert "37(4)" in r["dpo"]["summary"] and r["dpo"]["citation"]["clause"] == "1, 4"
    assert "processors" in r["records_of_processing"]["summary"]
    assert r["records_of_processing"]["citation"]["clause"] == "1-2, 5"
    assert "Norway" in r["jurisdiction"] and "Art 3(2)" in r["jurisdiction"]
    assert "whichever is higher" in r["fines"]["summary"] and "83(7)" in r["fines"]["summary"]
    assert "in writing" in r["local_representative"]["summary"]
    thresholds = r["applicability_thresholds"]["citation"]
    assert thresholds["article"] == "2" and thresholds["clause"] == "2"


def test_gdpr_regime_matches_the_text_on_points_found_in_second_check(gdpr):
    """Points tightened on 2026-12-16 after a second, point-by-point check of each article."""
    r = gdpr["regime"]
    auto = next(x for x in r["subject_rights"] if x["right"] == "automated_decision")
    assert "necessary for entering into or performing a contract" in auto["summary"]
    assert "suitable safeguards" in auto["summary"]
    assert "systematic and extensive evaluation" in r["impact_assessment"]["summary"]
    assert "fewer than 250 persons" in r["records_of_processing"]["summary"]
    assert "Chapter IX" in r["fines"]["summary"]
    assert "Art 55" in r["regulator"]["summary"]
    assert "154/2018" in r["jurisdiction"]
