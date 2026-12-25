import re

from evidex.core import CheckOutcome, Result, country_label, obligation_types, regions

# Words that would tie the core to one law. The core must stay jurisdiction-neutral,
# so that GDPR concepts do not become defaults for every other law.
LAW_SPECIFIC = re.compile(
    r"\b(GDPR|DSGVO|PIPL|LGPD|CCPA|CPRA|EU|Union|Member State|"
    r"Art\.?|Article|Section|Regulation \(EU\))\b"
)


def test_core_has_the_fifteen_design_types():
    types = obligation_types()
    assert len(types) == 15
    expected_types = (
        "lawful_basis",
        "notice",
        "retention",
        "cross_border_transfer",
        "automated_decision_making",
    )
    for expected in expected_types:
        assert expected in types


def test_every_type_has_a_question_and_evidence():
    for t in obligation_types().values():
        assert t.question.endswith("?"), t.id
        assert t.evidence_kinds, t.id


def test_core_names_no_law(root):
    text = (root / "src" / "evidex" / "core" / "obligation_types.yaml").read_text(encoding="utf-8")
    hits = LAW_SPECIFIC.findall(text)
    assert not hits, f"core obligation types mention a specific law: {hits}"


def test_results_are_never_yes_no():
    assert {r.value for r in Result} == {"passed", "failed", "needs_review", "not_applicable"}
    assert {c.value for c in CheckOutcome} == {"found", "missing", "unclear", "not_run"}


def test_norway_code_is_not_coerced_to_bool():
    assert country_label("NO") == "Norway (NO)"
    assert regions()["azure"]["norwayeast"] == "NO"
