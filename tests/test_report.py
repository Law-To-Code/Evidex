import copy

import pytest

from evidex._files import ValidationFailed, load_document
from evidex.report import READING_RULES, validate_report


@pytest.fixture
def sample(fixtures):
    return load_document(fixtures / "reports" / "hireflow-sample.json")


def test_sample_report_is_valid(sample):
    validate_report(sample)


def test_reading_rules_are_required(sample):
    broken = copy.deepcopy(sample)
    broken["reading_rules"] = ["x", "y", "z"]
    with pytest.raises(ValidationFailed, match="reading_rules"):
        validate_report(broken)
    assert len(READING_RULES) == 4


def test_passed_needs_evidence(sample):
    broken = copy.deepcopy(sample)
    finding = broken["findings"][0]
    finding.update(result="passed", evidence=[])
    with pytest.raises(ValidationFailed):
        validate_report(broken)


def test_needs_review_needs_a_question(sample):
    broken = copy.deepcopy(sample)
    broken["findings"][1]["review_question"] = None
    with pytest.raises(ValidationFailed):
        validate_report(broken)


def test_failed_needs_a_gap(sample):
    broken = copy.deepcopy(sample)
    broken["findings"][0]["gap"] = ""
    with pytest.raises(ValidationFailed):
        validate_report(broken)
