"""SARIF output: failed and needs-review rows, located at the files and lines in their evidence."""

import copy
import json
from pathlib import Path

import pytest

from evidex.cli import main
from evidex.report import load_report
from evidex.report.sarif import to_sarif

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "fixtures" / "reports" / "hireflow-sample.json"


@pytest.fixture()
def sample():
    return load_report(SAMPLE)


def _results(sarif):
    return sarif["runs"][0]["results"]


def test_log_shape(sample):
    sarif = to_sarif(sample)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "evidex"
    assert {r["id"] for r in driver["rules"]} == {"eu-gdpr/A22", "eu-gdpr/A5-1-e"}
    assert "not legal advice" in sarif["runs"][0]["properties"]["disclaimer"]


def test_failed_is_an_error_and_needs_review_is_a_review(sample):
    by_rule = {r["ruleId"]: r for r in _results(to_sarif(sample))}
    assert by_rule["eu-gdpr/A22"]["kind"] == "fail"
    assert by_rule["eu-gdpr/A22"]["level"] == "error"
    assert by_rule["eu-gdpr/A5-1-e"]["kind"] == "review"
    # SARIF allows only level "none" when kind is not "fail".
    assert by_rule["eu-gdpr/A5-1-e"]["level"] == "none"
    assert "needs review" in by_rule["eu-gdpr/A5-1-e"]["message"]["text"]


def test_rule_index_points_at_its_rule(sample):
    sarif = to_sarif(sample)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    for r in _results(sarif):
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]


def test_passed_and_not_applicable_rows_are_left_out(sample):
    report = copy.deepcopy(sample)
    for f in report["findings"]:
        f["result"] = "passed"
    assert _results(to_sarif(report)) == []


def test_relative_locator_becomes_a_repo_path(sample):
    loc = next(r for r in _results(to_sarif(sample)) if r["ruleId"] == "eu-gdpr/A22")["locations"][0]
    phys = loc["physicalLocation"]
    assert phys["artifactLocation"] == {"uri": "svc/screening.py", "uriBaseId": "SRCROOT"}
    assert phys["region"] == {"startLine": 142}


def test_absolute_paths_are_made_relative_to_the_source_root(sample, tmp_path):
    report = copy.deepcopy(sample)
    report["findings"][0]["evidence"][0]["locator"] = f"{tmp_path / 'app' / 'x.py'}:3 (users.email)"
    sarif = to_sarif(report, source_root=tmp_path)
    loc = _results(sarif)[0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"] == {"uri": "app/x.py", "uriBaseId": "SRCROOT"}
    assert loc["message"]["text"] == "users.email"
    assert sarif["runs"][0]["originalUriBaseIds"]["SRCROOT"]["uri"].endswith("/")


def test_absolute_paths_outside_the_root_keep_a_file_uri(sample, tmp_path):
    report = copy.deepcopy(sample)
    report["findings"][0]["evidence"][0]["locator"] = "/elsewhere/x.py:3"
    loc = _results(to_sarif(report, source_root=tmp_path))[0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "file:///elsewhere/x.py"


def test_answers_and_web_pages_go_in_the_message(sample):
    report = copy.deepcopy(sample)
    report["findings"][0]["evidence"] = [
        {**report["findings"][0]["evidence"][0], "locator": "answers.yaml#retention.name"},
        {**report["findings"][0]["evidence"][0], "locator": "https://example.com/privacy"},
    ]
    result = _results(to_sarif(report))[0]
    assert "locations" not in result
    assert "answers.yaml#retention.name" in result["message"]["text"]
    assert "https://example.com/privacy" in result["message"]["text"]


def test_sarif_command(tmp_path, capsys):
    out = tmp_path / "e.sarif"
    assert main(["sarif", str(SAMPLE), "-o", str(out)]) == 0
    assert json.loads(out.read_text())["version"] == "2.1.0"
    assert "2 result(s)" in capsys.readouterr().out


def test_sarif_command_rejects_a_bad_report(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["sarif", str(bad), "-o", str(tmp_path / "e.sarif")]) == 1


def test_evaluate_writes_sarif(opa, tmp_path):
    hire = ROOT / "benchmark" / "hireflow"
    inv = tmp_path / "inventory.yaml"
    assert (
        main(
            [
                "discover",
                "--name",
                "HireFlow",
                "--ddl",
                str(hire / "app" / "db" / "schema.sql"),
                "--code",
                str(hire / "app"),
                "--iac",
                str(hire / "infra"),
                "-o",
                str(inv),
                "--questions",
                str(tmp_path / "q.yaml"),
            ]
        )
        == 0
    )
    sarif_path = tmp_path / "e.sarif"
    args = ["evaluate", "--inventory", str(inv), "--opa", opa, "-o", str(tmp_path / "r.json")]
    assert main([*args, "--sarif", str(sarif_path), "--source-root", str(ROOT)]) == 0
    uris = {
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for r in _results(json.loads(sarif_path.read_text()))
        for loc in r.get("locations", [])
    }
    assert "benchmark/hireflow/app/screening.py" in uris


def test_paths_are_percent_encoded(sample):
    report = copy.deepcopy(sample)
    report["findings"][0]["evidence"][0]["locator"] = "src/ünïcode/100%.py:7"
    uri = _results(to_sarif(report))[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/%C3%BCn%C3%AFcode/100%25.py"


def test_fingerprints_are_stable_and_differ_by_evidence(sample):
    a = _results(to_sarif(sample))
    b = _results(to_sarif(copy.deepcopy(sample)))
    assert [r["partialFingerprints"] for r in a] == [r["partialFingerprints"] for r in b]
    assert len({r["partialFingerprints"]["evidexEvidence/v1"] for r in a}) == len(a)


def test_results_without_a_file_location_are_counted_and_named(sample, tmp_path, capsys):
    report = copy.deepcopy(sample)
    for f in report["findings"]:
        f["evidence"] = [{**f["evidence"][0], "locator": "answers.yaml#retention.name"}]
    sarif = to_sarif(report)
    assert sarif["runs"][0]["properties"]["results_without_location"] == len(_results(sarif))
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report))
    assert main(["sarif", str(path), "-o", str(tmp_path / "e.sarif")]) == 0
    err = capsys.readouterr().err
    assert "GitHub code scanning does not show those" in err
    assert "level 'none'" in err


def test_review_rows_obey_the_sarif_kind_and_level_rule(sample):
    """SARIF 2.1.0 section 3.27.9: if kind is not "fail", level must be "none"."""
    for r in _results(to_sarif(sample)):
        assert r["kind"] in ("fail", "review")
        assert r["level"] == ("error" if r["kind"] == "fail" else "none")
        assert r["message"]["text"]
