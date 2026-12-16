"""The HireFlow benchmark: every planted violation is caught, and nothing else fails or passes wrongly."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from evidex.bench import BenchmarkError, load_benchmark, run_benchmark, score_case, summarise

FOLDER = Path(__file__).resolve().parent.parent / "benchmark" / "hireflow"


@pytest.fixture(scope="module")
def result(request):
    opa = request.getfixturevalue("opa")
    return run_benchmark(FOLDER, opa=opa)


def test_every_planted_violation_is_caught_and_nothing_else_fails(result):
    problems = [
        (c["id"], c["mismatches"], [p for p in c["planted"] if not p["caught"]])
        for c in result["case_results"]
        if c["mismatches"] or not all(p["caught"] for p in c["planted"])
    ]
    assert problems == []
    assert result["ok"]
    for rule, e in result["rules"].items():
        assert e["recall"] == 1.0, rule
        assert e["precision"] in (None, 1.0), rule
        assert e["unsafe_passes"] == 0, rule


def test_every_rule_has_a_planted_violation(result):
    assert set(result["rules"]) == {
        "eu-gdpr/A5-1-e",
        "eu-gdpr/A13",
        "eu-gdpr/A22",
        "eu-gdpr/A32",
        "eu-gdpr/A44-46",
    }
    assert all(e["planted"] >= 1 for e in result["rules"].values())


def test_labels_are_marked_unreviewed(result):
    assert result["labels_reviewed"] is False


def test_planted_violations_point_at_real_files():
    bench = load_benchmark(FOLDER)
    for case in bench["cases"]:
        for p in case.get("planted", []):
            assert (FOLDER / p["where"]).is_file(), (case["id"], p["where"])
            assert "PLANTED: " + p["rule"] in (FOLDER / p["where"]).read_text(encoding="utf-8")


def test_near_misses_outnumber_nothing():
    bench = load_benchmark(FOLDER)
    near = [c for c in bench["cases"] if not c.get("planted")]
    assert len(near) >= 10


# ---------------------------------------------------------------- scoring, without OPA

CASE = {
    "id": "x",
    "expected": {"r/1": "failed", "r/2": "needs_review"},
    "planted": [{"rule": "r/1", "result": "failed", "gap_contains": "bucket", "where": "f"}],
}
BENCH = {"benchmark": "b", "law": "r", "cases": [CASE]}


def report(r1: str, r2: str, gap: str = "public bucket") -> dict:
    return {
        "findings": [
            {"rule_id": "r/1", "result": r1, "gap": gap},
            {"rule_id": "r/2", "result": r2, "gap": None},
        ]
    }


def test_score_counts_a_catch():
    s = summarise(BENCH, [score_case(CASE, report("failed", "needs_review"))])
    assert s["ok"] and s["rules"]["r/1"]["recall"] == 1.0 and s["rules"]["r/1"]["precision"] == 1.0


def test_score_counts_a_miss():
    s = summarise(BENCH, [score_case(CASE, report("needs_review", "needs_review"))])
    assert not s["ok"] and s["rules"]["r/1"]["recall"] == 0.0


def test_score_needs_the_right_gap():
    s = summarise(BENCH, [score_case(CASE, report("failed", "needs_review", gap="something else"))])
    assert not s["ok"] and s["rules"]["r/1"]["recall"] == 0.0


def test_score_counts_a_false_failure_and_an_unsafe_pass():
    s = summarise(BENCH, [score_case(CASE, report("failed", "failed"))])
    assert s["rules"]["r/2"]["precision"] == 0.0 and not s["ok"]
    s = summarise(BENCH, [score_case(CASE, report("failed", "passed"))])
    assert s["rules"]["r/2"]["unsafe_passes"] == 1 and not s["ok"]


def test_cases_file_is_checked(tmp_path):
    import yaml

    data = yaml.safe_load((FOLDER / "cases.yaml").read_text(encoding="utf-8"))
    bad = copy.deepcopy(data)
    bad["cases"][1]["planted"][0]["result"] = "passed"
    (tmp_path / "cases.yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="planted"):
        load_benchmark(tmp_path)
    bad = copy.deepcopy(data)
    bad["cases"][1]["id"] = bad["cases"][0]["id"]
    (tmp_path / "cases.yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    with pytest.raises(BenchmarkError, match="unique"):
        load_benchmark(tmp_path)


def test_cli_benchmark(opa, tmp_path, capsys):
    from evidex.cli import main

    out = tmp_path / "bench.json"
    assert main(["benchmark", str(FOLDER), "--opa", opa, "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "labels not yet reviewed by a lawyer" in text and "no false failures" in text
    assert out.is_file()
