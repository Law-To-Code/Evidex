"""Crosswalks between laws (Evidentia part 2, idea 8)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from _reports import row, sample_report

from evidex import crosswalk as cx
from evidex._records import RecordError
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.html import render_html

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = Path(__file__).resolve().parent / "fixtures" / "crosswalks" / "sample.yaml"


def bad(tmp_path, **change) -> Path:
    doc = yaml.safe_load(SAMPLE.read_text())
    for k, v in change.items():
        if k == "link":
            doc["links"].append(v)
        else:
            doc[k] = v
    p = tmp_path / "cw.yaml"
    p.write_text(yaml.safe_dump(doc))
    return p


def test_sample_loads_and_counts_reviews():
    cw = cx.load_crosswalk(SAMPLE)
    assert cx.summary(cw) == {"links": 5, "reviewed": 1, "not_reviewed": 4, "no_counterpart": 2}


def test_reverse_turns_relationships_and_keeps_confidence():
    back = cx.reverse(cx.load_crosswalk(SAMPLE))
    assert back["from"]["law"] == "xx-sample"
    by = {(x["from"], x["to"]): x for x in back["links"]}
    assert by[("12a", "5(1)(e)")]["relationship"] == "superset"
    assert by[("12a", "5(1)(e)")]["confidence"] == "medium"
    assert by[("20", "33")]["relationship"] == "stricter"
    assert by[("30", None)]["relationship"] == "no_counterpart"
    assert cx.reverse(back)["links"] == cx.load_crosswalk(SAMPLE)["links"]


def test_every_relationship_turns_back_to_itself():
    for rel, rev in cx.REVERSE.items():
        assert cx.REVERSE[rev] == rel


@pytest.mark.parametrize(
    "link, words",
    [
        (
            {"from": "200", "to": "1", "relationship": "related", "confidence": "low"},
            "article 200 does not exist",
        ),
        (
            {"from": "1", "to": "31", "relationship": "related", "confidence": "low"},
            "does not exist in xx-sample",
        ),
        ({"from": "1", "to": "2", "relationship": "partial", "confidence": "low"}, "relationship"),
        ({"from": "1", "to": "2", "relationship": "related", "confidence": "sure"}, "confidence"),
        ({"from": "1", "to": "2", "relationship": "no_counterpart", "confidence": "low"}, "one side only"),
        ({"from": "1", "to": None, "relationship": "related", "confidence": "low"}, "name both"),
        (
            {"from": "1", "to": "2", "relationship": "related", "confidence": "low", "reviewed_by": "X"},
            "together",
        ),
        ({"from": "13", "to": "11", "relationship": "equivalent", "confidence": "high"}, None),
    ],
)
def test_bad_links_are_refused(tmp_path, link, words):
    p = bad(tmp_path, link=link)
    if words is None:  # the same link with other review fields is a duplicate
        with pytest.raises(RecordError, match="listed twice"):
            cx.load_crosswalk(p)
        return
    with pytest.raises(RecordError, match=words):
        cx.load_crosswalk(p)


def test_counterparts_of_ranges_and_clauses():
    cw = cx.load_crosswalk(SAMPLE)
    assert [x["to"] for x in cx.counterparts(cw, "5")] == ["12a"]
    assert [x["to"] for x in cx.counterparts(cw, "13-14")] == ["11"]
    assert cx.counterparts(cw, "44-46") == []


def test_report_shows_counterparts_without_changing_results():
    report = sample_report()
    before = {f["rule_id"]: f["result"] for f in report["findings"]}
    cx.apply_crosswalk(report, cx.load_crosswalk(SAMPLE))
    validate_report(report)
    assert {f["rule_id"]: f["result"] for f in report["findings"]} == before
    c = row(report, "eu-gdpr/A13")["counterparts"][0]
    assert c["reviewed"] is True and "reviewed by Test Lawyer" in c["text"]
    assert report["crosswalks"][0]["not_reviewed"] == 4
    assert "The same duty in other laws" in render_html(report)


def test_cli(capsys):
    assert main(["crosswalk", str(SAMPLE), "--article", "5(1)(e)", "--reverse"]) == 0
    assert main(["crosswalk", str(SAMPLE), "--article", "12a", "--reverse"]) == 0
    out = capsys.readouterr().out
    assert "covers all of, and more than," in out and "NOT reviewed" in out


def test_shipped_crosswalks_all_load():
    for p in sorted((ROOT / "crosswalks").glob("*.yaml")):
        cx.load_crosswalk(p)
