"""Accepted-risk records: shown as accepted risk, never as passed; lapse on new facts; expire."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest
import yaml
from _reports import row, sample_report, set_result, write

from evidex._records import RecordError
from evidex.acceptances import (
    acceptance_warnings,
    add_to_file,
    apply_acceptances,
    is_accepted,
    load_acceptances,
    new_acceptance,
)
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.diff import diff_reports
from evidex.report.html import render_html
from evidex.report.sarif import to_sarif


def _accept(tmp_path, report, rule="eu-gdpr/A22", on="2026-12-18", by="2027-03-31"):
    entry = new_acceptance(
        report,
        rule,
        accepted_by="Dana Lee",
        role="Data protection officer",
        reason="Manual review of every rejection until the new step ships.",
        review_by=dt.date.fromisoformat(by),
        accepted_on=dt.date.fromisoformat(on),
    )
    path = tmp_path / "acceptances.yaml"
    add_to_file(path, entry)
    return path


def test_accepted_row_keeps_its_result_and_counts(tmp_path):
    r = sample_report()
    before = copy.deepcopy(r["summary_by_law"])
    apply_acceptances(r, load_acceptances([_accept(tmp_path, r)]))
    validate_report(r)
    f = row(r, "eu-gdpr/A22")
    assert f["result"] == "failed"
    assert f["accepted_risk"]["status"] == "accepted"
    assert is_accepted(f)
    assert r["summary_by_law"] == before
    assert r["risk_acceptances"][0]["status"] == "accepted"


def test_acceptance_lapses_when_the_facts_change(tmp_path):
    r = sample_report()
    path = _accept(tmp_path, r)
    later = sample_report("2027-01-10")
    row(later, "eu-gdpr/A22")["evidence"].append({"fact_id": "stores/new_bucket", "locator": "infra/s3.tf:9"})
    apply_acceptances(later, load_acceptances([path]))
    f = row(later, "eu-gdpr/A22")
    assert f["accepted_risk"]["status"] == "lapsed"
    assert not is_accepted(f)
    assert any("lapsed" in w for w in acceptance_warnings(later))


def test_acceptance_expires_after_its_review_date(tmp_path):
    path = _accept(tmp_path, sample_report())
    late = sample_report("2027-04-01")
    apply_acceptances(late, load_acceptances([path]))
    assert row(late, "eu-gdpr/A22")["accepted_risk"]["status"] == "expired"


def test_due_soon_is_warned(tmp_path):
    path = _accept(tmp_path, sample_report())
    r = sample_report("2027-03-20")
    apply_acceptances(r, load_acceptances([path]))
    assert row(r, "eu-gdpr/A22")["accepted_risk"]["status"] == "accepted"
    assert any("due for review" in w for w in acceptance_warnings(r))


def test_a_fixed_row_needs_no_acceptance(tmp_path):
    path = _accept(tmp_path, sample_report())
    r = set_result(sample_report("2027-01-10"), "eu-gdpr/A22", "passed")
    apply_acceptances(r, load_acceptances([path]))
    assert "accepted_risk" not in row(r, "eu-gdpr/A22")
    assert r["risk_acceptances"][0]["status"] == "not_needed"


def test_only_failed_or_review_rows_can_be_accepted(tmp_path):
    with pytest.raises(RecordError, match="only failed or needs-review"):
        _accept(tmp_path, sample_report(), rule="eu-gdpr/A13")


@pytest.mark.parametrize(
    "change,message",
    [
        ({"review_by": "2028-06-01"}, "at most 365 days"),
        ({"review_by": "2026-12-01"}, "must be after"),
        ({"reason": "ok"}, "say why"),
        ({"facts_fingerprint": "abc"}, "copy it from the report"),
        ({"surprise": 1}, "unknown key"),
        ({"accepted_by": ""}, "accepted_by: missing"),
    ],
)
def test_bad_records_are_refused(tmp_path, change, message):
    r = sample_report()
    entry = new_acceptance(
        r,
        "eu-gdpr/A22",
        accepted_by="Dana",
        role="DPO",
        reason="A sentence long enough.",
        review_by=dt.date(2027, 3, 1),
        accepted_on=dt.date(2026, 12, 18),
    )
    entry.update(change)
    entry.pop("id")
    path = tmp_path / "a.yaml"
    path.write_text(yaml.safe_dump({"evidex_acceptances": 1, "acceptances": [entry]}), encoding="utf-8")
    with pytest.raises(RecordError, match=message):
        load_acceptances([path])


def test_two_records_for_one_rule_are_refused(tmp_path):
    r = sample_report()
    _accept(tmp_path, r)
    with pytest.raises(RecordError, match="already has an acceptance"):
        _accept(tmp_path, r)


def test_views_show_accepted_risk(tmp_path):
    r = sample_report()
    apply_acceptances(r, load_acceptances([_accept(tmp_path, r)]))
    html = render_html(r)
    assert "Accepted risk" in html and "Dana Lee" in html
    sarif = to_sarif(r)
    res = next(x for x in sarif["runs"][0]["results"] if x["ruleId"] == "eu-gdpr/A22")
    assert res["suppressions"][0]["status"] == "accepted"
    assert res["kind"] == "fail"


def test_html_escapes_the_reason(tmp_path):
    r = sample_report()
    entry = new_acceptance(
        r,
        "eu-gdpr/A22",
        accepted_by="<script>x</script>",
        role="DPO",
        reason="<img src=x onerror=alert(1)> long enough",
        review_by=dt.date(2027, 3, 1),
        accepted_on=dt.date(2026, 12, 18),
    )
    add_to_file(tmp_path / "a.yaml", entry)
    apply_acceptances(r, load_acceptances([tmp_path / "a.yaml"]))
    html = render_html(r)
    assert "<script>x" not in html and "<img src=x" not in html


def test_diff_names_a_change_in_acceptance(tmp_path):
    old = sample_report()
    new = copy.deepcopy(old)
    apply_acceptances(new, load_acceptances([_accept(tmp_path, old)]))
    d = diff_reports(old, new)
    change = next(c for c in d["findings"] if c["rule_id"] == "eu-gdpr/A22")
    assert any("Accepted risk" in x for x in change["details"])


def test_accept_command_writes_a_record(tmp_path, capsys):
    rep = write(sample_report(), tmp_path / "report.json")
    out = tmp_path / "acc.yaml"
    code = main(
        [
            "accept",
            "--report",
            str(rep),
            "--rule",
            "eu-gdpr/A22",
            "--by",
            "Dana Lee",
            "--role",
            "DPO",
            "--reason",
            "Manual review until March.",
            "--review-by",
            "2027-03-01",
            "--on",
            "2026-12-18",
            "--file",
            str(out),
        ]
    )
    assert code == 0, capsys.readouterr().err
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["acceptances"][0]["facts_fingerprint"].startswith("sha256:")
    assert json.loads(rep.read_text())["findings"][0]["result"] == "failed"  # the report is not changed


def test_a_report_older_than_the_decision_is_not_covered(tmp_path):
    path = _accept(tmp_path, sample_report(), on="2026-12-18")
    old = sample_report("2026-12-01")
    apply_acceptances(old, load_acceptances([path]))
    validate_report(old)
    assert row(old, "eu-gdpr/A22")["accepted_risk"]["status"] == "not_yet_given"
    assert not is_accepted(row(old, "eu-gdpr/A22"))


def test_old_and_new_id_records_for_one_row_count_once(tmp_path):
    r = sample_report()
    r["renamed_rules"] = [
        {
            "law": "eu-gdpr",
            "from": "eu-gdpr/A22-old",
            "to": "eu-gdpr/A22",
            "date": "2026-12-01",
            "reason": "x",
        }
    ]
    new = new_acceptance(
        r,
        "eu-gdpr/A22",
        accepted_by="Dana Lee",
        role="DPO",
        reason="Manual review of every rejection until the new step ships.",
        review_by=dt.date(2027, 3, 31),
        accepted_on=dt.date(2026, 12, 18),
    )
    old = {**new, "id": "ar-old", "rule": "eu-gdpr/A22-old"}
    p = tmp_path / "a.yaml"
    p.write_text(yaml.safe_dump({"evidex_acceptances": 1, "acceptances": [new, old]}), encoding="utf-8")
    apply_acceptances(r, load_acceptances([p]))
    validate_report(r)
    assert [a["status"] for a in r["risk_acceptances"]] == ["accepted", "duplicate"]
    assert row(r, "eu-gdpr/A22")["accepted_risk"]["record"] == new["id"]
