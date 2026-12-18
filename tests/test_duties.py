"""Periodic duties: on time, gapped, overdue or unknown (Evidentia part 2, idea 11)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
import yaml
from _reports import sample_report

from evidex import duties as du
from evidex._records import RecordError
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.html import render_html

SAMPLE = Path(__file__).resolve().parent / "fixtures" / "duties" / "sample.yaml"
ON = dt.date(2026, 12, 18)


def rows(on=ON) -> dict:
    return {d["id"]: d for d in du.check_duties(du.load_duties(SAMPLE), on)}


def test_each_state():
    r = rows()
    assert r["ropa_review"]["state"] == "on_time"
    assert r["ropa_review"]["next_due"] == "2027-10-30"
    assert r["training"]["state"] == "overdue"  # last done 2025-05-01, due 2026-05-01
    assert "days late" in r["training"]["text"]
    assert r["dpia_review"]["state"] == "on_time"  # the 2026-10-01 act names no person
    assert r["dpia_review"]["left_out_no_person"] == 1 and "no person named" in r["dpia_review"]["text"]
    assert r["deletion_job"]["state"] == "unknown"  # the only act is after the check date
    assert r["deletion_job"]["left_out_after_check_date"] == 1


def test_a_long_gap_before_is_gapped_not_on_time():
    r = rows(dt.date(2025, 6, 1))
    # since 2023-01-01 to the first act 2024-06-01 is 517 days against 365
    assert r["training"]["state"] == "gapped"
    assert r["training"]["longest_gap_days"] == 517


def test_the_word_compliant_is_never_used():
    for d in rows().values():
        assert "compliant" not in d["text"].lower()


@pytest.mark.parametrize(
    "change, words",
    [
        ({"every_days": 0}, "1 or more"),
        ({"every_days": "yearly"}, "whole number"),
        ({"basis": None}, "basis"),
        ({"done": [{"date": "soon", "by": "X"}]}, "not a date"),
        ({"done": [{"date": "2026-01-01", "by": "X", "signed": True}]}, "unknown key"),
    ],
)
def test_bad_duties_are_refused(tmp_path, change, words):
    doc = yaml.safe_load(SAMPLE.read_text())
    doc["duties"][0].update(change)
    p = tmp_path / "d.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(RecordError, match=words):
        du.load_duties(p)


def test_in_the_report_and_bundle_check(tmp_path):
    from evidex.bundle import BundleError, _check_duties

    report = sample_report()
    before = [f["result"] for f in report["findings"]]
    du.apply_duties(report, du.load_duties(SAMPLE))
    validate_report(report)
    assert [f["result"] for f in report["findings"]] == before
    assert "Periodic duties" in render_html(report)
    _check_duties(report, [SAMPLE])
    with pytest.raises(BundleError, match="--duties"):
        _check_duties(report, [])
    doc = yaml.safe_load(SAMPLE.read_text())
    doc["duties"][1]["done"].append({"date": "2026-04-01", "by": "HR"})
    p = tmp_path / "d.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(BundleError, match="training differs"):
        _check_duties(report, [p])


def test_command(capsys):
    assert main(["duties", str(SAMPLE), "--on", "2026-12-18"]) == 0
    assert "1 overdue" in capsys.readouterr().out
    assert main(["duties", str(SAMPLE), "--on", "2026-12-18", "--fail-on-overdue"]) == 1


def test_a_duty_never_done_since_it_started_is_overdue():
    duty = {
        "id": "x",
        "title": "Annual audit",
        "every_days": 365,
        "basis": "policy",
        "law": None,
        "article": None,
        "since": dt.date(2024, 1, 1),
        "owner": None,
        "done": [],
    }
    r = du.check_duty(duty, ON)
    assert r["state"] == "overdue" and r["next_due"] == "2024-12-31" and "no act is logged" in r["text"]
    assert du.check_duty({**duty, "since": dt.date(2026, 6, 1)}, ON)["state"] == "unknown"
    assert du.check_duty({**duty, "since": None}, ON)["state"] == "unknown"
