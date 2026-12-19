"""Retention schedule against the storage, and locks that refuse erasure (Evidentia part 2, idea 9)."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml
from _reports import row, sample_report

from evidex import retention as rt
from evidex._records import RecordError
from evidex.discover.readers.terraform import read_terraform
from evidex.inventory import load_inventory, validate_inventory
from evidex.report import validate_report
from evidex.report.html import render_html

ROOT = Path(__file__).resolve().parent.parent
SCHEDULE = Path(__file__).resolve().parent / "fixtures" / "retention" / "hireflow.yaml"
INVENTORY = ROOT / "examples" / "hireflow" / "inventory.yaml"


def inv(ttl=None, lock=None) -> dict:
    doc = load_inventory(INVENTORY)
    s3 = next(s for s in doc["stores"] if s["id"] == "s3_cvs")
    s3["ttl_days"], s3["erasure_lock"] = ttl, lock
    validate_inventory(doc)
    return doc


def states(rows) -> dict:
    return {(r["category"], r["store"]): r for r in rows}


def test_schedule_loads():
    s = rt.load_schedule(SCHEDULE)
    assert [c["category"] for c in s["categories"]][:2] == ["cv_document", "contact_details"]
    assert s["categories"][2]["starts"] == "after the job closes"
    assert s["categories"][0]["starts"] == "collection"


@pytest.mark.parametrize(
    "change, words",
    [
        ({"period_days": -1}, "whole number"),
        ({"period_days": "six months"}, "whole number"),
        ({"confirmed_by": "X", "confirmed_on": None}, "together"),
        ({"surprise": 1}, "unknown key"),
        ({"basis": None}, "basis"),
        ({"erasure_exceptions": "legal claims"}, "list"),
    ],
)
def test_bad_entries_are_refused(tmp_path, change, words):
    doc = yaml.safe_load(SCHEDULE.read_text())
    doc["categories"][0].update(change)
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(RecordError, match=words):
        rt.load_schedule(p)


def test_a_category_twice_is_refused(tmp_path):
    doc = yaml.safe_load(SCHEDULE.read_text())
    doc["categories"].append(dict(doc["categories"][0]))
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(RecordError, match="listed twice"):
        rt.load_schedule(p)


@pytest.mark.parametrize(
    "ttl, state",
    [(None, "no_expiry_seen"), (180, "matches"), (400, "expiry_longer"), (30, "expiry_shorter")],
)
def test_each_state_of_the_expiry(ttl, state):
    rows = states(rt.compare(rt.load_schedule(SCHEDULE), inv(ttl=ttl)))
    assert rows[("cv_document", "s3_cvs")]["state"] == state


def test_one_sided_categories_and_other_starts():
    rows = states(rt.compare(rt.load_schedule(SCHEDULE), inv()))
    assert rows[("interview_notes", "pg_main")]["state"] == "different_start"
    assert rows[("assessment_score", None)]["state"] == "not_scheduled"
    assert rows[("old_payroll", None)]["state"] == "not_in_inventory"
    assert "not confirmed" in rows[("contact_details", "pg_main")]["text"]


def test_a_lock_longer_than_the_period_is_an_erasure_conflict():
    lock = {"kind": "object_lock", "mode": "COMPLIANCE", "days": 2555}
    r = states(rt.compare(rt.load_schedule(SCHEDULE), inv(ttl=180, lock=lock)))[("cv_document", "s3_cvs")]
    assert (r["state"], r["lock"], r["erasure_conflict"]) == ("matches", "longer_than_period", True)
    assert "a lawyer checks" in r["text"]  # the schedule names an exception for this category
    short = {"kind": "object_lock", "mode": "GOVERNANCE", "days": 30}
    r = states(rt.compare(rt.load_schedule(SCHEDULE), inv(ttl=180, lock=short)))[("cv_document", "s3_cvs")]
    assert (r["lock"], r["erasure_conflict"]) == ("within_period", False)
    unread = {"kind": "object_lock", "mode": "COMPLIANCE", "days": None}
    r = states(rt.compare(rt.load_schedule(SCHEDULE), inv(ttl=180, lock=unread)))[("cv_document", "s3_cvs")]
    assert r["lock"] == "length_unknown" and "could not be read" in r["text"]


def test_a_legal_hold_with_no_exception_says_erasure_cannot_be_met(tmp_path):
    doc = yaml.safe_load(SCHEDULE.read_text())
    doc["categories"][0]["erasure_exceptions"] = []
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(doc))
    lock = {"kind": "legal_hold", "mode": "legal_hold", "days": None, "legal_hold": True}
    r = states(rt.compare(rt.load_schedule(p), inv(ttl=180, lock=lock)))[("cv_document", "s3_cvs")]
    assert r["lock"] == "legal_hold" and "could not be met" in r["text"]


def test_apply_adds_notes_and_never_changes_a_result():
    report = sample_report()
    before = {f["rule_id"]: f["result"] for f in report["findings"]}
    lock = {"kind": "object_lock", "mode": "COMPLIANCE", "days": 2555}
    rt.apply_schedule(report, rt.load_schedule(SCHEDULE), inv(ttl=400, lock=lock))
    validate_report(report)
    assert {f["rule_id"]: f["result"] for f in report["findings"]} == before
    reasons = " ".join(row(report, "eu-gdpr/A5-1-e")["review_reasons"])
    assert "longer than the 180 days" in reasons and "refuses deletion" in reasons
    assert "matches" not in reasons
    html = render_html(report)
    assert "Retention schedule against the storage" in html
    assert any("refuse deletion" in line for line in rt.summary_lines(report["retention_schedule"]))


def test_terraform_reads_object_locks_and_holds(tmp_path):
    (tmp_path / "main.tf").write_text(
        textwrap.dedent(
            """
            resource "aws_s3_bucket" "cvs" {
              bucket              = "cvs"
              object_lock_enabled = true
            }
            resource "aws_s3_bucket_object_lock_configuration" "cvs" {
              bucket = aws_s3_bucket.cvs.id
              rule {
                default_retention {
                  mode  = "COMPLIANCE"
                  years = 7
                }
              }
            }
            resource "aws_s3_bucket" "held" { bucket = "h" }
            resource "aws_s3_object" "one" {
              bucket                        = aws_s3_bucket.held.id
              key                           = "a"
              object_lock_legal_hold_status = "ON"
            }
            resource "aws_s3_bucket" "plain" { bucket = "p" }
            resource "google_storage_bucket" "g" {
              location = "EUROPE-WEST3"
              retention_policy {
                retention_period = 86401
                is_locked        = true
              }
            }
            variable "keep" {}
            resource "google_storage_bucket" "v" {
              location = "EUROPE-WEST3"
              retention_policy {
                retention_period = var.keep
              }
            }
            resource "google_storage_bucket" "e" {
              location                 = "EUROPE-WEST3"
              default_event_based_hold = true
            }
            """
        )
    )
    stores = {s.id: s for s in read_terraform(tmp_path).stores}
    assert stores["cvs"].erasure_lock == {"kind": "object_lock", "mode": "COMPLIANCE", "days": 2555}
    assert "main.tf" in stores["cvs"].notes["erasure_lock"]
    assert stores["held"].erasure_lock["legal_hold"] is True
    assert stores["plain"].erasure_lock is None
    assert stores["g"].erasure_lock == {"kind": "retention_policy", "mode": "locked", "days": 2}
    assert stores["e"].erasure_lock["mode"] == "event_based_hold"
    # A policy whose length is a variable with no value is still a lock, of unknown length.
    assert stores["v"].erasure_lock == {"kind": "retention_policy", "mode": "unlocked", "days": None}
    assert "could not be read" in stores["v"].notes["erasure_lock"]


def test_bundle_needs_the_schedule_the_report_used(tmp_path):
    from evidex.bundle import BundleError, _check_retention

    report = sample_report()
    rt.apply_schedule(report, rt.load_schedule(SCHEDULE), inv(ttl=180))
    with pytest.raises(BundleError, match="--retention"):
        _check_retention(report, [])
    _check_retention(report, [SCHEDULE])
    doc = yaml.safe_load(SCHEDULE.read_text())
    doc["categories"][0]["period_days"] = 90
    other = tmp_path / "r.yaml"
    other.write_text(yaml.safe_dump(doc))
    with pytest.raises(BundleError, match="cv_document differs"):
        _check_retention(report, [other])
