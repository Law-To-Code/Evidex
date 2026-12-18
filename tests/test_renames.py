"""Renamed rule ids: an old id keeps working, with a warning, and is never reused."""

from __future__ import annotations

import copy
import datetime as dt
from pathlib import Path

import pytest
from _reports import recount, row, sample_report

from evidex import plan as fp
from evidex.acceptances import (
    acceptance_warnings,
    add_to_file,
    apply_acceptances,
    load_acceptances,
    new_acceptance,
)
from evidex.imports import apply_imports
from evidex.packs import binding_errors, load_pack
from evidex.renames import pack_renames, resolve
from evidex.report import validate_report
from evidex.report.diff import diff_reports
from evidex.report.ids import add_ids, finding_id

ROOT = Path(__file__).resolve().parent.parent
OLD, NEW = "eu-gdpr/A22-old", "eu-gdpr/A22"
RENAME = {"law": "eu-gdpr", "from": OLD, "to": NEW, "date": "2026-12-01", "reason": "Split into two rules."}


@pytest.fixture(scope="module")
def pack():
    return load_pack(ROOT / "packs" / "eu-gdpr.yaml")


def old_report(date="2026-11-20"):
    r = sample_report(date)
    f = row(r, NEW)
    f.pop("finding_id", None)
    f.pop("facts_fingerprint", None)
    f["rule_id"] = OLD
    add_ids(f)
    return recount(r)


def new_report(date="2026-12-18"):
    r = sample_report(date)
    r["renamed_rules"] = [dict(RENAME)]
    validate_report(r)
    return r


def test_a_rename_must_point_from_a_gone_id_to_a_current_rule(pack):
    p = copy.deepcopy(pack)
    p["renamed_rules"] = [{"from": "eu-gdpr/A13", "to": "eu-gdpr/A22", "date": "2026-12-01"}]
    assert any("never reuse an old id" in e for e in binding_errors(p))
    p["renamed_rules"] = [{"from": "eu-gdpr/OLD", "to": "eu-gdpr/NOPE", "date": "2026-12-01"}]
    assert any("not a rule in this pack" in e for e in binding_errors(p))
    p["renamed_rules"] = [{"from": "other/OLD", "to": "eu-gdpr/A22", "date": "2026-12-01"}]
    assert any("must start with eu-gdpr/" in e for e in binding_errors(p))
    p["renamed_rules"] = [{"from": "eu-gdpr/OLD", "to": "eu-gdpr/A22", "date": "2026-12-01"}] * 2
    assert any("renamed twice" in e for e in binding_errors(p))


def test_a_good_rename_is_accepted_and_copied_for_the_report(pack):
    p = copy.deepcopy(pack)
    p["renamed_rules"] = [{"from": OLD, "to": NEW, "date": dt.date(2026, 12, 1)}]
    assert binding_errors(p) == []
    assert pack_renames(p) == [{"law": "eu-gdpr", "from": OLD, "to": NEW, "date": "2026-12-01"}]


def test_resolve():
    r = new_report()
    assert resolve(r, NEW) == (NEW, None)
    assert resolve(r, OLD) == (NEW, RENAME)
    assert resolve(r, "eu-gdpr/unknown") == ("eu-gdpr/unknown", None)


def test_an_acceptance_under_the_old_id_still_covers_the_row(tmp_path):
    old = old_report()
    entry = new_acceptance(
        old, OLD, accepted_by="Dana Lee", role="DPO", reason="Manual review for now.",
        review_by=dt.date(2027, 3, 31), accepted_on=dt.date(2026, 11, 20),
    )  # fmt: skip
    path = tmp_path / "acceptances.yaml"
    add_to_file(path, entry)
    r = new_report()
    apply_acceptances(r, load_acceptances([path]))
    validate_report(r)
    item = r["risk_acceptances"][0]
    assert item["status"] == "accepted" and item["renamed_to"] == NEW
    assert row(r, NEW)["accepted_risk"]["status"] == "accepted"
    assert "update it to eu-gdpr/A22" in item["note"]
    assert any("is now eu-gdpr/A22" in w for w in acceptance_warnings(r))


def test_without_the_rename_the_old_acceptance_covers_nothing(tmp_path):
    old = old_report()
    entry = new_acceptance(
        old, OLD, accepted_by="Dana Lee", role="DPO", reason="Manual review for now.",
        review_by=dt.date(2027, 3, 31), accepted_on=dt.date(2026, 11, 20),
    )  # fmt: skip
    path = tmp_path / "acceptances.yaml"
    add_to_file(path, entry)
    r = sample_report()
    apply_acceptances(r, load_acceptances([path]))
    assert r["risk_acceptances"][0]["status"] == "no_such_rule"


def test_a_plan_item_moves_to_the_new_rule_and_keeps_its_history():
    plan = fp.new_plan("HireFlow")
    fp.update_plan(plan, old_report())
    item = next(i for i in plan["items"] if i["rule"] == OLD)
    item["owner"] = "Sam"
    changes = fp.update_plan(plan, new_report())
    moved = next(i for i in plan["items"] if i["rule"] == NEW)
    assert moved is item and moved["owner"] == "Sam"
    assert moved["id"] == finding_id(row(new_report(), NEW))
    assert any("rule renamed" in c for c in changes)
    assert any("renamed" in h["event"] for h in moved["history"])
    assert len([i for i in plan["items"] if i["rule"] in (OLD, NEW)]) == 1


def test_imported_findings_linked_to_the_old_id_are_shown_with_the_new_rule():
    doc = {
        "items": [
            {"id": "imp-0123456789abcdef", "tool": "scanner", "tool_rule": "TLS", "status": "linked",
             "linked_to": OLD, "linked_by": "Sam", "role": "Engineer", "linked_on": "2026-11-20"},
        ]
    }  # fmt: skip
    r = apply_imports(new_report(), doc)
    validate_report(r)
    assert row(r, NEW)["supporting_imports"][0]["id"] == "imp-0123456789abcdef"
    assert r["imported_findings"]["linked_to_renamed_rule"] == ["imp-0123456789abcdef"]
    assert "renamed" in r["imported_findings"]["note"]


def test_diff_compares_the_old_and_new_id_as_one_rule():
    d = diff_reports(old_report(), new_report())
    assert not [c for c in d["findings"] if c["rule_id"] in (OLD, NEW)]
    assert any("renamed to eu-gdpr/A22" in n for n in d["notes"])
