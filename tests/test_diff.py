"""`evidex diff`: what changed between two reports, for a person and for CI."""

from __future__ import annotations

import copy
import json

import pytest

from evidex._files import load_document
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.diff import diff_reports, has_changes, should_fail, to_markdown, to_text

PASSED_ROW = {
    "rule_id": "eu-gdpr/A13",
    "law": "eu-gdpr",
    "article": "13",
    "core_obligation": "notice_at_collection",
    "result": "passed",
    "evidence": [{"locator": "answers.yaml#notice", "fact_id": "notice", "confirmed_by": "DPO (2026-12-14)"}],
    "citation_status": "text_extraction",
    "pack_signed_off": False,
}


@pytest.fixture
def old(fixtures):
    report = load_document(fixtures / "reports" / "hireflow-sample.json")
    report["system"] = {"name": "HireFlow", "version": "1.0"}
    for f in report["findings"]:
        f["law"] = "eu-gdpr"  # as evaluate writes it: the pack id
    report["findings"].append(copy.deepcopy(PASSED_ROW))
    return _recount(report)


def _recount(report: dict) -> dict:
    summary: dict = {}
    for f in report["findings"]:
        c = summary.setdefault(f["law"], {"passed": 0, "failed": 0, "needs_review": 0, "not_applicable": 0})
        c[f["result"]] += 1
    report["summary_by_law"] = summary
    validate_report(report)
    return report


def _row(report: dict, rule: str) -> dict:
    return next(f for f in report["findings"] if f["rule_id"] == rule)


def _set(report: dict, rule: str, result: str, **fields) -> dict:
    row = _row(report, rule)
    row["result"] = result
    for k in ("gap", "review_question", "not_applicable_reason"):
        row.pop(k, None)
    row.update(fields)
    return _recount(report)


def _change(diff: dict, rule: str) -> dict:
    return next(c for c in diff["findings"] if c["rule_id"] == rule)


def test_same_report_has_no_changes(old):
    d = diff_reports(old, copy.deepcopy(old))
    assert not has_changes(d) and d["findings"] == [] and d["unchanged_rules"] == 3
    assert "No changes between the two reports." in to_text(d)
    for cond in ("new-failures", "worse", "any-change"):
        assert not should_fail(d, cond)


def test_a_rule_that_starts_failing(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A13", "failed", gap="The notice does not name the DPO.")
    d = diff_reports(old, new)
    c = _change(d, "eu-gdpr/A13")
    assert c["change"] == "new_failure" and c["direction"] == "worse"
    assert (c["old_result"], c["new_result"]) == ("passed", "failed")
    assert c["gap"] == "The notice does not name the DPO."
    assert d["counts"]["new_failure"] == 1 and d["worse"] == 1
    assert should_fail(d, "new-failures") and should_fail(d, "worse") and should_fail(d, "any-change")
    text = to_text(d)
    assert "Now failing:" in text and "eu-gdpr/A13 (Art 13): passed -> failed" in text
    assert text.count("The notice does not name the DPO.") == 1  # said once, not twice
    assert "eu-gdpr: 1 / 1 / 1 / 0 -> 2 / 1 / 0 / 0" in text


def test_a_rule_that_is_fixed(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A22", "passed")
    d = diff_reports(old, new)
    c = _change(d, "eu-gdpr/A22")
    assert c["change"] == "no_longer_failed" and c["direction"] == "better"
    assert c["old_gap"] == _row(old, "eu-gdpr/A22")["gap"]
    assert not should_fail(d, "new-failures") and not should_fail(d, "worse")
    assert should_fail(d, "any-change")
    assert "No longer failing:" in to_text(d) and "Was wrong:" in to_text(d)


def test_a_row_that_moves_to_review_is_worse_but_not_a_new_failure(old):
    new = _set(
        copy.deepcopy(old), "eu-gdpr/A13", "needs_review", review_question="Is the notice clear enough?"
    )
    d = diff_reports(old, new)
    c = _change(d, "eu-gdpr/A13")
    assert c["change"] == "new_review" and c["direction"] == "worse"
    assert not should_fail(d, "new-failures") and should_fail(d, "worse")
    assert "Now need a person to review:" in to_text(d)


def test_failed_to_review_is_no_longer_failing(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A22", "needs_review", review_question="Is a person involved?")
    c = _change(diff_reports(old, new), "eu-gdpr/A22")
    assert c["change"] == "no_longer_failed" and c["direction"] == "better"


def test_review_settled(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A5-1-e", "not_applicable", not_applicable_reason="No data kept.")
    c = _change(diff_reports(old, new), "eu-gdpr/A5-1-e")
    assert c["change"] == "review_settled" and c["direction"] == "better"


def test_same_result_with_changed_evidence_and_confirmation(old):
    new = copy.deepcopy(old)
    row = _row(new, "eu-gdpr/A22")
    row["evidence"][0]["confirmed_by"] = "HireFlow DPO (2026-12-20)"
    row["evidence"].append({"locator": "svc/screening.py:160"})
    row["checks"] = [{"id": "adm.human_review", "outcome": "missing"}]
    d = diff_reports(old, _recount(new))
    c = _change(d, "eu-gdpr/A22")
    assert c["change"] == "details_changed" and c["direction"] == "same"
    assert (
        "Now confirmed by HireFlow DPO (2026-12-20): automated_decisions/auto_reject (svc/screening.py:142)"
        in c["details"]
    )
    assert "New evidence: svc/screening.py:160" in c["details"]
    assert any(x.endswith("Was: not asked. Now: No.") for x in c["details"])
    assert not should_fail(d, "worse") and should_fail(d, "any-change")
    assert "Same result, different details:" in to_text(d)


def test_a_rule_missing_from_the_new_report_is_gone_not_fixed(old):
    new = copy.deepcopy(old)
    new["findings"] = [f for f in new["findings"] if f["rule_id"] != "eu-gdpr/A22"]
    d = diff_reports(old, _recount(new))
    c = _change(d, "eu-gdpr/A22")
    assert c["change"] == "gone" and c["direction"] == "unknown" and c["new_result"] is None
    assert c["why_gone"] == "the rule is no longer in the rule pack"
    assert d["counts"]["no_longer_failed"] == 0
    assert "result unknown, not fixed" in to_text(d)


def test_a_law_not_checked_in_the_new_run(old):
    new = copy.deepcopy(old)
    new["run"]["packs"] = [
        {"id": "vn-pdpl", "version_of_text": "Law 91/2025/QH15", "sign_off_status": "not_signed_off"}
    ]
    new["findings"] = []
    new["scope_decisions"] = []
    d = diff_reports(old, _recount(new))
    assert all(c["change"] == "gone" and c["why_gone"] == "the law was not checked" for c in d["findings"])
    assert any("eu-gdpr was not checked in the new run" in n for n in d["notes"])
    changes = {p["id"]: p["changes"] for p in d["packs"]}
    assert changes == {
        "eu-gdpr": ["law not checked in the new run"],
        "vn-pdpl": ["law checked only in the new run"],
    }
    assert "eu-gdpr: 1 / 1 / 1 / 0 -> not checked" in to_text(d)


def test_different_text_of_the_law_is_flagged(old):
    new = copy.deepcopy(old)
    new["run"]["packs"][0]["version_of_text"] = "OJ L 119, as amended 2027"
    new["run"]["packs"][0]["sign_off_status"] = "signed_off"
    d = diff_reports(old, _recount(new))
    assert any("different texts of eu-gdpr" in n for n in d["notes"])
    assert d["packs"][0]["changes"][:2] == [
        "different text of the law",
        "sign-off: not_signed_off -> signed_off",
    ]
    assert has_changes(d)


def test_same_inventory_means_the_change_came_from_the_pack_or_tool(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A13", "failed", gap="x")
    new["run"]["tool_version"] = "0.2.0"
    d = diff_reports(old, new)
    assert d["same_inventory"]
    assert any("not from the system" in n for n in d["notes"])
    assert any("different versions of Evidex (fixture and 0.2.0)" in n for n in d["notes"])
    new["run"]["inventory_hash"] = "sha256:other"
    assert not any("not from the system" in n for n in diff_reports(old, new)["notes"])


def test_different_systems_and_swapped_order_are_flagged(old):
    new = copy.deepcopy(old)
    new["system"]["name"] = "PayFlow"
    new["run"]["date"] = "2026-12-01"
    notes = diff_reports(old, new)["notes"]
    assert any("different systems: 'HireFlow' and 'PayFlow'" in n for n in notes)
    assert any("old first, then new" in n for n in notes)


def test_scope_change(old):
    new = copy.deepcopy(old)
    new["scope_decisions"][0].update(applies="yes", reason="Office in Germany.", review_question=None)
    d = diff_reports(old, new)
    assert d["scope_changes"] == [
        {"pack": "eu-gdpr", "old": "needs_review", "new": "yes", "reason": "Office in Germany."}
    ]
    assert "Law eu-gdpr applies: needs_review -> yes" in to_text(d)


def test_coverage_and_blind_spot_changes(old):
    new = copy.deepcopy(old)
    new["coverage"]["not_seen"] = ["vendor-side processing", "network traffic"]
    new["coverage"]["checks_not_run"] = ["sec.backup_restore"]
    new["coverage"]["blind_spots"].append(
        {"reader": "code-python", "name": "Python code reader", "cannot_see": ["Go code"]}
    )
    new["coverage"]["blind_spots"][0]["cannot_see"] = ["values", "views"]
    d = diff_reports(old, new)
    cov = d["coverage"]
    assert cov["not_seen"] == {"added": ["network traffic"], "removed": ["batch jobs outside scanned repos"]}
    assert cov["checks_not_run"] == {"added": ["sec.backup_restore"], "removed": []}
    readers = {r["reader"]: r for r in cov["blind_spots"]}
    assert readers["code-python"]["change"] == "reader ran only in the new run"
    assert readers["sql-ddl"]["added"] == ["values", "views"]
    assert should_fail(d, "any-change") and not should_fail(d, "worse")
    text = to_text(d)
    assert (
        "+ not looked at: network traffic" in text
        and "- not looked at: batch jobs outside scanned repos" in text
    )


def test_older_report_without_currency(old):
    new = copy.deepcopy(old)
    new["run"]["packs"][0]["currency"] = {
        "status": "out_of_date",
        "checked_on": "2027-07-01",
        "newest_source_read_on": "2026-12-14",
        "max_source_age_days": 180,
        "warnings": [{"level": "out_of_date", "code": "source_old", "message": "old"}],
    }
    d = diff_reports(old, _recount(new))
    assert d["packs"][0]["changes"] == ["pack up to date: not recorded -> out_of_date"]


def test_markdown_escapes_what_reports_contain(old):
    new = _set(copy.deepcopy(old), "eu-gdpr/A13", "failed", gap="<script>alert(1)</script> | [x](http://e)")
    md = to_markdown(diff_reports(old, new))
    import re

    assert not re.search(r"(?<!\\)<", md) and "\\<script" in md
    assert "\\[x\\](http://e)" in md and "\\|" in md
    assert md.startswith("## Evidex: what changed")


def test_unknown_fail_on_is_refused(old):
    with pytest.raises(ValueError):
        should_fail(diff_reports(old, old), "sometimes")


# --------------------------------------------------------------- command line


def _write(tmp_path, name: str, report: dict) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


def test_cli_text_and_exit_codes(tmp_path, old, capsys):
    a = _write(tmp_path, "old.json", old)
    b = _write(tmp_path, "new.json", _set(copy.deepcopy(old), "eu-gdpr/A13", "failed", gap="Gap."))
    assert main(["diff", a, b]) == 0  # no --fail-on: report only
    assert "Now failing:" in capsys.readouterr().out
    assert main(["diff", a, b, "--fail-on", "new-failures"]) == 1
    assert "condition met" in capsys.readouterr().err
    assert main(["diff", b, a, "--fail-on", "new-failures"]) == 0
    assert main(["diff", a, a, "--fail-on", "any-change"]) == 0


def test_cli_json_and_markdown_to_a_file(tmp_path, old, capsys):
    a = _write(tmp_path, "old.json", old)
    b = _write(tmp_path, "new.json", _set(copy.deepcopy(old), "eu-gdpr/A22", "passed"))
    out = tmp_path / "diff.json"
    assert main(["diff", a, b, "--format", "json", "-o", str(out)]) == 0
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["diff_version"] == 1 and d["counts"]["no_longer_failed"] == 1
    md = tmp_path / "diff.md"
    assert main(["diff", a, b, "--format", "markdown", "-o", str(md)]) == 0
    assert "### No longer failing" in md.read_text(encoding="utf-8")


def test_cli_bad_report_exits_2(tmp_path, old, capsys):
    a = _write(tmp_path, "old.json", old)
    broken = copy.deepcopy(old)
    del broken["coverage"]
    b = _write(tmp_path, "new.json", broken)
    assert main(["diff", a, b]) == 2
    assert "diff:" in capsys.readouterr().err
    assert main(["diff", a, str(tmp_path / "missing.json")]) == 2


def test_cli_diff_of_two_real_runs(opa, tmp_path, capsys):
    """Evaluate HireFlow, make its CV bucket private, evaluate again, and compare."""
    import yaml

    assert main(["demo", "--out", str(tmp_path / "demo"), "--opa", opa]) == 0  # confirmed inventory
    confirmed = tmp_path / "demo" / "inventory.yaml"
    inv = yaml.safe_load(confirmed.read_text(encoding="utf-8"))
    first = tmp_path / "r1.json"
    common = ["--pack", "packs/eu-gdpr.yaml", "--date", "2026-12-14", "--opa", opa]
    assert main(["evaluate", "--inventory", str(confirmed), *common, "-o", str(first)]) == 0
    for store in inv["stores"]:
        store["public"] = False
    fixed = tmp_path / "inventory.yaml"
    fixed.write_text(yaml.safe_dump(inv), encoding="utf-8")
    second = tmp_path / "r2.json"
    assert main(["evaluate", "--inventory", str(fixed), *common, "-o", str(second)]) == 0
    capsys.readouterr()
    assert main(["diff", str(first), str(second), "--fail-on", "worse"]) == 0
    out = capsys.readouterr().out
    assert "eu-gdpr/A32 (Art 32): failed -> needs review" in out
    assert "Inventory: changed between the runs." in out
    assert main(["diff", str(second), str(first), "--fail-on", "worse"]) == 1
