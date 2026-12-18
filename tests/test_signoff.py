"""Sign-off steps: order, roles, different people, rejection and the file's version (idea 12)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
import yaml
from _reports import sample_report

from evidex import signoff as sx
from evidex._records import RecordError
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.html import render_html

D1, D2, D3 = dt.date(2026, 12, 18), dt.date(2026, 12, 19), dt.date(2026, 12, 20)


@pytest.fixture()
def flow(tmp_path) -> Path:
    pack = tmp_path / "pack.yaml"
    pack.write_text("pack: 1\n")
    out = tmp_path / "records" / "signoff.yaml"
    out.parent.mkdir()
    sx.start(out, pack, "rule_pack", "Sample pack 1", ["lawyer", "dpo"], "Sam Ortiz", D1)
    return out


def state(path) -> str:
    return sx.status(sx.load_signoff(path))["state"]


def test_two_people_approve_in_order(flow):
    assert state(flow) == "in_progress"
    sx.decide(flow, "step1", "Dana Lee", "lawyer", "approved", D2, None)
    assert state(flow) == "in_progress"
    sx.decide(flow, "step2", "Kim Tran", "dpo", "approved", D3, "fine")
    st = sx.status(sx.load_signoff(flow))
    assert st["state"] == "approved" and st["people"] == ["Dana Lee", "Kim Tran"]
    assert "../pack.yaml" in flow.read_text()


@pytest.mark.parametrize(
    "first, second, words",
    [
        (("step2", "Kim Tran", "dpo"), None, "out of order"),
        (("step1", "Dana Lee", "dpo"), None, "needs the role lawyer"),
        (("step1", "sam  ortiz", "lawyer"), None, "started the flow"),  # the same person, written differently
        (("step1", "Dana Lee", "lawyer"), ("step2", "Dana Lee", "dpo"), "different person"),
        (("step1", "Dana Lee", "lawyer"), ("step3", "Kim Tran", "dpo"), "not one of the steps"),
    ],
)
def test_broken_rules_are_refused_and_the_record_is_kept(flow, first, second, words):
    before = flow.read_text()
    if second:
        sx.decide(flow, *first, "approved", D2, None)
        before = flow.read_text()
        first = second
    with pytest.raises(RecordError, match=words):
        sx.decide(flow, *first, "approved", D3, None)
    assert flow.read_text() == before
    assert not list(flow.parent.glob("*.new"))


def test_one_rejection_rejects_the_flow(flow):
    sx.decide(flow, "step1", "Dana Lee", "lawyer", "rejected", D2, "article 9 missing")
    assert state(flow) == "rejected"
    with pytest.raises(RecordError, match="was rejected"):
        sx.decide(flow, "step2", "Kim Tran", "dpo", "approved", D3, None)


def test_a_skipped_step_is_not_an_approval(flow):
    sx.decide(flow, "step1", "Dana Lee", "lawyer", "skipped", D2, None)
    sx.decide(flow, "step2", "Kim Tran", "dpo", "approved", D3, None)
    st = sx.status(sx.load_signoff(flow))
    assert st["state"] == "not_approved" and "not an approval" in st["text"]


def test_a_changed_file_is_not_covered(flow):
    sx.decide(flow, "step1", "Dana Lee", "lawyer", "approved", D2, None)
    sx.decide(flow, "step2", "Kim Tran", "dpo", "approved", D3, None)
    (flow.parent.parent / "pack.yaml").write_text("pack: 2\n")
    assert state(flow) == "subject_changed"
    (flow.parent.parent / "pack.yaml").unlink()
    assert state(flow) == "subject_missing"


def test_one_step_is_not_enough(tmp_path):
    with pytest.raises(RecordError, match="at least two"):
        sx.start(tmp_path / "s.yaml", tmp_path, "other", "x", ["dpo"], "Sam", D1)


def test_a_decision_dated_before_the_start_is_refused(flow):
    with pytest.raises(RecordError, match="before"):
        sx.decide(flow, "step1", "Dana Lee", "lawyer", "approved", dt.date(2026, 1, 1), None)


def test_report_and_bundle_check(flow):
    from evidex.bundle import BundleError, _check_signoffs

    sx.decide(flow, "step1", "Dana Lee", "lawyer", "approved", D2, None)
    sx.decide(flow, "step2", "Kim Tran", "dpo", "approved", D3, None)
    report = sample_report()
    report["signoffs"] = [sx.status(sx.load_signoff(flow))]
    validate_report(report)
    assert "Sign-offs" in render_html(report)
    sha = report["signoffs"][0]["subject_sha256"]
    _check_signoffs(report, [flow], {sha})
    with pytest.raises(BundleError, match="--signoff"):
        _check_signoffs(report, [], {sha})
    with pytest.raises(BundleError, match="another version of the pack"):
        _check_signoffs(report, [flow], {"sha256:" + "0" * 64})
    edited = yaml.safe_load(flow.read_text())
    edited["decisions"][1]["by"] = "Lee Park"
    flow.write_text(yaml.safe_dump(edited))
    with pytest.raises(BundleError, match="differs"):
        _check_signoffs(report, [flow], {sha})


def test_commands(tmp_path, capsys):
    pack = tmp_path / "pack.yaml"
    pack.write_text("pack: 1\n")
    rec = tmp_path / "so.yaml"
    args = ["signoff", "start", "--subject", str(pack), "--kind", "rule_pack", "--title", "P"]
    assert main([*args, "--roles", "lawyer,dpo", "--by", "Sam", "-o", str(rec)]) == 0
    assert main(["signoff", "decide", str(rec), "--step", "step1", "--by", "Dana", "--role", "lawyer",
                 "--approve"]) == 0  # fmt: skip
    assert main(["signoff", "decide", str(rec), "--step", "step2", "--by", "Dana", "--role", "dpo",
                 "--approve"]) == 1  # fmt: skip
    assert "different person" in capsys.readouterr().err
    assert main(["signoff", "check", str(rec)]) == 0
    assert "1 of 2 steps decided" in capsys.readouterr().out


def test_a_decision_keeps_the_header_and_a_bad_hash_is_refused(flow):
    sx.decide(flow, "step1", "Dana Lee", "lawyer", "approved", D2, None)
    assert flow.read_text(encoding="utf-8").startswith("# Sign-off record.")
    doc = yaml.safe_load(flow.read_text(encoding="utf-8"))
    doc["subject"]["sha256"] = "sha256:" + "Z" * 64
    flow.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(RecordError, match="64 hex digits"):
        sx.load_signoff(flow)
