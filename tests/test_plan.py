"""The fix plan: stable items, owner and reviewer kept apart, closed only by a later run."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json

import pytest
from _reports import row, sample_report, set_result, write

from evidex import github_issues as gh
from evidex import plan as fp
from evidex._records import RecordError
from evidex.cli import main
from evidex.report.ids import finding_id


def _plan(report=None):
    plan = fp.new_plan("HireFlow")
    fp.update_plan(plan, report or sample_report())
    return plan


def _item(plan, rule):
    return next(i for i in plan["items"] if i["rule"] == rule)


def test_one_item_per_failed_or_review_row():
    plan = _plan()
    rules = sorted(i["rule"] for i in plan["items"])
    assert rules == ["eu-gdpr/A22", "eu-gdpr/A5-1-e"]  # the passed row gets no item
    item = _item(plan, "eu-gdpr/A22")
    assert item["id"] == finding_id(row(sample_report(), "eu-gdpr/A22"))
    assert item["state"] == "open" and item["opened_on"] == "2026-12-18"


def test_ids_stay_the_same_across_runs():
    plan = _plan()
    ids = {i["rule"]: i["id"] for i in plan["items"]}
    fp.update_plan(plan, sample_report("2027-01-10"))
    assert {i["rule"]: i["id"] for i in plan["items"]} == ids
    assert len(plan["items"]) == 2


def test_closed_only_by_a_later_passing_run():
    plan = _plan()
    later = set_result(sample_report("2027-01-10"), "eu-gdpr/A22", "passed")
    changes = fp.update_plan(plan, later)
    item = _item(plan, "eu-gdpr/A22")
    assert item["state"] == "closed" and item["closed_on"] == "2027-01-10"
    assert item["closed_by"]["report_date"] == "2027-01-10"
    assert any("closed" in c for c in changes)


def test_closing_by_hand_is_undone_by_the_next_run():
    plan = _plan()
    item = _item(plan, "eu-gdpr/A22")
    item["state"] = "closed"  # someone edits the file
    fp.update_plan(plan, sample_report("2027-01-10"))
    assert item["state"] == "reopened"
    assert "closed by hand" in item["history"][-1]["event"]


def test_a_problem_that_comes_back_reopens():
    plan = _plan()
    fp.update_plan(plan, set_result(sample_report("2027-01-10"), "eu-gdpr/A22", "passed"))
    fp.update_plan(plan, sample_report("2027-02-10"))
    item = _item(plan, "eu-gdpr/A22")
    assert item["state"] == "reopened" and "is back" in item["history"][-1]["event"]


def test_a_missing_rule_stays_open():
    plan = _plan()
    later = sample_report("2027-01-10")
    later["findings"] = [f for f in later["findings"] if f["rule_id"] != "eu-gdpr/A22"]
    fp.update_plan(plan, later)
    item = _item(plan, "eu-gdpr/A22")
    assert item["state"] == "open" and "stays open" in item["history"][-1]["event"]


def test_reviewer_must_not_be_the_owner():
    plan = _plan()
    fp.set_fields(plan, "eu-gdpr/A22", on="2026-12-18", owner="Sam Ortiz")
    with pytest.raises(RecordError, match="reviewer"):
        fp.set_fields(plan, "eu-gdpr/A22", on="2026-12-18", reviewer="  sam  ortiz ")


def test_plan_never_goes_back_in_time():
    plan = _plan(sample_report("2027-01-10"))
    with pytest.raises(RecordError, match="newer reports"):
        fp.update_plan(plan, sample_report("2026-12-01"))


def test_overdue_and_summary():
    plan = _plan()
    fp.set_fields(plan, "eu-gdpr/A22", on="2026-12-18", owner="Sam", reviewer="Dana", due="2027-01-01")
    on = dt.date(2027, 1, 2)
    assert fp.overdue(_item(plan, "eu-gdpr/A22"), on)
    n = fp.summary(plan, on)
    assert n["open"] == 2 and n["overdue"] == 1 and n["no_owner"] == 1


def test_csv_export_is_safe_in_a_spreadsheet():
    plan = _plan()
    fp.set_fields(plan, "eu-gdpr/A22", on="2026-12-18", owner="=HYPERLINK(1)")
    rows = list(csv.DictReader(io.StringIO(fp.to_csv(plan, dt.date(2026, 12, 18)))))
    assert {r["rule"] for r in rows} == {"eu-gdpr/A22", "eu-gdpr/A5-1-e"}
    assert next(r for r in rows if r["rule"] == "eu-gdpr/A22")["owner"].startswith("'=")


def test_accepted_risk_shows_on_the_item(tmp_path):
    from evidex.acceptances import add_to_file, apply_acceptances, load_acceptances, new_acceptance

    r = sample_report()
    add_to_file(
        tmp_path / "a.yaml",
        new_acceptance(
            r,
            "eu-gdpr/A22",
            accepted_by="Dana",
            role="DPO",
            reason="Manual review for now.",
            review_by=dt.date(2027, 3, 1),
            accepted_on=dt.date(2026, 12, 18),
        ),
    )
    apply_acceptances(r, load_acceptances([tmp_path / "a.yaml"]))
    plan = _plan(r)
    assert _item(plan, "eu-gdpr/A22")["accepted_until"] == "2027-03-01"


# ------------------------------------------------------------------ GitHub issues


class FakeGitHub:
    """Answers the GitHub REST calls the sync makes, and records them."""

    def __init__(self, issues=()):
        self.issues = {i["number"]: i for i in issues}
        self.calls = []

    def __call__(self, req, timeout=None):
        method, url = req.get_method(), req.full_url
        body = json.loads(req.data) if req.data else None
        assert req.headers["Authorization"] == "Bearer t0ken"
        self.calls.append((method, url, body))
        if method == "GET":
            page = int(url.rsplit("page=", 1)[1])
            data = list(self.issues.values()) if page == 1 else []
        elif method == "POST":
            n = max(self.issues, default=0) + 1
            self.issues[n] = {
                "number": n,
                "state": "open",
                **body,
                "labels": [{"name": x} for x in body["labels"]],
            }
            data = self.issues[n]
        else:
            n = int(url.rsplit("/", 1)[1])
            self.issues[n].update({**body, "labels": [{"name": x} for x in body["labels"]]})
            data = self.issues[n]
        return _Resp(json.dumps(data).encode())


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_sync_creates_then_updates_the_same_issue():
    plan = _plan()
    gh_ = FakeGitHub()
    on = dt.date(2026, 12, 18)
    acts = gh.plan_actions(
        fp.issue_payloads(plan, on), gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_)
    )
    gh.apply_actions(acts, "o/r", "t0ken", gh_)
    assert [a["action"] for a in acts] == ["create", "create"]
    # Nothing changed: nothing to do.
    again = gh.plan_actions(
        fp.issue_payloads(plan, on), gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_)
    )
    assert again == []
    # Fixed: the same issue is closed, not a new one opened.
    fp.update_plan(plan, set_result(sample_report("2027-01-10"), "eu-gdpr/A22", "passed"))
    acts = gh.plan_actions(
        fp.issue_payloads(plan, on), gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_)
    )
    gh.apply_actions(acts, "o/r", "t0ken", gh_)
    assert [a["action"] for a in acts if a["id"] == _item(plan, "eu-gdpr/A22")["id"]] == ["close"]
    assert len(gh_.issues) == 2


def test_issues_without_the_marker_are_left_alone():
    gh_ = FakeGitHub([{"number": 7, "title": "x", "body": "a person's issue", "state": "open", "labels": []}])
    assert gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_) == {}


def test_repo_names_are_checked():
    with pytest.raises(gh.SyncError):
        gh.check_repo("../etc")


def test_sync_without_apply_sends_nothing(tmp_path, capsys, monkeypatch):
    rep = write(sample_report(), tmp_path / "report.json")
    p = tmp_path / "fix-plan.yaml"
    assert main(["plan", "update", "--report", str(rep), "--plan", str(p)]) == 0
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken")
    assert main(["plan", "sync-github", "--plan", str(p), "--repo", "o/r"]) == 0
    out = capsys.readouterr().out
    assert "Nothing was sent" in out and "t0ken" not in out


def test_plan_commands(tmp_path, capsys):
    rep = write(sample_report(), tmp_path / "report.json")
    p = tmp_path / "fix-plan.yaml"
    assert main(["plan", "update", "--report", str(rep), "--plan", str(p)]) == 0
    assert main(["plan", "set", "eu-gdpr/A22", "--plan", str(p), "--owner", "Sam", "--reviewer", "Dana"]) == 0
    assert main(["plan", "set", "eu-gdpr/A22", "--plan", str(p), "--reviewer", "Sam"]) == 1
    assert main(["plan", "list", "--plan", str(p)]) == 0
    assert (
        main(["plan", "export", "--plan", str(p), "--format", "github", "-o", str(tmp_path / "i.json")]) == 0
    )
    issues = json.loads((tmp_path / "i.json").read_text())
    assert all("<!-- evidex-plan-item: f-" in i["body"] for i in issues)


def test_sync_keeps_labels_the_team_added_and_quotes_the_label():
    plan = _plan()
    gh_ = FakeGitHub()
    on = dt.date(2026, 12, 18)
    acts = gh.plan_actions(
        fp.issue_payloads(plan, on), gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_)
    )
    gh.apply_actions(acts, "o/r", "t0ken", gh_)
    for issue in gh_.issues.values():
        issue["labels"] += [{"name": "team: privacy"}, {"name": "overdue"}]
    fp.update_plan(plan, set_result(sample_report("2027-01-10"), "eu-gdpr/A22", "passed"))
    acts = gh.plan_actions(
        fp.issue_payloads(plan, on), gh.existing_issues("o/r", "t0ken", "evidex-plan", gh_)
    )
    gh.apply_actions(acts, "o/r", "t0ken", gh_)
    assert any(a["action"] == "close" for a in acts)
    for issue in gh_.issues.values():
        names = [x["name"] for x in issue["labels"]]
        assert "team: privacy" in names and "overdue" not in names  # no item has a due date
    gh.existing_issues("o/r", "t0ken", "a b&c", gh_)
    assert "labels=a%20b%26c&" in gh_.calls[-1][1]
