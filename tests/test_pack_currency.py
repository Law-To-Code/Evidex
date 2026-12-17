"""Pack currency: a pack whose law may have moved on says so in the report, the web page and doctor."""

from __future__ import annotations

import copy
import datetime as dt

import pytest
import yaml

from evidex._files import ValidationFailed
from evidex.cli import main
from evidex.packs import load_pack, validate_pack
from evidex.packs.currency import (
    DEFAULT_MAX_SOURCE_AGE_DAYS,
    max_source_age,
    newest_retrieval,
    other_versions,
    pack_currency,
    summary_line,
)
from evidex.report import validate_report
from evidex.report.html import render_html

PACK_PATH = "packs/eu-gdpr.yaml"
READ = dt.date(2026, 12, 14)


@pytest.fixture
def pack():
    p = load_pack(PACK_PATH)
    p["pack"]["known_changes"] = []  # the shipped pack lists a proposal; most tests start clean
    return p


def codes(cur: dict) -> list[str]:
    return [w["code"] for w in cur["warnings"]]


def test_fresh_pack_is_current(pack):
    cur = pack_currency(pack, READ + dt.timedelta(days=30))
    assert cur["status"] == "current" and cur["warnings"] == []
    assert cur["newest_source_read_on"] == "2026-12-14"
    assert cur["max_source_age_days"] == DEFAULT_MAX_SOURCE_AGE_DAYS


def test_old_source_is_out_of_date(pack):
    cur = pack_currency(pack, READ + dt.timedelta(days=DEFAULT_MAX_SOURCE_AGE_DAYS + 1))
    assert cur["status"] == "out_of_date" and codes(cur) == ["source_old"]
    assert "2026-12-14" in cur["warnings"][0]["message"]
    # On the last allowed day it is still current.
    assert pack_currency(pack, READ + dt.timedelta(days=DEFAULT_MAX_SOURCE_AGE_DAYS))["status"] == "current"


def test_pack_sets_its_own_review_period_and_the_run_can_override_it(pack):
    pack["pack"]["review_every_days"] = 30
    validate_pack(pack)
    assert max_source_age(pack) == 30
    assert pack_currency(pack, READ + dt.timedelta(days=31))["status"] == "out_of_date"
    assert pack_currency(pack, READ + dt.timedelta(days=31), max_age_days=400)["status"] == "current"


def test_newest_of_several_sources_counts(pack):
    pack["pack"]["sources"].append({"url": "https://example.org/law", "retrieved_on": "2027-03-01"})
    assert newest_retrieval(pack) == dt.date(2027, 3, 1)


def test_no_retrieval_date_is_out_of_date(pack):
    for s in pack["pack"]["sources"]:
        s.pop("retrieved_on", None)
    cur = pack_currency(pack, READ)
    assert cur["status"] == "out_of_date" and codes(cur) == ["source_date_unknown"]
    assert cur["newest_source_read_on"] is None


def test_end_date_soon_and_passed(pack):
    pack["pack"]["effective_to"] = "2027-01-31"
    assert codes(pack_currency(pack, dt.date(2027, 1, 1))) == ["ends_soon"]
    assert pack_currency(pack, dt.date(2027, 1, 1))["status"] == "notice"
    assert codes(pack_currency(pack, dt.date(2026, 12, 20))) == ["ends_soon"]
    assert pack_currency(pack, dt.date(2027, 2, 1))["status"] == "out_of_date"
    assert "no_longer_in_force" in codes(pack_currency(pack, dt.date(2027, 2, 1)))
    pack["pack"]["effective_to"] = "2028-01-31"
    assert pack_currency(pack, READ)["status"] == "current"


def test_known_changes(pack):
    pack["pack"]["known_changes"] = [
        {"summary": "Art 33 deadline changes.", "status": "adopted", "effective_from": "2027-06-01", "checked_on": "2026-12-16"},
        {"summary": "Art 30 exemption widened.", "status": "proposed", "effective_from": None, "checked_on": "2026-12-16"},
    ]  # fmt: skip
    validate_pack(pack)
    before = pack_currency(pack, dt.date(2027, 1, 1))
    assert before["status"] == "notice" and codes(before) == ["change_coming", "change_proposed"]
    assert "2027-06-01" in before["warnings"][0]["message"]
    after = pack_currency(pack, dt.date(2027, 6, 1))
    assert after["status"] == "out_of_date" and codes(after) == ["change_in_force", "change_proposed"]


def test_known_change_must_have_a_known_status(pack):
    pack["pack"]["known_changes"] = [{"summary": "x", "status": "rumoured", "checked_on": "2026-12-16"}]
    with pytest.raises(ValidationFailed):
        validate_pack(pack)


def test_shipped_gdpr_pack_lists_the_omnibus_proposal_as_a_note():
    cur = pack_currency(load_pack(PACK_PATH), READ)
    assert cur["status"] == "notice" and codes(cur) == ["change_proposed"]
    assert "Art 33" in cur["warnings"][0]["message"]


def test_newer_version_in_the_same_folder(tmp_path, pack):
    old = copy.deepcopy(pack)
    new = copy.deepcopy(pack)
    new["pack"]["effective_from"] = "2027-03-01"
    new["pack"]["version_of_text"] = "consolidated 2027"
    new["pack"].pop("rego", None)
    for rule in new["rules"]:
        rule.setdefault("evaluate", {})
    (tmp_path / "old.yaml").write_text(yaml.safe_dump(old), encoding="utf-8")
    (tmp_path / "new.yaml").write_text(yaml.safe_dump(new), encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("pack: [", encoding="utf-8")  # ignored
    others = other_versions(tmp_path / "old.yaml")
    assert [o["pack"]["effective_from"] for o in others] == ["2027-03-01"]
    coming = pack_currency(old, dt.date(2027, 1, 1), other_versions=others)
    assert codes(coming) == ["newer_version"] and coming["status"] == "notice"
    assert "consolidated 2027" in coming["warnings"][0]["message"]
    later = pack_currency(old, dt.date(2027, 3, 1), other_versions=others)
    assert codes(later) == ["newer_version_in_force"] and later["status"] == "out_of_date"
    # The newer pack does not warn about the older one.
    assert (
        pack_currency(new, dt.date(2027, 3, 1), other_versions=other_versions(tmp_path / "new.yaml"))[
            "warnings"
        ]
        == []
    )


def test_summary_line(pack):
    assert summary_line("eu-gdpr", pack_currency(pack, READ)).startswith("eu-gdpr: current")
    old = pack_currency(pack, READ + dt.timedelta(days=400))
    assert summary_line("eu-gdpr", old).startswith("eu-gdpr: OUT OF DATE:")


# ------------------------------------------------------------- in the report


def _report_with(currency: dict) -> dict:
    from evidex._files import load_document

    report = load_document("tests/fixtures/reports/hireflow-sample.json")
    report["run"]["packs"][0]["currency"] = currency
    return report


def test_report_schema_takes_the_currency_block(pack):
    validate_report(_report_with(pack_currency(pack, READ + dt.timedelta(days=400))))
    bad = _report_with({"status": "fine"})
    with pytest.raises(ValidationFailed):
        validate_report(bad)


def test_web_page_shows_a_banner_for_an_out_of_date_pack(pack):
    page = render_html(_report_with(pack_currency(pack, READ + dt.timedelta(days=400))))
    assert 'class="banner"' in page and "This rule pack may be out of date" in page
    assert "May be out of date (law text read on 2026-12-14)" in page
    clean = render_html(_report_with(pack_currency(pack, READ)))
    assert 'class="banner"' not in clean and "Yes (law text read on 2026-12-14)" in clean


def test_older_report_without_currency_still_renders():
    from evidex._files import load_document

    page = render_html(load_document("tests/fixtures/reports/hireflow-sample.json"))
    assert "Not recorded (older report)" in page


def test_evaluate_writes_currency_and_warns(opa, tmp_path, capsys):
    out = tmp_path / "report.json"
    code = main(
        [
            "evaluate",
            "--inventory",
            "examples/hireflow/inventory.yaml",
            "--pack",
            PACK_PATH,
            "--date",
            "2027-12-01",
            "--opa",
            opa,
            "-o",
            str(out),
        ]
    )
    assert code == 0
    import json

    report = json.loads(out.read_text(encoding="utf-8"))
    cur = report["run"]["packs"][0]["currency"]
    assert cur["status"] == "out_of_date" and "source_old" in codes(cur)
    assert "eu-gdpr: OUT OF DATE" in capsys.readouterr().err


def test_evaluate_max_source_age_option(opa, tmp_path):
    out = tmp_path / "report.json"
    args = ["evaluate", "--inventory", "examples/hireflow/inventory.yaml", "--pack", PACK_PATH]
    args += ["--date", "2027-12-01", "--opa", opa, "-o", str(out), "--max-source-age", "800"]
    assert main(args) == 0
    import json

    assert json.loads(out.read_text(encoding="utf-8"))["run"]["packs"][0]["currency"]["status"] == "notice"


def test_max_source_age_must_be_a_positive_whole_number(capsys):
    with pytest.raises(SystemExit):
        main(["doctor", "--max-source-age", "0"])
    with pytest.raises(SystemExit):
        main(["doctor", "--max-source-age", "soon"])


# ------------------------------------------------------------------ doctor


def test_doctor_warns_on_an_out_of_date_pack_but_still_passes(monkeypatch, tmp_path, pack, capsys):
    from evidex import setup

    stale = copy.deepcopy(pack)
    for s in stale["pack"]["sources"]:
        s["retrieved_on"] = "2020-01-01"
    path = tmp_path / "eu-gdpr.yaml"
    path.write_text(yaml.safe_dump(stale), encoding="utf-8")
    (tmp_path / "eu-gdpr.rego").write_text("package x\n", encoding="utf-8")
    monkeypatch.setattr(setup, "default_pack", lambda: path)
    check = {c["name"]: c for c in setup.doctor_checks()}["GDPR rule pack up to date"]
    assert check["ok"] == "warning" and "2020-01-01" in check["detail"]
    main(["doctor"])
    out = capsys.readouterr().out
    assert "[ warning] GDPR rule pack up to date" in out


def test_doctor_shows_a_note_for_the_shipped_pack():
    from evidex.setup import doctor_checks

    check = {c["name"]: c for c in doctor_checks(max_source_age=100000)}["GDPR rule pack up to date"]
    assert check["ok"] == "note" and "Digital Omnibus" in check["detail"]
