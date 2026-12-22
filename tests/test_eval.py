"""Evaluator: each GDPR rule for each result it can give, the fixed order, and the report."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest

from evidex.eval import EvaluationError, OpaMissing, combine, evaluate, find_opa
from evidex.eval.facts import build_facts, run_checks
from evidex.inventory import validate_inventory
from evidex.packs import load_pack
from evidex.report import validate_report
from evidex.report.html import render_html

PACK_PATH = "packs/eu-gdpr.yaml"
DAY = dt.date(2026, 12, 14)
WHO = "Test DPO (2026-12-14)"
ALWAYS = [
    "controller_identity",
    "purposes_and_legal_basis",
    "retention_period_or_criteria",
    "data_subject_rights",
    "complaint_right",
    "requirement_and_consequences",
]


def prov(locator: str, confirmed: bool = True) -> dict:
    return {
        "source": "user_answer" if confirmed else "schema",
        "locator": locator,
        "collector": "questionnaire" if confirmed else "ddl-reader",
        "confidence": "high",
        "confirmed_by": WHO if confirmed else None,
    }


def base() -> dict:
    """A system in Germany that meets every check this version runs, with no transfers or automated decisions."""
    return {
        "system": {"name": "Demo", "version": "1.0", "scanned_at": "2026-12-14"},
        "organisation": {"establishments": [{"country": "DE"}], "offers_to": ["DE"], "role": "controller", "dpo_appointed": False},
        "data_subjects": [{"id": "candidate", "countries": ["DE"]}],
        "purposes": [{"id": "recruitment", "lawful_basis_claimed": "consent", "data_categories": ["cv_document"]}],
        "data_categories": [
            {
                "id": "cv_document",
                "stores": ["db"],
                "evidence": [{**prov("schema.sql:3 (cv.file)", False), "confirmed_by": WHO}],
                "retention": {"period": "6 months", "deleted_by": "nightly job", "provenance": prov("answers#retention.cv_document")},
            }
        ],
        "stores": [
            {
                "id": "db",
                "type": "postgres",
                "country": "DE",
                "encryption_at_rest": True,
                "public": False,
                "provenance": prov("schema.sql", False),
                "confirmed": prov("answers#store.db"),
            }
        ],
        "documents": [
            {
                "kind": "notice",
                "path_or_url": "https://example.com/privacy",
                "shown_before_submit": True,
                "items_present": [*ALWAYS, "consent_withdrawal"],
                "provenance": prov("answers#notice"),
            }
        ],
        "coverage": {"answered": ["automated_decisions", "notice", "recipients"], "open_questions": []},
    }  # fmt: skip


@pytest.fixture(scope="module")
def pack():
    return load_pack(PACK_PATH)


@pytest.fixture
def run(pack, opa):
    def _run(inv: dict) -> dict:
        validate_inventory(inv)
        return evaluate(inv, [(pack, PACK_PATH)], on=DAY, opa=opa)

    return _run


def results(report: dict) -> dict[str, str]:
    return {f["rule_id"]: f["result"] for f in report["findings"]}


def row(report: dict, rule: str) -> dict:
    return next(f for f in report["findings"] if f["rule_id"] == rule)


# ---------------------------------------------------------------- whole report


def test_base_system(run):
    r = run(base())
    assert results(r) == {
        "eu-gdpr/A5-1-e": "needs_review",
        "eu-gdpr/A13": "passed",
        "eu-gdpr/A22": "not_applicable",
        "eu-gdpr/A32": "needs_review",
        "eu-gdpr/A44-46": "not_applicable",
    }
    assert r["scope_decisions"][0]["applies"] == "yes"
    assert r["summary_by_law"]["eu-gdpr"] == {
        "passed": 1,
        "failed": 0,
        "needs_review": 2,
        "not_applicable": 2,
    }
    validate_report(r)


def test_every_row_says_the_pack_is_not_signed_off(run):
    r = run(base())
    assert all(f["pack_signed_off"] is False for f in r["findings"])
    assert all(f["citation_status"] == "text_extraction" for f in r["findings"])
    assert r["run"]["packs"][0]["sign_off_status"] == "not_signed_off"


def test_checks_not_run_are_reported(run):
    r = run(base())
    assert "sec.backup_restore" in r["coverage"]["checks_not_run"]
    assert "Are there backups that can be restored?" in row(r, "eu-gdpr/A32")["coverage_note"]


def test_same_inventory_same_hash(run):
    assert run(base())["run"]["inventory_hash"] == run(base())["run"]["inventory_hash"]


# ---------------------------------------------------------------- scope (Art 3)


def test_no_eu_link_makes_every_rule_not_applicable(run):
    inv = base()
    inv["organisation"].update(establishments=[{"country": "US"}], offers_to=["US"])
    inv["data_subjects"] = [{"id": "candidate", "countries": ["US"]}]
    inv["stores"][0]["country"] = "US"
    r = run(inv)
    assert r["scope_decisions"][0]["applies"] == "no"
    assert set(results(r).values()) == {"not_applicable"}
    assert row(r, "eu-gdpr/A13")["not_applicable_reason"].startswith("The law does not apply")


def test_targeting_the_eu_goes_to_review(run):
    inv = base()
    inv["organisation"].update(establishments=[{"country": "US"}], offers_to=["US", "DE"])
    r = run(inv)
    scope = r["scope_decisions"][0]
    assert scope["applies"] == "needs_review" and "Art 3(2)" in scope["review_question"]
    assert "Whether this law applies at all is still open" in row(r, "eu-gdpr/A13")["coverage_note"]


def test_unknown_establishment_is_not_a_no(run):
    inv = base()
    del inv["organisation"]["establishments"]
    inv["organisation"]["offers_to"] = []
    inv["data_subjects"][0]["countries"] = ["US"]
    assert run(inv)["scope_decisions"][0]["applies"] == "needs_review"


# ---------------------------------------------------------------- Art 5(1)(e)


def test_retention_never_passes_or_fails(run):
    inv = base()
    inv["data_categories"][0]["retention"]["deleted_by"] = "none yet"
    f = row(run(inv), "eu-gdpr/A5-1-e")
    assert f["result"] == "needs_review"
    assert "Nothing deletes this data when it is no longer needed: cv document." in f["gap"]


def test_retention_not_applicable_without_data(run):
    inv = base()
    inv["data_categories"], inv["purposes"] = [], []
    assert row(run(inv), "eu-gdpr/A5-1-e")["result"] == "not_applicable"


# ---------------------------------------------------------------- Art 13


def test_notice_missing_items_fails(run):
    inv = base()
    inv["documents"][0]["items_present"] = ALWAYS
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "failed"
    assert f["gap"] == ("The privacy notice does not tell people: that consent can be withdrawn at any time.")


def test_notice_shown_after_submit_fails(run):
    inv = base()
    inv["documents"][0]["shown_before_submit"] = False
    assert row(run(inv), "eu-gdpr/A13")["result"] == "failed"


def test_no_notice_confirmed_fails(run):
    inv = base()
    del inv["documents"]
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "failed" and f["gap"] == "No privacy notice was found."


def test_no_notice_unasked_goes_to_review(run):
    inv = base()
    del inv["documents"]
    inv["coverage"]["answered"].remove("notice")
    assert row(run(inv), "eu-gdpr/A13")["result"] == "needs_review"


def test_unconfirmed_notice_failure_goes_to_review(run):
    inv = base()
    inv["documents"][0].update(items_present=ALWAYS, provenance=prov("ui/apply.png", False))
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "needs_review"
    assert f["review_reasons"][0].startswith(
        "This would be a failure, but it rests on findings nobody has confirmed yet"
    )


def test_already_informed_goes_to_review(run):
    inv = base()
    inv["documents"][0].update(items_present=[], already_informed=True)
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "needs_review"
    assert not f.get("gap")


def test_dpo_contact_required_when_dpo_appointed(run):
    inv = base()
    inv["organisation"]["dpo_appointed"] = True
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "failed" and "how to contact the data protection officer" in f["gap"]


def test_legitimate_interests_block_a_pass(run):
    inv = base()
    inv["purposes"][0]["lawful_basis_claimed"] = "legitimate interests"
    inv["documents"][0]["items_present"] = [*ALWAYS, "legitimate_interests"]
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "needs_review"
    assert any("Art 13(1)(d)" in r for r in f["review_reasons"])


# ---------------------------------------------------------------- Art 22


def decision(**kw) -> dict:
    d = {
        "id": "auto_reject",
        "component": "screening",
        "inputs": ["assessment_result"],
        "human_review_step": False,
        "contest_channel": False,
        "significant_effect": True,
        "exception_claimed": None,
        "provenance": prov("answers#automated_decisions"),
    }
    return {**d, **kw}


def with_decision(**kw) -> dict:
    inv = base()
    inv["automated_decisions"] = [decision(**kw)]
    inv["documents"][0]["items_present"].append("automated_decision_logic")
    return inv


def test_adm_without_safeguards_fails(run):
    f = row(run(with_decision()), "eu-gdpr/A22")
    assert f["result"] == "failed" and "auto_reject" in f["gap"]


@pytest.mark.parametrize(
    "change",
    [
        {"exception_claimed": "authorised_by_law"},
        {"contest_channel": True},
        {"contest_channel": None},
        {"significant_effect": None},
        {"human_review_step": None},
    ],
)
def test_adm_other_cases_go_to_review(run, change):
    assert row(run(with_decision(**change)), "eu-gdpr/A22")["result"] == "needs_review"


def test_adm_with_human_step_not_applicable(run):
    assert row(run(with_decision(human_review_step=True)), "eu-gdpr/A22")["result"] == "not_applicable"


def test_adm_unasked_goes_to_review(run):
    inv = base()
    inv["coverage"]["answered"].remove("automated_decisions")
    assert row(run(inv), "eu-gdpr/A22")["result"] == "needs_review"


def test_adm_special_category_input_is_named(run):
    f = row(run(with_decision(inputs=["health"], contest_channel=True)), "eu-gdpr/A22")
    assert any("Art 22(4)" in r and "health" in r for r in f["review_reasons"])


def test_adm_failure_from_a_collector_goes_to_review(run):
    f = row(run(with_decision(provenance=prov("svc/screening.py:142", False))), "eu-gdpr/A22")
    assert f["result"] == "needs_review"


def test_adm_makes_the_notice_go_to_review(run):
    assert row(run(with_decision()), "eu-gdpr/A13")["result"] == "needs_review"


# ---------------------------------------------------------------- Art 32


def test_public_store_fails(run):
    inv = base()
    inv["stores"][0]["public"] = True
    f = row(run(inv), "eu-gdpr/A32")
    assert f["result"] == "failed" and f["gap"] == "Anyone can read this storage without signing in: db."


def test_public_store_from_a_collector_goes_to_review(run):
    inv = base()
    del inv["stores"][0]["confirmed"]
    inv["stores"][0]["public"] = True
    assert row(run(inv), "eu-gdpr/A32")["result"] == "needs_review"


def test_unencrypted_store_is_a_gap_not_a_failure(run):
    inv = base()
    inv["stores"][0]["encryption_at_rest"] = False
    f = row(run(inv), "eu-gdpr/A32")
    assert f["result"] == "needs_review" and "This storage is not encrypted: db." in f["gap"]


def test_store_without_personal_data_not_applicable(run):
    inv = base()
    inv["data_categories"], inv["purposes"] = [], []
    assert row(run(inv), "eu-gdpr/A32")["result"] == "not_applicable"


# ---------------------------------------------------------------- Art 44-46


def flow(**kw) -> dict:
    f = {
        "id": "cv_parser",
        "from": "app",
        "to": "CV-parsing SaaS",
        "data_categories": ["cv_document"],
        "destination_country": "IN",
        "mechanism": None,
        "provenance": prov("answers#recipients"),
    }
    return {**f, **kw}


def with_flow(**kw) -> dict:
    inv = base()
    inv["flows"] = [{k: v for k, v in flow(**kw).items() if v != "drop"}]
    inv["documents"][0]["items_present"] += ["recipients", "transfer_information"]
    return inv


def test_transfer_without_ground_fails(run):
    f = row(run(with_flow()), "eu-gdpr/A44-46")
    assert f["result"] == "failed" and "cv_parser sends data to India (IN)" in f["gap"]


@pytest.mark.parametrize(
    "change",
    [
        {"mechanism": "standard contractual clauses"},
        {"derogation_claimed": "explicit consent"},
        {"destination_country": "US"},
        {"destination_country": "drop"},
    ],
)
def test_transfer_other_cases_go_to_review(run, change):
    assert row(run(with_flow(**change)), "eu-gdpr/A44-46")["result"] == "needs_review"


def test_partial_adequacy_is_named(run):
    f = row(run(with_flow(destination_country="US")), "eu-gdpr/A44-46")
    assert any("Data Privacy Framework" in r for r in f["review_reasons"])


def test_transfer_inside_eea_not_applicable(run):
    assert row(run(with_flow(destination_country="NO")), "eu-gdpr/A44-46")["result"] == "not_applicable"


def test_store_outside_eea_goes_to_review(run):
    inv = base()
    inv["stores"][0]["country"] = "SG"
    assert row(run(inv), "eu-gdpr/A44-46")["result"] == "needs_review"


def test_recipients_unasked_goes_to_review(run):
    inv = base()
    inv["coverage"]["answered"].remove("recipients")
    assert row(run(inv), "eu-gdpr/A44-46")["result"] == "needs_review"


def test_transfer_needs_the_notice_to_say_so(run):
    inv = with_flow(mechanism="standard contractual clauses")
    inv["documents"][0]["items_present"].remove("transfer_information")
    f = row(run(inv), "eu-gdpr/A13")
    assert f["result"] == "failed" and "that data goes to another country" in f["gap"]


# ---------------------------------------------------------------- the fixed order, without OPA


def test_combine_never_passes_with_an_open_check(pack):
    rule = next(r for r in pack["rules"] if r["id"] == "eu-gdpr/A13")
    facts = build_facts(base())
    checks = run_checks(facts, {})
    checks["notice.items_present"]["outcome"] = "unclear"
    decision = {"applies": True, "not_applicable_reason": "", "failed_on": [], "gaps": [], "review": [],
                "passed_on": ["notice.items_present", "notice.shown_before_submit"]}  # fmt: skip
    assert combine(rule, decision, checks, "eu-gdpr", False)["result"] == "needs_review"


def test_combine_needs_passed_if_to_pass(pack):
    rule = next(r for r in pack["rules"] if r["id"] == "eu-gdpr/A32")
    checks = run_checks(build_facts(base()), {})
    decision = {"applies": True, "not_applicable_reason": "", "failed_on": [], "gaps": [], "review": [],
                "passed_on": ["sec.encryption_at_rest"]}  # fmt: skip
    assert combine(rule, decision, checks, "eu-gdpr", False)["result"] == "needs_review"


def test_checks_never_report_missing_for_what_was_not_looked_at():
    checks = run_checks(build_facts(base()), {})
    assert checks["sec.backup_restore"]["outcome"] == "not_run"
    assert checks["xfer.observed_destinations"]["outcome"] == "not_run"


# ---------------------------------------------------------------- errors, HTML, CLI


def test_pack_not_in_force(pack, opa):
    with pytest.raises(EvaluationError, match="not in force"):
        evaluate(base(), [(pack, PACK_PATH)], on=dt.date(2017, 1, 1), opa=opa)


def test_missing_opa_says_how_to_install(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDEX_OPA", str(tmp_path / "nothing"))
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("EVIDEX_HOME", str(tmp_path / "home"))
    with pytest.raises(OpaMissing, match="evidex get-opa"):
        find_opa()


def test_html_escapes_scanned_text(run):
    inv = base()
    inv["system"]["name"] = "<script>alert(1)</script>"
    inv["stores"][0]["public"] = True
    inv["stores"][0]["provenance"]["locator"] = "schema.sql#<img src=x>"
    inv["stores"][0]["confirmed"]["confirmed_by"] = "<b>DPO</b>"
    page = render_html(run(inv))
    assert "<script>alert" not in page and "&lt;script&gt;" in page
    assert "<img" not in page and "&lt;img src=x&gt;" in page
    assert "<b>DPO" not in page and "confirmed by &lt;b&gt;DPO" in page
    assert "A lawyer has not checked this rule yet." in page


def test_cli_evaluate(tmp_path, opa, capsys):
    import yaml

    from evidex.cli import main

    inv_path = tmp_path / "inv.yaml"
    inv_path.write_text(yaml.safe_dump(with_flow()), encoding="utf-8")
    out, page = tmp_path / "r.json", tmp_path / "r.html"
    code = main(["evaluate", "--inventory", str(inv_path), "--pack", PACK_PATH, "--date", "2026-12-14",
                 "--opa", opa, "-o", str(out), "--html", str(page)])  # fmt: skip
    assert code == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    validate_report(report)
    assert results(report)["eu-gdpr/A44-46"] == "failed"
    assert page.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "1 rule(s) failed" in capsys.readouterr().out


def test_base_is_not_changed_by_a_run(run):
    inv = base()
    before = copy.deepcopy(inv)
    run(inv)
    assert inv == before


def test_evidence_lists_only_what_each_failure_is_about(opa):
    from pathlib import Path

    from evidex.bench import load_benchmark, run_case

    bench = load_benchmark(Path(__file__).resolve().parent.parent / "benchmark" / "hireflow")
    pack = load_pack(bench["_folder"] / bench["pack"])
    case = next(c for c in bench["cases"] if c["id"] == "as-read")
    report = run_case(bench, case, pack, opa)
    validate_report(report)
    rows = {f["rule_id"]: f for f in report["findings"]}

    def where(rule):
        return [e["locator"].split("hireflow/")[-1] for e in rows[rule]["evidence"]]

    # The CV bucket points at the line that makes it public, not at the answer that confirmed it.
    assert where("eu-gdpr/A32") == ["infra/storage.tf:7"]
    assert "(ACL public-read)" in rows["eu-gdpr/A32"]["evidence"][0]["excerpt"]
    # The mail service in Ireland and the recruiter's review queue are not part of the failures.
    assert where("eu-gdpr/A44-46") == ["app/integrations/cv_parser.py:14"]
    assert where("eu-gdpr/A22") == ["app/screening.py:11"]
    # One row per file line, listing every check it backs, and who confirmed it.
    (a22,) = rows["eu-gdpr/A22"]["evidence"]
    assert a22["excerpt"].count("?") == 3 and a22["confirmed_by"]
    # The retention row points at the categories without a period, not at the ones with one.
    assert not any("cv_document" in e["locator"] for e in rows["eu-gdpr/A5-1-e"]["evidence"])


def test_unconfirmed_evidence_says_so(opa):
    from pathlib import Path

    from evidex.bench import load_benchmark, run_case

    bench = load_benchmark(Path(__file__).resolve().parent.parent / "benchmark" / "hireflow")
    pack = load_pack(bench["_folder"] / bench["pack"])
    case = next(c for c in bench["cases"] if c["id"] == "as-read-unconfirmed")
    report = run_case(bench, case, pack, opa)
    row = next(f for f in report["findings"] if f["rule_id"] == "eu-gdpr/A32")
    reader_rows = [e for e in row["evidence"] if "storage.tf" in e["locator"]]
    assert reader_rows and not any(e.get("confirmed_by") for e in reader_rows)
    assert "not confirmed by a person yet" in render_html(report)
