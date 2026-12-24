"""Tests for failure modes, cross-store deletion check, git blame, review packs, and SARIF context."""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from _reports import row, sample_report

from evidex import imports as im
from evidex._records import RecordError
from evidex.bundle import BundleError
from evidex.bundle_checks import _check_imports
from evidex.cli import main
from evidex.core import (
    CheckOutcome,
    checks,
    failure_modes,
    failure_modes_for,
    obligation_types,
)
from evidex.eval.facts import build_facts, run_checks
from evidex.git_blame import blame_locator, blame_locators, parse_locator
from evidex.inventory import load_inventory
from evidex.packs import load_pack
from evidex.report import validate_report
from evidex.report.html import render_html
from evidex.review_pack import build_review_pack
from evidex.screen import ScreenError, load_review_pack, render_screen

LAW_SPECIFIC = re.compile(
    r"\b(GDPR|DSGVO|PIPL|LGPD|CCPA|CPRA|EU|Union|Member State|"
    r"Art\.?|Article|Section|Regulation \(EU\))\b"
)
DAY = dt.date(2026, 12, 23)


def _prov(locator: str = "app/db.sql:1", confirmed_by: str | None = None) -> dict:
    p = {"source": "code", "locator": locator, "collector": "test", "confidence": "high"}
    if confirmed_by:
        p["confirmed_by"] = confirmed_by
        p["confirmed_on"] = "2026-12-23"
    return p


def _base_inv(categories: list[dict], stores: list[dict], jobs: list[dict] | None = None) -> dict:
    return {
        "system": {"name": "TestApp"},
        "data_categories": categories,
        "stores": stores,
        "deletion_jobs": jobs or [],
    }


def _sarif(props: dict, *, fp: str = "fp-1", msg: str = "Potential gap", tool: str = "ExternalReviewer"):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool}},
                "results": [
                    {
                        "ruleId": "privacy.review",
                        "level": "warning",
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "svc/delete.py"},
                                    "region": {"startLine": 25},
                                }
                            }
                        ],
                        "partialFingerprints": {"id": fp},
                        "properties": props,
                    }
                ],
            }
        ],
    }


def _init_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)


# --- failure_modes.yaml ---


def test_failure_modes_valid_and_law_neutral(root: Path):
    modes = failure_modes()
    assert len(modes) >= 19
    known_checks = checks()
    known_types = obligation_types()
    for fm in modes.values():
        assert fm.check_id in known_checks
        assert fm.obligation_type in known_types
        assert fm.obligation_type == known_checks[fm.check_id].obligation_type
        assert fm.evidence_to_look_for and fm.skeptic_checks
        assert fm.question.endswith("?")
    assert "fm.dsr.downstream_delete_swallowed" in modes
    assert "fm.sec.fallback_to_unencrypted" in modes
    assert "fm.sec.fallback_to_public_access" in modes
    filtered = failure_modes_for({"dsr.deletion_reaches_all_stores"})
    assert filtered and all(item["check_id"] == "dsr.deletion_reaches_all_stores" for item in filtered)
    raw = (root / "src" / "evidex" / "core" / "failure_modes.yaml").read_text(encoding="utf-8")
    assert not LAW_SPECIFIC.findall(raw), f"failure_modes.yaml mentions a law: {LAW_SPECIFIC.findall(raw)}"


def test_failure_modes_loader_rejects_mismatched_obligation_and_bad_lists(monkeypatch):
    bad_yaml = """
version: 0.1
failure_modes:
  - id: fm.bad.type
    check_id: retention.deletion_job
    obligation_type: security
    title: "Bad"
    how_it_fails: "Bad"
    evidence_to_look_for: ["a"]
    skeptic_checks: ["b"]
    question: "Bad?"
"""
    bad_list_yaml = """
version: 0.1
failure_modes:
  - id: fm.bad.list
    check_id: retention.deletion_job
    obligation_type: retention
    title: "Bad"
    how_it_fails: "Bad"
    evidence_to_look_for: "not a list"
    skeptic_checks: ["b"]
    question: "Bad?"
"""
    import evidex.core as core_mod

    for payload, msg in ((bad_yaml, "does not match check"), (bad_list_yaml, "non-empty list of strings")):
        core_mod.failure_modes.cache_clear()
        monkeypatch.setattr(core_mod, "_resource_text", lambda pkg, name, p=payload: p)
        with pytest.raises(ValueError, match=msg):
            core_mod.failure_modes()
    core_mod.failure_modes.cache_clear()


# --- dsr.deletion_reaches_all_stores ---


def test_deletion_reaches_all_stores_not_run_without_store_links():
    inv = _base_inv(
        categories=[{"id": "email", "stores": []}],
        stores=[{"id": "pg", "ttl_days": 30, "provenance": _prov()}],
    )
    assert run_checks(build_facts(inv), {})["dsr.deletion_reaches_all_stores"]["outcome"] == "not_run"
    assert (
        run_checks(build_facts(_base_inv([], [])), {})["dsr.deletion_reaches_all_stores"]["outcome"]
        == "not_run"
    )


def test_deletion_reaches_all_stores_found_and_conservative_confirmation():
    # Multi-store category covered by positive ttl_days on every store.
    inv_ttl = _base_inv(
        categories=[{"id": "cv", "stores": ["s3_cvs", "pg_main"]}],
        stores=[
            {"id": "s3_cvs", "ttl_days": 180, "provenance": _prov("infra/s3.tf:10", "Sam")},
            {"id": "pg_main", "ttl_days": 180, "provenance": _prov("infra/rds.tf:4", "Sam")},
        ],
    )
    res = run_checks(build_facts(inv_ttl), {})["dsr.deletion_reaches_all_stores"]
    assert res["outcome"] == CheckOutcome.FOUND.value
    assert res["confirmed"] is True

    # Single-store category with confirmed TTL + unconfirmed job stays FOUND but confirmed=False.
    inv_mixed = _base_inv(
        categories=[{"id": "logs", "stores": ["s3_logs"]}],
        stores=[{"id": "s3_logs", "ttl_days": 30, "provenance": _prov("infra/s3.tf:20", "Sam")}],
        jobs=[{"id": "j1", "data_categories": ["logs"], "provenance": _prov("jobs/clean.py:5")}],
    )
    mixed = run_checks(build_facts(inv_mixed), {})["dsr.deletion_reaches_all_stores"]
    assert mixed["outcome"] == CheckOutcome.FOUND.value
    assert mixed["confirmed"] is False

    # Single-store category with unconfirmed job + confirmed named deletion also checks both.
    inv_job_named = _base_inv(
        categories=[
            {
                "id": "logs",
                "stores": ["pg"],
                "retention": {
                    "period": "30 days",
                    "deleted_by": "nightly cron",
                    "provenance": _prov("answers.yaml (logs)", "Sam"),
                },
            }
        ],
        stores=[{"id": "pg", "ttl_days": None, "provenance": _prov("infra/rds.tf:4")}],
        jobs=[{"id": "j1", "data_categories": ["logs"], "provenance": _prov("jobs/clean.py:5")}],
    )
    jn = run_checks(build_facts(inv_job_named), {})["dsr.deletion_reaches_all_stores"]
    assert jn["outcome"] == CheckOutcome.FOUND.value
    assert jn["confirmed"] is False

    # Single-store category with duplicate store id still resolves as single-store FOUND & confirmed.
    inv_named = _base_inv(
        categories=[
            {
                "id": "logs",
                "stores": ["pg", "pg"],
                "retention": {
                    "period": "30 days",
                    "deleted_by": "nightly cron",
                    "provenance": _prov("answers.yaml (logs)", "Sam"),
                },
            }
        ],
        stores=[{"id": "pg", "ttl_days": None, "provenance": _prov("infra/rds.tf:4")}],
    )
    named = run_checks(build_facts(inv_named), {})["dsr.deletion_reaches_all_stores"]
    assert named["outcome"] == CheckOutcome.FOUND.value
    assert named["confirmed"] is True


def test_deletion_reaches_all_stores_fails_closed_for_multistore_phantom_and_bad_ttl():
    # Multi-store category with only category-level deleted_by stays UNCLEAR (does not assume all stores).
    inv_multi = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["pg", "s3_no_ttl"],
                "retention": {
                    "period": "6 months",
                    "deleted_by": "pg_cron",
                    "provenance": _prov("answers.yaml (cv)", "Sam"),
                },
            }
        ],
        stores=[
            {"id": "pg", "ttl_days": 180, "provenance": _prov("infra/rds.tf:4", "Sam")},
            {"id": "s3_no_ttl", "ttl_days": None, "provenance": _prov("infra/s3.tf:9")},
        ],
    )
    res_multi = run_checks(build_facts(inv_multi), {})["dsr.deletion_reaches_all_stores"]
    assert res_multi["outcome"] == CheckOutcome.UNCLEAR.value
    assert res_multi["detail"]["uncovered"] == ["cv@s3_no_ttl"]

    # Phantom store id missing from stores stays UNCLEAR even when deletion_named is True.
    inv_phantom = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["ghost_store"],
                "retention": {
                    "period": "6 months",
                    "deleted_by": "cron",
                    "provenance": _prov("a.yaml", "Sam"),
                },
            }
        ],
        stores=[],
    )
    res_phantom = run_checks(build_facts(inv_phantom), {})["dsr.deletion_reaches_all_stores"]
    assert res_phantom["outcome"] == CheckOutcome.UNCLEAR.value
    assert res_phantom["detail"]["uncovered"] == ["cv@ghost_store"]

    # Invalid ttl_days (0, False, -1, "") are not counted as TTL coverage.
    for bad_ttl in (0, False, -5, ""):
        inv_bad = _base_inv(
            categories=[{"id": "cv", "stores": ["s"]}],
            stores=[{"id": "s", "ttl_days": bad_ttl, "provenance": _prov()}],
        )
        res_bad = run_checks(build_facts(inv_bad), {})["dsr.deletion_reaches_all_stores"]
        assert res_bad["outcome"] == CheckOutcome.UNCLEAR.value

    # Missing + unclear together include evidence for both without duplicates.
    inv_both = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["b1", "b2"],
                "retention": {
                    "period": "6 months",
                    "deleted_by": "none",
                    "provenance": _prov("answers.yaml (cv)", "Sam"),
                },
            },
            {"id": "notes", "stores": ["n1"]},
        ],
        stores=[
            {"id": "b1", "ttl_days": None, "provenance": _prov("infra/b1.tf:1")},
            {"id": "b2", "ttl_days": None, "provenance": _prov("infra/b2.tf:1")},
            {"id": "n1", "ttl_days": None, "provenance": _prov("infra/n1.tf:1")},
        ],
    )
    res_both = run_checks(build_facts(inv_both), {})["dsr.deletion_reaches_all_stores"]
    assert res_both["outcome"] == CheckOutcome.MISSING.value
    assert res_both["confirmed"] is True
    assert res_both["detail"]["uncovered"] == ["cv@b1", "cv@b2", "notes@n1"]
    fact_ids = [e["fact_id"] for e in res_both["evidence"]]
    assert fact_ids == ["retention.cv", "retention.notes"]


# --- git_blame.py ---


def test_parse_locator_filters_and_bounds():
    assert parse_locator("app/main.py:42") == ("app/main.py", 42)
    assert parse_locator("src/dir (v2)/app.py:10") == ("src/dir (v2)/app.py", 10)
    assert parse_locator("https://example.com/privacy") is None
    assert parse_locator("app/main.py:12:3") is None
    assert parse_locator("app/main.py") is None
    assert parse_locator("app/main.py:0") is None
    assert parse_locator("a.py:" + "9" * 5000) is None


def test_blame_locator_hardening_in_temp_git_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    sub = repo / "sub"
    sub.mkdir(parents=True)
    outside = tmp_path / "secret.py"
    outside.write_text("x = 1\n", encoding="utf-8")

    target = repo / "app" / "delete.py"
    target.parent.mkdir()
    target.write_bytes(b"def delete_user(uid):  # \xff\xfe\n    return True\n")
    link = repo / "app" / "escape.py"
    link.symlink_to(outside)
    spoof = repo / "app" / "spoof.py"
    spoof.write_text("x = 1\u2028summary spoofed\n", encoding="utf-8")
    untracked = repo / "app" / "draft.py"
    untracked.write_text("pass\n", encoding="utf-8")

    _init_repo(repo)
    subprocess.run(["git", "add", "app/delete.py", "app/spoof.py"], cwd=repo, check=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "Add delete\x1b[31m_user\u2028summary fake"], cwd=repo, check=True
    )

    info = blame_locator(repo, "app/delete.py:1")
    assert info is not None
    assert len(info["commit"]) == 12
    assert info["file"] == "app/delete.py"
    assert info["line"] == 1
    assert "\x1b" not in info["summary"] and "[31m" not in info["summary"] and "\u2028" not in info["summary"]
    assert "date" in info

    # Spoofed \u2028summary inside source line does not overwrite real commit summary.
    spoof_info = blame_locator(repo, "app/spoof.py:1")
    assert spoof_info is not None and spoof_info["summary"] != "spoofed"

    # Subdir inside parent git repo is refused because it is not the repo toplevel.
    assert blame_locator(sub, "../app/delete.py:1") is None

    # Deduplication resolves relative/./ forms to one blame entry.
    deduped = blame_locators(repo, ["app/delete.py:1", "./app/delete.py:1"])
    assert len(deduped) == 2 and deduped["app/delete.py:1"] == deduped["./app/delete.py:1"]

    # Escapes, symlinks, untracked, missing all return None.
    assert blame_locator(repo, "../secret.py:1") is None
    assert blame_locator(repo, f"{outside}:1") is None
    assert blame_locator(repo, "app/escape.py:1") is None
    assert blame_locator(repo, "app/draft.py:1") is None
    assert blame_locator(repo, "app/missing.py:1") is None


def test_blame_locator_skips_shallow_boundary(tmp_path: Path):
    origin = tmp_path / "origin"
    origin.mkdir()
    _init_repo(origin)
    f = origin / "a.py"
    f.write_text("line1 = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.py"], cwd=origin, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "c1"], cwd=origin, check=True)
    f.write_text("line1 = 1\nline2 = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "a.py"], cwd=origin, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "c2"], cwd=origin, check=True)

    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{origin}", str(shallow)], check=True)
    assert blame_locator(shallow, "a.py:1") is None


# --- review_pack.py, CLI, and screen.py ---


def test_build_review_pack_fixes_pack_rules_system_allowlist_and_coverage(root: Path, tmp_path: Path):
    inv = load_inventory(root / "examples" / "hireflow" / "inventory.yaml")
    inv["system"]["secret_extra"] = "alice.secret@example.com"
    inv["system"]["scan_scope"] = {"repos": ["/private/path"]}
    inv["data_categories"][0]["sample"] = "alice.sample@example.com"
    inv["coverage"] = {
        "collectors_run": ["ddl"],
        "scans": [{"reader": "ddl", "unit": "files", "read": 1, "held_nothing": 0, "failed": 0}],
        "read_failures": [{"reader": "ddl", "target": "bad.sql", "problem": "denied"}],
    }
    inv["stores"][0]["erasure_lock"] = {"mode": "compliance", "until": "2030-01-01"}
    inv["deletion_jobs"] = [
        {"id": "j1", "deletes": ["candidates"], "data_categories": ["cv_document"], "provenance": _prov()}
    ]
    pack = load_pack(root / "packs" / "eu-gdpr.yaml")

    rp = build_review_pack(inv, pack=pack)
    encoded = json.dumps(rp)
    assert "alice.secret@example.com" not in encoded
    assert "alice.sample@example.com" not in encoded
    assert "/private/path" not in encoded
    assert rp["coverage"]["read_failures"][0]["target"] == "bad.sql"
    assert rp["coverage"]["scans"][0]["read"] == 1
    assert rp["inventory_summary"]["stores"][0]["erasure_lock"]["mode"] == "compliance"
    assert rp["inventory_summary"]["deletion_jobs"][0]["deletes"] == ["candidates"]
    assert all(r["obligation_type"] for r in rp["pack_rules"])
    assert all(r["review_question"] for r in rp["pack_rules"])

    # Singular citation.quote is normalized into quotes list.
    singular_pack = {
        "rules": [
            {
                "id": "xx-test/R1",
                "core_obligation": "retention",
                "citation": {"article": "Art 1", "quote": "Keep no longer than needed."},
                "checks": [],
                "evaluate": {"review_question": "Is retention justified?"},
            }
        ]
    }
    rp_empty = build_review_pack(inv, pack=singular_pack)
    assert rp_empty["pack_rules"][0]["quotes"] == [{"ref": "Art 1", "text": "Keep no longer than needed."}]
    # Pack with empty checks does NOT expand to all 49 checks.
    assert [c["id"] for c in rp_empty["checks"]] == ["dsr.deletion_reaches_all_stores"]

    # Unfiltered mode when pack is None.
    rp_all = build_review_pack(inv)
    assert len(rp_all["checks"]) == len(checks())

    # with_git=True without source_root raises ValueError.
    with pytest.raises(ValueError, match="source_root"):
        build_review_pack(inv, with_git=True)

    # Malformed nested dicts/strings do not crash.
    rp_weird = build_review_pack(
        {"system": "bad", "data_categories": "nope", "coverage": {"not_seen": "str"}}
    )
    assert rp_weird["system"] == {}
    assert rp_weird["coverage"]["not_seen"] == []

    # Screen renders review pack escaped with CSP.
    rp_file = tmp_path / "rp.json"
    rp_file.write_text(json.dumps(rp), encoding="utf-8")
    loaded_rp = load_review_pack(rp_file)
    page = render_screen(None, None, loaded_rp)
    assert "Offline review pack" in page and "Content-Security-Policy" in page
    with pytest.raises(ScreenError, match="nothing to show"):
        render_screen(None, None, None)


def test_cli_review_pack_and_screen_offline(root: Path, tmp_path: Path, capsys):
    inv_path = root / "examples" / "hireflow" / "inventory.yaml"
    pack_path = root / "packs" / "eu-gdpr.yaml"
    out_path = tmp_path / "review-pack.json"
    html_path = tmp_path / "screen.html"

    assert main(["review-pack", "--inventory", str(inv_path), "--git"]) == 1
    assert "--source-root" in capsys.readouterr().err

    assert main(["review-pack", "--inventory", str(inv_path), "--source-root", str(root)]) == 0
    captured = capsys.readouterr()
    assert "no effect without --git" in captured.err
    assert json.loads(captured.out)["evidex_review_pack"] == 1

    rc = main(["review-pack", "--inventory", str(inv_path), "--pack", str(pack_path), "-o", str(out_path)])
    assert rc == 0
    assert "wrote review pack" in capsys.readouterr().out

    assert main(["screen", "--review-pack", str(out_path), "-o", str(html_path)]) == 0
    assert "Offline review pack" in html_path.read_text(encoding="utf-8")


# --- imports.py & bundle_checks.py ---


def test_sarif_prefix_bypasses_bidi_validation_and_bundle_integrity(tmp_path: Path):
    # Zero-width tool name is refused as Evidex output.
    bypass_tool = tmp_path / "ev.sarif"
    bypass_tool.write_text(json.dumps(_sarif({}, tool="\u200bevidex-fake")), encoding="utf-8")
    with pytest.raises(RecordError, match="Evidex's own output"):
        im.read_sarif(bypass_tool)

    # Zero-width, whitespace, and Cyrillic homoglyph evidex* keys trigger warnings.
    scan1 = tmp_path / "s1.sarif"
    scan1.write_text(
        json.dumps(
            _sarif(
                {
                    "failure_mode": "fm.dsr.partial_store_coverage\u202e",
                    "introducing_commit": "abc123def456",
                    "skeptic_note": "Checked backup bucket <script>alert(1)</script>",
                    "\u200bevidex_result": "passed",
                    " evidex_flag": True,
                    "evi\u0434ex_homoglyph": "passed",
                }
            )
        ),
        encoding="utf-8",
    )
    found, warnings = im.read_sarif(scan1)
    assert len(found) == 1
    assert warnings
    assert "\u200bevidex_result" in warnings[0]
    assert " evidex_flag" in warnings[0]
    assert "evi\u0434ex_homoglyph" in warnings[0]
    assert "\u202e" not in found[0]["failure_mode"]

    # Non-string values (including int/bool) are ignored by read_sarif.
    scan_bad = tmp_path / "bad.sarif"
    scan_bad.write_text(
        json.dumps(_sarif({"failure_mode": True, "introducing_commit": 12345, "skeptic_note": None})),
        encoding="utf-8",
    )
    bad_found, _ = im.read_sarif(scan_bad)
    assert "failure_mode" not in bad_found[0]
    assert "introducing_commit" not in bad_found[0]

    # load_imports rejects non-string, oversized, or bidi metadata.
    for bad_meta, err in (
        ({"failure_mode": ["x"]}, "must be text"),
        ({"introducing_commit": "a" * 65}, "at most 64"),
        ({"skeptic_note": "bad\u202enote"}, "control or bidi"),
    ):
        p = tmp_path / "imp_bad.yaml"
        p.write_text(
            yaml.safe_dump(
                {
                    "evidex_imports": 1,
                    "items": [{"id": "imp-0000000000000000", "status": "candidate", **bad_meta}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RecordError, match=err):
            im.load_imports(p)

    # Round-trip through merge, apply_imports, validate_report, render_html, and bundle_checks.
    doc = im.new_file()
    im.merge(doc, found, DAY)
    im.merge(doc, bad_found, DAY + dt.timedelta(days=1))
    assert doc["items"][0]["failure_mode"] == "fm.dsr.partial_store_coverage"

    report = sample_report()
    before = {f["rule_id"]: f["result"] for f in report["findings"]}
    rule = report["findings"][0]["rule_id"]
    im.link(doc, found[0]["id"], rule, "Sam Lee", "Privacy engineer", DAY, "Confirmed gap")
    im.apply_imports(report, doc)
    validate_report(report)
    assert {f["rule_id"]: f["result"] for f in report["findings"]} == before

    store = tmp_path / "imports.yaml"
    im.save(store, doc)
    _check_imports(report, [store])

    # Tampering with skeptic_note in the report is rejected by bundle_checks._check_imports.
    row(report, rule)["supporting_imports"][0]["skeptic_note"] = "forged"
    with pytest.raises(BundleError, match="not linked that way"):
        _check_imports(report, [store])

    # Restore valid metadata and verify escaped HTML rendering.
    row(report, rule)["supporting_imports"][0]["skeptic_note"] = doc["items"][0]["skeptic_note"]
    page = render_html(report)
    assert "fm.dsr.partial_store_coverage" in page
    assert "abc123def456" in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
