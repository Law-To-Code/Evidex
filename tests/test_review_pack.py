"""Tests for failure modes, cross-store deletion check, git blame, review packs, and SARIF context."""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from pathlib import Path

from _reports import row, sample_report

from evidex import imports as im
from evidex.cli import main
from evidex.core import CheckOutcome, checks, failure_modes, failure_modes_for, obligation_types
from evidex.eval.facts import build_facts, run_checks
from evidex.git_blame import blame_locator, parse_locator
from evidex.inventory import load_inventory
from evidex.packs import load_pack
from evidex.report import validate_report
from evidex.report.html import render_html
from evidex.review_pack import build_review_pack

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


def _sarif(props: dict, *, fp: str = "fp-1", msg: str = "Potential gap") -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "ExternalReviewer"}},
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


# --- failure_modes.yaml ---


def test_failure_modes_valid_and_law_neutral(root: Path):
    modes = failure_modes()
    assert len(modes) >= 18
    known_checks = checks()
    known_types = obligation_types()
    for fm in modes.values():
        assert fm.check_id in known_checks
        assert fm.obligation_type in known_types
        assert fm.evidence_to_look_for and fm.skeptic_checks
        assert fm.question.endswith("?")
    filtered = failure_modes_for({"dsr.deletion_reaches_all_stores"})
    assert filtered and all(item["check_id"] == "dsr.deletion_reaches_all_stores" for item in filtered)
    raw = (root / "src" / "evidex" / "core" / "failure_modes.yaml").read_text(encoding="utf-8")
    assert not LAW_SPECIFIC.findall(raw), f"failure_modes.yaml mentions a law: {LAW_SPECIFIC.findall(raw)}"


# --- dsr.deletion_reaches_all_stores ---


def test_deletion_reaches_all_stores_not_run_without_store_links():
    inv = _base_inv(
        categories=[{"id": "email", "stores": []}],
        stores=[{"id": "pg", "ttl_days": 30, "provenance": _prov()}],
    )
    res = run_checks(build_facts(inv), {})["dsr.deletion_reaches_all_stores"]
    assert res["outcome"] == CheckOutcome.NOT_RUN.value


def test_deletion_reaches_all_stores_found_via_ttl_job_and_named():
    inv = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["s3_cvs", "pg_main"],
                "retention": {
                    "period": "6 months",
                    "deleted_by": "nightly purge",
                    "provenance": _prov("answers.yaml (cv)", "Sam"),
                },
            }
        ],
        stores=[
            {"id": "s3_cvs", "ttl_days": 180, "provenance": _prov("infra/s3.tf:10", "Sam")},
            {"id": "pg_main", "ttl_days": None, "provenance": _prov("infra/rds.tf:4")},
        ],
    )
    res = run_checks(build_facts(inv), {})["dsr.deletion_reaches_all_stores"]
    assert res["outcome"] == CheckOutcome.FOUND.value
    assert res["confirmed"] is True
    assert any(e.get("confirmed_by") == "Sam" for e in res["evidence"])

    # Confirmed store TTL still counts as confirmed even when a discovered deletion job is unconfirmed.
    inv_mixed = _base_inv(
        categories=[{"id": "logs", "stores": ["s3_logs"]}],
        stores=[{"id": "s3_logs", "ttl_days": 30, "provenance": _prov("infra/s3.tf:20", "Sam")}],
        jobs=[{"id": "j1", "data_categories": ["logs"], "provenance": _prov("jobs/clean.py:5")}],
    )
    mixed = run_checks(build_facts(inv_mixed), {})["dsr.deletion_reaches_all_stores"]
    assert mixed["outcome"] == CheckOutcome.FOUND.value
    assert mixed["confirmed"] is True

    # Unconfirmed job alone -> FOUND but not confirmed.
    inv_unconf = _base_inv(
        categories=[{"id": "logs", "stores": ["pg"]}],
        stores=[{"id": "pg", "ttl_days": None, "provenance": _prov("infra/rds.tf:4")}],
        jobs=[{"id": "j1", "data_categories": ["logs"], "provenance": _prov("jobs/clean.py:5")}],
    )
    unconf = run_checks(build_facts(inv_unconf), {})["dsr.deletion_reaches_all_stores"]
    assert unconf["outcome"] == CheckOutcome.FOUND.value
    assert unconf["confirmed"] is False


def test_deletion_reaches_all_stores_missing_and_unclear():
    inv_missing_conf = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["pg", "backup"],
                "retention": {
                    "period": "6 months",
                    "deleted_by": "none",
                    "provenance": _prov("answers.yaml (cv)", "Sam"),
                },
            }
        ],
        stores=[
            {"id": "pg", "ttl_days": 180, "provenance": _prov("infra/rds.tf:4")},
            {"id": "backup", "ttl_days": None, "provenance": _prov("infra/backup.tf:9")},
        ],
    )
    res = run_checks(build_facts(inv_missing_conf), {})["dsr.deletion_reaches_all_stores"]
    assert res["outcome"] == CheckOutcome.MISSING.value
    assert res["confirmed"] is True
    assert res["detail"]["uncovered"] == ["cv@backup"]

    # Unconfirmed deletion_absent -> MISSING with confirmed=False.
    inv_missing_unconf = _base_inv(
        categories=[
            {
                "id": "cv",
                "stores": ["backup"],
                "retention": {"period": "6 months", "deleted_by": "none", "provenance": _prov()},
            }
        ],
        stores=[{"id": "backup", "ttl_days": None, "provenance": _prov()}],
    )
    res2 = run_checks(build_facts(inv_missing_unconf), {})["dsr.deletion_reaches_all_stores"]
    assert res2["outcome"] == CheckOutcome.MISSING.value
    assert res2["confirmed"] is False

    # No TTL, no job, not deletion_absent -> UNCLEAR.
    inv_unclear = _base_inv(
        categories=[{"id": "cv", "stores": ["s3_cvs"]}],
        stores=[{"id": "s3_cvs", "ttl_days": None, "provenance": _prov()}],
    )
    res3 = run_checks(build_facts(inv_unclear), {})["dsr.deletion_reaches_all_stores"]
    assert res3["outcome"] == CheckOutcome.UNCLEAR.value
    assert res3["detail"]["uncovered"] == ["cv@s3_cvs"]


# --- git_blame.py ---


def test_parse_locator_filters_non_file_lines():
    assert parse_locator("app/main.py:42") == ("app/main.py", 42)
    assert parse_locator("https://example.com/privacy") is None
    assert parse_locator("answers.yaml (cv_document)") is None
    assert parse_locator("app/main.py") is None
    assert parse_locator("app/main.py:0") is None


def test_blame_locator_in_temp_git_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    target = repo / "app" / "delete.py"
    target.parent.mkdir()
    target.write_text("def delete_user(uid):\n    return True\n", encoding="utf-8")
    untracked = repo / "app" / "draft.py"
    untracked.write_text("pass\n", encoding="utf-8")

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)
    subprocess.run(["git", "add", "app/delete.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "Add delete_user helper"], cwd=repo, check=True)

    info = blame_locator(repo, "app/delete.py:1")
    assert info is not None
    assert len(info["commit"]) == 12
    assert info["file"] == "app/delete.py"
    assert info["line"] == "1"
    assert info["summary"] == "Add delete_user helper"
    assert "date" in info

    assert blame_locator(repo, "../secret.py:1") is None
    assert blame_locator(repo, f"{outside}:1") is None
    assert blame_locator(repo, "app/draft.py:1") is None
    assert blame_locator(repo, "app/missing.py:1") is None


# --- review_pack.py and CLI ---


def test_build_review_pack_excludes_samples_and_filters_pack(root: Path, tmp_path: Path):
    inv = load_inventory(root / "examples" / "hireflow" / "inventory.yaml")
    inv["data_categories"][0]["sample"] = "alice.secret@example.com"
    pack = load_pack(root / "packs" / "eu-gdpr.yaml")

    rp = build_review_pack(inv, pack=pack)
    encoded = json.dumps(rp)
    assert rp["evidex_review_pack"] == 1
    assert "alice.secret@example.com" not in encoded
    assert any(c["id"] == "dsr.deletion_reaches_all_stores" for c in rp["checks"])
    assert any(fm["check_id"] == "dsr.deletion_reaches_all_stores" for fm in rp["failure_modes"])
    assert rp["pack_rules"] and all("quotes" in r for r in rp["pack_rules"])
    assert set(rp["prompts"]) == {
        "testable_definitions",
        "control_map",
        "failure_mode_hunt",
        "skeptic_disproof",
    }
    assert "git_commits" not in rp

    # Git commits appear when requested against a repo containing a locator.
    repo = tmp_path / "app"
    (repo / "infra").mkdir(parents=True)
    (repo / "infra" / "s3.tf").write_text("\n" * 12 + "resource {}\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)
    subprocess.run(["git", "add", "infra/s3.tf"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "Add s3 bucket"], cwd=repo, check=True)

    rp_git = build_review_pack(inv, pack=pack, source_root=repo, with_git=True)
    assert "infra/s3.tf:12" in rp_git["git_commits"]


def test_cli_review_pack_runs_offline(root: Path, tmp_path: Path, capsys):
    inv_path = root / "examples" / "hireflow" / "inventory.yaml"
    pack_path = root / "packs" / "eu-gdpr.yaml"
    out_path = tmp_path / "review-pack.json"

    assert main(["review-pack", "--inventory", str(inv_path), "--git"]) == 1
    assert "--source-root" in capsys.readouterr().err

    rc = main(
        [
            "review-pack",
            "--inventory",
            str(inv_path),
            "--pack",
            str(pack_path),
            "-o",
            str(out_path),
        ]
    )
    assert rc == 0
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written["evidex_review_pack"] == 1
    assert "wrote review pack" in capsys.readouterr().out

    assert main(["review-pack", "--inventory", str(inv_path)]) == 0
    stdout_doc = json.loads(capsys.readouterr().out)
    assert stdout_doc["evidex_review_pack"] == 1


# --- imports.py optional review metadata ---


def test_sarif_optional_review_metadata_roundtrip_and_escaping(tmp_path: Path):
    scan1 = tmp_path / "s1.sarif"
    scan1.write_text(
        json.dumps(
            _sarif(
                {
                    "failure_mode": "fm.dsr.partial_store_coverage\x07",
                    "introducing_commit": "abc123def456",
                    "skeptic_note": "Checked backup bucket <script>alert(1)</script>",
                    "evidex_result": "passed",
                }
            )
        ),
        encoding="utf-8",
    )
    found, warnings = im.read_sarif(scan1)
    assert len(found) == 1
    assert warnings and "evidex_result" in warnings[0]
    assert found[0]["failure_mode"] == "fm.dsr.partial_store_coverage"
    assert found[0]["introducing_commit"] == "abc123def456"
    assert "<script>" in found[0]["skeptic_note"]

    # Non-string/bool metadata values are ignored.
    scan_bad = tmp_path / "bad.sarif"
    scan_bad.write_text(
        json.dumps(_sarif({"failure_mode": True, "introducing_commit": ["x"], "skeptic_note": None})),
        encoding="utf-8",
    )
    bad_found, _ = im.read_sarif(scan_bad)
    assert "failure_mode" not in bad_found[0]
    assert "introducing_commit" not in bad_found[0]
    assert "skeptic_note" not in bad_found[0]

    # Merge preserves existing optional metadata when re-import omits it.
    doc = im.new_file()
    im.merge(doc, found, DAY)
    im.merge(doc, bad_found, DAY + dt.timedelta(days=1))
    assert doc["items"][0]["failure_mode"] == "fm.dsr.partial_store_coverage"
    assert doc["items"][0]["introducing_commit"] == "abc123def456"
    assert doc["items"][0]["skeptic_note"].startswith("Checked backup bucket")

    # Apply to report without changing results, validate schema, verify escaped HTML.
    report = sample_report()
    before = {f["rule_id"]: f["result"] for f in report["findings"]}
    rule = report["findings"][0]["rule_id"]
    im.link(doc, found[0]["id"], rule, "Sam Lee", "Privacy engineer", DAY, "Confirmed gap")
    im.apply_imports(report, doc)
    validate_report(report)
    assert {f["rule_id"]: f["result"] for f in report["findings"]} == before
    linked = row(report, rule)["supporting_imports"][0]
    assert linked["failure_mode"] == "fm.dsr.partial_store_coverage"
    assert linked["introducing_commit"] == "abc123def456"

    page = render_html(report)
    assert "fm.dsr.partial_store_coverage" in page
    assert "abc123def456" in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
