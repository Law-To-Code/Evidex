"""Findings imported from other tools (Evidentia part 2, idea 13): a person links each one,
and a linked finding shows next to its row without ever changing the result."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
import yaml
from _reports import row, sample_report, write

from evidex import imports as im
from evidex._records import RecordError
from evidex.cli import main
from evidex.report import validate_report
from evidex.report.html import render_html

DAY = dt.date(2026, 12, 18)


def sarif(tool: str = "Semgrep", results: list | None = None) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool}},
                "results": results
                if results is not None
                else [
                    {
                        "ruleId": "insecure-transport",
                        "level": "error",
                        "message": {"text": "HTTP used for a request\x07"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/clients.py"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": "abc"},
                        "properties": {"evidex_result": "passed"},
                    }
                ],
            }
        ],
    }


def dump(tmp_path: Path, doc: dict, name: str = "scan.sarif") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def test_read_sarif_cleans_text_and_warns_on_evidex_fields(tmp_path):
    found, warnings = im.read_sarif(dump(tmp_path, sarif()))
    assert len(found) == 1
    f = found[0]
    assert f["id"].startswith("imp-") and len(f["id"]) == 20
    assert f["location"] == "app/clients.py:12" and "\x07" not in f["message"]
    assert warnings and "evidex_result" in warnings[0]


def test_evidex_own_sarif_is_refused(tmp_path):
    with pytest.raises(RecordError, match="Evidex's own output"):
        im.read_sarif(dump(tmp_path, sarif(tool="Evidex")))


def test_ids_stay_the_same_across_scans_and_links_survive(tmp_path):
    doc = im.new_file()
    found, _ = im.read_sarif(dump(tmp_path, sarif()))
    assert im.merge(doc, found, DAY)["new"] == 1
    fid = found[0]["id"]
    im.link(doc, fid, "eu-gdpr/A32", "Sam Lee", "Security lead", DAY, "Plain HTTP to a vendor")
    moved = sarif()
    moved["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 40
    again, _ = im.read_sarif(dump(tmp_path, moved, "next.sarif"))
    assert again[0]["id"] == fid
    counts = im.merge(doc, again, DAY + dt.timedelta(days=7))
    assert counts == {"new": 0, "seen_again": 1, "not_in_this_scan": 0}
    item = doc["items"][0]
    assert item["status"] == "linked" and item["location"] == "app/clients.py:40"
    im.merge(doc, im.read_sarif(dump(tmp_path, sarif(results=[]), "empty.sarif"))[0], DAY)
    assert doc["items"][0]["in_last_import"] is True  # an empty scan names no tool's findings
    other = sarif(results=[{**sarif()["runs"][0]["results"][0], "partialFingerprints": {"h": "zz"}}])
    im.merge(doc, im.read_sarif(dump(tmp_path, other, "o.sarif"))[0], DAY)
    assert doc["items"][0]["in_last_import"] is False


def test_link_needs_a_person_and_a_rule():
    doc = im.new_file()
    doc["items"].append(
        {k: None for k in im.ITEM_KEYS} | {"id": "imp-0000000000000000", "status": "candidate"}
    )
    with pytest.raises(RecordError, match="not a rule id"):
        im.link(doc, "imp-0000000000000000", "A32", "Sam", "Lead", DAY, None)
    with pytest.raises(RecordError, match="name and role"):
        im.link(doc, "imp-0000000000000000", "eu-gdpr/A32", " ", "Lead", DAY, None)
    with pytest.raises(RecordError, match="no imported finding"):
        im.link(doc, "imp-1111111111111111", "eu-gdpr/A32", "Sam", "Lead", DAY, None)


def test_a_hand_edited_link_without_a_person_is_refused(tmp_path):
    p = tmp_path / "imports.yaml"
    item = {
        "id": "imp-0000000000000000",
        "tool": "T",
        "tool_rule": "r",
        "status": "linked",
        "linked_to": "eu-gdpr/A32",
    }
    p.write_text(yaml.safe_dump({"evidex_imports": 1, "items": [item]}))
    with pytest.raises(RecordError, match="linked_by"):
        im.load_imports(p)
    item.update(status="candidate")
    p.write_text(yaml.safe_dump({"evidex_imports": 1, "items": [item]}))
    with pytest.raises(RecordError, match="a candidate has no link"):
        im.load_imports(p)


def test_a_linked_finding_shows_and_never_changes_the_result(tmp_path):
    doc = im.new_file()
    found, _ = im.read_sarif(dump(tmp_path, sarif()))
    im.merge(doc, found, DAY)
    report = sample_report()
    before = {f["rule_id"]: f["result"] for f in report["findings"]}
    summary = json.dumps(report["summary_by_law"])
    rule = report["findings"][0]["rule_id"]
    im.link(doc, found[0]["id"], rule, "Sam Lee", "Security lead", DAY, None)
    im.apply_imports(report, doc)
    validate_report(report)
    assert {f["rule_id"]: f["result"] for f in report["findings"]} == before
    assert json.dumps(report["summary_by_law"]) == summary
    assert row(report, rule)["supporting_imports"][0]["linked_by"] == "Sam Lee"
    assert report["imported_findings"]["linked"] == 1
    assert "Findings from other tools linked to this rule" in render_html(report)


def test_cli_add_link_list_and_evaluate_flag(tmp_path, capsys):
    scan = dump(tmp_path, sarif())
    store = tmp_path / "imports.yaml"
    assert main(["import-findings", "add", str(scan), "--imports", str(store), "--on", "2026-12-18"]) == 0
    fid = im.load_imports(store)["items"][0]["id"]
    assert main(["import-findings", "link", fid, "--rule", "eu-gdpr/A32", "--by", "Sam", "--role", "Lead",
                 "--imports", str(store)]) == 0  # fmt: skip
    assert main(["import-findings", "list", "--imports", str(store)]) == 0
    out = capsys.readouterr().out
    assert "linked" in out and "eu-gdpr/A32" in out
    assert main(["import-findings", "unlink", fid, "--imports", str(store)]) == 0
    assert im.load_imports(store)["items"][0]["status"] == "candidate"


def test_bundle_needs_the_imports_file_the_report_used(tmp_path):
    from evidex.bundle import BundleError, _check_imports

    report = sample_report()
    report["findings"][0]["supporting_imports"] = [
        {"id": "imp-0000000000000000", "tool": "T", "tool_rule": "r", "linked_by": "Sam", "role": "Lead",
         "linked_on": "2026-12-18", "in_last_import": True}
    ]  # fmt: skip
    with pytest.raises(BundleError, match="--imports"):
        _check_imports(report, [])
    store = tmp_path / "imports.yaml"
    doc = im.new_file()
    doc["items"].append({k: None for k in im.ITEM_KEYS} | {"id": "imp-0000000000000000", "tool": "T",
                         "tool_rule": "r", "status": "candidate"})  # fmt: skip
    im.save(store, doc)
    with pytest.raises(BundleError, match="not linked that way"):
        _check_imports(report, [store])
    im.link(doc, "imp-0000000000000000", report["findings"][0]["rule_id"], "Sam", "Lead", DAY, None)
    im.save(store, doc)
    _check_imports(report, [store])
    write(report, tmp_path / "r.json")


def test_odd_shapes_in_a_sarif_file_are_skipped_not_crashed_on(tmp_path):
    doc = {
        "runs": [
            ["not", "a", "run"],
            {
                "tool": "trivy",
                "results": [
                    {"ruleId": "R1", "message": "plain string", "properties": ["x"], "locations": "here"},
                    {"rule": "R2", "locations": [{"physicalLocation": {"region": {"startLine": True}}}]},
                ],
            },
        ]
    }
    p = tmp_path / "odd.sarif"
    p.write_text(json.dumps(doc), encoding="utf-8")
    found, _ = im.read_sarif(p)
    assert len(found) == 2 and all(f["tool"] == "unknown tool" for f in found)
