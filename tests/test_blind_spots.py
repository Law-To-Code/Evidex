"""Every reader publishes what it cannot see, and every report lists it for the readers that ran."""

import copy
import re
from pathlib import Path

import pytest

from evidex._files import ValidationFailed, load_document
from evidex.core import UNKNOWN_READER_NOTE, blind_spots_for, reader_blind_spots
from evidex.report import validate_report
from evidex.report.html import render_html

SRC = Path(__file__).resolve().parent.parent / "src" / "evidex"

# Where reader ids are named in the code: a collector's id, a reader's readers_run, a detector's name.
_PATTERNS = (
    re.compile(r'Collected\(.*"([a-z0-9-]+)"\)$', re.MULTILINE),
    re.compile(r'readers_run=\["([a-z0-9-]+)"\]'),
    re.compile(r'^COLLECTOR = "([a-z0-9-]+)"', re.MULTILINE),
)
_DETECTOR = re.compile(r'^\s+name = "([a-z0-9-]+)"', re.MULTILINE)


def reader_ids_in_code() -> set[str]:
    found: set[str] = set()
    for path in (SRC / "discover").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pat in _PATTERNS:
            found.update(pat.findall(text))
        if path.name == "detect.py":
            found.update(f"values:{name}" for name in _DETECTOR.findall(text))
    return found


def test_the_scan_finds_the_readers():
    ids = reader_ids_in_code()
    assert {"sql-ddl", "sqlite", "model-reader", "code-python", "iac-terraform", "ui-templates"} <= ids
    assert {"postgres", "site-live"} <= ids
    assert {"values:patterns", "values:presidio"} <= ids


def test_every_reader_in_the_code_has_a_blind_spot_list():
    missing = reader_ids_in_code() - set(reader_blind_spots())
    assert not missing, f"add these readers to evidex/core/blind_spots.yaml: {sorted(missing)}"


def test_no_list_for_a_reader_that_does_not_exist():
    assert set(reader_blind_spots()) <= reader_ids_in_code()


def test_every_list_has_items():
    for spots in reader_blind_spots().values():
        assert spots.cannot_see and all(item.strip() for item in spots.cannot_see)


def test_unknown_reader_still_gets_an_entry():
    out = blind_spots_for(["sql-ddl", "someone-elses-reader", "sql-ddl"])
    assert [o["reader"] for o in out] == ["someone-elses-reader", "sql-ddl"]
    assert out[0]["cannot_see"] == [UNKNOWN_READER_NOTE]


@pytest.fixture
def sample(fixtures):
    return load_document(fixtures / "reports" / "hireflow-sample.json")


def test_report_needs_blind_spots(sample):
    broken = copy.deepcopy(sample)
    del broken["coverage"]["blind_spots"]
    with pytest.raises(ValidationFailed, match="blind_spots"):
        validate_report(broken)


def test_a_reader_entry_cannot_be_empty(sample):
    broken = copy.deepcopy(sample)
    broken["coverage"]["blind_spots"][0]["cannot_see"] = []
    with pytest.raises(ValidationFailed):
        validate_report(broken)


def test_html_lists_each_reader(sample):
    html = render_html(sample)
    assert "What each reader cannot see" in html
    assert "SQL schema reader" in html


def test_evaluated_report_lists_the_readers_that_ran(opa):
    from evidex.discover.run import discover
    from evidex.eval import evaluate
    from evidex.packs import load_pack

    root = Path(__file__).resolve().parent.parent
    hire = root / "benchmark" / "hireflow"
    inv, _ = discover(
        "HireFlow",
        ddl=[str(hire / "app" / "db" / "schema.sql")],
        code=[str(hire / "app")],
        iac=[str(hire / "infra")],
        ui=[str(hire / "app" / "templates")],
        scanned_on="2026-12-14",
    )
    pack_path = root / "packs" / "eu-gdpr.yaml"
    report = evaluate(inv, [(load_pack(pack_path), pack_path)], opa=opa)
    readers = [s["reader"] for s in report["coverage"]["blind_spots"]]
    assert readers == sorted(inv["coverage"]["collectors_run"])
    assert {"sql-ddl", "code-python", "iac-terraform", "ui-templates"} <= set(readers)


def test_a_report_with_no_reader_says_so(sample):
    """An inventory written by hand runs no reader; the report must still name its limits."""
    out = blind_spots_for([])
    assert out[0]["reader"] == "none" and "by hand" in out[0]["cannot_see"][0]
    report = copy.deepcopy(sample)
    report["coverage"]["blind_spots"] = out
    validate_report(report)
    assert "No reader ran" in render_html(report)
