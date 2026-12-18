"""Stable finding ids and facts fingerprints, and the one canonical JSON function."""

from __future__ import annotations

import copy
import datetime as dt

from _reports import row, sample_report

from evidex._canon import canonical_bytes, legacy_sha256_of, sha256_of
from evidex.bundle import canonical
from evidex.eval import inventory_hash, inventory_hash_matches
from evidex.report import validate_report
from evidex.report.ids import facts_fingerprint, finding_id, with_ids


def test_canonical_bytes_are_sorted_compact_utf8():
    assert canonical_bytes({"b": 1, "a": "ទិន្នន័យ"}) == '{"a":"ទិន្នន័យ","b":1}'.encode()
    assert canonical_bytes({"d": dt.date(2026, 12, 18)}) == b'{"d":"2026-12-18"}'


def test_bundle_signs_the_same_canonical_bytes():
    m = {"z": [1, 2], "a": {"y": "Việt Nam"}}
    assert canonical(m) == canonical_bytes(m)


def test_inventory_hash_accepts_the_old_form_for_old_reports():
    inv = {"system": {"name": "Ứng dụng"}}
    old = legacy_sha256_of(inv)
    assert old != inventory_hash(inv) == sha256_of(inv)
    assert inventory_hash_matches(inv, old)
    assert inventory_hash_matches(inv, inventory_hash(inv))
    assert not inventory_hash_matches({"system": {"name": "other"}}, old)


def test_ascii_inventories_hash_as_before():
    inv = {"system": {"name": "HireFlow"}, "stores": [{"id": "pg"}]}
    assert inventory_hash(inv) == legacy_sha256_of(inv)


def test_finding_id_depends_only_on_law_and_rule():
    r = sample_report()
    f = row(r, "eu-gdpr/A22")
    other = copy.deepcopy(f)
    other.update(result="needs_review", review_question="?", evidence=[])
    assert finding_id(f) == finding_id(other)
    assert finding_id(f).startswith("f-") and len(finding_id(f)) == 18
    assert finding_id(f) != finding_id(row(r, "eu-gdpr/A13"))


def test_fingerprint_ignores_wording_and_line_numbers():
    f = row(sample_report(), "eu-gdpr/A22")
    g = copy.deepcopy(f)
    g["gap"] = "Reworded."
    g["evidence"][0]["excerpt"] = "other words"
    assert facts_fingerprint(f) == facts_fingerprint(g)
    no_fact = {**f, "evidence": [{"locator": "svc/screening.py:142"}]}
    moved = {**f, "evidence": [{"locator": "svc/screening.py:150"}]}
    assert facts_fingerprint(no_fact) == facts_fingerprint(moved)


def test_fingerprint_changes_when_facts_or_result_change():
    f = row(sample_report(), "eu-gdpr/A22")
    base = facts_fingerprint(f)
    assert facts_fingerprint({**f, "result": "needs_review"}) != base
    more = copy.deepcopy(f)
    more["evidence"].append({"fact_id": "stores/new", "locator": "x.py:1"})
    assert facts_fingerprint(more) != base
    checks = {**f, "checks": [{"id": "adm.human_review", "outcome": "missing"}]}
    assert facts_fingerprint(checks) != base


def test_old_reports_get_ids_and_still_validate():
    r = with_ids(sample_report())
    assert all(f["finding_id"] and f["facts_fingerprint"].startswith("sha256:") for f in r["findings"])
    validate_report(r)
