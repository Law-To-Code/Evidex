"""The append-only confirmation history, chained by hashes (Evidentia part 2, idea 10)."""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest
import yaml
from test_bundle import _offline, offline  # noqa: F401  (offline is a fixture)

from evidex import history as hx
from evidex.bundle import BundleError, verify_bundle
from evidex.cli import main
from evidex.eval import inventory_hash
from evidex.inventory import load_inventory

T1 = dt.datetime(2026, 3, 3, 9, 0, tzinfo=dt.timezone.utc)
T2 = dt.datetime(2026, 4, 1, 9, 0, tzinfo=dt.timezone.utc)


def confirmed(inv: dict, who: str = "Dara (2026-03-03)") -> dict:
    inv = copy.deepcopy(inv)
    inv["stores"][0]["provenance"]["confirmed_by"] = who
    inv["data_categories"][0]["evidence"][0]["confirmed_by"] = who
    return inv


@pytest.fixture()
def inv(offline):  # noqa: F811
    return confirmed(load_inventory(offline["inventory"]))


def test_first_record_confirms_each_fact(tmp_path, inv):
    path = tmp_path / "h.jsonl"
    new = hx.record(path, inv, recorded_by="Sam", at=T1)
    assert [e["action"] for e in new] == ["confirmed", "confirmed"]
    assert new[0]["prev"] is None and new[1]["prev"] == new[0]["hash"]
    assert new[0]["confirmed_by"] == "Dara" and new[0]["confirmed_on"] == "2026-03-03"
    assert hx.read_history(path) == new
    assert hx.record(path, inv, at=T2) == []  # nothing new, nothing added
    assert hx.unrecorded(hx.read_history(path), inv) == []


def test_changes_and_withdrawals_are_appended(tmp_path, inv):
    path = tmp_path / "h.jsonl"
    hx.record(path, inv, at=T1)
    later = copy.deepcopy(inv)
    later["stores"][0]["region"] = "us-east-1"  # the confirmed fact changed
    later["data_categories"][0]["evidence"][0]["confirmed_by"] = None  # no longer confirmed
    new = hx.record(path, later, at=T2)
    assert sorted(e["action"] for e in new) == ["changed", "withdrawn"]
    assert len(hx.read_history(path)) == 4
    assert hx.unrecorded(hx.read_history(path), inv)  # the old inventory no longer matches


def test_the_history_holds_no_values(tmp_path, inv):
    inv["stores"][0]["region"] = "secret-region-name"
    path = tmp_path / "h.jsonl"
    hx.record(path, inv, at=T1)
    assert "secret-region-name" not in path.read_text()


@pytest.mark.parametrize(
    "tamper, words",
    [
        (lambda lines: [lines[1]], "number"),  # the first entry removed
        (lambda lines: [lines[0], lines[0].replace('"seq": 1', '"seq": 2')], "does not follow"),
        (lambda lines: [lines[0].replace("Dara", "Dana"), lines[1]], "changed after"),
        (lambda lines: [lines[0], "", lines[1]], "empty"),
        (lambda lines: [lines[0], "{}"], "keys"),
    ],
)
def test_tampering_is_caught(tmp_path, inv, tamper, words):
    path = tmp_path / "h.jsonl"
    hx.record(path, inv, at=T1)
    path.write_text("\n".join(tamper(path.read_text().splitlines())) + "\n")
    with pytest.raises(hx.HistoryError, match=words):
        hx.read_history(path)
    with pytest.raises(hx.HistoryError):
        hx.record(path, inv, at=T2)  # never adds to a broken chain


def test_time_cannot_go_backwards(tmp_path, inv):
    path = tmp_path / "h.jsonl"
    hx.record(path, inv, at=T2)
    with pytest.raises(hx.HistoryError, match="before the last entry"):
        hx.record(path, confirmed(inv, "Dana (2026-01-01)"), at=T1)


def test_commands(tmp_path, inv, capsys):
    inv_path = tmp_path / "inv.yaml"
    inv_path.write_text(yaml.safe_dump(json.loads(json.dumps(inv, default=str)), sort_keys=False))
    h = tmp_path / "h.jsonl"
    assert main(["history", "record", "--inventory", str(inv_path), "--history", str(h), "--by", "Sam"]) == 0
    assert "2 entries added (2 confirmed" in capsys.readouterr().out
    assert main(["history", "verify", str(h), "--inventory", str(inv_path)]) == 0
    assert "chain unbroken" in capsys.readouterr().out
    assert main(["history", "show", str(h)]) == 0
    assert "by Dara (2026-03-03)" in capsys.readouterr().out
    inv_path.write_text(inv_path.read_text().replace("Dara (2026-03-03)", "Dana (2026-05-05)", 1))
    assert main(["history", "verify", str(h), "--inventory", str(inv_path)]) == 1
    assert "differs from the last confirmation" in capsys.readouterr().err


def _with_confirmations(offline):  # noqa: F811
    inv = confirmed(load_inventory(offline["inventory"]))
    offline["inventory"].write_text(yaml.safe_dump(json.loads(json.dumps(inv, default=str)), sort_keys=False))
    report = json.loads(offline["report"].read_text())
    report["run"]["inventory_hash"] = inventory_hash(json.loads(json.dumps(inv, default=str)))
    offline["report"].write_text(json.dumps(report))
    return inv


def test_bundle_carries_and_checks_the_history(offline, tmp_path):  # noqa: F811
    inv = _with_confirmations(offline)
    h = tmp_path / "confirmations.jsonl"
    with pytest.raises(BundleError, match="history record"):
        h.write_text("")
        _offline(offline, tmp_path / "b0", records=[("history", str(h))])
    hx.record(h, inv, at=T1)
    _offline(offline, tmp_path / "b", records=[("history", str(h))])
    assert verify_bundle(tmp_path / "b").ok
    # The history in the bundle edited afterwards: the file hash and the chain both catch it.
    copied = tmp_path / "b" / "history" / "confirmations.jsonl"
    copied.write_text(copied.read_text().replace("Dara", "Dana"))
    problems = " ".join(verify_bundle(tmp_path / "b").problems)
    assert "changed since the bundle was made" in problems and "changed after it was written" in problems


def test_a_last_line_without_its_line_end_is_not_joined_to_the_next(tmp_path, inv):
    path = tmp_path / "h.jsonl"
    hx.record(path, inv, at=T1)
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    later = copy.deepcopy(inv)
    later["stores"][0]["region"] = "us-east-1"
    hx.record(path, later, at=T2)
    assert len(hx.read_history(path)) == 3
