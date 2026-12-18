"""The breach clock: hours against each pack's deadline, in one of four states, never a guess."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
import yaml

from evidex._records import RecordError
from evidex.breach_clock import breach_clock, clock_definition, load_incident, to_text
from evidex.cli import main
from evidex.packs import load_pack

PACK = Path(__file__).resolve().parent.parent / "packs" / "eu-gdpr.yaml"
AWARE = {"kind": "aware", "at": "2026-12-18T10:00:00+07:00", "by": "Dana", "confirmed_by": "Dana Lee (DPO)"}


def _incident(tmp_path, *events, **extra):
    doc = {"evidex_incident": 1, "id": "INC-1", "events": list(events), **extra}
    p = tmp_path / "incident.yaml"
    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return load_incident(p)


def _clock(inc, as_of="2026-12-19T10:00:00+07:00"):
    res = breach_clock(inc, [load_pack(PACK)], dt.datetime.fromisoformat(as_of))
    return next(c for c in res["clocks"] if c["notice_to"] == "regulator"), res


def test_gdpr_counts_72_hours_from_awareness(tmp_path):
    c, _ = _clock(_incident(tmp_path, AWARE))
    assert c["state"] == "computed"
    assert c["deadline_hours"] == 72 and c["start_event"] == "aware"
    assert c["elapsed_hours"] == 24.0 and c["hours_left"] == 48.0
    assert c["deadline_at"] == "2026-12-21T10:00:00+07:00"


def test_notice_in_time_and_late(tmp_path):
    ok = {"kind": "notified_regulator", "at": "2026-12-20T09:00:00+07:00", "by": "Dana"}
    c, _ = _clock(_incident(tmp_path, AWARE, ok))
    assert c["met"] is True and c["elapsed_hours"] == 47.0
    late = {"kind": "notified_regulator", "at": "2026-12-21T11:30:00Z", "by": "Dana"}
    c, _ = _clock(_incident(tmp_path, AWARE, late))
    assert c["met"] is False and "after the 72 hours" in c["summary"]


def test_time_zones_are_counted_exactly(tmp_path):
    aware = {**AWARE, "at": "2026-12-18T03:00:00Z"}
    c, _ = _clock(_incident(tmp_path, aware), as_of="2026-12-18T10:00:00+07:00")
    assert c["elapsed_hours"] == 0.0


def test_no_start_event_is_source_incomplete(tmp_path):
    c, _ = _clock(_incident(tmp_path, {"kind": "detected", "at": "2026-12-18T08:00:00+07:00"}))
    assert c["state"] == "source_incomplete"


def test_unconfirmed_start_is_source_incomplete(tmp_path):
    c, _ = _clock(_incident(tmp_path, {**AWARE, "confirmed_by": None}))
    assert c["state"] == "source_incomplete" and "confirmed_by" in c["problems"][0]


def test_unknown_time_is_unresolved(tmp_path):
    c, _ = _clock(_incident(tmp_path, {**AWARE, "at": "unknown"}))
    assert c["state"] == "events_unresolved"


def test_two_different_times_are_unresolved(tmp_path):
    c, _ = _clock(_incident(tmp_path, AWARE, {**AWARE, "at": "2026-12-18T12:00:00+07:00"}))
    assert c["state"] == "events_unresolved"


def test_notice_before_awareness_is_reversed(tmp_path):
    early = {"kind": "notified_regulator", "at": "2026-12-17T09:00:00+07:00", "by": "Dana"}
    c, _ = _clock(_incident(tmp_path, AWARE, early))
    assert c["state"] == "events_reversed"


def test_aware_before_detected_is_reversed(tmp_path):
    det = {"kind": "detected", "at": "2026-12-18T11:00:00+07:00"}
    c, _ = _clock(_incident(tmp_path, AWARE, det))
    assert c["state"] == "events_reversed"


def test_a_time_without_a_zone_is_refused(tmp_path):
    with pytest.raises(RecordError, match="no time zone"):
        _incident(tmp_path, {**AWARE, "at": "2026-12-18T10:00:00"})


def test_no_deadline_in_hours_for_people(tmp_path):
    _, res = _clock(_incident(tmp_path, AWARE))
    people = next(c for c in res["clocks"] if c["notice_to"] == "people")
    assert people["state"] == "source_incomplete" and "no deadline in hours" in people["problems"][0]


def test_the_clock_definition_has_a_stable_hash(tmp_path):
    c1, _ = _clock(_incident(tmp_path, AWARE))
    c2, _ = _clock(_incident(tmp_path, AWARE), as_of="2026-12-20T10:00:00+07:00")
    assert c1["clock_definition_sha256"] == c2["clock_definition_sha256"]
    pack = load_pack(PACK)
    pack["regime"]["breach_notification"]["to_regulator"]["deadline_hours"] = 96
    assert clock_definition(pack, "regulator")["deadline_hours"] == 96
    c3 = next(
        c
        for c in breach_clock(
            _incident(tmp_path, AWARE), [pack], dt.datetime.fromisoformat("2026-12-19T10:00:00+07:00")
        )["clocks"]
        if c["notice_to"] == "regulator"
    )
    assert c3["clock_definition_sha256"] != c1["clock_definition_sha256"]


@pytest.mark.parametrize("every", ["often", 0, True])
def test_a_bad_test_interval_is_refused(tmp_path, every):
    with pytest.raises(RecordError, match="test_every_days"):
        _incident(tmp_path, AWARE, readiness={"contact": "Dana", "test_every_days": every})


def test_readiness(tmp_path):
    (tmp_path / "runbook.md").write_text("steps", encoding="utf-8")
    inc = _incident(
        tmp_path,
        AWARE,
        readiness={"contact": "Dana Lee, DPO", "runbook": "runbook.md", "last_tested": "2026-10-01"},
    )
    _, res = _clock(inc)
    assert res["readiness"]["contact"] == "found" and res["readiness"]["runbook"] == "found"
    assert res["readiness"]["last_tested"] == "found"
    assert "not legal advice" in to_text(res)


def test_command(tmp_path, capsys):
    p = tmp_path / "incident.yaml"
    p.write_text(yaml.safe_dump({"evidex_incident": 1, "id": "INC-1", "events": [AWARE]}), encoding="utf-8")
    args = ["breach-clock", str(p), "--pack", str(PACK), "--as-of", "2026-12-19T10:00:00+07:00"]
    assert main([*args, "--format", "json", "-o", str(tmp_path / "c.json")]) == 0
    res = json.loads((tmp_path / "c.json").read_text())
    assert res["clocks"][0]["state"] == "computed"
    assert main(args) == 0
    assert "48.0 hours left" in capsys.readouterr().out
