"""Failed lookups, scan counts and the not-assessed lists (Evidentia part 2, ideas 5 and 6).

A reader that could not read a file, folder, table or page says so in the inventory. A rule
that would pass on what that reader saw goes to review instead, because the pass could rest
on what it missed. Failures stay failures: a failed read never hides a gap.
"""

from __future__ import annotations

import copy
import sqlite3
from pathlib import Path

import pytest
from test_eval import PACK_PATH, base

from evidex.core import checks, checks_a_failure_touches, not_assessed_items, reader_blind_spots
from evidex.discover.models import read_models
from evidex.discover.readers.forms import read_forms
from evidex.discover.readers.python_code import read_python
from evidex.discover.readers.terraform import read_terraform
from evidex.discover.run import discover
from evidex.eval import combine, shaky_checks
from evidex.eval.facts import build_facts, run_checks
from evidex.inventory import validate_inventory
from evidex.packs import load_pack
from evidex.report.html import render_html

HIREFLOW = Path(__file__).resolve().parent.parent / "benchmark" / "hireflow"


@pytest.fixture(scope="module")
def pack():
    return load_pack(PACK_PATH)


def _deny(monkeypatch, bad: Path) -> None:
    """Make one file unreadable, even for root (tests may run as root, where chmod does nothing)."""
    real = Path.read_text

    def read_text(self, *args, **kwargs):
        if Path(self).resolve() == bad.resolve():
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)


# ---------------------------------------------------------------- the binding


def test_every_reader_says_which_checks_a_failure_touches():
    every = checks()
    for rid, spot in reader_blind_spots().items():
        assert spot.if_it_fails, rid
        for pat in spot.if_it_fails:
            if pat == "*":
                continue
            hit = [c for c in every if c == pat or (pat.endswith(".") and c.startswith(pat))]
            assert hit, f"{rid}: if_it_fails {pat!r} matches no check"


def test_an_unknown_reader_touches_every_check():
    assert checks_a_failure_touches("a-reader-nobody-wrote") == set(checks())


def test_not_assessed_ids_in_the_pack_are_known(pack):
    known = not_assessed_items()
    for rule in pack["rules"]:
        assert rule.get("does_not_assess"), rule["id"]
        assert set(rule["does_not_assess"]) <= set(known), rule["id"]


# ---------------------------------------------------------------- the readers record failures


def test_python_reader_records_a_file_it_cannot_read(tmp_path, monkeypatch):
    (tmp_path / "ok.py").write_text("import requests\nrequests.post('https://api.example.com/x')\n")
    bad = tmp_path / "locked.py"
    bad.write_text("x = 1\n")
    _deny(monkeypatch, bad)
    found = read_python(tmp_path)
    assert [f["target"] for f in found.failures] == [str(bad)]
    assert "could not be read" in found.failures[0]["problem"]
    scan = found.scans[0]
    assert scan["reader"] == "code-python" and scan["unit"] == "files"
    assert scan["read"] == 1 and scan["failed"] == 1


def test_python_reader_records_a_file_it_cannot_parse(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n")
    found = read_python(tmp_path)
    assert found.failures and "could not be parsed (SyntaxError)" in found.failures[0]["problem"]


def test_a_folder_that_cannot_be_listed_is_recorded(tmp_path, monkeypatch):
    import os

    (tmp_path / "sub").mkdir()
    real = os.walk

    def walk(top, *a, onerror=None, **k):
        if onerror:
            onerror(PermissionError(13, "Permission denied", str(Path(top) / "sub")))
        yield from real(top, *a, **k)

    monkeypatch.setattr(os, "walk", walk)
    found = read_terraform(tmp_path)
    assert any("sub" in f["target"] for f in found.failures)


def test_a_missing_folder_is_a_failure_not_an_empty_scan(tmp_path):
    found = read_forms(tmp_path / "not-there")
    assert found.failures and found.scans[0]["read"] == 0


def test_model_reader_no_longer_skips_a_broken_file_silently(tmp_path):
    (tmp_path / "models.py").write_text("class (:\n")
    found = read_models(tmp_path)
    assert found.failures and found.failures[0]["reader"] == "model-reader"


def test_sqlite_table_that_cannot_be_read_is_a_failure(tmp_path, monkeypatch):
    db = tmp_path / "app.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE people (email TEXT)")
    con.commit()
    con.close()
    import evidex.discover.sqlite as sq

    real = sq.sqlite3.connect

    class Con:
        def __init__(self, c):
            self.c = c

        def execute(self, sql, *a):
            if sql.startswith("PRAGMA table_info"):
                raise sqlite3.DatabaseError("no such module: fts9")
            return self.c.execute(sql, *a)

        def __getattr__(self, name):
            return getattr(self.c, name)

    monkeypatch.setattr(sq.sqlite3, "connect", lambda *a, **k: Con(real(*a, **k)))
    inv, _ = discover("Demo", sqlite=[str(db)])
    validate_inventory(inv)
    cov = inv["coverage"]
    assert cov["read_failures"] == [
        {"reader": "sqlite", "target": f"{db} (table people)", "problem": "could not be read"}
    ]
    assert next(s for s in cov["scans"] if s["reader"] == "sqlite")["failed"] == 1


def test_hireflow_scans_have_no_failures():
    h = str(HIREFLOW)
    inv, _ = discover(
        "HireFlow",
        ddl=[h + "/app/db/schema.sql"],
        code=[h + "/app"],
        iac=[h + "/infra"],
        ui=[h + "/app/templates"],
    )
    validate_inventory(inv)
    assert inv["coverage"]["read_failures"] == []
    by = {s["reader"]: s for s in inv["coverage"]["scans"]}
    assert by["code-python"]["read"] >= 1 and by["sql-ddl"]["unit"] == "tables"
    assert by["sql-ddl"]["held_nothing_examples"] == ["jobs"]


# ---------------------------------------------------------------- what a failure does to a row


def _passing(pack, rule_id: str):
    rule = next(r for r in pack["rules"] if r["id"] == rule_id)
    checks_ = run_checks(build_facts(base()), {})
    decision = {
        "applies": True,
        "not_applicable_reason": "",
        "failed_on": [],
        "gaps": [],
        "review": [],
        "passed_on": list(rule["checks"]),
    }
    for c in rule["checks"]:
        checks_[c]["outcome"] = "found"
    return rule, decision, checks_


def test_a_pass_resting_on_a_failed_read_goes_to_review(pack):
    rule, decision, checks_ = _passing(pack, "eu-gdpr/A13")
    assert combine(rule, decision, checks_, "eu-gdpr", False)["result"] == "passed"
    shaky = {c: ["ui-templates"] for c in rule["checks"]}
    row = combine(rule, decision, checks_, "eu-gdpr", False, shaky=shaky)
    assert row["result"] == "needs_review"
    assert any("could not read" in r for r in row["review_reasons"])


def test_a_failed_read_elsewhere_leaves_the_pass(pack):
    rule, decision, checks_ = _passing(pack, "eu-gdpr/A13")
    row = combine(rule, decision, checks_, "eu-gdpr", False, shaky={"sec.encryption_at_rest": ["x"]})
    assert row["result"] == "passed"


def test_a_failure_stays_a_failure(pack):
    rule, decision, checks_ = _passing(pack, "eu-gdpr/A13")
    decision = {**decision, "failed_on": [rule["checks"][0]], "gaps": ["The notice is missing."]}
    row = combine(
        rule, decision, checks_, "eu-gdpr", False, shaky={c: ["ui-templates"] for c in rule["checks"]}
    )
    assert row["result"] == "failed"


def test_shaky_checks_follow_the_readers_if_it_fails():
    inv = copy.deepcopy(base())
    inv["coverage"]["read_failures"] = [{"reader": "ui-templates", "target": "a.html", "problem": "x"}]
    shaky = shaky_checks(inv)
    assert all(c.startswith(("notice.", "consent.")) for c in shaky)
    assert "sec.encryption_at_rest" not in shaky


def test_every_applicable_row_lists_what_it_does_not_decide(pack):
    rule, decision, checks_ = _passing(pack, "eu-gdpr/A22")
    row = combine(rule, decision, checks_, "eu-gdpr", False)
    assert row["not_assessed"] == rule["does_not_assess"]
    off = combine(
        rule, {**decision, "applies": False, "not_applicable_reason": "No."}, checks_, "eu-gdpr", False
    )
    assert "not_assessed" not in off


def test_html_shows_failures_scans_and_not_assessed(pack):
    from _reports import sample_report

    report = sample_report()
    report["findings"][0]["not_assessed"] = ["lawful_basis"]
    report["coverage"]["read_failures"] = [{"reader": "code-python", "target": "<x>.py", "problem": "no"}]
    report["coverage"]["scans"] = [
        {"reader": "code-python", "unit": "files", "read": 3, "held_nothing": 1, "failed": 1}
    ]
    page = render_html(report)
    assert not_assessed_items()["lawful_basis"] in page
    assert "&lt;x&gt;.py" in page and "<x>.py" not in page
    assert "How much each reader read" in page


# ---------------------------------------------------------------- PostgreSQL statement logging


def test_statement_log_notes():
    from evidex.discover.live.postgres import statement_log_notes

    off = statement_log_notes({"log_statement": "ddl", "log_min_duration_statement": "-1"}, [])
    assert "reads of tables leave no trace" in off[0]
    on = statement_log_notes(
        {
            "log_statement": "none",
            "shared_preload_libraries": "pg_stat_statements, pgaudit",
            "pgaudit.log": "read",
        },
        [],
    )
    assert "pgaudit.log=read" in on[0] and "cannot show the log is kept" in on[0]
    assert "log_statement=all" in statement_log_notes({"log_statement": "all"}, [])[0]
    assert "could not be seen" in statement_log_notes({}, [])[0]
    # pgaudit logging only writes, or everything but reads, leaves reads unlogged.
    for classes in ("write, ddl", "all, -read"):
        only = statement_log_notes(
            {"log_statement": "none", "shared_preload_libraries": "pgaudit", "pgaudit.log": classes}, []
        )
        assert "reads of tables leave no trace" in only[0]
