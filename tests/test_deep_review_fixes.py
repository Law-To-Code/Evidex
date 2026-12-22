"""Regression tests for security and correctness fixes from the deep review."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from evidex._files import YamlTooLarge, _expanded_size
from evidex.acceptances import load_acceptances
from evidex.bundle import verify_bundle
from evidex.crosswalk import _bases
from evidex.discover.live.postgres import LiveSourceError, network_targets
from evidex.discover.live.site_parts import _cookie, _headers, _sends_to_https
from evidex.discover.readers.forms import read_forms
from evidex.discover.readers.hcl import HclError, _unescape, parse_hcl
from evidex.discover.readers.python_code import _days
from evidex.eval import EvaluationError, run_rego
from evidex.eval.facts import build_facts, run_checks
from evidex.history import HistoryError, read_history
from evidex.report.diff import _code_md, _md
from evidex.run_settings import RunError, load_settings
from evidex.signoff import _person


def test_forms_reader_blocks_parent_and_absolute_includes(tmp_path: Path) -> None:
    secret_parent = tmp_path / "base.html"
    secret_parent.write_text('<a href="/privacy">Privacy</a>', encoding="utf-8")
    app = tmp_path / "app"
    app.mkdir()
    (app / "page.html").write_text(
        '{% extends "../base.html" %}{% include "' + str(secret_parent) + '" %}'
        '<form id="f"><input name="email"></form>',
        encoding="utf-8",
    )
    forms = read_forms(app).forms
    assert len(forms) == 1
    assert forms[0].notice_link is None
    assert not forms[0].page_complete


def test_forms_reader_blocks_symlink_include(tmp_path: Path) -> None:
    outside = tmp_path / "outside.html"
    outside.write_text('<a href="/privacy">Privacy</a>', encoding="utf-8")
    app = tmp_path / "app"
    app.mkdir()
    (app / "link.html").symlink_to(outside)
    (app / "page.html").write_text(
        '{% extends "link.html" %}<form id="f"><input name="email"></form>',
        encoding="utf-8",
    )
    forms = read_forms(app).forms
    assert forms[0].notice_link is None
    assert not forms[0].page_complete


def test_run_rego_translates_timeout_to_evaluation_error(tmp_path: Path) -> None:
    rego = tmp_path / "p.rego"
    rego.write_text("package p\nresult := {}\n", encoding="utf-8")
    with (
        patch("evidex.eval._capabilities", return_value=str(tmp_path / "caps.json")),
        patch("evidex.eval.subprocess.run", side_effect=subprocess.TimeoutExpired(["opa"], 1)),
    ):
        with pytest.raises(EvaluationError, match="timed out"):
            run_rego(rego, "p", {}, "opa", timeout=1)


def test_run_settings_blocks_yaml_alias_bomb_and_bool_delay(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.yaml"
    lines = ['a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]']
    prev = "a"
    for i in range(1, 9):
        cur = f"l{i}"
        refs = ", ".join([f"*{prev}"] * 8)
        lines.append(f"{cur}: &{cur} [{refs}]")
        prev = cur
    bomb.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(RunError):
        load_settings(bomb)

    bad_delay = tmp_path / "delay.yaml"
    bad_delay.write_text(
        "evidex_run: 1\nsystem: {name: Demo}\nsources:\n  code: [.]\n  site_delay: true\n",
        encoding="utf-8",
    )
    with pytest.raises(RunError, match="site_delay"):
        load_settings(bad_delay)


def test_expanded_size_handles_deep_nesting_without_recursion_error() -> None:
    node: list = []
    root = node
    for _ in range(1500):
        nxt: list = []
        node.append(nxt)
        node = nxt
    assert _expanded_size(root) == 3001


def test_crosswalk_bases_caps_large_ranges() -> None:
    assert _bases("1-999999999") == []
    assert _bases("10-5") == []
    assert _bases("44-46") == ["44", "45", "46"]


def test_facts_rejects_bool_period_and_keeps_unconfirmed_deletion_absent() -> None:
    inv = {
        "system": {"name": "Demo"},
        "data_categories": [
            {
                "id": "cvs",
                "retention": {
                    "period": False,
                    "deleted_by": "none",
                    "provenance": {
                        "source": "code",
                        "locator": "app.py:1",
                        "collector": "test",
                        "confidence": "medium",
                        "confirmed_by": None,
                    },
                },
            }
        ],
        "stores": [],
    }
    facts = build_facts(inv)
    assert facts["categories"][0]["has_period"] is False
    checks = run_checks(facts, {})
    assert checks["retention.deletion_job"]["outcome"] == "missing"
    assert checks["retention.deletion_job"]["confirmed"] is False


def test_load_acceptances_rejects_duplicate_ids(tmp_path: Path) -> None:
    p = tmp_path / "acc.yaml"
    on = dt.date(2026, 1, 1).isoformat()
    by = dt.date(2026, 6, 1).isoformat()
    p.write_text(
        "evidex_acceptances: 1\n"
        "acceptances:\n"
        f"  - id: same-id\n    rule: r1\n    facts_fingerprint: sha256:{'0' * 64}\n"
        f"    accepted_by: Alice\n    role: DPO\n    reason: Accepted for testing.\n"
        f"    accepted_on: {on}\n    review_by: {by}\n"
        f"  - id: same-id\n    rule: r2\n    facts_fingerprint: sha256:{'1' * 64}\n"
        f"    accepted_by: Bob\n    role: DPO\n    reason: Accepted for testing.\n"
        f"    accepted_on: {on}\n    review_by: {by}\n",
        encoding="utf-8",
    )
    with pytest.raises(Exception, match="already used"):
        load_acceptances([p])


def test_verify_bundle_rejects_manifest_symlink_and_nan(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    bundle = tmp_path / "b"
    bundle.mkdir()
    (bundle / "manifest.json").symlink_to(outside)
    res = verify_bundle(bundle)
    assert not res.ok

    bundle2 = tmp_path / "b2"
    bundle2.mkdir()
    (bundle2 / "manifest.json").write_text('{"x": NaN}', encoding="utf-8")
    res2 = verify_bundle(bundle2)
    assert not res2.ok


def test_site_parts_edge_cases() -> None:
    huge = "a=b; Max-Age=" + ("9" * 500)
    assert _cookie(huge, "example.com")["lifetime"] == "unknown"
    assert not _sends_to_https("https://user:pass@example.com/", "example.com")
    assert not _sends_to_https("https://example.com:8443/", "example.com")
    assert _sends_to_https("https://example.com:443/", "example.com")
    assert _headers({"Content-Security-Policy": "FRAME-ANCESTORS 'none'"}, True)["X-Frame-Options"] == (
        "set through Content-Security-Policy frame-ancestors"
    )


def test_postgres_network_targets_extra_hostaddr_and_bad_port() -> None:
    targets = network_targets({"host": "db1.internal", "hostaddr": "10.0.0.1,10.0.0.2", "port": "5433"})
    assert ("10.0.0.2", 5433) in targets
    with pytest.raises(LiveSourceError, match="port"):
        network_targets({"host": "db1.internal", "port": "not-a-port"})


def test_python_code_days_ignores_bool() -> None:
    import ast

    expr = ast.parse("timedelta(days=True)", mode="eval").body
    assert _days(expr, {}) is None
    expr_ok = ast.parse("timedelta(days=30)", mode="eval").body
    assert _days(expr_ok, {}) == 30


def test_history_rejects_boolean_seq(tmp_path: Path) -> None:
    p = tmp_path / "h.jsonl"
    entry = {
        "seq": True,
        "action": "confirmed",
        "fact": "f",
        "value_sha256": "sha256:" + "0" * 64,
        "confirmed_by": "Alice",
        "confirmed_on": "2026-01-01",
        "prev": None,
        "hash": "sha256:" + "0" * 64,
    }
    p.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    with pytest.raises(HistoryError):
        read_history(p)


def test_hcl_unescape_order_and_depth_limit() -> None:
    assert _unescape(r"\\n") == r"\n"
    assert _unescape(r"\\\"") == r"\""
    with pytest.raises(HclError, match="too deep"):
        parse_hcl("a = " + "[" * 80 + "]" * 80)


def test_markdown_and_person_normalization() -> None:
    assert ">" not in _md("> quote\r\nnext").replace("\\>", "")
    assert "\r" not in _md("a\rb")
    assert _code_md("foo`bar") == "``foo`bar``"
    assert _person("Ren\u00e9") == _person("Rene\u0301")


def test_yaml_too_large_is_importable_from_files() -> None:
    assert issubclass(YamlTooLarge, ValueError)
