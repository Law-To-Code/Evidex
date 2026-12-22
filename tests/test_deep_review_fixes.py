"""Regression tests for security and correctness fixes from the deep review."""

from __future__ import annotations

import ast
import datetime as dt
import json
import os
import stat
import subprocess
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from evidex._files import MAX_DOCUMENT_BYTES, YamlTooLarge, _expanded_size, load_document
from evidex._records import RecordError
from evidex.acceptances import load_acceptances
from evidex.bundle import BundleError, verify_bundle
from evidex.bundle_checks import _check_signoffs
from evidex.crosswalk import _bases
from evidex.discover.live.postgres import LiveSourceError, network_targets
from evidex.discover.live.site_parts import _cookie, _headers, _sends_to_https
from evidex.discover.readers.forms import (
    MAX_INCLUDE_DEPTH,
    MAX_INCLUDE_FILES,
    MAX_TEMPLATE_BYTES,
    read_forms,
)
from evidex.discover.readers.hcl import HclError, _unescape, parse_hcl
from evidex.discover.readers.python_code import _days
from evidex.eval import EvaluationError, run_rego
from evidex.eval.facts import build_facts, run_checks
from evidex.history import HistoryError, read_history
from evidex.offline import NetworkBlocked, no_network, only_to
from evidex.report.diff import _code_md, _md
from evidex.run_settings import RunError, load_settings
from evidex.signoff import _person, decide, file_hash, start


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


def test_forms_reader_blocks_leaf_and_intermediate_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside.html"
    outside.write_text('<a href="/privacy">Privacy</a>', encoding="utf-8")
    app = tmp_path / "app"
    other = app / "other"
    other.mkdir(parents=True)
    (other / "secret.html").write_text('<a href="/privacy">Privacy</a>', encoding="utf-8")
    (app / "link.html").symlink_to(outside)
    (app / "sub").symlink_to(other)
    (app / "page1.html").write_text(
        '{% extends "link.html" %}<form id="f1"><input name="email"></form>',
        encoding="utf-8",
    )
    (app / "page2.html").write_text(
        '{% extends "sub/secret.html" %}<form id="f2"><input name="email"></form>',
        encoding="utf-8",
    )
    forms = {f.id: f for f in read_forms(app).forms}
    assert forms["f1"].notice_link is None and not forms["f1"].page_complete
    assert forms["f2"].notice_link is None and not forms["f2"].page_complete


def test_forms_reader_handles_depth_leaf_dup_at_cap_and_top_level_size(tmp_path: Path) -> None:
    chain = tmp_path / "chain"
    chain.mkdir()
    for i in range(MAX_INCLUDE_DEPTH - 1):
        (chain / f"t{i}.html").write_text(f'{{% include "t{i + 1}.html" %}}', encoding="utf-8")
    (chain / f"t{MAX_INCLUDE_DEPTH - 1}.html").write_text("leaf", encoding="utf-8")
    (chain / "form.html").write_text(
        '{% include "t0.html" %}<form id="f"><input name="email"></form>', encoding="utf-8"
    )
    res = read_forms(chain)
    assert res.forms[0].page_complete is True

    cap = tmp_path / "cap"
    cap.mkdir()
    includes = "".join(f'{{% include "h{i}.html" %}}' for i in range(MAX_INCLUDE_FILES - 1))
    for i in range(MAX_INCLUDE_FILES - 1):
        (cap / f"h{i}.html").write_text("ok", encoding="utf-8")
    (cap / "form.html").write_text(
        includes + '{% include "h0.html" %}<form id="f"><input name="email"></form>', encoding="utf-8"
    )
    assert read_forms(cap).forms[0].page_complete is True

    big = tmp_path / "big"
    big.mkdir()
    (big / "huge.html").write_text("x" * (MAX_TEMPLATE_BYTES + 1), encoding="utf-8")
    big_res = read_forms(big)
    assert len(big_res.unreadable) == 1


def test_offline_concurrent_non_lifo_guards_do_not_bypass_or_lock_out() -> None:
    import socket

    real_getaddrinfo = socket.getaddrinfo
    a_entered = threading.Event()
    b_entered = threading.Event()
    a_exited = threading.Event()
    errors: list[str] = []

    def thread_a() -> None:
        with no_network():
            a_entered.set()
            b_entered.wait(timeout=5)
        a_exited.set()

    def thread_b() -> None:
        a_entered.wait(timeout=5)
        with only_to([("127.0.0.1", 80)]):
            b_entered.set()
            a_exited.wait(timeout=5)
            try:
                socket.getaddrinfo("example.com", 443)
                errors.append("thread_b bypassed only_to after thread_a exited")
            except NetworkBlocked:
                pass

    ta = threading.Thread(target=thread_a)
    tb = threading.Thread(target=thread_b)
    ta.start()
    tb.start()
    ta.join(timeout=5)
    tb.join(timeout=5)
    assert not errors, errors
    assert socket.getaddrinfo is real_getaddrinfo


def test_run_rego_translates_timeout_to_evaluation_error(tmp_path: Path) -> None:
    rego = tmp_path / "p.rego"
    rego.write_text("package p\nresult := {}\n", encoding="utf-8")
    with (
        patch("evidex.eval._capabilities", return_value=str(tmp_path / "caps.json")),
        patch("evidex.eval.subprocess.run", side_effect=subprocess.TimeoutExpired(["opa"], 1)),
    ):
        with pytest.raises(EvaluationError, match="timed out"):
            run_rego(rego, "p", {}, "opa", timeout=1)


def test_run_settings_blocks_yaml_alias_bomb_bool_overflow_and_size(tmp_path: Path) -> None:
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

    for value in ("true", "1" + "0" * 400, ".nan", ".inf"):
        bad = tmp_path / "delay.yaml"
        bad.write_text(
            f"evidex_run: 1\nsystem: {{name: Demo}}\nsources:\n  code: [.]\n  site_delay: {value}\n",
            encoding="utf-8",
        )
        with pytest.raises(RunError, match="site_delay"):
            load_settings(bad)


def test_expanded_size_handles_deep_nesting_and_load_document_cap(tmp_path: Path) -> None:
    node: list = []
    root = node
    for _ in range(1500):
        nxt: list = []
        node.append(nxt)
        node = nxt
    assert _expanded_size(root) == 3001

    oversized = tmp_path / "big.yaml"
    with oversized.open("wb") as fh:
        fh.truncate(MAX_DOCUMENT_BYTES + 1)
    with pytest.raises(YamlTooLarge):
        load_document(oversized)


def test_crosswalk_bases_caps_large_ranges() -> None:
    assert _bases("1-999999999") == []
    assert _bases("10-5") == []
    assert _bases("44-46") == ["44", "45", "46"]


def test_facts_rejects_bool_period_and_mixed_deletion_absent_stays_confirmed() -> None:
    def cat(cid: str, period: object, confirmed_by: str | None) -> dict:
        return {
            "id": cid,
            "retention": {
                "period": period,
                "deleted_by": "none",
                "provenance": {
                    "source": "code",
                    "locator": f"{cid}.py:1",
                    "collector": "test",
                    "confidence": "medium",
                    "confirmed_by": confirmed_by,
                },
            },
        }

    inv_unconf = {"system": {"name": "Demo"}, "data_categories": [cat("a", False, None)], "stores": []}
    f1 = build_facts(inv_unconf)
    assert f1["categories"][0]["has_period"] is False
    c1 = run_checks(f1, {})
    assert c1["retention.deletion_job"]["outcome"] == "missing"
    assert c1["retention.deletion_job"]["confirmed"] is False

    inv_mixed = {
        "system": {"name": "Demo"},
        "data_categories": [cat("a", True, "Alice"), cat("b", "30 days", None)],
        "stores": [],
    }
    f2 = build_facts(inv_mixed)
    assert f2["categories"][0]["has_period"] is False
    c2 = run_checks(f2, {})
    assert c2["retention.deletion_job"]["outcome"] == "missing"
    assert c2["retention.deletion_job"]["confirmed"] is True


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
    with pytest.raises(RecordError, match="already used"):
        load_acceptances([p])


def test_bundle_signoff_rejects_tampered_state_kind_and_missing_steps(tmp_path: Path) -> None:
    pack = tmp_path / "eu-gdpr.yaml"
    pack.write_text("id: eu-gdpr\n", encoding="utf-8")
    so_path = tmp_path / "signoff.yaml"
    start(so_path, pack, "rule_pack", "GDPR 1", ["lawyer", "dpo"], "Owner", dt.date(2026, 1, 1))
    decide(so_path, "step1", "Alice", "lawyer", "approved", dt.date(2026, 1, 2), None)
    decide(so_path, "step2", "Bob", "dpo", "approved", dt.date(2026, 1, 3), None)
    sha = file_hash(pack)
    good = {
        "kind": "rule_pack",
        "title": "GDPR 1",
        "subject_sha256": sha,
        "state": "approved",
        "steps": 2,
        "decided": 2,
        "people": ["Alice", "Bob"],
    }
    _check_signoffs({"signoffs": [good]}, [so_path], {sha})
    for bad in (
        {**good, "state": "rejected"},
        {**good, "kind": "other"},
        {k: v for k, v in good.items() if k != "steps"},
    ):
        with pytest.raises(BundleError):
            _check_signoffs({"signoffs": [bad]}, [so_path], {sha})


def test_signoff_decide_preserves_file_permissions(tmp_path: Path) -> None:
    pack = tmp_path / "pack.yaml"
    pack.write_text("id: test\n", encoding="utf-8")
    so_path = tmp_path / "signoff.yaml"
    start(so_path, pack, "rule_pack", "Test", ["lawyer", "dpo"], "Owner", dt.date(2026, 1, 1))
    os.chmod(so_path, 0o644)
    decide(so_path, "step1", "Alice", "lawyer", "approved", dt.date(2026, 1, 2), None)
    assert stat.S_IMODE(so_path.stat().st_mode) == 0o644


def test_verify_bundle_rejects_manifest_symlink_and_nan(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    bundle = tmp_path / "b"
    bundle.mkdir()
    (bundle / "manifest.json").symlink_to(outside)
    assert not verify_bundle(bundle).ok

    bundle2 = tmp_path / "b2"
    bundle2.mkdir()
    (bundle2 / "manifest.json").write_text('{"x": NaN}', encoding="utf-8")
    assert not verify_bundle(bundle2).ok


def test_site_parts_edge_cases() -> None:
    huge = "a=b; Max-Age=" + ("9" * 500)
    assert _cookie(huge, "example.com")["lifetime"] == "unknown"
    assert not _sends_to_https("https://user:pass@example.com/", "example.com")
    assert not _sends_to_https("https://@example.com/", "example.com")
    assert not _sends_to_https("https://example.com:8443/", "example.com")
    assert _sends_to_https("https://example.com:443/", "EXAMPLE.COM")
    assert _headers({"Content-Security-Policy": "FRAME-ANCESTORS 'none'"}, True)["X-Frame-Options"] == (
        "set through Content-Security-Policy frame-ancestors"
    )


def test_postgres_network_targets_extra_hostaddr_and_bad_port() -> None:
    targets = network_targets({"host": "db1.internal", "hostaddr": "10.0.0.1,10.0.0.2", "port": "5433"})
    assert ("10.0.0.2", 5433) in targets
    with pytest.raises(LiveSourceError, match="port"):
        network_targets({"host": "db1.internal", "port": "not-a-port"})


def test_python_code_days_ignores_bool() -> None:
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
    assert _code_md(" foo ") == "`  foo  `"
    assert _code_md("") == ""
    assert _person("Ren\u00e9") == _person("Rene\u0301")
