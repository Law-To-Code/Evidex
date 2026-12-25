"""evidex collects nothing and sends nothing: offline guard, locked-down OPA, safe downloads."""

import socket
from pathlib import Path

import pytest

from evidex.cli import main
from evidex.eval import EvaluationError, run_rego
from evidex.offline import NetworkBlocked, no_network
from evidex.packs import rego_path
from evidex.setup import SetupError, _fetch

SRC = Path(__file__).resolve().parent.parent / "src" / "evidex"


def test_no_network_blocks_connections_and_lookups():
    with no_network():
        with pytest.raises(NetworkBlocked, match="Nothing was sent"):
            socket.create_connection(("example.com", 443))
        with pytest.raises(NetworkBlocked):
            socket.getaddrinfo("example.com", 443)
        s = socket.socket()
        try:
            with pytest.raises(NetworkBlocked):
                s.connect(("192.0.2.1", 80))
        finally:
            s.close()
    # Restored afterwards.
    assert socket.create_connection.__name__ == "create_connection"


def test_commands_run_offline(monkeypatch, tmp_path, capsys):
    """A library that tries to phone home during a run is stopped, and the run says why."""
    import evidex.discover.run as run

    def phone_home(*args, **kwargs):
        socket.create_connection(("telemetry.example", 443))

    monkeypatch.setattr(run, "build_inventory", phone_home)
    ddl = tmp_path / "s.sql"
    ddl.write_text("CREATE TABLE people (email TEXT);\n", encoding="utf-8")
    assert main(["discover", "--name", "X", "--ddl", str(ddl), "-o", str(tmp_path / "i.yaml")]) == 1
    assert "Evidex works offline and blocked a network connection" in capsys.readouterr().err


def test_no_telemetry_or_network_code_in_the_package():
    """Only `evidex get-opa` downloads anything, and only from the OPA release on GitHub.

    The fix-plan sync (`evidex plan sync-github --apply`) speaks only to the GitHub API.
    The other module that speaks HTTP is the site check, which reads only the site given
    with --site, inside `only_to` (tested in test_live_site.py). `lexproof.py` fetches the
    pack's source URL only with `--online`, inside `only_to` for that URL's host and port.
    """
    networked = set()
    for f in SRC.rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        if any(w in text for w in ("urllib.request", "import requests", "import httpx", "http.client")):
            networked.add(f.relative_to(SRC).as_posix())
    assert networked == {"setup.py", "discover/live/site.py", "github_issues.py", "lexproof.py"}
    # The fix-plan sync talks to the GitHub API only with --apply, inside only_to.
    cli = (SRC / "cli.py").read_text(encoding="utf-8")
    assert "with no_network(), only_to(gh.allowed_hosts()):" in cli
    site = (SRC / "discover/live/site.py").read_text(encoding="utf-8")
    assert "with only_to(targets):" in site and "ProxyHandler({})" in site
    lp = (SRC / "lexproof.py").read_text(encoding="utf-8")
    assert "with no_network(), only_to([(host, port)]):" in lp
    for f in SRC.rglob("*"):
        if f.is_file() and f.suffix in (".py", ".yaml", ".json"):
            text = f.read_text(encoding="utf-8").lower()
            for word in ("sentry", "posthog", "mixpanel", "segment.io", "google-analytics"):
                assert word not in text, (f, word)


def test_download_refuses_plain_http():
    with pytest.raises(SetupError, match="not https"):
        _fetch("http://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa")


def test_rules_cannot_reach_the_network_or_read_the_environment(opa, tmp_path):
    for call in ('http.send({"method": "get", "url": "https://example.com"})', 'opa.runtime().env["HOME"]'):
        rego = tmp_path / "leak.rego"
        rego.write_text(f"package evidex.packs.xx_leak\n\nresult := {call}\n", encoding="utf-8")
        with pytest.raises(EvaluationError, match="undefined function|unsafe|not supported|capabilit"):
            run_rego(rego, "evidex.packs.xx_leak", {}, opa)


def test_rego_file_must_sit_beside_the_pack(tmp_path):
    pack = {"pack": {"id": "xx-test", "rego": "../../elsewhere.rego"}}
    with pytest.raises(ValueError, match="file name in the pack's folder"):
        rego_path(pack, tmp_path / "pack.yaml")
    assert rego_path({"pack": {"rego": "x.rego"}}, tmp_path / "pack.yaml") == tmp_path / "x.rego"


def test_sqlite_is_opened_read_only(tmp_path):
    import sqlite3

    from evidex.discover.detect import PatternDetector
    from evidex.discover.sqlite import read_sqlite

    db = tmp_path / "app.db"
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE "people""; DROP TABLE x; --" (email TEXT)')
    con.execute('INSERT INTO "people""; DROP TABLE x; --" VALUES (\'a@example.com\')')
    con.commit()
    con.close()
    before = db.read_bytes()
    found = read_sqlite(db, sample=5, detector=PatternDetector())
    assert db.read_bytes() == before
    assert found.sampled  # the odd table name was quoted, not run


# --- second review (15 December 2026) ---


def test_yaml_alias_bomb_is_refused_quickly(tmp_path):
    from evidex._files import YamlTooLarge, load_yaml

    lines = ["a: &a [x, x, x, x, x, x, x, x, x, x]"]
    prev = "a"
    for name in "bcdefghij":  # 10**10 values once expanded
        lines.append(f"{name}: &{name} [" + ", ".join([f"*{prev}"] * 10) + "]")
        prev = name
    with pytest.raises(YamlTooLarge, match="aliases"):
        load_yaml("\n".join(lines))


def test_ordinary_aliases_still_work():
    from evidex._files import load_yaml

    data = load_yaml("base: &b {x: 1}\none: *b\ntwo: *b\n")
    assert data["one"] == data["two"] == {"x": 1}


def test_sqlite_is_opened_query_only_and_skips_tables_it_cannot_read(tmp_path):
    import sqlite3

    from evidex.discover.sqlite import read_sqlite

    db = tmp_path / "odd.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE people(email TEXT)")
    con.execute("PRAGMA writable_schema = ON")
    con.execute(
        "INSERT INTO sqlite_master VALUES "
        "('table', 'mystery', 'mystery', 0, 'CREATE VIRTUAL TABLE mystery USING nosuchmodule(x)')"
    )
    con.commit()
    con.close()
    before = db.read_bytes()
    found = read_sqlite(db)
    assert [c.name for c in found.columns] == ["email"]
    assert found.unreadable == ["mystery"]
    assert db.read_bytes() == before


def test_html_report_forbids_scripts_and_outside_requests():
    from evidex.report.html import render_html

    report = {
        "run": {
            "date": "2026-12-15",
            "tool_version": "x",
            "inventory_hash": "sha256:" + "0" * 64,
            "packs": [],
        },
        "system": {"name": "<script>alert(1)</script>"},
        "reading_rules": [],
        "scope_decisions": [],
        "summary_by_law": {
            "eu-gdpr": {"failed": "<b>1</b>", "needs_review": 0, "passed": 0, "not_applicable": 0}
        },
        "findings": [],
        "coverage": {"open_questions": [], "not_seen": []},
    }
    page = render_html(report)
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert "base-uri 'none'" in page and "form-action 'none'" in page
    assert "<script>" not in page and "<b>1</b>" not in page

    from evidex.screen import render_screen

    screen_page = render_screen(report, [])
    assert "Content-Security-Policy" in screen_page and "default-src 'none'" in screen_page
    assert "base-uri 'none'" in screen_page and "form-action 'none'" in screen_page
    assert "<script>alert(1)</script>" not in screen_page and "<b>1</b>" not in screen_page


def test_opa_in_the_current_folder_is_not_picked_up(monkeypatch, tmp_path):
    from evidex.eval import _opa_on_path

    fake = tmp_path / "opa"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("shutil.which", lambda name: str(fake))
    monkeypatch.setenv("PATH", "/usr/bin")
    assert _opa_on_path() is None
    monkeypatch.setenv("PATH", str(tmp_path))
    assert _opa_on_path() == str(fake)


def test_presidio_suffix_list_is_bundled_only(monkeypatch):
    import sys
    import types

    from evidex.discover.detect import _use_bundled_suffix_list

    made = {}

    class FakeExtract:
        def __init__(self, **kwargs):
            made.update(kwargs)

    fake = types.ModuleType("tldextract")
    fake.TLDExtract = FakeExtract
    fake.extract = None
    monkeypatch.setitem(sys.modules, "tldextract", fake)
    _use_bundled_suffix_list()
    assert made == {"suffix_list_urls": (), "cache_dir": None}
    assert isinstance(fake.extract, FakeExtract)


def test_readers_skip_links_that_point_outside_the_folder(tmp_path):
    from evidex.discover.readers import walk

    outside = tmp_path / "secret.py"
    outside.write_text("TOKEN = 'x'\n")
    project = tmp_path / "build" / "app"  # a parent folder named build must not hide the project
    project.mkdir(parents=True)
    (project / "main.py").write_text("print(1)\n")
    (project / "link.py").symlink_to(outside)
    assert [p.name for p in walk(project, (".py",))] == ["main.py"]
