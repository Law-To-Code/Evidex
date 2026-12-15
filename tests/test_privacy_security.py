"""ltc collects nothing and sends nothing: offline guard, locked-down OPA, safe downloads."""

import socket
from pathlib import Path

import pytest

from ltc.cli import main
from ltc.eval import EvaluationError, run_rego
from ltc.offline import NetworkBlocked, no_network
from ltc.packs import rego_path
from ltc.setup import SetupError, _fetch

SRC = Path(__file__).resolve().parent.parent / "src" / "ltc"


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
    import ltc.discover.run as run

    def phone_home(*args, **kwargs):
        socket.create_connection(("telemetry.example", 443))

    monkeypatch.setattr(run, "build_inventory", phone_home)
    ddl = tmp_path / "s.sql"
    ddl.write_text("CREATE TABLE people (email TEXT);\n", encoding="utf-8")
    assert main(["discover", "--name", "X", "--ddl", str(ddl), "-o", str(tmp_path / "i.yaml")]) == 1
    assert "ltc works offline and blocked a network connection" in capsys.readouterr().err


def test_no_telemetry_or_network_code_in_the_package():
    """Only `ltc get-opa` downloads anything, and only from the OPA release on GitHub."""
    networked = set()
    for f in SRC.rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        if any(w in text for w in ("urllib.request", "import requests", "import httpx", "http.client")):
            networked.add(f.relative_to(SRC).as_posix())
    assert networked == {"setup.py"}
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
        rego.write_text(f"package ltc.packs.xx_leak\n\nresult := {call}\n", encoding="utf-8")
        with pytest.raises(EvaluationError, match="undefined function|unsafe|not supported|capabilit"):
            run_rego(rego, "ltc.packs.xx_leak", {}, opa)


def test_rego_file_must_sit_beside_the_pack(tmp_path):
    pack = {"pack": {"id": "xx-test", "rego": "../../elsewhere.rego"}}
    with pytest.raises(ValueError, match="file name in the pack's folder"):
        rego_path(pack, tmp_path / "pack.yaml")
    assert rego_path({"pack": {"rego": "x.rego"}}, tmp_path / "pack.yaml") == tmp_path / "x.rego"


def test_sqlite_is_opened_read_only(tmp_path):
    import sqlite3

    from ltc.discover.detect import PatternDetector
    from ltc.discover.sqlite import read_sqlite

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
