"""The live PostgreSQL reader: read-only, same inventory as the SQL file, no values kept anywhere.

The tests need a PostgreSQL server they may create databases and roles on. They use
EVIDEX_TEST_POSTGRES (an admin connection string) if it is set; otherwise they start a
throwaway server with `initdb` if PostgreSQL's programs are installed; otherwise they skip,
unless EVIDEX_REQUIRE_POSTGRES is set.
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import socket
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

from evidex.cli import main
from evidex.discover.detect import PatternDetector
from evidex.discover.live import LiveSourceError, load_live_record
from evidex.discover.live.postgres import check_conninfo, display_target, network_targets
from evidex.discover.run import discover
from evidex.offline import NetworkBlocked, no_network, only_to

psycopg = pytest.importorskip("psycopg")

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "benchmark" / "hireflow" / "app" / "db" / "schema.sql"
# Values that must never leave the database: they look like personal data, so the detector sees them.
MARKER = "zq7x"
FAKE_ROWS = [
    (f"Ana{MARKER}{i}", f"Lopez{MARKER}{i}", f"ana.{MARKER}{i}@example.org", f"+34 600 {i:06d}")
    for i in range(12)
]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _bin(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    hits = sorted(glob.glob(f"/usr/lib/postgresql/*/bin/{name}"))
    return hits[-1] if hits else None


def _skip(reason: str):
    if os.environ.get("EVIDEX_REQUIRE_POSTGRES"):
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def admin(tmp_path_factory):
    """An admin connection string for a PostgreSQL server the tests may change."""
    given = os.environ.get("EVIDEX_TEST_POSTGRES")
    if given:
        yield given
        return
    initdb, pg_ctl = _bin("initdb"), _bin("pg_ctl")
    if not (initdb and pg_ctl):
        _skip("no PostgreSQL server: set EVIDEX_TEST_POSTGRES or install PostgreSQL")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        _skip("initdb does not run as root: set EVIDEX_TEST_POSTGRES")
    tmp = tmp_path_factory.mktemp("pg")
    data, port = tmp / "data", _free_port()
    subprocess.run(
        [initdb, "-D", str(data), "-A", "trust", "-U", "evidex_admin"], check=True, capture_output=True
    )
    opts = f"-p {port} -k {tmp} -c listen_addresses=127.0.0.1"
    subprocess.run(
        [pg_ctl, "-D", str(data), "-l", str(tmp / "log"), "-o", opts, "-w", "start"],
        check=True,
        capture_output=True,
    )
    try:
        yield f"host=127.0.0.1 port={port} user=evidex_admin dbname=postgres"
    finally:
        subprocess.run([pg_ctl, "-D", str(data), "-m", "immediate", "stop"], capture_output=True)


@pytest.fixture(scope="module")
def hireflow(admin):
    """A fresh database with HireFlow's schema and fake rows, and three roles:
    a read-only role, one that may not read health declarations, and one that may write."""
    tag = uuid.uuid4().hex[:8]
    db, ro, partial, writer = f"hireflow_{tag}", f"evx_ro_{tag}", f"evx_part_{tag}", f"evx_rw_{tag}"
    base = psycopg.conninfo.conninfo_to_dict(admin)
    with psycopg.connect(admin, autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{db}"')
        for role in (ro, partial, writer):
            c.execute(f"CREATE ROLE \"{role}\" LOGIN PASSWORD 'pw-{tag}'")
    dsn = psycopg.conninfo.make_conninfo(admin, dbname=db)
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(SCHEMA.read_text(encoding="utf-8"))
        c.execute("COMMENT ON TABLE candidates IS 'People who applied'")
        c.execute("ALTER TABLE health_declarations ENABLE ROW LEVEL SECURITY")
        with c.cursor() as cur:
            cur.executemany(
                "INSERT INTO candidates (first_name, last_name, email, phone_number) VALUES (%s, %s, %s, %s)",
                FAKE_ROWS,
            )
        c.execute(f"INSERT INTO health_declarations (adjustments_needed) VALUES ('wheelchair {MARKER}')")
        for role in (ro, partial, writer):
            c.execute(f'GRANT CONNECT ON DATABASE "{db}" TO "{role}"')
            c.execute(f'GRANT USAGE ON SCHEMA public TO "{role}"')
        c.execute(f'GRANT SELECT ON ALL TABLES IN SCHEMA public TO "{ro}"')
        c.execute(f'GRANT SELECT ON candidates, applications, jobs TO "{partial}"')
        c.execute(f'GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO "{writer}"')

    host = base.get("host", "127.0.0.1")
    port = base.get("port", "5432")

    def conn(role: str) -> str:
        return f"host={host} port={port} dbname={db} user={role}"

    old = os.environ.get("PGPASSWORD")
    os.environ["PGPASSWORD"] = f"pw-{tag}"
    try:
        yield {"db": db, "ro": conn(ro), "partial": conn(partial), "writer": conn(writer), "admin": dsn}
    finally:
        if old is None:
            os.environ.pop("PGPASSWORD", None)
        else:
            os.environ["PGPASSWORD"] = old
        with psycopg.connect(admin, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')
            for role in (ro, partial, writer):
                c.execute(f'DROP ROLE IF EXISTS "{role}"')


def _discover(**kw):
    records: list[dict] = []
    inv, _ = discover("HireFlow", scanned_on="2026-12-16", records=records, **kw)
    return inv, records


def _evidence(inv):
    out = {}
    for cat in inv["data_categories"]:
        out[cat["id"]] = sorted(e["locator"].rsplit("(", 1)[-1] for e in cat["evidence"])
    return out


# ---------------------------------------------------------------- the same inventory as the file


def test_live_database_gives_the_same_inventory_as_the_sql_file(hireflow):
    live, records = _discover(postgres=[hireflow["ro"]], store="hireflow_db")
    from_file, _ = _discover(ddl=[str(SCHEMA)], store="hireflow_db")
    assert _evidence(live) == _evidence(from_file)
    assert live["coverage"]["columns_seen"] == from_file["coverage"]["columns_seen"]
    assert live["coverage"]["unclassified_columns"] == from_file["coverage"]["unclassified_columns"]
    assert [s["id"] for s in live["stores"]] == ["hireflow_db"]
    assert live["coverage"]["collectors_run"] == ["postgres"]
    # The database is named by host, port and name only: no user, no password.
    target = live["system"]["scan_scope"]["environments"][0]
    assert target.startswith("postgresql://") and target.endswith("/" + hireflow["db"])
    assert "@" not in target and "evx_" not in yaml.safe_dump(live)
    assert len(records) == 1 and records[0]["target"] == target


def test_record_holds_structure_grants_and_settings(hireflow):
    _, (rec,) = _discover(postgres=[hireflow["ro"]])
    assert rec["read_only_transaction"] is True
    tables = {t["name"]: t for t in rec["tables"]}
    assert set(tables) == {
        "candidates",
        "cv_files",
        "jobs",
        "applications",
        "interviews",
        "health_declarations",
    }
    cand = tables["candidates"]
    assert cand["comment"] == "People who applied"
    assert {c["type"] for c in cand["constraints"]} == {"primary key", "unique"}
    assert any(c["type"] == "foreign key" for c in tables["cv_files"]["constraints"])
    assert tables["health_declarations"]["row_level_security"] is True
    ro_role = rec["connected_as"]
    assert cand["grants"][ro_role] == ["SELECT"]
    assert rec["your_role"] == {
        "superuser": False,
        "bypasses_row_level_security": False,
        "tables_it_could_change": [],
    }
    assert "password_encryption" in rec["settings"] and "ssl" in rec["settings"]
    assert "plpgsql" in {e["name"] for e in rec["extensions"]}


def test_a_role_that_can_write_is_named_in_the_record(hireflow):
    _, (rec,) = _discover(postgres=[hireflow["writer"]])
    assert "public.candidates" in rec["your_role"]["tables_it_could_change"]


# ---------------------------------------------------------------- read-only


def test_every_statement_runs_in_a_read_only_transaction(hireflow, monkeypatch):
    import evidex.discover.live.postgres as pg

    real = pg._read

    def try_to_write(conn, *args):
        result = real(conn, *args)
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            conn.execute("INSERT INTO jobs (title, country) VALUES ('x', 'DE')")
        return result

    monkeypatch.setattr(pg, "_read", try_to_write)
    _discover(postgres=[hireflow["writer"]])  # a role that may write, still only reads
    with psycopg.connect(hireflow["admin"]) as c:
        assert c.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0


def test_reading_changes_nothing(hireflow):
    def snapshot():
        with psycopg.connect(hireflow["admin"]) as c:
            return c.execute("SELECT string_agg(md5(t::text), ',' ORDER BY id) FROM candidates t").fetchone()[
                0
            ]

    before = snapshot()
    _discover(postgres=[hireflow["ro"]], sample=5, detector=PatternDetector())
    assert snapshot() == before


# ---------------------------------------------------------------- sampled values stay in memory


def test_sampled_values_are_never_written(hireflow, tmp_path, monkeypatch, capsys, opa):
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "discover",
            "--name",
            "HireFlow",
            "--postgres",
            hireflow["ro"],
            "--sample",
            "10",
            "-o",
            "inv.yaml",
            "--questions",
            "q.yaml",
            "--live-record",
            "live.json",
        ]
    )
    assert code == 0
    evaluate = ["evaluate", "--inventory", "inv.yaml", "-o", "r.json", "--html", "r.html"]
    assert main([*evaluate, "--sarif", "r.sarif"]) == 0
    out = capsys.readouterr()
    for name in ("inv.yaml", "q.yaml", "live.json", "r.json", "r.html", "r.sarif"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert MARKER not in text, name
        assert "example.org" not in text, name
    assert MARKER not in out.out + out.err
    rec = load_live_record(tmp_path / "live.json")["sources"][0]
    assert rec["sampling"]["entity_counts"]["candidates.email"] == {"EMAIL_ADDRESS": 10}
    inv = yaml.safe_load((tmp_path / "inv.yaml").read_text(encoding="utf-8"))
    email = next(c for c in inv["data_categories"] if c["id"] == "contact_details")
    assert {e["confidence"] for e in email["evidence"]} == {"high"}
    assert any(e["collector"] == "postgres+values" for e in email["evidence"])


def test_columns_it_may_not_read_are_listed_not_fatal(hireflow):
    inv, (rec,) = _discover(postgres=[hireflow["partial"]], sample=5, detector=PatternDetector())
    missed = rec["sampling"]["not_sampled"]
    assert any(m.startswith("public.health_declarations.adjustments_needed: no permission") for m in missed)
    assert any(
        "could not be sampled" in line and "health_declarations" in line
        for line in inv["coverage"]["not_seen"]
    )
    # Its structure is still read from the catalogue.
    assert "health_declarations" in {t["name"] for t in rec["tables"]}


# ---------------------------------------------------------------- evidence bundle


def test_bundle_needs_the_live_record_and_keeps_it(hireflow, tmp_path, monkeypatch, opa):
    monkeypatch.chdir(tmp_path)
    args = [
        "discover",
        "--name",
        "H",
        "--postgres",
        hireflow["ro"],
        "-o",
        "inv.yaml",
        "--questions",
        "q.yaml",
    ]
    assert main(args) == 0
    assert main(["evaluate", "--inventory", "inv.yaml", "-o", "r.json"]) == 0
    base = ["bundle", "--report", "r.json", "--inventory", "inv.yaml"]
    assert main([*base, "-o", "b1"]) == 1  # no live record
    assert not (tmp_path / "b1").exists()
    assert main([*base, "--live-record", "live-record.json", "-o", "b2"]) == 0
    manifest = json.loads((tmp_path / "b2" / "manifest.json").read_text(encoding="utf-8"))
    assert {f["name"] for f in manifest["files"] if f["role"] == "live"} == {"live/live-record.json"}
    assert manifest["live_sources"][0]["kind"] == "postgres"
    assert main(["verify", "b2"]) == 0
    (tmp_path / "b2" / "live" / "live-record.json").write_text("{}", encoding="utf-8")
    assert main(["verify", "b2"]) == 1


def test_bundle_refuses_a_live_record_for_another_system(hireflow, tmp_path, monkeypatch, opa):
    monkeypatch.chdir(tmp_path)
    assert main(["discover", "--name", "H", "--postgres", hireflow["ro"], "-o", "inv.yaml"]) == 0
    assert main(["evaluate", "--inventory", "inv.yaml", "-o", "r.json"]) == 0
    rec = json.loads((tmp_path / "live-record.json").read_text(encoding="utf-8"))
    rec["sources"][0]["target"] = "postgresql://other:5432/db"
    (tmp_path / "other.json").write_text(json.dumps(rec), encoding="utf-8")
    base = ["bundle", "--report", "r.json", "--inventory", "inv.yaml", "--live-record", "other.json"]
    assert main([*base, "-o", "b"]) == 1


# ---------------------------------------------------------------- credentials and network


def test_the_connection_string_from_the_environment_may_hold_the_password(hireflow, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with_pw = f"{hireflow['ro']} password={os.environ['PGPASSWORD']}"
    monkeypatch.delenv("PGPASSWORD")
    monkeypatch.setenv("EVX_TEST_DB", with_pw)
    assert main(["discover", "--name", "H", "--postgres-env", "EVX_TEST_DB", "-o", "inv.yaml"]) == 0
    for name in ("inv.yaml", "live-record.json"):
        assert "pw-" not in (tmp_path / name).read_text(encoding="utf-8")


def test_a_password_on_the_command_line_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = main(["discover", "--name", "H", "--postgres", "postgresql://u:s3cr3tpw@db.example/app"])
    err = capsys.readouterr().err
    assert code == 1 and "holds a password" in err and "s3cr3tpw" not in err
    assert not (tmp_path / "inventory.yaml").exists()
    with pytest.raises(LiveSourceError, match="holds a password"):
        check_conninfo("host=db user=u password=x")
    with pytest.raises(LiveSourceError, match="service"):
        check_conninfo("service=prod")


def test_only_the_named_database_host_is_reachable():
    params = check_conninfo("host=db.internal,db2.internal port=5433,5434 dbname=app user=u")
    assert network_targets(params) == [("db.internal", 5433), ("db2.internal", 5434)]
    assert network_targets(check_conninfo("host=/var/run/postgresql dbname=app")) == []
    with no_network(), only_to([("localhost", 5999)]):
        socket.getaddrinfo("localhost", 5999)  # allowed: the named host and port
        with pytest.raises(NetworkBlocked):
            socket.getaddrinfo("localhost", 6000)
        with pytest.raises(NetworkBlocked):
            socket.getaddrinfo("example.com", 5999)
        with pytest.raises(NetworkBlocked):
            socket.create_connection(("192.0.2.1", 5999))
    with no_network(), pytest.raises(NetworkBlocked):
        socket.getaddrinfo("localhost", 5999)  # the opening ends with the block


def test_display_target_never_shows_a_user():
    assert display_target("db.example", 5432, "app") == "postgresql://db.example:5432/app"
    assert display_target("/tmp", "5433", "app") == "postgresql://localhost:5433/app"
    assert display_target("::1", 5432, "app") == "postgresql://[::1]:5432/app"


# ---------------------------------------------------------------- cases found in review


@pytest.fixture(scope="module")
def tricky(admin):
    """A database with the same table name in two schemas, a very long value, and (where
    postgres_fdw is installed) a foreign table that points back at the same server."""
    db = f"tricky_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(admin, autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{db}"')
    dsn = psycopg.conninfo.make_conninfo(admin, dbname=db)
    foreign = False
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("CREATE SCHEMA hr; CREATE SCHEMA sales")
        c.execute("CREATE TABLE hr.people (email text, notes text)")
        c.execute("CREATE TABLE sales.people (email text)")
        c.execute("INSERT INTO hr.people VALUES ('a.zq7x@example.org', %s)", ("x" * 50_000,))
        c.execute("INSERT INTO sales.people VALUES ('b.zq7x@example.org')")
        try:
            c.execute("CREATE EXTENSION postgres_fdw")
            base = psycopg.conninfo.conninfo_to_dict(admin)
            c.execute(
                "CREATE SERVER elsewhere FOREIGN DATA WRAPPER postgres_fdw "
                f"OPTIONS (host '{base.get('host', '127.0.0.1')}', port '{base.get('port', '5432')}', "
                f"dbname '{db}')"
            )
            c.execute("CREATE FOREIGN TABLE sales.remote_people (email text) SERVER elsewhere")
            foreign = True
        except psycopg.Error:
            pass
    try:
        # Passed as if from the environment, so it may hold the admin password.
        yield {"dsn": dsn, "foreign": foreign}
    finally:
        with psycopg.connect(admin, autocommit=True) as c:
            c.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')


class _Lengths(PatternDetector):
    def __init__(self):
        super().__init__()
        self.longest = 0

    def analyze(self, values):
        values = list(values)
        self.longest = max([self.longest, *(len(v) for v in values)])
        return super().analyze(values)


def test_same_table_name_in_two_schemas_stays_apart(tricky):
    inv, (rec,) = _discover(postgres_env=[tricky["dsn"]], sample=5, detector=PatternDetector())
    locators = {e["locator"] for cat in inv["data_categories"] for e in cat["evidence"]}
    assert any("(hr.people.email)" in loc for loc in locators)
    assert any("(sales.people.email)" in loc for loc in locators)
    assert {("hr", "people"), ("sales", "people")} <= {(t["schema"], t["name"]) for t in rec["tables"]}


def test_sampled_values_are_cut_short(tricky):
    detector = _Lengths()
    _discover(postgres_env=[tricky["dsn"]], sample=5, detector=detector)
    assert 0 < detector.longest <= 2000


def test_a_foreign_table_is_not_sampled(tricky):
    if not tricky["foreign"]:
        pytest.skip("postgres_fdw is not installed")
    _, (rec,) = _discover(postgres_env=[tricky["dsn"]], sample=5, detector=PatternDetector())
    missed = rec["sampling"]["not_sampled"]
    assert any("remote_people" in m and "foreign table" in m for m in missed)


def test_a_database_error_does_not_show_its_message(hireflow, monkeypatch):
    from evidex.discover.live import postgres as pg

    def boom(*args, **kw):
        raise psycopg.errors.InsufficientPrivilege(f"value {MARKER} not allowed")

    monkeypatch.setattr(pg, "_read", boom)
    with pytest.raises(LiveSourceError, match="no permission") as caught:
        _discover(postgres=[hireflow["ro"]])
    assert MARKER not in str(caught.value)


def test_the_key_password_is_refused_on_the_command_line_too():
    with pytest.raises(LiveSourceError, match="holds a password"):
        check_conninfo("host=db user=u sslpassword=x")
    assert check_conninfo("host=db user=u sslpassword=x", password_allowed=True)["host"] == "db"


def test_bundle_refuses_a_live_record_from_another_reading(hireflow, tmp_path, monkeypatch, opa):
    monkeypatch.chdir(tmp_path)
    assert main(["discover", "--name", "H", "--postgres", hireflow["ro"], "-o", "inv.yaml"]) == 0
    assert main(["evaluate", "--inventory", "inv.yaml", "-o", "r.json"]) == 0
    rec = json.loads((tmp_path / "live-record.json").read_text(encoding="utf-8"))
    rec["sources"][0]["read_at"] = "2020-01-01T00:00:00Z"
    (tmp_path / "old.json").write_text(json.dumps(rec), encoding="utf-8")
    base = ["bundle", "--report", "r.json", "--inventory", "inv.yaml"]
    assert main([*base, "--live-record", "old.json", "-o", "b1"]) == 1
    assert main([*base, "--live-record", "live-record.json", "-o", "b2"]) == 0
