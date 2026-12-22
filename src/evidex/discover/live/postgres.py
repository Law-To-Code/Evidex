"""Read a running PostgreSQL database: its structure, read-only, and optionally a sample of values.

Safety, in the order it is applied (see docs/live-sources.md):

- A connection string that holds a password is refused; the password comes from PGPASSWORD,
  a password file (~/.pgpass) or the environment, never from the command line.
- The network block of `evidex.offline` stays on; `only_to()` opens it for the database's own
  host and port while the connection is made.
- Every statement runs in a READ ONLY transaction, checked with `SHOW transaction_read_only`
  before anything else, with short statement and lock time limits. The transaction is rolled
  back at the end. The reader runs only its own catalogue queries, plus the sampling query.
- Sampled values are read into memory, cut to their first characters, passed to the detector
  and dropped. Only counts of entity types are kept. Error messages are reduced to an error
  class, so no value leaks there. Foreign tables are never sampled, because reading them makes
  the database reach another server. Sampling as a whole stops after a time limit.

What it records: the columns, for the inventory (exactly as the SQL schema reader), and the
rest of the structure (constraints, grants, row-level security, privileged roles, security
settings, extensions) for the live record.
"""

from __future__ import annotations

import os
from typing import Any

from evidex.discover import Collected, Column
from evidex.discover._ids import slug
from evidex.discover.detect import ValueDetector
from evidex.discover.live import LiveSourceError, now_utc
from evidex.offline import NetworkBlocked, only_to

COLLECTOR = "postgres"
STATEMENT_TIMEOUT = "30s"
LOCK_TIMEOUT = "5s"
CONNECT_TIMEOUT = 10
SAMPLE_MAX = 1000
SAMPLE_CHARS = 2000  # of each value; enough to find an email or a card number, and bounds memory
SAMPLE_BUDGET = 300.0  # seconds for all sampling; columns left after it are listed, not sampled
# Secrets a connection string may hold. Refused on the command line; allowed from the environment.
_SECRETS = ("password", "sslpassword")

# relkind: r table, p partitioned table, m materialized view, f foreign table, v view.
_KINDS = {"r": "table", "p": "partitioned table", "m": "materialized view", "f": "foreign table", "v": "view"}
_HOLDS_ROWS = {"r", "p", "m", "f"}  # views only show other tables' rows
_CONSTRAINTS = {"p": "primary key", "f": "foreign key", "u": "unique"}
_VERIFIED = ("verify-ca", "verify-full")  # sslmodes that check the server's certificate
_SETTINGS = (
    "ssl",
    "password_encryption",
    "data_checksums",
    "log_connections",
    "log_disconnections",
    "log_statement",
    "log_min_duration_statement",
    "shared_preload_libraries",
    "pgaudit.log",
    "pgaudit.log_relation",
)
# Every catalogue query below leaves out PostgreSQL's own schemas. The queries are fixed text:
# nothing from the user or the database is ever formatted into them.

_TABLES = """
SELECT c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity,
       pg_catalog.pg_get_userbyid(c.relowner), pg_catalog.obj_description(c.oid, 'pg_class'),
       pg_catalog.has_table_privilege(c.oid, 'SELECT'),
       pg_catalog.has_table_privilege(c.oid, 'INSERT')
         OR pg_catalog.has_table_privilege(c.oid, 'UPDATE')
         OR pg_catalog.has_table_privilege(c.oid, 'DELETE')
         OR pg_catalog.has_table_privilege(c.oid, 'TRUNCATE')
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%'
ORDER BY n.nspname, c.relname
"""
_COLUMNS = """
SELECT c.oid, a.attnum, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
       pg_catalog.col_description(c.oid, a.attnum), t.typcategory, t.typname,
       pg_catalog.has_column_privilege(c.oid, a.attnum, 'SELECT')
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
WHERE a.attnum > 0 AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%'
ORDER BY c.oid, a.attnum
"""
_CONSTRAINT_ROWS = """
SELECT con.conrelid, con.conname, con.contype, pg_catalog.pg_get_constraintdef(con.oid)
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE con.contype IN ('p', 'f', 'u')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%'
ORDER BY con.conrelid, con.conname
"""
_GRANTS = """
SELECT c.oid,
       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END,
       a.privilege_type
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
WHERE c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%'
ORDER BY c.oid, 2, 3
"""
_ROLES = """
SELECT rolname, rolsuper, rolbypassrls, rolcanlogin
FROM pg_catalog.pg_roles
WHERE (rolsuper OR rolbypassrls) AND rolname NOT LIKE 'pg\\_%'
ORDER BY rolname
"""
_ME = """
SELECT current_user, pg_catalog.current_database(), pg_catalog.current_setting('server_version'),
       pg_catalog.pg_is_in_recovery(), r.rolsuper, r.rolbypassrls
FROM pg_catalog.pg_roles r WHERE r.rolname = current_user
"""
_MY_TLS = "SELECT ssl, version FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()"
_SETTINGS_SQL = "SELECT name, setting FROM pg_catalog.pg_settings WHERE name = ANY(%s) ORDER BY name"
_EXTENSIONS = "SELECT extname, extversion FROM pg_catalog.pg_extension ORDER BY extname"


def _psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise LiveSourceError(
            "reading a PostgreSQL database needs the psycopg driver: pip install -e '.[postgres]'"
        ) from exc
    return psycopg


def check_conninfo(conninfo: str, password_allowed: bool = False) -> dict[str, str]:
    """Parse a connection string; refuse one that names a service, or holds a password unless it
    came from the environment (`password_allowed`), where it stays out of the command line."""
    psycopg = _psycopg()
    try:
        params = psycopg.conninfo.conninfo_to_dict(conninfo)
    except psycopg.ProgrammingError as exc:
        # The message can quote the string, and the string can hold a password: do not show it.
        raise LiveSourceError("the PostgreSQL connection string could not be read") from exc
    if any(params.get(k) for k in _SECRETS) and not password_allowed:
        raise LiveSourceError(
            "the PostgreSQL connection string holds a password. Leave it out and set PGPASSWORD or "
            "use a password file (~/.pgpass), or pass the whole string with --postgres-env, so the "
            "password stays out of your shell history and the list of running programs"
        )
    if params.get("service"):
        raise LiveSourceError(
            "service names are not supported yet: give host, port, dbname and user in the "
            "connection string instead"
        )
    return {k: str(v) for k, v in params.items() if v is not None}


def network_targets(params: dict[str, str]) -> list[tuple[str, int]]:
    """The host and port pairs the connection may reach. Unix sockets need no network."""
    hosts = (params.get("host") or os.environ.get("PGHOST") or "").split(",")
    addrs = (params.get("hostaddr") or os.environ.get("PGHOSTADDR") or "").split(",")
    ports = (params.get("port") or os.environ.get("PGPORT") or "5432").split(",")
    out = []
    for i in range(max(len(hosts), len(addrs))):
        host = hosts[i] if i < len(hosts) else ""
        raw_port = (ports[i] if i < len(ports) else ports[-1]) or "5432"
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise LiveSourceError(f"invalid PostgreSQL port {raw_port!r}") from exc
        if host and not host.startswith("/") and not host.startswith("@"):
            out.append((host, port))
        if i < len(addrs) and addrs[i]:
            out.append((addrs[i], port))
    return out


def display_target(host: str | None, port: int | str | None, dbname: str | None) -> str:
    """postgresql://host:port/dbname, never with a user name or password."""
    if not host or host.startswith("/") or host.startswith("@"):
        host = "localhost"  # a Unix socket on this computer
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"postgresql://{host}:{port or 5432}/{dbname or ''}"


def _textish(category: str, typname: str) -> bool:
    return category == "S" or typname in ("json", "jsonb", "xml")


def _sqlstate_reason(exc: Exception) -> str:
    state = getattr(exc, "sqlstate", None) or ""
    if state == "42501":
        return "no permission to read it"
    if state in ("57014", "55P03"):
        return "took too long or waited for a lock"
    return f"could not be read (error class {state[:2] or 'unknown'})"


def read_postgres(
    conninfo: str,
    store_id: str | None = None,
    sample: int = 0,
    detector: ValueDetector | None = None,
    password_allowed: bool = False,
) -> tuple[Collected, dict[str, Any]]:
    """Read the database's structure (and a sample of values, if asked). Return the columns for
    the inventory and the record of what was seen."""
    psycopg = _psycopg()
    from psycopg import sql

    params = check_conninfo(conninfo, password_allowed)
    sample = max(0, min(int(sample), SAMPLE_MAX))
    try:
        with only_to(network_targets(params)):
            conn = psycopg.connect(
                conninfo,
                autocommit=False,
                connect_timeout=CONNECT_TIMEOUT,
                application_name="evidex (read-only)",
            )
    except NetworkBlocked:
        raise
    except psycopg.Error as exc:
        # libpq messages name the host and user, never the password. It repeats a message once
        # for each address it tried, so keep each line once.
        lines = list(dict.fromkeys(line.strip() for line in str(exc).splitlines() if line.strip()))
        raise LiveSourceError("could not connect to PostgreSQL: " + " / ".join(lines[-2:])) from exc
    try:
        conn.read_only = True  # every transaction on this connection starts with BEGIN READ ONLY
        return _read(conn, psycopg, sql, store_id, sample, detector)
    except psycopg.Error as exc:
        # The server's message can quote a value (a bad cast, a constraint): give only its class.
        state = getattr(exc, "sqlstate", None) or ""
        why = {"42501": "no permission", "57014": "a query took too long", "55P03": "a lock wait"}
        raise LiveSourceError(
            "PostgreSQL stopped the read (" + why.get(state, f"error class {state[:2] or 'unknown'}") + ")"
        ) from None
    finally:
        try:
            conn.rollback()
        finally:
            conn.close()


def _read(conn, psycopg, sql, store_id, sample, detector) -> tuple[Collected, dict[str, Any]]:
    import time

    cur = conn.cursor()
    cur.execute("SHOW transaction_read_only")
    if cur.fetchone()[0] != "on":
        raise LiveSourceError("the database did not start a read-only transaction; nothing was read")
    cur.execute(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'")
    cur.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")

    cur.execute(_ME)
    user, dbname, version, replica, superuser, bypass_rls = cur.fetchone()
    info = conn.info
    target = display_target(info.host, info.port, dbname)
    store = store_id or slug(dbname)
    found = Collected(store, "relational_database", target, "schema", COLLECTOR, live=True)

    cur.execute(_MY_TLS)
    row = cur.fetchone()
    tls = {"encrypted": bool(row and row[0]), "tls_version": row[1] if row and row[0] else None}
    cur.execute(_SETTINGS_SQL, (list(_SETTINGS),))
    settings = dict(cur.fetchall())
    cur.execute(_EXTENSIONS)
    extensions = [{"name": n, "version": v} for n, v in cur.fetchall()]
    found.not_seen += statement_log_notes(settings, extensions)
    cur.execute(_ROLES)
    roles = [
        {"name": n, "superuser": s, "bypasses_row_level_security": b, "can_log_in": c}
        for n, s, b, c in cur.fetchall()
    ]

    cur.execute(_TABLES)
    tables: dict[int, dict[str, Any]] = {}
    can_write: list[str] = []
    for oid, schema, name, kind, rls, force_rls, owner, comment, can_select, writes in cur.fetchall():
        tables[oid] = {
            "schema": schema,
            "name": name,
            "kind": _KINDS[kind],
            "owner": owner,
            "comment": comment,
            "row_level_security": bool(rls),
            "row_level_security_forced": bool(force_rls),
            "you_can_select": bool(can_select),
            "columns": [],
            "constraints": [],
            "grants": {},
            "_relkind": kind,
        }
        if writes and kind in _HOLDS_ROWS:
            can_write.append(f"{schema}.{name}")
    # The inventory names a table without its schema, as the SQL reader does. When two schemas
    # hold a table of the same name, those tables keep their schema so their columns stay apart.
    names = [t["name"] for t in tables.values() if t["_relkind"] in _HOLDS_ROWS]
    twice = {n for n in names if names.count(n) > 1}
    for t in tables.values():
        t["_label"] = f"{t['schema']}.{t['name']}" if t["name"] in twice else t["name"]
    cur.execute(_CONSTRAINT_ROWS)
    for oid, cname, ctype, definition in cur.fetchall():
        if oid in tables:
            tables[oid]["constraints"].append(
                {"name": cname, "type": _CONSTRAINTS[ctype], "definition": definition}
            )
    cur.execute(_GRANTS)
    for oid, grantee, privilege in cur.fetchall():
        if oid in tables:
            tables[oid]["grants"].setdefault(grantee, []).append(privilege)

    cur.execute(_COLUMNS)
    to_sample: list[tuple[dict[str, Any], str]] = []
    for oid, _num, col, ctype, not_null, comment, category, typname, col_select in cur.fetchall():
        t = tables.get(oid)
        if t is None:
            continue
        t["columns"].append({"name": col, "type": ctype, "not_null": bool(not_null), "comment": comment})
        if t["_relkind"] not in _HOLDS_ROWS:
            continue
        found.columns.append(
            Column(
                t["_label"],
                col,
                ctype.lower(),
                f"{target}/{t['schema']} ({t['_label']}.{col})",
                "schema",
                COLLECTOR,
                store,
            )
        )
        if sample > 0 and detector is not None and _textish(category, typname):
            if t["_relkind"] == "f":
                found.not_sampled.append(
                    f"{t['schema']}.{t['name']}.{col}: a foreign table, whose rows live on another "
                    "server; the reader does not make the database reach it"
                )
            elif col_select:
                to_sample.append((t, col))
            else:
                found.not_sampled.append(f"{t['schema']}.{t['name']}.{col}: no permission to read it")

    sampled_count = 0
    deadline = time.monotonic() + SAMPLE_BUDGET
    for t, col in to_sample:
        if time.monotonic() > deadline:
            found.not_sampled.append(
                f"{t['schema']}.{t['name']}.{col}: the time allowed for sampling "
                f"({int(SAMPLE_BUDGET)} seconds) ran out"
            )
            continue
        query = sql.SQL("SELECT left({c}::text, %s) FROM {s}.{t} WHERE {c} IS NOT NULL LIMIT %s").format(
            c=sql.Identifier(col), s=sql.Identifier(t["schema"]), t=sql.Identifier(t["name"])
        )
        try:
            with conn.transaction():  # a savepoint: one failure does not end the read
                cur.execute(query, (SAMPLE_CHARS, sample))
                rows = cur.fetchall()
        except psycopg.Error as exc:
            found.not_sampled.append(f"{t['schema']}.{t['name']}.{col}: {_sqlstate_reason(exc)}")
            continue
        values = [r[0] for r in rows if r[0] is not None and str(r[0]).strip()]
        del rows
        if values:
            sampled_count += 1
            found.sampled[(t["_label"], col)] = len(values)
            hits = detector.analyze(values)
            if hits:
                found.entity_hits[(t["_label"], col)] = dict(hits)
        del values

    sslmode = conn.info.get_parameters().get("sslmode") or os.environ.get("PGSSLMODE") or "prefer"
    for t in tables.values():
        t.pop("_relkind")
        t.pop("_label")
    record: dict[str, Any] = {
        "kind": "postgres",
        "target": target,
        "read_at": now_utc(),
        "connected_as": user,
        "server_version": version,
        "database": dbname,
        "read_only_replica": bool(replica),
        "read_only_transaction": True,
        "connection": {**tls, "sslmode": sslmode, "certificate_checked": sslmode in _VERIFIED},
        "your_role": {
            "superuser": bool(superuser),
            "bypasses_row_level_security": bool(bypass_rls),
            "tables_it_could_change": can_write,
        },
        "settings": settings,
        "extensions": extensions,
        "privileged_roles": roles,
        "tables": list(tables.values()),
        "sampling": {
            "rows_per_column": sample,
            "detector": detector.name if (sample and detector) else None,
            "columns_sampled": sampled_count,
            "entity_counts": {f"{t}.{c}": dict(h) for (t, c), h in sorted(found.entity_hits.items())},
            "not_sampled": list(found.not_sampled),
        },
    }
    return found, record


def statement_log_notes(settings: dict[str, Any], extensions: list[dict[str, Any]]) -> list[str]:
    """What the server's settings say about a record of who read or changed data.

    Evidex reads settings, never the logs, so this is always a note on what was not seen. It
    says whether statements are logged at all, so a person knows whether a record of access
    could exist. It never says the logs are kept, protected or reviewed.
    """
    preload = [x.strip() for x in str(settings.get("shared_preload_libraries") or "").split(",")]
    audit = "pgaudit" in preload or any(e.get("name") == "pgaudit" for e in extensions)
    audit_log = str(settings.get("pgaudit.log") or "").strip().lower()
    stmt = str(settings.get("log_statement") or "").strip().lower()
    dur = str(settings.get("log_min_duration_statement") or "").strip()
    # pgaudit.log is a list of classes (read, write, ddl, all, ...); "-read" takes one away.
    classes = [c.strip() for c in audit_log.split(",") if c.strip()]
    audit_reads = audit and ("read" in classes or ("all" in classes and "-read" not in classes))
    reads_logged = stmt == "all" or dur == "0" or audit_reads
    if "log_statement" not in settings:
        head = "whether the server logs statements (its settings could not be seen with this role)"
    elif reads_logged:
        how = (
            f"pgaudit (pgaudit.log={audit_log})"
            if audit_reads
            else f"log_statement={stmt}"
            if stmt == "all"
            else "log_min_duration_statement=0"
        )
        head = (
            f"the statement log itself: the server is set to log statements ({how}), but Evidex reads "
            "settings, not logs, so it cannot show the log is kept, protected or reviewed"
        )
    else:
        head = (
            f"a record of who read personal data: the server logs only {stmt or 'none'} statements "
            "(log_statement) and pgaudit is not set to log reads, so reads of tables leave no trace "
            "in its log"
        )
    return [head]
