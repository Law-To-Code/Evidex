"""Read a SQLite database's tables and columns, read-only, and optionally sample values.

Sampling runs only when asked (`sample > 0`), inside the environment where Evidex runs, and only
on text columns. The detector sees the values; Evidex keeps only counts of entity types.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from evidex.discover import Collected, Column
from evidex.discover._ids import slug
from evidex.discover.detect import ValueDetector

_TEXTISH = ("char", "text", "clob", "string", "json")


def _textish(ctype: str | None) -> bool:
    """Text columns, and untyped ones (SQLite lets a column without a type hold text)."""
    t = (ctype or "").lower()
    return not t or any(word in t for word in _TEXTISH)


def _q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def read_sqlite(
    path: str | Path,
    store_id: str | None = None,
    sample: int = 0,
    detector: ValueDetector | None = None,
) -> Collected:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    store = store_id or slug(path.stem)
    found = Collected(store, "sqlite", str(path), "schema", "sqlite")
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    # Belt and braces on top of read-only mode: refuse any statement that writes, and do
    # not run functions with side effects from views or triggers stored in the file.
    con.execute("PRAGMA query_only = ON")
    con.execute("PRAGMA trusted_schema = OFF")
    try:
        tables = [
            r[0]
            for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        for table in tables:
            try:
                info = con.execute(f"PRAGMA table_info({_q(table)})").fetchall()
            except sqlite3.DatabaseError:
                # For example a virtual table whose module this Python does not have.
                found.unreadable.append(table)
                continue
            for _cid, name, ctype, *_ in info:
                found.columns.append(
                    Column(
                        table,
                        name,
                        (ctype or "").lower(),
                        f"{path}:{table}.{name}",
                        "schema",
                        "sqlite",
                        store,
                    )
                )
                if sample > 0 and detector is not None and _textish(ctype):
                    rows = con.execute(
                        # Names are quoted by _q and the limit is a parameter.
                        f"SELECT {_q(name)} FROM {_q(table)} WHERE {_q(name)} IS NOT NULL LIMIT ?",  # nosec B608
                        (sample,),
                    ).fetchall()
                    values = [str(r[0]) for r in rows if str(r[0]).strip()]
                    if values:
                        found.sampled[(table, name)] = len(values)
                        hits = detector.analyze(values)
                        if hits:
                            found.entity_hits[(table, name)] = dict(hits)
                    del rows, values
    finally:
        con.close()
    return found
