"""Read CREATE TABLE and ALTER TABLE ... ADD COLUMN statements from SQL files.

A light parser for the common dialects (PostgreSQL, MySQL, SQLite, SQL Server quoting). It keeps
line numbers so every column has a file:line locator. Statements it cannot read are skipped and
counted, never guessed.
"""

from __future__ import annotations

import re
from pathlib import Path

from evidex.discover import Collected, Column
from evidex.discover._ids import slug

_IDENT = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)'
_QUALIFIED = rf"{_IDENT}(?:\s*\.\s*{_IDENT})*"
_CREATE = re.compile(
    rf"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+"
    rf"(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>{_QUALIFIED})\s*\(",
    re.IGNORECASE,
)
_ALTER = re.compile(
    rf"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?P<name>{_QUALIFIED})\s+ADD\s+(?:COLUMN\s+)?"
    rf"(?:IF\s+NOT\s+EXISTS\s+)?(?P<col>{_IDENT})\s+(?P<type>[A-Za-z][A-Za-z0-9_ ]*(?:\([^)]*\))?)",
    re.IGNORECASE,
)
_CONSTRAINT_WORDS = {
    "constraint",
    "primary",
    "foreign",
    "unique",
    "check",
    "index",
    "key",
    "exclude",
    "fulltext",
    "spatial",
    "like",
    "period",
}


def _unquote(ident: str) -> str:
    ident = ident.strip()
    if ident[:1] in '"`[' and len(ident) >= 2:
        return ident[1:-1]
    return ident


def _table_name(qualified: str) -> str:
    return _unquote(re.split(r"\s*\.\s*", qualified)[-1])


def _strip_comments(sql: str) -> str:
    """Blank out comments and string literals, keeping every offset and newline in place."""
    out = list(sql)
    i, n = 0, len(sql)
    while i < n:
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j == -1 else j
            out[i:j] = " " * (j - i)
            i = j
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out[i:j] = [c if c == "\n" else " " for c in sql[i:j]]
            i = j
        elif sql[i] == "'":
            j = i + 1
            while j < n and not (sql[j] == "'" and not sql.startswith("''", j)):
                j += 2 if sql.startswith("''", j) else 1
            j = min(j + 1, n)
            out[i + 1 : j - 1] = [c if c == "\n" else " " for c in sql[i + 1 : j - 1]]
            i = j
        else:
            i += 1
    return "".join(out)


def _body(sql: str, start: int) -> tuple[str, int] | None:
    """Return the text between the parenthesis at start-1 and its match, and the body's offset."""
    depth = 1
    for j in range(start, len(sql)):
        if sql[j] == "(":
            depth += 1
        elif sql[j] == ")":
            depth -= 1
            if depth == 0:
                return sql[start:j], start
    return None


def _split_top_level(body: str, offset: int) -> list[tuple[str, int]]:
    parts, depth, begin = [], 0, 0
    for j, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((body[begin:j], offset + begin))
            begin = j + 1
    parts.append((body[begin:], offset + begin))
    return parts


def read_ddl(path: str | Path, store_id: str | None = None) -> Collected:
    path = Path(path)
    raw = path.read_text(encoding="utf-8", errors="replace")
    sql = _strip_comments(raw)
    store = store_id or slug(path.stem)
    found = Collected(store, "relational_database", str(path), "schema", "sql-ddl")

    def line_of(offset: int) -> int:
        return sql.count("\n", 0, offset) + 1

    for m in _CREATE.finditer(sql):
        table = _table_name(m.group("name"))
        got = _body(sql, m.end())
        if got is None:
            continue
        body, offset = got
        for part, pos in _split_top_level(body, offset):
            stripped = part.strip()
            if not stripped:
                continue
            lead = len(part) - len(part.lstrip())
            first = re.match(_IDENT, stripped)
            if not first or (first.group(0).lower() in _CONSTRAINT_WORDS and first.group(0)[0] not in '"`['):
                continue
            col = _unquote(first.group(0))
            ctype = stripped[first.end() :].strip().split()
            found.columns.append(
                Column(
                    table=table,
                    name=col,
                    type=(ctype[0] if ctype else "").lower(),
                    locator=f"{path}:{line_of(pos + lead)}",
                    source="schema",
                    collector="sql-ddl",
                    store=store,
                )
            )
    for m in _ALTER.finditer(sql):
        found.columns.append(
            Column(
                table=_table_name(m.group("name")),
                name=_unquote(m.group("col")),
                type=m.group("type").split()[0].lower(),
                locator=f"{path}:{line_of(m.start())}",
                source="schema",
                collector="sql-ddl",
                store=store,
            )
        )
    return found
