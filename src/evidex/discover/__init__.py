"""Discovery: read a system's own artifacts and write what they show into a data inventory.

Each collector returns columns with where they were found. The classifier turns column names
into law-neutral data categories, a value detector may look at sampled values, and
`evidex.discover.build` assembles the draft inventory with provenance on every fact.

A collector can raise a fact but never clear one: finding nothing never proves nothing is there.

Collectors in this version:
- `sql_ddl`: CREATE TABLE and ALTER TABLE statements in .sql files
- `sqlite`: a SQLite database, opened read-only, with optional sampling of values
- `models`: SQLAlchemy and Django model classes in Python source
- `live.postgres`: a running PostgreSQL database, read-only, with optional sampling of values

Planned: Semgrep taint rules for code flows, IaC parsers, mitmproxy traffic, UI capture.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Column:
    """One column (or model field) as a collector saw it."""

    table: str
    name: str
    type: str
    locator: str  # file:line, or database:table.column
    source: str  # provenance source: schema or code
    collector: str  # sql-ddl, sqlite, model-reader
    store: str  # the store id this column belongs to


@dataclass
class Collected:
    """What one collector run found."""

    store_id: str
    store_type: str
    store_locator: str
    source: str
    collector: str
    columns: list[Column] = field(default_factory=list)
    # entity counts from sampled values, keyed by (table, column); values themselves are never kept
    entity_hits: dict[tuple[str, str], dict[str, int]] = field(default_factory=dict)
    sampled: dict[tuple[str, str], int] = field(default_factory=dict)
    # tables that exist but could not be read, such as virtual tables of an unknown kind
    unreadable: list[str] = field(default_factory=list)
    # columns whose values could not be sampled (for example no permission), with the reason
    not_sampled: list[str] = field(default_factory=list)
    # a live source (a running database) rather than a file
    live: bool = False
    # lookups that went wrong, as {reader, target, problem}; see evidex.discover.readers.Findings
    failures: list[dict[str, str]] = field(default_factory=list)
    # other things this reader could not look at, in plain words, for the report's not_seen list
    not_seen: list[str] = field(default_factory=list)
