# Decisions

## ADR-001: Allow the canon-rs port up to 50x its Python unit

- Date: 2026-12-20 (30x approved by the owner; amended to 50x by the owner on 2026-12-20 after the PR #2 review)
- Status: accepted (approved by the owner)
- Unit: `src/evidex/_canon.py`

Context: `canonical_bytes`, `sha256_of` and `legacy_sha256_of` have to reproduce Python's
`json.dumps` bytes exactly — sorted keys, separators, `ensure_ascii` off and on, Python float
repr, and the tagged value markers rust-anything hands a `serde_json::Value` parameter. No
Rust crate reproduces those bytes: serde_json writes different float text (`1e21`, not
`1e+21`), escapes differently and has no NaN/Infinity tokens. The port's own code is now 466
lines; after the PR #2 review the shared Python-value helpers moved to `rust/pycompat` (one
source of truth for marker decoding, float repr and string rules). `gate` counts a local
path dependency's lines in `size` unless it is itself a gated rust-anything crate, so the
check counts 466 own + 868 pycompat = 1,334 lines for this 28-line unit (47.6x; pycompat grew
from 853 to 868 lines when `bool`/`int` equality was added in wave 1 — the 50x allowance still
covers it).

Decision: allow `gate`'s size check up to 50x the original's lines for
`src/evidex/_canon.py`.

Consequences: the port stays byte-identical to the Python contract. Every gate verdict
prints this allowance and its reason; revisit it if a crate later covers Python's JSON text
format or if pycompat becomes a gated crate.

## ADR-002: Allow the renames-rs port up to 20x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/renames.py`

Context: `pack_renames`, `rename_errors`, `renames_in`, `warning` and `resolve` operate on
untyped records from YAML and report files, so the port has to reproduce Python value
semantics over rust-anything's tagged `serde_json::Value` bridge: marker decoding (including
`$date`/`$datetime`/`$time`), `str`/`repr`, truthiness, equality, item access and the exact
error classes and texts. The port's own code is 138 lines (2.3x); it depends on the shared
`rust/pycompat` crate, whose 868 lines `gate` also counts as a local path dependency: 1,006
lines for this 61-line unit (16.5x; pycompat grew from 853 to 868 lines in wave 1).

Decision: allow `gate`'s size check up to 20x the original's lines for
`src/evidex/renames.py`.

Consequences: the port matches the recorded behaviour (1,065 cases, 100 % line coverage)
without duplicating the compatibility helpers. Every gate verdict prints this allowance and
its reason; revisit it if pycompat becomes a gated crate or a crate covers the semantics.

## ADR-003: Allow the records-rs port up to 20x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/_records.py`

Context: `text`, `date`, `moment` and `items` validate untyped records and report failures
with Python's `str`/`repr` and exception classes (`RecordError`), and `date`/`moment` have to
reproduce CPython 3.14's `fromisoformat` grammar and the `$date`/`$datetime` markers the bridge
returns. `read_record_file` (needs `_files.load_document`), `known` and `write_yaml` stay in
Python. The port's own code is 567 code lines (7.8x of the 73-line unit); it depends on the
shared `rust/pycompat` crate whose 868 lines `gate` counts as a local path dependency: 1,435
lines (19.7x).

Decision: allow `gate`'s size check up to 20x the original's lines for
`src/evidex/_records.py`.

Consequences: the port matches the recorded behaviour (1,006 cases, 100 % of exported lines,
fresh/perturbed held-out) and keeps fromisoformat parity in one crate. Every gate verdict
prints this allowance and its reason; revisit it if pycompat becomes a gated crate.

## ADR-004: Allow the inventory-rs port up to 23x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/inventory/__init__.py`

Context: `reference_errors` checks an inventory dict with Python value semantics over the
tagged `serde_json::Value` bridge (dict/list access, truthiness, equality including `bool` as
`int`, and `repr` in the error texts). `validate_inventory` and `load_inventory` (calls
`_files.load_document`) stay in Python. The port's own code is 79 code lines (1.9x of the
42-line unit); it depends on the shared `rust/pycompat` crate whose 868 lines `gate` counts
as a local path dependency: 947 lines (22.5x).

Decision: allow `gate`'s size check up to 23x the original's lines for
`src/evidex/inventory/__init__.py`.

Consequences: the port matches the recorded behaviour (236 cases, 100 % of `reference_errors`
lines) without duplicating the compatibility helpers. Every gate verdict prints this
allowance and its reason; revisit it if pycompat becomes a gated crate.
