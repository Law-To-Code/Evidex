# Decisions

## ADR-001: Allow the canon-rs port up to 50x its Python unit

- Date: 2026-12-20 (30x approved by the owner; amended to 50x by the owner on 2026-12-20 after the PR #2 review)
- Status: accepted (approved by the owner)
- Unit: `src/evidex/_canon.py`

Context: `canonical_bytes`, `sha256_of` and `legacy_sha256_of` must reproduce Python's
`json.dumps` bytes exactly — sorted keys, separators, `ensure_ascii` off and on, Python float
repr, and the tagged value markers that rust-anything hands to a `serde_json::Value`
parameter. No Rust crate reproduces those bytes: serde_json writes different float text
(`1e21`, not `1e+21`), escapes differently and has no NaN/Infinity tokens. The port's own
code is now 466 lines; after the PR #2 review the shared Python-value helpers moved to
`rust/pycompat` (one source of truth for marker decoding, float repr and string rules).
`gate` counts a local path dependency's lines in `size` unless that dependency is itself a
gated rust-anything crate, so the check counts 469 own + 868 pycompat = 1,337 lines for this
28-line unit (47.8x). Pycompat grew from 853 to 868 lines when `bool`/`int` equality was
added in wave 1; the 50x allowance still covers it.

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
untyped records from YAML and from report files, so the port must reproduce Python value
semantics through rust-anything's tagged `serde_json::Value` bridge: marker decoding (including
`$date`/`$datetime`/`$time`), `str`/`repr`, truthiness, equality, item access and the exact
error classes and texts. The port's own code is 138 lines (2.3x); it depends on the shared
`rust/pycompat` crate, whose 868 lines `gate` also counts as a local path dependency: 1,006
lines for this 61-line unit (16.5x; pycompat grew from 853 to 868 lines in wave 1).

Decision: allow `gate`'s size check up to 20x the original's lines for
`src/evidex/renames.py`.

Consequences: the port matches the recorded behaviour (1,065 cases, 100 % line coverage)
without duplicating the compatibility helpers. Every gate verdict prints this allowance and
its reason; revisit it if pycompat becomes a gated crate, or if a crate covers the semantics.

## ADR-003: Allow the records-rs port up to 20x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/_records.py`

Context: `text`, `date`, `moment` and `items` validate untyped records and report failures
using Python's `str`/`repr` and exception classes (`RecordError`), and `date`/`moment` must
reproduce CPython 3.14's `fromisoformat` grammar and the `$date`/`$datetime` markers the
bridge returns. `read_record_file` (which needs `_files.load_document`), `known` and
`write_yaml` stay in Python. The port's own code is 567 code lines (7.8x of the 73-line
unit); it depends on the shared `rust/pycompat` crate, whose 868 lines `gate` counts as a
local path dependency: 1,435 lines (19.7x).

Decision: allow `gate`'s size check up to 20x the original's lines for
`src/evidex/_records.py`.

Consequences: the port matches the recorded behaviour (1,006 cases, 100 % of exported lines,
fresh/perturbed held-out) and keeps fromisoformat parity in one crate. Every gate verdict
prints this allowance and its reason; revisit it if pycompat becomes a gated crate.

## ADR-004: Allow the inventory-rs port up to 23x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/inventory/__init__.py`

Context: `reference_errors` checks an inventory dict using Python value semantics through the
tagged `serde_json::Value` bridge (dict/list access, truthiness, equality including `bool` as
`int`, and `repr` in the error texts). `validate_inventory` and `load_inventory` (which calls
`_files.load_document`) stay in Python. The port's own code is 79 code lines (1.9x of the
42-line unit); it depends on the shared `rust/pycompat` crate, whose 868 lines `gate` counts
as a local path dependency: 947 lines (22.5x).

Decision: allow `gate`'s size check up to 23x the original's lines for
`src/evidex/inventory/__init__.py`.

Consequences: the port matches the recorded behaviour (236 cases, 100 % of `reference_errors`
lines) without duplicating the compatibility helpers. Every gate verdict prints this
allowance and its reason; revisit it if pycompat becomes a gated crate.

## ADR-005: Allow the breach-clock-rs port up to 4x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/breach_clock.py`

Context: `clock_definition` and `to_text` reimplement Python value semantics and date handling
through the tagged bridge; the port's 120 code lines plus the shared `rust/pycompat` crate
(868 lines counted as a path dependency) total 988 lines for 261 Python lines (3.8x).

Decision: allow `gate`'s size check up to 4x the original's lines for `src/evidex/breach_clock.py`.

Consequences: the port passes all 19 gate checks (637 cases, exact diff); revisit it if
pycompat becomes a gated crate, or if the port shrinks.

## ADR-006: Allow the crosswalk-rs port up to 7x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/crosswalk.py`

Context: `article_base`, `reverse`, `counterparts`, `summary`, `line` and `apply_crosswalk`
reproduce Python string and regex, dict and error semantics through the tagged bridge; 667
own lines plus 868 from pycompat total 1,535 lines for 232 source lines (6.6x).

Decision: allow `gate`'s size check up to 7x the original's lines for `src/evidex/crosswalk.py`.

Consequences: it passes all 19 gate checks (1,583 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-007: Allow the explain-rs port up to 7x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/explain.py`

Context: `normalise`, `sentence_count`, `whole_words`, `problems`, `source_quotes` and
`apply_explanations` reproduce Python Unicode and value semantics; 601 own lines plus 868
from pycompat total 1,469 lines for 213 source lines (6.9x).

Decision: allow `gate`'s size check up to 7x the original's lines for `src/evidex/explain.py`.

Consequences: it passes all 19 gate checks (1,793 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-008: Allow the retention-rs port up to 8x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/retention.py`

Context: `compare` and `apply_schedule` emulate Python date, comparison and dict semantics
through the tagged bridge; 655 own lines plus 868 from pycompat total 1,523 lines for 209
source lines (7.3x).

Decision: allow `gate`'s size check up to 8x the original's lines for `src/evidex/retention.py`.

Consequences: it passes all 19 gate checks (647 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-009: Allow the imports-rs port up to 15x its Python unit in a fresh tree

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/imports.py`

Context: `apply_imports` and `unlink` reproduce Python dict/tuple mutation, hashability and
error semantics, and call into the `renames-rs` path dependency; 303 own lines plus 868 from
pycompat total 1,171 lines locally (4.7x) and about 14.8x once the fresh-tree `renames-rs`
lines are counted.

Decision: allow `gate`'s size check up to 15x the original's lines for `src/evidex/imports.py`.

Consequences: it passes all 19 gate checks (507 cases, exact diff); revisit it when
renames-rs is a gated crate.

## ADR-010: Allow the packs-currency-rs port up to 7x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/packs/currency.py`

Context: `newest_retrieval` and `summary_line` emulate Python dates, comparisons and warning
joins; `pack_currency`, `max_source_age` and `other_versions` stay Python. 147 own lines plus
868 from pycompat total 1,015 lines for 166 source lines (6.1x).

Decision: allow `gate`'s size check up to 7x the original's lines for `src/evidex/packs/currency.py`.

Consequences: it passes all 19 gate checks (226 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-011: Allow the packs-law-status-rs port up to 15x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/packs/law_status.py`

Context: `is_draft` and `law_status` emulate Python date and dict value semantics through the
tagged bridge; 12 own lines plus 868 from pycompat total 880 lines for 62 source lines (14.2x).

Decision: allow `gate`'s size check up to 15x the original's lines for `src/evidex/packs/law_status.py`.

Consequences: it passes all 19 gate checks (116 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-012: Allow the packs-regime-rs port up to 11x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/packs/regime.py`

Context: `article_ref`, `cite`, `facts`, `fact_lines` and `compare_text` reproduce Python
regex, hashability and error semantics; 273 own lines plus 868 from pycompat total 1,141
lines for 110 source lines (10.4x).

Decision: allow `gate`'s size check up to 11x the original's lines for `src/evidex/packs/regime.py`.

Consequences: it passes all 19 gate checks (418 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-013: Allow the packs-rs port up to 13x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/packs/__init__.py`

Context: `is_signed_off`, `pack_files` and `rego_path` emulate Python value/path semantics;
87 own lines plus 868 from pycompat total 955 lines for 78 source lines (12.2x).

Decision: allow `gate`'s size check up to 13x the original's lines for `src/evidex/packs/__init__.py`.

Consequences: it passes all 19 gate checks (287 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-014: Allow the scope-answers-rs port up to 9x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/scope/answers.py`

Context: `apply_answers` and `apply_answers_carefully` reproduce Python answer validation,
Unicode digits and error semantics; 2,017 own lines plus 868 from pycompat total 2,885 lines
for 344 source lines (8.4x). Embedded notice ids and schemas are guarded by CI.

Decision: allow `gate`'s size check up to 9x the original's lines for `src/evidex/scope/answers.py`.

Consequences: it passes all 19 gate checks (664 cases, exact diff); revisit it if pycompat
becomes a gated crate or if the schema check allows the embedded copies to be removed.

## ADR-015: Allow the scope-questions-rs port up to 4x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/scope/questions.py`

Context: `questions`, `finding_statements`, `findings_to_confirm` and `unconfirmed` reproduce
Python Unicode and container semantics; 371 own lines plus 868 from pycompat total 1,239
lines for 340 source lines (3.6x).

Decision: allow `gate`'s size check up to 4x the original's lines for `src/evidex/scope/questions.py`.

Consequences: it passes all 19 gate checks (35 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-016: Allow the discover-findings-rs port up to 5x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/discover/findings.py`

Context: `tables_by_category` and `add_findings` emulate Python regex, hashability and error
semantics; 102 own lines plus 868 from pycompat total 970 lines for 200 source lines (4.8x).

Decision: allow `gate`'s size check up to 5x the original's lines for `src/evidex/discover/findings.py`.

Consequences: it passes all 19 gate checks (213 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-017: Allow the discover-run-rs port up to 7x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/discover/run.py`

Context: `unmatched_databases` and helpers emulate Python truthiness and container semantics;
37 own lines plus 868 from pycompat total 905 lines for 132 source lines (6.9x).

Decision: allow `gate`'s size check up to 7x the original's lines for `src/evidex/discover/run.py`.

Consequences: it passes all 19 gate checks (225 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-018: Allow the discover-readers-init-rs port up to 5x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/discover/readers/__init__.py`

Context: `scan_entry` reproduces Python membership, bytes and container iteration semantics
through the tagged bridge; 41 own lines plus 868 from pycompat total 909 lines for 182 source
lines (5.0x).

Decision: allow `gate`'s size check up to 5x the original's lines for `src/evidex/discover/readers/__init__.py`.

Consequences: it passes all 19 gate checks (266 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-019: Allow the report-ids-rs port up to 33x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/report/ids.py`

Context: `finding_id`, `facts_fingerprint`, `with_ids` and `set_item` reimplement Python
canonical JSON hashing and mutation semantics; 551 own lines plus 868 from pycompat total 1,419
lines for 44 source lines (32.2x).

Decision: allow `gate`'s size check up to 33x the original's lines for `src/evidex/report/ids.py`.

Consequences: it passes all 19 gate checks (987 cases, exact diff); revisit it if the
canonical JSON code is shared with another crate or pycompat becomes gated.

## ADR-020: Allow the acceptances-rs port up to 9x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/acceptances.py`

Context: `check_entry`, `record_id`, `acceptance_warnings` and `apply_acceptances` reproduce
Python date/record parsing, canonical JSON and error semantics; 1,265 own lines plus 868
from pycompat total 2,133 lines for 242 source lines (8.8x).

Decision: allow `gate`'s size check up to 9x the original's lines for `src/evidex/acceptances.py`.

Consequences: it passes all 19 gate checks (173 cases, exact diff); revisit it if the
canonical JSON code is shared or pycompat becomes gated.

## ADR-021: Allow the eval-facts-rs port up to 6x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/eval/facts.py`

Context: `build_facts`, `check_facts` and helpers reproduce Python membership, hashability
and bytes semantics; 766 own lines plus 868 from pycompat total 1,634 lines for 303 source
lines (5.4x).

Decision: allow `gate`'s size check up to 6x the original's lines for `src/evidex/eval/facts.py`.

Consequences: it passes all 19 gate checks (237 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-022: Allow the eval-rs port up to 10x its Python unit in a fresh tree

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/eval/__init__.py`

Context: `package_name`, `inventory_hash` and `inventory_hash_matches` reproduce canonical
hashing and call into the `canon-rs` path dependency; 12 own lines plus 868 from pycompat
total 880 lines locally (2.2x) and about 9.2x in a fresh tree with canon-rs counted.

Decision: allow `gate`'s size check up to 10x the original's lines for `src/evidex/eval/__init__.py`.

Consequences: it passes all 19 gate checks locally (699 cases, exact diff); revisit it when
canon-rs is a gated crate.

## ADR-023: Allow the plan-rs port up to 4x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/plan.py`

Context: `new_plan`, `same_person`, `check_plan` and `is_open` reproduce full Unicode
casefold, date parsing and validation semantics; 380 own lines plus 868 from pycompat total
1,248 lines for 313 source lines (4.0x).

Decision: allow `gate`'s size check up to 4x the original's lines for `src/evidex/plan.py`.

Consequences: it passes all 19 gate checks (912 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-024: Allow the run-report-rs port up to 11x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/run_report.py`

Context: `summary_markdown` and helpers reproduce Python formatting, titlecase and value
semantics; 436 own lines plus 868 from pycompat total 1,304 lines for 122 source lines (10.7x).

Decision: allow `gate`'s size check up to 11x the original's lines for `src/evidex/run_report.py`.

Consequences: it passes all 19 gate checks (246 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-025: Allow the bench-rs port up to 8x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/bench/__init__.py`

Context: `case_answers`, `score_case` and `summarise` reproduce Python copy, hashability and
ordering semantics; 739 own lines plus 868 from pycompat total 1,607 lines for 226 source
lines (7.1x).

Decision: allow `gate`'s size check up to 8x the original's lines for `src/evidex/bench/__init__.py`.

Consequences: it passes all 19 gate checks (707 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-026: Allow the bundle-rs port up to 5x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/bundle.py`

Context: `canonical`, `confirmations`, `facts`, `state`, `changes` and `unrecorded` reproduce
canonical JSON hashing and record semantics; 998 own lines plus 868 from pycompat total 1,866
lines for 419 source lines (4.5x).

Decision: allow `gate`'s size check up to 5x the original's lines for `src/evidex/bundle.py`.

Consequences: it passes all 19 gate checks (1,259 cases, exact diff); revisit it if the
canonical JSON code is shared or pycompat becomes gated.

## ADR-027: Allow the history-rs port up to 9x its Python unit

- Date: 2026-12-21
- Status: accepted (approved by the owner)
- Unit: `src/evidex/history.py`

Context: `facts`, `state`, `changes` and `unrecorded` reproduce Python hashing and record
semantics; 827 own lines plus 868 from pycompat total 1,695 lines for 194 source lines (8.7x).

Decision: allow `gate`'s size check up to 9x the original's lines for `src/evidex/history.py`.

Consequences: it passes all 19 gate checks (873 cases, exact diff); revisit it if pycompat
becomes a gated crate.

## ADR-028: Keep user YAML in Python; embed bundled core catalogues in Rust (`core-data-rs`)

- Date: 2026-12-25
- Status: accepted (approved by the owner)
- Units: `src/evidex/_files.py`, `src/evidex/core/*.yaml`, `rust/core-data-rs`

Context: `rust/research/pyyaml.md` showed that user-supplied YAML parsing (`load_yaml`,
`load_document`) relies on PyYAML 1.1 booleans, legacy octals, timestamps, duplicate-key
last-wins, alias DAGs with post-parse `_expanded_size` counting, and `yaml.*` error classes,
while `dump_yaml` requires byte-for-byte parity with `yaml.safe_dump`. Meanwhile, the 9
bundled files under `src/evidex/core/*.yaml` (~48 KB) are static catalogues that blocked
`core/`, `report/html.py` (catalogue literals gate), and future `rust/app` commands.

Decision:
1. Keep user-supplied YAML parsing and dumping (`load_yaml`, `load_document`, `dump_yaml`)
   in Python. Do not reimplement PyYAML 1.1 semantics or `safe_dump` in Rust.
2. Compile the 9 bundled `src/evidex/core/*.yaml` catalogues (including `RESULTS`) into a
   zero-dependency pure-Rust crate (`rust/core-data-rs/src/generated.rs`, `#[rustfmt::skip]`)
   via `.github/scripts/check_core_data_embedded.py --write`. Higher-level `core/__init__.py`
   helpers (`data_category`, `blind_spots_for`, `checks_a_failure_touches`, enums) stay
   deferred until a Rust consumer needs them.
3. Guard `rust/core-data-rs/src/generated.rs` and `rust/app/src/native.rs`'s
   `EVIDEX_VERSION` (against `src/evidex/__init__.py` and `pyproject.toml`) in the `rust` CI
   job on every push/PR, installing `pyyaml` with hashes from `requirements.lock`.

Consequences: future Rust crates (including `report/html.py` and `rust/app`) can read core
catalogues natively with zero YAML parser dependency, zero network access, and CI-verified
exact byte parity with `src/evidex/core/*.yaml`.

## ADR-029: Add a pure-Rust PyYAML layer and Wave 1 record-command crates

- Date: 2026-12-26
- Status: accepted (Wave 1 of the pure-Rust CLI migration)
- Units: src/evidex/_records.py, signoff.py, duties.py, crosswalk.py, acceptances.py,
  retention.py, imports.py, history.py, rust/yaml-rs, rust/record-files-rs

Context: ADR-028 kept user-supplied YAML in Python while only the bundled core catalogues
were compiled into Rust. Wave 1 needs native record commands to read and write record files
offline without spawning Python, including exact PyYAML SafeDumper bytes and YAML 1.1
scalars, duplicate-key last-wins, merge keys, and the alias-expansion cap.

Decision:
1. Add rust/yaml-rs, using saphyr-parser events plus a PyYAML 1.1 resolver and merge/alias
   graph (with the 2,000,000-value cap) and a ported SafeDumper emitter; serde_yaml_ng is
   included for parser diagnostics. (Update: `serde_yaml_ng` was subsequently removed so
   `unsafe-libyaml` is absent from every `Cargo.lock` under `rust/`.)
2. Add rust/record-files-rs for _records.py and the six record modules, with pinned
   Unicode normalisation/case folding matching CPython 3.14.
3. Extend rust/history-rs with recording and unrecorded-fact checks, and wire signoff,
   duties, crosswalk, accept, import-findings, history record and history verify --inventory
   into rust/app/src/native.rs while keeping exact Python fallback for invalid YAML, schema
   errors, rare report sections and argparse edge cases.

Consequences: Wave 1 commands run natively for normal and record-validation errors with
byte-for-byte CLI parity; future waves can reuse yaml-rs for validation and bundle work.
