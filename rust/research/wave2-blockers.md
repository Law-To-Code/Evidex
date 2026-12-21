# Wave 2–8 blockers — bridge and record evidence

rust-anything 6.3.0 on branch `bot/rust-wave2` (base `ab87792`, merged main). Everything below
was observed by running the tool (bridge/record/gate) in scratch copies; no unit in `src/` or
`tests/` was edited.

## Cross-cutting blockers

1. **YAML / bundled data loading.** `_files.load_document`, `load_yaml`, `dump_yaml`,
   `evidex.core` loaders (YAML in `src/evidex/core/`) and `_records.read_record_file` stay in
   Python pending the PyYAML decision (`rust/research/pyyaml.md` recommends keeping PyYAML in
   Python this wave). Every function that calls them is kept via `--keep` with that reason.
2. **Python `date`/`datetime` arguments do not cross the generated binding.** With the built
   extension, `print(pack_law_status.law_status(pack, dt.date(2026, 12, 18)))` raises
   `TypeError: unsupported argument type date` (pyconv `from_py` has no date/datetime branch);
   `datetime` is likewise rejected. Functions taking or returning dates stay Python
   (`duties`, `signoff`, `breach_clock.run_clock/readiness/breach_clock`, `plan.overdue/...`,
   `eval.evaluate`, `packs/currency` date use, `run_report.answers_template`). The tagged
   `$date`/`$datetime` markers only work inside dict arguments and return values.
3. **Dataclass returns.** `scope.questions.questions` returns `list[Question]`; the generated
   binding converts Question instances to plain dicts, so `$object`+attrs returns cannot match
   the original (`scope-questions-rs` keeps `questions`, ports the four dict/list exports).
   `discover` readers return `Findings`/`Collected`/`Match`/`Block` classes and are kept.
4. **`report/html.py` literals.** `render_html` was ported completely (`report-html-rs`,
   `diff` 290/290 exact, 100 % line coverage), but `gate literals` fails: 22 recorded values
   ("Data protection officer", "informed", "rectification", "restriction", "portability", …)
   are written into the port while `html.py` reads them from `evidex.core` (YAML-backed) and
   `evidex.packs.regime`. The gate allows at most two `// recorded-literal` comments for
   library constants; the crate is not committed and `html.py` stays Python.
5. **CLI boundary.** rust-anything analyzes `cli.py` + `cli_handlers_a.py` +
   `cli_options_a.py` + `cli_options_b.py` + `cli_parser.py` as one unit
   `src/evidex/cli.py`. Its only export is `read_explanation_rule` (calls YAML-reading
   `explain.read_explanation`); `main` (prints), `add_options_a`/`add_options_b` (return
   nothing) and `build_parser` (entry point) are auto-kept. All handlers in
   `cli_handlers_a.py`/`cli_handlers_b.py` are underscore-private (`_explain`, `_run`,
   `_signoff`, …), so they are not exports and cannot be bridged; the CLI stays Python until
   the clap front door `rust/app` covers more commands.
6. **`setup.py`** is skipped by rust-anything's Python discovery (`name != "setup.py"` in the
   Python language module): `bridge . src/evidex/setup.py` fails with "no unit or source file".
   A renamed probe shows exports bound to filesystem/Path, urllib, subprocess (`opa version`)
   and `date.today()`; no portable export.
7. **Real date values are rejected inside structured arguments too.** `pyconv::from_py` has no
   date/datetime branch: a YAML-loaded `dt.date` nested in a dict/list argument raises
   `TypeError: unsupported argument type date` before reaching `port.rs` (only string or
   `$date` marker values work). This is a rust-anything binding gap; exports that need real
   dates stay Python until it is fixed.
8. **Kept exports are not routed by generated binding packages.** Generated Python packages
   expose only bridged functions; names kept in Python (`allowed_hosts`, `load_*`,
   `write_yaml`, `questions`, `diff_reports`, `pack_currency`, …) remain in the original
   `evidex` modules, so the packages are not drop-in module replacements yet.
9. **String edge cases.** `pycompat::decoded_str` is lossy for lone surrogates (`from_utf16_lossy`
   / dropping surrogate code points); typed String bindings reject lone-surrogate `str`; `py_repr`
   lacks Python's full non-printable escaping. Deferred (needs lossless string representation).
10. **Recording hygiene and embedded data.** 11 new-crate recordings previously embedded absolute
    `/home/ubuntu/...` paths; they were scrubbed and re-recorded from relative inputs in review
    round 2. Recordings still compare error classes only (messages unchecked).
    `scope-answers-rs` embeds `notice_items.yaml` ids and stripped inventory/common schema copies;
    CI `.github/scripts/check_scope_answers_embedded.py` fails on drift. Full list and all
    deferred medium/low parity items are in `rust/research/deep-review.md`.

## Per-unit outcomes (waves 2–8)

Ported crates and their kept exports are listed in `rust/README.md`. Units with no crate:

| Wave | Unit | Bridge / record outcome |
| ---: | --- | --- |
| 2 | `duties.py` | Bridge exports `load_duties`, `check_duty`, `check_duties`, `apply_duties`; all need `read_record_file` or real `dt.date` args (binding TypeError). With `--keep` for all, bridge refuses (exit 2): every export stays Python. `record --from-tests` varied: 642 probe cases, all threw on `$date` marker args (31 % coverage). |
| 2 | `signoff.py` | All exports (`file_hash`, `load_signoff`, `status`, `decide`) read/hash files or YAML (`read_record_file`/`write_yaml`/hashlib); `start` returns nothing. `--keep` all refused; stays Python. |
| 2 | `scope/__init__.py`, `scope/models.py` | No exportable functions; classes only. |
| 2 | `discover/models.py` | `read_models` uses `ast` + filesystem and returns `Collected`; refused with `--keep`. |
| 2 | `discover/classify.py` | `Match` dataclass and `Column`/`Collected` args; `by_name` reads YAML-backed `core.data_categories`; refused. |
| 2 | `discover/build.py` | Calls kept `classify`, `date.today`, `Collected` dataclass; refused. |
| 2 | `discover/sql_ddl.py` | `read_ddl` reads files and returns `Collected`; `$object` return decoded to dict by ToPy, so exact diff impossible; refused. |
| 2 | `discover/sqlite.py` | `sqlite3` + filesystem + `Collected`; refused. |
| 2 | `discover/detect.py` | Only classes (`ValueDetector`, `PatternDetector`, `PresidioDetector`); refused. |
| 2 | `discover/__init__.py` | Only `Column`, `Collected` dataclasses; refused. |
| 2 | `discover/readers/__init__.py` | Partial: `discover-readers-init-rs` ports `scan_entry`; `walk` (filesystem Paths), `problem` (Exception arg), `inside` (Path.resolve) kept; dataclasses + `finish_files` auto-kept. |
| 2 | `discover/readers/hcl.py` | `parse_hcl` returns `Block` dataclasses; `HclError`/`Block`/`Expr` classes; refused. |
| 2 | `discover/readers/forms.py` | `read_forms` returns `Findings`, uses `html.parser` + Path; refused. |
| 2 | `discover/readers/terraform.py` | Reads `.tf` via kept HCL parse/regions, returns `Findings`; refused. |
| 2 | `discover/readers/python_index.py` | `ast`-based classes (`Project`, `Frame`, `ModuleInfo`, …); `dotted(ast.AST)`; refused. |
| 2 | `discover/readers/python_code.py` | `ast` + `read_python` returns `Findings`; refused. |
| 2 | `discover/live/__init__.py` | `LiveSourceError` class; `now_utc` reads the clock; `write_live_record` returns nothing; `live_record`/`load_live_record` read/write JSON files; refused with `--keep`. |
| 2 | `discover/live/site.py` | `read_site` takes/returns callables; `site_flows` returns `FlowFinding`; refused. |
| 2 | `discover/live/site_parts.py` | Public `check_url` returns kept `_Origin`; refused. |
| 2 | `discover/live/postgres.py` | Partial: `discover-live-postgres-rs` ports `display_target`, `statement_log_notes`; keeps `check_conninfo` (psycopg), `read_postgres` (psycopg/`only_to`/detector); `network_targets` auto-kept (env). |
| 3 | `report/__init__.py` | `validate_report` returns nothing (auto-kept), `load_report` calls `_files.load_document`/validate; refused. |
| 3 | `report/sarif.py` | `to_sarif` calls `core.obligation_types` (YAML dataclasses) and reads `evidex.__version__`; refused. |
| 3 | `report/html.py` | Ported `render_html` 290/290 diff / 100 % coverage but gate `literals` fails on 22 catalogue constants; crate excluded, stays Python (see blocker 4). |
| 4 | `screen.py` | `ScreenError` class; `load_questions` → `load_document`; `render_screen` → `report.html.render_html`/`_CSS`/dump_yaml; refused. |
| 5 | `run_compare.py` | Only export `latest_run` reads run-summary/report JSON from disk; `_compare`/`_worse` are private (not exports); stays Python. |
| 5 | `bundle_checks.py` | Only underscore-private `_check_*`/`_history_problems` helpers; no exportable function; analyze also merges it into `bundle.py`. |
| 6 | `cli_handlers_b.py` | All 11 handlers underscore-private; bridge refuses "exports no functions". |
| 6 | `demo.py` | `run_demo` takes `say: Callable` and uses `setup`/`dump_yaml`/filesystem; bridge refuses: every export stays Python. |
| 6 | `run.py` | Exports only private loaders/`_pack_paths`/`_make_folder` needing filesystem/YAML/date; `run`/`_run_in` callables auto-kept; refused with `--keep`. |
| 6/7 | `cli.py`, `cli_parser.py`, `cli_options_a.py`, `cli_options_b.py`, `cli_handlers_a.py` | Grouped by analyze into one `src/evidex/cli.py` unit whose only export is `read_explanation_rule` (YAML); refusals with `--keep`; see blocker 5. |
| 8 | `__main__.py` | Entry script only (`from evidex.cli import main`); exports no functions. |
| 8 | `setup.py` | Not discovered by rust-anything; probe shows filesystem/network/OPA-dependent exports only; see blocker 6. |

## Decisions requested

1. Owner size allowances: the 23 units with ADR-005..ADR-027 maxima in `rust/README.md`
   (`imports-rs` and `eval-rs` use the fresh-tree count; `discover-ids-rs`, `discover-live-postgres-rs`
   and `report-diff-rs` already pass 19/19).
2. PyYAML/data loading: keep Python this wave (recommended), or approve a Rust YAML +
   compatibility layer and a bundling rule for the eight `src/evidex/core/*.yaml` files (which
   would also unblock `report/html` and most kept `load_*` exports).
3. `datetime`/`date` argument crossing: request a small rust-anything binding extension (or
   accept keeping these exports in Python).
4. `report/html` catalogue literals: keep Python until (2), or approve the literals decision.
5. CLI/front-door path: keep the argparse CLI in Python; grow `rust/app` (6 inferred commands
   today) toward the rest of the CLI in a later wave.
