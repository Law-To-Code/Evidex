# Deep review — waves 0–8 (2026-12-20)

Method: seven independent read-only reviewer agents on branch `bot/rust-wave2` at commit
`7006ff0` (26 new crates + merged wave-0/1 crates + `pycompat` + docs/CI/recordings), plus
static scans by the maintainer. Reviewers compared each `src/port.rs` with its Python unit and
ran differential probes against the built extension modules (Python 3.14.9), without editing
the tree. A second review (Perplexity) checked the fixed branch and its docs; its findings were
addressed in round 2 below. The full reviewer outputs are in the delegation cache (summaries
referenced below); this file records dispositions.

Verdicts: all crate groups returned `request_changes` (the recordings replay exactly, but the
findings on edge-case parity, date-argument binding gaps, marker decoding, and docs/recording
hygiene were real). High/critical items were fixed in the follow-up commit; the rest are
listed below as known limitations or deferred follow-ups.

## Fixed in the review commit

| Area | Fix |
| --- | --- |
| `canon-rs`, `report-ids-rs`, `acceptances-rs` | Escaped marker-shaped plain dicts (`{'$int':'5'}`, `{'$date':'x'}`, `{'$repr':…,'text':…}`, `{'$set':[]}`) were decoded as markers and hashed wrongly; they now render through a plain-object renderer. Regression inputs added (canon 63 cases, report-ids 987, acceptances 173 after the recording scrub). |
| `scope-answers-rs` | Line-suffix digit check now uses Unicode category Nd (`unicode-general-category =1.1.0`), matching Python `\d`; `confirm_categories` regressions with Arabic-Indic/Devanagari digits added (664 cases). |
| `packs-regime-rs` | `article_ref` regex now handles Unicode digits and Python `$` before one trailing newline; `cite`/`fact_lines` raise TypeError on unhashable `verified`/`right` (recursive tuples); `compare_text` validates missing ids at the final join with the actual index and Python evaluation order (418 cases). |
| `packs-currency-rs` | `pack_currency` (real `datetime.date` argument) and `max_source_age` (returns override unchanged for any Python type) moved back to Python via bridge `--keep`; `other_versions` kept; remaining exports `newest_retrieval`, `summary_line` re-recorded with successful cases (226 cases). |
| `eval-facts-rs` | Empty-bytes needle no longer panics on `windows(0)`; dict/set membership raises unhashable TypeError recursively; byte int-range/bool semantics; notice scan checks every document before selecting (237 cases after the recording scrub). |
| `acceptances-rs` | Explicit `None` `soon_days` now raises TypeError like Python (omitted keeps default 30); escaped-dict serializer fixed. Note: the reviewer's date-parser "trailing garbage" finding was checked against CPython 3.14.9 — `date.fromisoformat("20260102ZZ")` actually returns `2026-01-02`, so the lenient length/prefix parser was kept to match Python (a strict `pos == len` variant was reverted). |
| `run-report-rs` | Restored curated inputs covering `Question` `$object` markers (open questions), acceptance notes, unused answers, signed/unsigned bundle, skips, escaping; `py_capitalize` fixed for Unicode titlecase (ß→Ss); coverage 51/104 → 65/104; 246 cases after the recording scrub. |
| `report-diff-rs` | Headline sum now accepts float and big-int extra counts (through i128); 1,241 cases after the recording scrub, passes 19/19. |
| `plan-rs` | Full Unicode casefold via pinned `caseless =0.2.2` (µ/μ, ᾈ/ἀι, ﬔ/մե, Straße/STRASSE, Mtavruli); 912 cases after the recording scrub. |
| `bundle-rs`, `history-rs` | `who_on` date digits are Unicode Nd (`unicode-general-category =1.1.0`, rejects superscripts), Python whitespace set includes 0x1C–0x1F, tuple hashability recurses, withdrawn unhashable facts no-op on empty state and raise only when state is non-empty, `$utf16` dict keys accepted (bundle 1,259 after the recording scrub; history 873). |
| `bench-rs` | Unhashable planted rule keys / dict-set membership raise TypeError; rule ordering matches Python for tuples/bytes and keeps NaN keys in insertion order (707 cases after the recording scrub). |
| `imports-rs`, `crosswalk-rs` | `$dict` (non-string keys) and `$tuple` containers handled in mutating paths; recursive hashability TypeErrors (imports 507; crosswalk 1,583). |
| `explain-rs` | Hashability check recurses into tuples (1,793 cases). |
| `breach-clock-rs` | `to_text` bytes state raises TypeError “a bytes-like object is required, not 'str'” like Python (637 cases). |
| `discover-readers-init-rs` | Marker-aware membership (no longer treats `$bytes`/`$path`/`$object` as dicts), Python 3.14 error texts (266 cases after the recording scrub). |
| `discover-live-postgres-rs` | Python-compatible `lower()` with Final_Sigma rules (Greek sigma, combined marks/apostrophes); passes 19/19 (510 cases). |
| `github-issues-rs` (merged wave 0) | `allowed_hosts` moved back to Python (urllib NFKC/bracketed-IP validation is the `only_to` allowlist); `plan_actions` marker decoding + Python equality; `check_repo` Python repr; 473 cases, passes 19/19. |
| Docs/CI | Root `.gitignore` `/target/`; CI cargo `--locked`; DECISIONS/TOML counts refreshed (868 pycompat lines, 47.8x/16.5x); requested maxima corrected (ADR-010 7, ADR-013 13, ADR-023 4). |

## Fixed in review round 2 (Perplexity review)

- `ADR-025` (`bench-rs`) maximum corrected to 8 (measured 7.1x: 1,607 lines over 226 source).
- `rust/app/src/original.rs` resolves Python at runtime (`EVIDEX_PYTHON`/`PYO3_PYTHON`, checkout
  `.venv`/`venv` Python, then `python3`/`python` on `PATH`); no developer path is compiled in.
- `.github/scripts/check_scope_answers_embedded.py` runs in CI and fails when the embedded
  `NOTICE_ITEMS` ids or stripped inventory/common schemas in `scope-answers-rs` differ from
  `src/evidex/core/notice_items.yaml` and `src/evidex/schemas/`.
- Absolute `/home/ubuntu/...` paths in 11 new-crate recordings were replaced with
  repo-relative placeholders, and those crates were re-recorded from curated inputs without
  `--from-tests` captures (case counts drop accordingly; the diff is exact and the gates were
  rerun).
- Docs: `canon-rs` ratio corrected to 47.8x (469 own + 868 `pycompat` = 1,337 lines), the PR
  verification list includes `discover-ids-rs`, and the recording count is 11 crates.

## Verified healthy

- All 26 new crates were re-built and re-diffed exactly after the fixes (cargo fmt/clippy/test
  pass; `src/evidex/` and `tests/` untouched; `rust/pycompat` unchanged on the branch).
- New `port.rs` code has no `unsafe` blocks and no network, process, filesystem or env access
  (`#![forbid(unsafe_code)]`; only build.rs reads `CARGO_CFG_TARGET_OS`). The new diff has no
  secrets or tokens, and the generated bindings are tool-produced (not hand-edited).
- `rust/app` clap front door replay 346/346 (100 % fallback); Python CI suites pass on the
  branch (`test` 3.10–3.13, `security`, `release-dry-run`, `rust` 34 crates).

## Remaining known limitations / deferred follow-ups

| Area | Finding | Next step |
| --- | --- | --- |
| Binding (`pyconv`) | `from_py` has no `datetime.date`/`datetime`/`time` branch; real date objects are rejected anywhere in arguments (top-level or nested), so YAML-loaded docs/plans/packs cannot yet call the ports directly (only string/marker shapes work). | rust-anything binding change (emit `$date`/`$datetime`/`$time`), then re-record with real dates; until then keep date-taking exports in Python (`duties`, `signoff`, `pack_currency`, `run_clock`, `readiness`, `law_status`, `new_acceptance`, `overdue`, …). |
| Bridge output | Generated Python binding packages export only bridged functions; kept exports (`allowed_hosts`, `load_*`, `write_yaml`, `questions`, `write_sarif`, `diff_reports`, etc.) remain in the original `evidex` modules. Packages are not drop-in module replacements yet. | Add routing/fallback wrappers in a later cut-over step or extend rust-anything. |
| Strings | `pycompat::decoded_str` decodes `$utf16` lossily and drops surrogates in `$codepoints`; typed String bindings reject lone surrogates; `py_repr_str` escapes ASCII controls but not all non-printable Unicode. | Needs a lossless Python-string representation / repr predicate; documented limitation. |
| Canonical JSON copies | `report-ids-rs` and `acceptances-rs` still carry local canonical-serializer copies with gaps (non-empty sets, some markers); `bundle-rs`/`history-rs`/`canon-rs` also implement three variants. | Factor one shared canonical-JSON crate after the binding date/string work. |
| Object identity | Mutating exports (`apply_imports`, `apply_crosswalk`, `apply_explanations`, `apply_schedule`, `plan.check_plan`, `add_ids`) update the caller via copy-back but return a fresh object; Python returns the same object, and shared references/aliases are not preserved. | Binding protocol change or document it; not reachable from current CLI flows except in identity checks. |
| Errors | Recordings compare error classes only (no `--messages`); some message texts/types remain different (e.g. Python 3.14 `cannot use 'X' as a dict key`, `repr` escaping, some wrong-type messages). | Selective `record --messages` + message fixes. |
| Recordings | Eleven new-crate recordings (acceptances, bench, bundle, discover-readers-init, eval-facts, eval, packs-rs, plan, report-diff, retention, run-report) originally embedded absolute developer paths under `/home/ubuntu/...`; round 2 scrubbed and re-recorded them from relative inputs. The pre-existing `files-rs` stub still names a dead scratch path. Error messages are still compared by class only. | Add a recording hygiene check; fix `files-rs` when unblocked; selective `record --messages`. |
| Hardcoded data | `scope-answers-rs` embeds `NOTICE_ITEMS` (12 ids from `notice_items.yaml`) and ~9 KB copies of the inventory/common schemas; CI (`check_scope_answers_embedded.py`) now fails on drift. `report/html.py` (excluded) remains blocked on 22 catalogue literals. | Data-loading decision; remove embedded copies once core YAML/schema loading is available in Rust. |
| Typecasting contract | Generated bindings use concrete Rust types (`String`, `Vec<String>`, `i64`, `Option<i64>`); because Python is duck-typed, wrong-type arguments change exception classes or results compared with the originals (e.g. `crosswalk.article_base(5)`, `discover-ids` non-str, `display_target` falsy non-str). | Accept the typed contract or widen hot parameters to `Value` (costly; document it for callers). |
| Other | `rust/app` now resolves Python at runtime (round 2); generated unused `js.rs` calls `disable_recursion_limit()`; `files-rs` remains a stub; CI actions use mutable tags rather than commit SHAs. | Drop unused `js.rs`; SHA-pin actions in a CI hardening pass. |
