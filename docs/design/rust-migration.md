# Rust migration plan (2026-12-20)

Decision: port Evidex to a pure Rust binary through rust-anything's whole-app route
(`app front-door`), unit by unit, with the Python program kept as the reference until
`app lift` passes. This is a distribution decision — a single binary with no Python,
no pip and no virtual environment — not a speed decision.

## Why, in numbers

The Python levers of `840c9da` were measured against `2a86b63` (5 interleaved pairs,
`python -m evidex`):

| Workload | Before | After | Ratio |
|---|---:|---:|---:|
| `evidex.cli` import | 290.8 ms | 8.5 ms | ~34x |
| `evidex --help` | 0.249 s | 0.107 s | 2.33x |
| `evidex demo` | 0.857 s | 0.630 s | 1.36x |
| `evidex benchmark benchmark/hireflow` | 5.171 s | 4.410 s | 1.17x |
| `evidex run --config ...` | 0.958 s | 1.099 s | noise (earlier 7-pair: 1.12 -> 0.92 s) |

rust-anything 6.3.0 `worth-it` after the levers (profiled shares):

| Workload | Run | Own lines | Child wait | Whole-run ceiling | Best single function |
|---|---:|---:|---:|---:|---|
| demo x1 | 1,272 ms | 7 % | 6 % | 1.08x | `discover` 25 %, ceiling 1.34x |
| demo x3, one process | 2,475 ms | 12 % | 12 % | 1.13x | `discover` 32 %, ceiling 1.48x |
| `benchmark` | 5,597 ms | 16 % | 38 % | 1.19x | `run_benchmark` (the harness) |
| `run --config ...` | refused (exit 3) | — | — | — | — |

The stop condition of the decision report held: the best single-function ceiling is
1.48x, below 1.5x, and whole-run ceilings fell to 1.08–1.19x. A Rust port cannot pay
for itself in speed, so speed is not the reason for it. The bridged-unit route was
ruled out earlier for the same reason (`classify.py`: 2 of 4 exports crossed, 51 %
line coverage in the recorded cases, 90 % of the generated `unclassified` cases threw,
and pytest-derived cases captured no calls).

## What a port must keep

Every intermediate step keeps the byte contract: `canonical_bytes` hashes (inventory hash,
finding ids, bundle manifest, history chain, breach clock), `report.json`/`report.html`/
SARIF, Ed25519-signed bundles (`evidex verify` on an old bundle), `evidex history verify`
on an old chain, exit codes (0 done, 1 error, 2 person needed, 3 worse), `--help` text
checked against `docs/screen-parity.yaml`, the screen page CSP hash, and the wording
that keeps the tool as evidence for a lawyer, not legal advice.

## Route: whole-app front door

1. `rust-anything app record` records the CLI's behaviour into `rust/app-cases/`.
2. `rust-anything app front-door` scaffolds `rust/app`, a clap binary where every
   command runs the original until a unit is wired. Replay must pass 100 % with 100 %
   fallback.
3. Each unit: `bridge` (PyO3) -> `record` -> `build` -> `diff` -> `gate`, then
   `app wire <repo> <unit> --command ...` and the glue in `rust/app/src/units/`.
   `RUST_ANYTHING_UNIT_<NAME>=original` sends a wired unit back to Python.
4. Run `app lift` only when replay passes with fallback 0 and every unit passes gate; it
   checks on a copy and never touches the original source.

## Waves (from `rust-anything analyze --whole-app`)

- wave 0: `_canon.py`, `_files.py`, `renames.py`, `github_issues.py`, `offline.py`
- wave 1: `_records.py`, `bundle_keys.py`, `core/`, `inventory/`, `run_settings.py`
- wave 2: `breach_clock.py`, `crosswalk.py`, `duties.py`, `explain.py`, `imports.py`,
  `packs/`, `retention.py`, `signoff.py`, and `discover/` + `scope/` as one piece
- wave 3: `report/`
- wave 4: `acceptances.py`, `eval/`, `plan.py`, `run_report.py`, `screen.py`
- wave 5: `bench/`, `bundle.py` + `bundle_checks.py` + `history.py` as one piece,
  `run_compare.py`
- wave 6: `cli_handlers_b.py`, `demo.py`, `run.py`
- wave 7: `cli.py` + `cli_handlers_a.py`, `cli_options_a.py`, `cli_options_b.py`,
  `cli_parser.py` as one piece
- wave 8: `__main__.py`

`benchmark/hireflow/` files are test fixtures the tool reads, not code to port.
Dependencies still to be researched against primary sources before porting the units
that use them: jsonschema, referencing, PyYAML, cryptography, psycopg, presidio, spaCy,
tldextract (`rust/research/<name>.md`).

## Gates for every wave

`pytest -q` (unchanged), `ruff check .`, `ruff format --check .`, `opa check --strict
packs/`, the 24-file output oracle (help, version, demo, run, benchmark, screen)
SHA-256-identical to the pre-port tree, `evidex verify` of a pre-port bundle,
`evidex history verify` of an old chain, `evidex benchmark benchmark/hireflow` at
recall 100 % and precision 100 %, and `rust-anything app replay` / `coverage` /
`confidence` on every ported unit.
