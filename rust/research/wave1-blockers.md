# Wave 1 blockers — core, run_settings, bundle_keys and wave-0 leftovers

Surveyed 2026-12-20 in a read-only copy at `$TMPDIR/evx-wave1-survey` (branch `bot/rust-wave1`, main `f6981e8`).
Every probe crate was generated with `--out` under `$TMPDIR/evx-wave1-survey-scratch/`; nothing in the
repo copy was modified except this new file. Tool: `rust-anything@6.3.0`; env Python 3.14.9, PyYAML 6.0.5,
cryptography 51.0.1.

## Per-unit results

| Unit / source | Bridge outcome | Record (`--count 10` unless noted) | Blocker | Decision needed |
| --- | --- | --- | --- | --- |
| `core` — `src/evidex/core/__init__.py` (275 lines) | Created `core-rs` (PyO3). **8 exports**: `check_question`, `describe_check`, `regions`, `country_names`, `country_label`, `blind_spots_for`, `checks_a_failure_touches`, `not_assessed_items`. **13 kept (`js_only`)**: enums `Result`, `CheckOutcome`, `CitationStatus`; dataclasses `ObligationType`, `Check`, `DataCategory`, `NoticeItem`, `ReaderBlindSpots`; loaders `obligation_types`, `checks`, `data_categories`, `notice_items`, `reader_blind_spots` (each returns a dataclass instance). | `record "$SCR/core-rs" --count 10`: **135 cases, 0 threw, 150/174 lines (86%)**; never ran 67, 99, 101, 140-150, 152, 164-166, 222, 224, 246, 262-263, 273. | Every export reads bundled YAML through `importlib.resources.files("evidex.core")` → `evidex._files.load_yaml` (PyYAML semantics; `files-rs` is a scaffold with `unimplemented!` in `src/port.rs`). The 5 dataclass-returning loaders are kept by the bridge independently of YAML. No export is portable without a YAML/loading decision. | Choose YAML data handling: keep `load_yaml`/PyYAML in Python (matches `rust/research/pyyaml.md`), or embed bundled YAML as static Rust data / parse with a Rust YAML+compat layer. Decide whether dataclass-returning APIs are ported as plain data or stay Python. |
| `run_settings` — `src/evidex/run_settings.py` (190 lines) | Created `run-settings-rs` (PyO3). **1 export**: `load_settings` (param `path: string \| pypath`, returns `RunSettings`). `classes: []`, `js_only: []`. | `record "$SCR/run-settings-rs" --count 10`: **10 cases, 10 threw (100%), 16/148 lines (10%)** (generated dict/missing-path inputs; all `RunError`/`TypeError`). A curated valid settings file (probe crate) gave **1 case, 0 threw, 109/148 lines (73%)** and encoded the return as `{"$object": "RunSettings", "attrs": {...}}` (plain field snapshot, no class identity/methods). | PyYAML `yaml.safe_load` semantics; `RunSettings` lives in unported `evidex.run_types` (dataclass + `live` property); generated `src/lib.rs` error paths import `evidex.run_types` and `yaml`; regexes/constants `_ENV_NAME`, `_PASSWORD_IN_CONN`, `_SECRET_NAME`, `FAIL_ON`, `FORMAT`, `QUESTIONS`, `SIGNING_KEYS`, `SOURCE_KEYS`, `SOURCE_LISTS`, `TOP_KEYS` come from `run_types`; filesystem (`Path.read_text/resolve/is_dir`), `date.fromisoformat`, YAML 1.1 typing. | PyYAML decision (above) plus: port `run_types` first or change `load_settings` to return plain data; without both, keep `run_settings` in Python this wave. |
| `bundle_keys` — `src/evidex/bundle_keys.py` (122 lines) | Created `bundle-keys-rs` (PyO3). **2 exports**: `load_signing_key(data: bytes, label: str)` (returns `unknown`), `make_keys(private_path: string \| pypath, *, passphrase: bool = False)` (returns `tuple`). No kept exports. | `record "$SCR/bundle-keys-rs" --count 10`: **42 cases, 36 threw, 55/90 lines (61%)**. `load_signing_key`: 31/31 cases threw (`BundleError: ... not a PEM private key`; generated inputs were random bytes). `make_keys`: 11 cases, 5 threw (passphrase prompt/env missing, target exists), 6 succeeded writing key pairs (recorder cleaned them up; no files left). Valid-PEM curated probe: **1 case, 0 threw**, `ok` = `{"$repr": "Ed25519PrivateKey"}` (opaque repr, not a usable key object). | Return value is a `cryptography` key object — cannot cross as data (recorded as `$repr`); relies on `cryptography` PEM/PKCS#8, lazy import error text, `getpass`/TTY, env `EVIDEX_KEY_PASSPHRASE`, `os.open(O_CREAT|O_EXCL, 0o600/0o644)`, and `BundleError` from unported `bundle_common`. Generated `src/lib.rs` imports `cryptography.hazmat.primitives*`, `evidex.bundle_common`, `getpass`, `os`. Recorded errors compare by class only (messages off). | Recommend keeping Python this wave; crypto port decision deferred to wave 5 bundle. If Rust is wanted, approve candidate crates `ed25519-dalek` + `pkcs8`/`pem-rfc7468` (+ `zeroize`, `rand_core`) and a fixture-based sign/verify oracle matching `cryptography`'s PKCS#8/encryption/error contract. |
| `run_types` — `src/evidex/run_types.py` (112 lines) | **Bridge refused (exit 2)**: "every export ... must stay in Python: RunError (class: inherits from ValueError), RunSettings (class: `@property` method `live`, decorated with `@dataclass`, ...), RunResult (class: decorated with `@dataclass`, ...)". No crate created. | Not run (bridge refused). | No functions; 3 classes plus module-level constants/regex tuples (`FORMAT`, `EXIT_*`, `FAIL_ON`, `QUESTIONS`, `SOURCE_*`, `TOP_KEYS`, `SIGNING_KEYS`, `_SECRET_NAME`, `_ENV_NAME`, `_PASSWORD_IN_CONN`, `ACCEPTANCE_STATES`, `NEEDS_A_PERSON`, `STATUS_TEXT`). Constants are not bridge exports. Blocks `run_settings` and any run consumer. | Confirm it stays in Python this wave; decide whether Rust crates duplicate the constants/regexes in a shared Rust module or wait for the run/run_settings wave. |
| `bundle_common` — `src/evidex/bundle_common.py` (9 lines) | **Bridge refused (exit 2)**: "every export ... must stay in Python: BundleError (class: inherits from ValueError)". No crate created. | Not run (bridge refused). | Only `PASSPHRASE_ENV = "EVIDEX_KEY_PASSPHRASE"` (constant, not an export) and `BundleError(ValueError)`. Blocks `bundle_keys`. | Confirm it stays in Python; mirror constant/error type only with the wave-5 bundle work. |
| `evidex.__init__` — `src/evidex/__init__.py` (12 lines) | **Bridge refused (exit 2)**: "unit `src/evidex/__init__.py` exports no functions; bridge a unit with an exported function API". No crate created. | Not run (bridge refused). | Only `__version__ = "0.1.0.dev0"` and docstring; no functions/classes. | No port decision; version is metadata (expose from the Rust app when needed). |
| `schemas/` — `src/evidex/schemas/` | Not a Python unit: four JSON schemas (`common.schema.json`, `inventory.schema.json`, `report.schema.json`, `rule-pack.schema.json`) plus an empty `__init__.py`. | — | No Python exports; raw data used by `_files.schema_errors` (already blocked on the jsonschema/referencing decision). | Decide packaging alongside the files-rs/jsonschema decision (embed JSON or load at build/runtime). |

## Core YAML data and import path

All eight core exports depend on at least one bundled YAML file; none are portable without the data/loading decision:

| Data file (lines) | Read by |
| --- | --- |
| `obligation_types.yaml` (78) | kept `obligation_types()`; validated by kept `checks()`, so indirectly `check_question`, `describe_check`, `checks_a_failure_touches` |
| `checks.yaml` (72) | kept `checks()`; `check_question`, `describe_check`, `checks_a_failure_touches` |
| `data_categories.yaml` (124) | kept `data_categories()` only |
| `notice_items.yaml` (16) | kept `notice_items()` only |
| `regions.yaml` (120) | `regions()` (plain dict return) |
| `countries.yaml` (55) | `country_names()` (plain dict), `country_label()` |
| `blind_spots.yaml` (99) | kept `reader_blind_spots()`; `blind_spots_for`, `checks_a_failure_touches` |
| `not_assessed.yaml` (16) | `not_assessed_items()` (plain dict return) |

Loading path: `_resource_text` → `importlib.resources.files(package).joinpath(name).read_text(encoding="utf-8")`
→ `from evidex._files import load_yaml` (`yaml.load(..., Loader=CSafeLoader/SafeLoader)` plus the
2,000,000-value alias guard). `pyproject.toml` ships these files via
`[tool.setuptools.package-data] "evidex.core" = ["*.yaml"]`. If the data were embedded, the closest to portable
would be the pure formatting/lookup functions `check_question`, `describe_check`, `country_label`,
`blind_spots_for`, `checks_a_failure_touches`, and the plain-dict loaders `regions`, `country_names`,
`not_assessed_items`. The five dataclass-returning loaders are separately kept by the bridge.

**Package path naming:** `bridge . src/evidex/core/__init__.py` without `--name` named the crate
`init-rs` (Python module `init_rs`) — confirmed in the `probe-core-default` crate (`rust-anything.json`).
Use an explicit `--name core-rs` for every package `__init__.py` to avoid collisions.

## Decisions requested

1. **PyYAML / data loading for `core`:** confirm the `rust/research/pyyaml.md` recommendation (do not port
   PyYAML semantics; keep `load_yaml`, `load_document`, `dump_yaml` in Python) for wave 1, or approve a
   Rust YAML+compat path (`serde-saphyr` + compatibility layer) and a bundling rule for the 8 core YAML
   files. Evidence: core recording 135 cases / 0 threw / 86% lines; `files-rs` 718 cases but
   `src/port.rs` still `unimplemented!`.
2. **Dataclass-returning units:** decide whether `core`'s five loaders and `run_settings.load_settings`
   are ported at all this wave. The bridge keeps the five core loaders (which return dataclass instances) and
   records `RunSettings` as `{"$object": "RunSettings", "attrs": {...}}`; the generated port signature is
   `serde_json::Value`, with no class reconstruction or `live` property, and `run_types` is not ported.
3. **Rust crypto vs Python for `bundle_keys`:** we recommend keeping Python this wave: `load_signing_key`'s
   return is opaque (`$repr` = `Ed25519PrivateKey`), generated cases exercise only error paths for it
   (31/31 threw), and passphrase/TTY/file-permission/PEM-PKCS#8 semantics need fixtures. If ported,
   approve `ed25519-dalek` + `pkcs8`/`pem-rfc7468` (+ `zeroize`/`rand_core`) and a hand-written
   signing/verification oracle, plus the `BundleError`/`PASSPHRASE_ENV` decision, before wave 5 `bundle`.
4. **Leftover wave-0 classes/constants:** confirm `run_types`, `bundle_common` and `evidex/__init__`
   remain Python (`run_types` blocks `run_settings`; `BundleError` blocks `bundle_keys`) and decide whether
   Rust duplicates the run constants/regexes and `PASSPHRASE_ENV`, or waits for the run/bundle waves.
   Treat `schemas/` with the existing jsonschema/referencing packaging decision.

## Representative commands (exact)

```sh
export TMPDIR=/home/ubuntu/.hermes/profiles/lawtocode/cache/scratch
cd "$TMPDIR/evx-wave1-survey"
export PATH="$HOME/.cargo/bin:/home/ubuntu/projects/lawtocode/Evidex/.venv/bin:$HOME/.evidex/bin:$PATH"
export PYTHONPATH="$PWD/src"
export PYO3_PYTHON=/home/ubuntu/projects/lawtocode/Evidex/.venv/bin/python-evx
RA="/home/ubuntu/.local/bin/npx -y --registry=https://registry.npmjs.org rust-anything@6.3.0"
SCR="$TMPDIR/evx-wave1-survey-scratch"

# core
$RA bridge . src/evidex/core/__init__.py --name core-rs --out "$SCR/core-rs" --force
$RA record "$SCR/core-rs" --count 10

# default-name probe (showed init-rs)
$RA bridge . src/evidex/core/__init__.py --out "$SCR/probe-core-default" --force

# run_settings
$RA bridge . src/evidex/run_settings.py --name run-settings-rs --out "$SCR/run-settings-rs" --force
$RA record "$SCR/run-settings-rs" --count 10

# bundle_keys
$RA bridge . src/evidex/bundle_keys.py --name bundle-keys-rs --out "$SCR/bundle-keys-rs" --force
$RA record "$SCR/bundle-keys-rs" --count 10

# wave-0 leftovers (all bridge-refused)
$RA bridge . src/evidex/run_types.py --name run-types-rs --out "$SCR/run-types-rs" --force
$RA bridge . src/evidex/bundle_common.py --name bundle-common-rs --out "$SCR/bundle-common-rs" --force
$RA bridge . src/evidex/__init__.py --name package-init-rs --out "$SCR/package-init-rs" --force
```

Curated probes (copies of the scratch crates, `--count 0 --inputs`): `run-settings-probe` with a valid
`rs-good/settings.yaml`; `bundle-keys-pem-probe` with a valid Ed25519 PEM from the repo venv.

Evidence files: `$SCR/{core-rs,run-settings-rs,bundle-keys-rs,probe-core-default,run-settings-probe,bundle-keys-pem-probe}/`
(`rust-anything.json`, `cases.jsonl`, `recorded-from.json`); bridge refusals are in the terminal output of the
commands above. `rust/research/pyyaml.md` and `rust/research/jsonschema.md` hold the dependency research.
