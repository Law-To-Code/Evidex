# Rust dependency research: PyYAML (Python `yaml` / `PyYAML`)

Research date: **2026-12-20 UTC**. Python requirement `PyYAML>=6.0` (`pyproject.toml:14`), pinned to `pyyaml==6.0.5` (`requirements.lock:15`); installed version checked as 6.0.5. Crates.io metadata was fetched from `https://crates.io/api/v1/crates/<name>` and `/versions`; crate API and docs came from `https://docs.rs/<name>/<version>/`.

## What Evidex needs

`src/evidex/_files.py`:

- Line 10: `import yaml`.
- Lines 15-20: chooses `yaml.CSafeLoader` if available, otherwise `yaml.SafeLoader`; chooses `yaml.CSafeDumper` if available, otherwise `yaml.SafeDumper`.
- Lines 23-52: `MAX_YAML_VALUES = 2_000_000` (`:26`) and `_expanded_size` (`:33-52`), which counts values *after alias expansion* without expanding aliases. It is memoized by `id(node)` (`:35-50`), sets `sizes[key] = 0` first so alias loops count as empty (`:42`), and breaks once the total exceeds the limit (`:47-48`).
- Lines 55-66: `load_yaml(text)` calls `yaml.load(text, Loader=_YAML_LOADER)` and raises `YamlTooLarge` (`:29-30`) with the exact message `"This YAML file expands into more than {MAX_YAML_VALUES:,} values through its aliases (*name), ..."` if `_expanded_size(data) > MAX_YAML_VALUES`. The guard runs *after* parsing.
- Lines 69-94: `_ascii_plain(data)`; lines 97-109: `dump_yaml(data, **kwargs)` uses `_YAML_DUMPER` only for mappings/lists of printable-ASCII strings and plain numbers/bools/nulls with `allow_unicode`, and `yaml.SafeDumper` otherwise. It must write the same bytes as `yaml.safe_dump` (`:100-109`).
- Lines 129-133: `load_document(path)` reads UTF-8, uses `json.loads` for filenames ending in `.json` and `load_yaml` otherwise, then **round-trips through `json.loads(json.dumps(data, default=str))`** to turn dates and other non-JSON values into JSON-compatible ones.
- Lines 136-141: `_schema` also reads JSON schema text, but validation is `jsonschema`'s concern (`rust/research/jsonschema.md`).

`load_yaml` callers: `src/evidex/core/__init__.py:13,63,93,141,165,173,181,218,271`; `src/evidex/run_settings.py:9`; `src/evidex/_records.py:10` (record loading goes through `load_document`); `src/evidex/cli.py:103,122-130` catches `yaml.YAMLError` and prints `a file given is not valid YAML or JSON (line L, column C)`; `src/evidex/bundle.py:35`; `src/evidex/cli_handlers_a.py:475,506` catches `yaml.YAMLError`.

`load_document` callers: `src/evidex/bundle.py:39,230,427`; `src/evidex/bench/__init__.py:28,45`; `src/evidex/discover/run.py:8,116,118`; `src/evidex/run.py:462,465`; `src/evidex/screen.py:25,35`; `src/evidex/_records.py:12,23`; the three schema-backed loaders (`inventory/__init__.py:50`, `report/__init__.py:32`, `packs/__init__.py:77`).

`dump_yaml` callers and options: `_records.py:93`, `run_report.py:48,116` (`width=100`/`90`, `sort_keys=False`, `allow_unicode=True`), `cli_handlers_a.py:199,201`, `demo.py:77,103`, `screen.py:103` (`default_flow_style=None`). `tests/test_yaml_output.py:18,24,30` assert **byte-for-byte equality** with `yaml.safe_dump` for ASCII, non-ASCII/control fallback, and scalar/flow-style cases; `dump_yaml` is already excluded from the Rust port (`rust/files-rs/rust-anything.json` `js_only`; `rust/files-rs/README.md`).

## Observed PyYAML 6.0.5 semantics on this repo (actual runs)

| input | `load_yaml` result | implication for a Rust parser |
|---|---|---|
| `a: yes\nb: no\nc: on\nd: off\ne: true\n` | all five are `bool` | PyYAML uses YAML 1.1 boolean spellings (`yes/no/on/off`); YAML 1.2 core crates treat them as strings |
| `n: 012\nm: 0o12\n` | `{'n': 10, 'm': '0o12'}` | legacy leading-zero octal is an integer; `0o12` is a string |
| `d: 2026-12-20\nt: 2026-12-20T10:30:00Z\n` | `datetime.date(2026, 12, 20)` and `datetime.datetime(2026, 12, 20, 10, 30, tzinfo=timezone.utc)` | PyYAML has YAML 1.1 timestamp resolution; `load_document` converts these to ISO strings via `default=str` (`date` → `"2026-12-20"`, datetime → space-separated string) |
| `a: 1\na: 2\n` | `{'a': 2}` | duplicate keys silently last-win; many Rust YAML crates reject duplicates by default |
| `base: &b {x: 1}\nchild:\n  <<: *b\n  y: 2\n` | `{'base': {'x': 1}, 'child': {'x': 1, 'y': 2}}` | merge keys (`<<`) are expanded |
| `base: &b {x: 1}\none: *b\ntwo: *b\n` | three equal dicts; `one is base` is true (shared Python object) | aliases build shared references (DAG), not deep copies; ordinary aliases must work (`tests/test_privacy_security.py:125-128`) |
| `x: &a [*a]\n` | `{'x': [[...]]}` | recursive aliases produce cyclic Python objects |
| alias bomb (`tests/test_privacy_security.py:113-122`, 10 nested lists × 10 aliases = 10¹⁰ values) | raises `YamlTooLarge` matching `aliases`, quickly | because the parsed structure shares aliases, `_expanded_size` computes the expanded count by memoized DP without materialising 10¹⁰ values; it must stop at `> 2_000_000` and raise `evidex._files.YamlTooLarge` with the exact message |
| `1: one\ntrue: yes\n` via `load_document` | `{'1': True}` | Python dict key collision (`1 == True`), then JSON stringifies keys and `default=str` handles values |

Malformed-YAML error classes observed through `load_yaml`: `yaml.parser.ParserError` (e.g. `"did not find expected <document start>"`, `"while parsing a block mapping / did not find expected key"`), with `yaml.scanner.ScannerError`, `yaml.composer.ComposerError` and others also possible from PyYAML. `load_document` on a non-mapping/date-free JSON file round-trips normally; it uses `json.dumps(..., default=str)` (default `ensure_ascii=True`, `allow_nan=True`), so `NaN`/`Infinity` survive and non-string keys become strings.

## Candidate Rust crates (verified 2026-12-20 UTC)

| crate | latest | license | updated | downloads (total / recent) | notes / maintenance |
|---|---|---|---|---|---|
| `serde-saphyr` | **3.1.0** | MIT OR Apache-2.0 | 2026-12-13 | 33,635,451 / 26,421,857 | Active (release 7 days before research); MSRV 1.89, edition 2024; built on `granit-parser` ^3.1.0; panic-free/`unsafe`-forbidden goals; 5000+ tests incl. YAML test suite; explicit serde_yaml/PyYAML compatibility options |
| `yaml_serde` | **0.10.7** | MIT OR Apache-2.0 | 2026-08-18 | 11,482,702 / 9,161,715 | Fork of `serde_yaml` maintained by the official YAML organization (`github.com/yaml/yaml-serde`); depends on `libyaml-rs` ^0.3; created 2026-01-24 |
| `saphyr` | **0.4.1** | MIT OR Apache-2.0 | 2026-11-25 | 4,619,210 / 2,472,495 | Pure-Rust YAML 1.2 (`saphyr-parser` ^0.4.1); low-level `Yaml`/`YamlOwned`, `YamlEmitter`; no built-in Serde integration; MSRV 1.85 |
| `yaml-rust2` | **0.13.2** | MIT OR Apache-2.0 | 2026-11-21 | 87,922,874 / 29,080,830 | Pure-Rust YAML 1.2 parser/emitter (`YamlLoader`, `YamlEmitter`); MSRV 1.85; no Serde layer |
| `serde_yaml` | **0.9.34+deprecated** | MIT OR Apache-2.0 | 2024-03-25 | 516,302,824 / 107,186,170 | docs.rs states **no longer maintained**; last release 2024-03-25 |
| `serde_yaml_ng` | **0.10.0** | MIT | 2024-05-26 | 37,203,366 / 24,687,344 | Fork of `serde_yaml`; no release in ~2.5 years |
| `serde_yml` | **0.0.13** | MIT OR Apache-2.0 | 2026-05-27 | 26,971,203 / 3,370,390 | Crate description: **DEPRECATED**, a thin shim forwarding to `noyalib`; not recommended |
| `serde_yaml_bw` | **2.5.12** | MIT OR Apache-2.0 | 2026-12-07 | 509,632 / 212,797 | Active panic-free serde YAML crate, but much lower adoption (0.5M total downloads) and little independent documentation |

`noyalib` 0.0.65 (MIT OR Apache-2.0, updated 2026-12-08, only 9,476 downloads) is the new target of `serde_yml`; it has too little adoption and documentation to recommend for this port without separate evaluation.

### Coverage against Evidex's needs

- **`serde-saphyr` 3.1.0** (docs.rs crate root and `Options`/`DuplicateKeyPolicy`):
  - YAML 1.2 core parser with compatibility switches: `legacy_octal_numbers` (default **false**) can enable PyYAML-style `012` → 10; `strict_booleans` (default false) accepts YAML 1.1 `yes/no/on/off` for boolean values and typed boolean keys, **but** docs say that when inferring a mapping key, `y`, `n`, `yes`, `no`, `on`, `off` remain strings unless `no_schema` is enabled — this differs from PyYAML, where `on`/`yes` keys become `True`.
  - Duplicate keys default to `DuplicateKeyPolicy::Error`; `LastWins` (and `FirstWins`/`PassThrough`) are available. Docs note that integer-equivalent keys (`0xB` and `11`) compare numerically under `Error`/`FirstWins`/`LastWins`, which is close to PyYAML's int-key behaviour but not necessarily identical for all key types.
  - Merge keys are supported with `MergeKeyPolicy` (explicit entries override merged entries); aliases are supported with `AliasLimits`/`Budget` resource controls.
  - No timestamp/date resolver option appears among `Options`' 27 fields; date-like scalars would stay strings unless a custom value layer is added. `serde_json::Value` without `arbitrary_precision` errors on integers requiring 128 bits (docs), whereas PyYAML integers are arbitrary precision.
  - The alias budget is parser/budget-event based, not PyYAML's post-parse `_expanded_size` count of *keys + values* capped at 2,000,000; matching the exact `YamlTooLarge` threshold/message and recursive-alias DAG semantics would still require custom logic. Whether aliases are preserved as shared nodes rather than copied is not guaranteed by the untyped `serde_json::Value` path (a 10¹⁰ alias bomb test cannot be cloned into a tree).
  - Emitter output is its own format, not PyYAML's `safe_dump` bytes.
- **`yaml_serde` 0.10.7** (docs.rs docs and source):
  - `parse_bool` in `de.rs` is exactly `"true" | "True" | "TRUE"` / `"false" | "False" | "FALSE"` (source lines ~931-937): **no YAML 1.1 `yes/no/on/off`**.
  - `Mapping` deserialization returns `DuplicateKeyError` on an occupied entry (`mapping.rs` ~868-871): duplicates are **rejected**, whereas PyYAML last-wins.
  - No date/timestamp resolver found in the inspected `de.rs` source; timestamps would remain strings.
  - Depends on `libyaml-rs` (libyaml grammar), is actively maintained by the YAML organization, and is the most stable serde-compatible option — but its scalar/duplicate behaviour differs from PyYAML in exactly the areas Evidex tests.
- **`saphyr` 0.4.1 / `yaml-rust2` 0.13.2**: clearly documented as YAML 1.2 implementations. Core-schema scalar parsing means no implicit `yes/no/on/off`, no legacy octal, no timestamp objects; neither documents PyYAML-compatibility switches, alias-bomb value counting, nor PyYAML-byte-compatible emission. `yaml-rust2` has the higher download base but no Serde layer; both would require a custom PyYAML-compatible resolver/value layer and a custom alias budget on top.
- **`serde_yaml` / `serde_yaml_ng` / `serde_yml`**: either deprecated/unmaintained or stale forks; all inherit the 1.2-style scalar/duplicate behaviour rather than PyYAML 1.1 semantics. They are not good choices for byte/behaviour parity.

## Integration effort and risks

1. **`load_yaml` return types are broader than `serde_json::Value`.** It can return `datetime.date`, `datetime.datetime` (with timezone), ints of arbitrary size, non-string keys, shared alias objects and cyclic objects (observed above). The bridge's `pyconv` can decode `$date`/`$datetime`/`$cycle` markers (`rust/files-rs/src/pyconv.rs:813-825`, `:69-71`) and the recorder encodes them (`driver.py:124-126`, `:67`), so a port can represent them, but the Rust YAML layer must detect PyYAML's YAML 1.1 timestamp regex/values and produce those exact markers; no candidate crate does this by default.
2. **YAML 1.1 scalar parity is a compatibility layer, not a setting.** `serde-saphyr` gets closest (legacy octal, 1.1 booleans for values, merge keys, `LastWins`), but untyped mapping-key inference and missing timestamp resolution still diverge; `yaml_serde` rejects duplicates and uses 1.2 booleans. A custom resolver over `saphyr`/`yaml-rust2` nodes would be more work but gives control.
3. **Alias bomb and shared/cyclic aliases.** The guard (`_expanded_size`, `_files.py:33-52`) relies on PyYAML returning shared objects and counts *keys + values* with memoization, threshold `> 2_000_000`, raising `evidex._files.YamlTooLarge` with a fixed message. `tests/test_privacy_security.py:113-122` feeds a 10¹⁰-value alias bomb and expects a fast refusal; a parser that expands aliases into a tree can exhaust memory before any post-check. A port needs a node representation that preserves alias sharing (or a pre-scan counting expanded sizes), plus exact threshold/error class/message.
4. **Error classes.** `load_yaml` can raise `yaml.parser.ParserError`, `yaml.scanner.ScannerError`, etc.; recorded cases include 7 `yaml.parser.ParserError` throws (8 total `load_yaml` throws, the other being `YamlTooLarge`). The bridge maps exception class names; a Rust parser must classify failures into the same `yaml.*` classes (and reproduce messages if `--messages` is used). This is not standardised across Rust YAML crates.
5. **`dump_yaml` byte parity is stricter still.** `tests/test_yaml_output.py:18,24,30` require exact equality with `yaml.safe_dump` for `sort_keys=False, allow_unicode=True, width=100` (and `default_flow_style=None` for scalars/flow). PyYAML's emitter choices (indentation, quoting, wrapping, unicode/control escaping) are not reproduced by any candidate crate's default emitter. `dump_yaml` is already kept in Python (`rust/files-rs/README.md`, `rust-anything.json` `js_only`); changing that would require reimplementing PyYAML's emitter or maintaining golden dumps.
6. **`load_document` normalization.** After parsing, Python does `json.loads(json.dumps(data, default=str))` (`_files.py:133`), which converts dates/datetimes to strings, converts non-string keys to JSON strings, turns tuples into lists (YAML lists are already lists), and allows NaN/Infinity. A Rust port must replicate this post-processing exactly, including `.json` suffix selection (`str(path).endswith(".json")`, case-sensitive) and UTF-8 decoding errors.

## Sources (accessed 2026-12-20 UTC)

- Crates.io API: `https://crates.io/api/v1/crates/{serde-saphyr,yaml_serde,saphyr,yaml-rust2,serde_yaml,serde_yaml_ng,serde_yml,serde_yaml_bw,noyalib}` and `/versions` for each.
- Docs.rs: `https://docs.rs/serde-saphyr/3.1.0/serde_saphyr/`, `https://docs.rs/serde-saphyr/3.1.0/serde_saphyr/struct.Options.html`, `https://docs.rs/serde-saphyr/3.1.0/serde_saphyr/enum.DuplicateKeyPolicy.html`; `https://docs.rs/yaml_serde/0.10.7/yaml_serde/`, `https://docs.rs/yaml_serde/0.10.7/src/yaml_serde/de.rs.html`, `https://docs.rs/yaml_serde/0.10.7/src/yaml_serde/mapping.rs.html`; `https://docs.rs/saphyr/0.4.1/saphyr/`; `https://docs.rs/yaml-rust2/0.13.2/yaml_rust2/`; `https://docs.rs/serde_yaml/0.9.34+deprecated/serde_yaml/`.
- Local evidence: `src/evidex/_files.py:10-133`, `tests/test_yaml_output.py:18,24,30`, `tests/test_privacy_security.py:113-128`, and actual Python 3.14 / PyYAML 6.0.5 runs recorded above.

## Recommendation

**Recommendation (for decision): do not port PyYAML semantics — keep `load_yaml`, `load_document` and `dump_yaml` in Python for this wave; if a Rust YAML path is mandatory, adopt `serde-saphyr` 3.1.0 (MIT OR Apache-2.0, released 2026-12-13) with a custom PyYAML 1.1 scalar (dates/booleans/octal), alias-DAG/bomb and error-class layer, keep `dump_yaml` in Python, and reject `serde_yaml`, `serde_yaml_ng` and `serde_yml` (unmaintained/deprecated/stale).**
