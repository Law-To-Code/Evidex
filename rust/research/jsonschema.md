# Rust dependency research: `jsonschema` (Python)

Research date: **2026-12-20 UTC**. Python requirements: `pyproject.toml:15` (`jsonschema>=4.18`), pinned to `jsonschema==4.26.0` at `requirements.lock:7`. Crates.io metadata was fetched from the crates.io API (`https://crates.io/api/v1/crates/<name>` and `/versions`), and crate API and docs came from `https://docs.rs/<name>/<version>/`. Downloads are crates.io totals (`recent` = the API's `recent_downloads`, 90-day window).

## What Evidex needs

`src/evidex/_files.py:154-160`:

- Builds `Draft202012Validator(_schema(name), registry=_registry(), format_checker=FormatChecker())` (`_files.py:156-158`).
- Calls `validator.iter_errors(document)` and sorts errors by `list(e.absolute_path)` (`_files.py:159`).
- Returns `f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"` for each error (`_files.py:160`). The exact list of strings is the public return value of `schema_errors`, and the port compares it as data, so Rust error formatting is behavioural output, not just diagnostics.

Callers that turn schema errors into user-facing CLI failures:

- `src/evidex/inventory/__init__.py:11,41-46` (`validate_inventory` → `schema_errors("inventory", inv)`).
- `src/evidex/report/__init__.py:8,20-28` (`validate_report` → `schema_errors("report", report)`).
- `src/evidex/packs/__init__.py:12,67-73` (`validate_pack` → `schema_errors("rule-pack", pack)`).
- `ValidationFailed` formats `"{kind}: {len} problem(s)"` plus `"  - {error}"` lines (`_files.py:120-126`). The CLI prints `f"{path}: {exc}"` to stderr (`src/evidex/cli_handlers_a.py:63-64`, also `:118`, `:189`, `:370`, `:436`, etc.). Tests assert path substrings such as `reading_rules` (`tests/test_report.py:21`) and `blind_spots` (`tests/test_blind_spots.py:71`), both taken from the schema error paths.

Schemas are loaded by name from package resources (`_files.py:136-141`) and registered under `SCHEMA_IDS` (`_files.py:112-117`):

| name | schema file | `$schema` / `$id` | keyword counts (source lines containing the keyword) | formats |
|---|---|---|---|---|
| `common` | `src/evidex/schemas/common.schema.json` | 2020-12 at `:2`, `$id` at `:3` | `$defs` 1 (`:5`), `type` 6, `properties` 1, `required` 1, `enum` 4 (`:11,14,20,23`), `pattern` 2 (`:24-25`), `minLength` 2 (`:12-13`), `additionalProperties` 1 (`:17`) | none |
| `inventory` | `src/evidex/schemas/inventory.schema.json` | 2020-12 at `:2`, `$id` at `:3` | `$ref` 24, `type` 157, `properties` 24, `required` 24, `items` 37, `enum` 7, `minLength` 1, `minimum` 8, `additionalProperties` 4, `not` 1 (`:678`) | `iri` ×1 (`:192`) |
| `report` | `src/evidex/schemas/report.schema.json` | 2020-12 at `:2`, `$id` at `:3` | `$defs` 1 (`:274`), `$ref` 8, `type` 208, `properties` 34, `required` 34, `items` 35, `enum` 17, `const` 4 (`:513-516`), `pattern` 6, `minLength` 18, `minItems` 6, `minimum` 21, `additionalProperties` 18, `allOf` 1 (`:512`), `if` 4 / `then` 4 (`:513-516`) | `date` ×15 |
| `rule-pack` | `src/evidex/schemas/rule-pack.schema.json` | 2020-12 at `:2`, `$id` at `:3` | `$defs` 1 (`:315`), `$ref` 20, `type` 112, `properties` 22, `required` 22, `items` 14, `enum` 7, `pattern` 6, `minLength` 15, `minItems` 5, `minimum` 2, `additionalProperties` 12, `uniqueItems` 1 (`:539`), `oneOf` 2 (`:110,498`), `not` 1 (`:455`) | `date` ×13, `uri` ×2 (`:76,95`) |

Feature notes grounded in the schemas:

- `$ref` values are only local (`#/$defs/...`, e.g. `report.schema.json:29,67`) or `common.schema.json#/$defs/...` (e.g. `inventory.schema.json:79,113,159,167,188,214`; `report.schema.json:435,441`; `rule-pack.schema.json:448`). See `rust/research/referencing.md`.
- `additionalProperties` is used both as `false` (e.g. `common.schema.json:17`, `rule-pack.schema.json:50,71`) and as a schema (e.g. `report.schema.json:51`, `rule-pack.schema.json:227`).
- `format` total: **30 × `date`**, **2 × `uri`**, **1 × `iri`**.
- Keywords not used anywhere in these four schemas: `unevaluatedProperties`, `unevaluatedItems`, `patternProperties`, `propertyNames`, `dependentRequired`, `dependentSchemas`, `prefixItems`, `contains`, `maxItems`, `maxLength`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `minProperties`, `maxProperties`, `contentEncoding`, `contentMediaType`, `$anchor`, `$dynamicRef`.
- **Format-checker behaviour matters.** In the installed Python stack (`jsonschema` 4.26.0), `FormatChecker().checkers` contains only `['date', 'email', 'idn-email', 'ipv4', 'ipv6', 'regex', 'time', 'uuid']`. `uri` and `iri` are unknown formats and are ignored by default: a rule pack with `"source": "not a uri at all"` produced `schema_errors(...) == []`, while a bad date produced `pack/effective_from: '2026-13-40' is not a 'date'`. `date` accepts `2026-12-20` and rejects `20261220`, `2026-1-1`, `2026-02-30` and trailing spaces in the installed Python.
- Observed error strings (from actual runs against the bundled schemas): `pack: 'id' is a required property`; `pack/law_status/status: 'weird' is not one of ['draft', 'enacted', 'in_force', 'repealed']`; `pack/id: 'EU' does not match '^[a-z]{2}-[a-z0-9-]+$'`; `pack/effective_from: '2026-13-40' is not a 'date'`; `summary_by_law: [{'pack': 'x', 'applies': 'maybe'}] is not of type 'object'`; `findings/0: 'rule_id' is a required property`.

## Candidate Rust crates (verified 2026-12-20 UTC)

| crate | latest | license | updated | downloads (total / recent) | maintenance signal | fit |
|---|---|---|---|---|---|---|
| `jsonschema` | **0.66.1** | MIT | 2026-12-14 | 153,773,855 / 62,055,282 | Release 6 days before research; active repo `Stranger6667/jsonschema`; MSRV 1.85, edition 2021 | Direct functional match: drafts 4/6/7/2019-09/**2020-12**, custom formats/keywords, structured errors; depends on `referencing` 0.66.1 and re-exports `jsonschema::Registry` |
| `boon` | **0.6.1** | MIT OR Apache-2.0 | 2025-01-07 | 1,552,125 / 1,043,320 | No release for ~23 months as of 2026-12-20; repo `santhosh-tekuri/boon` | Supports drafts 4/6/7/2019-09/2020-12, custom formats; own `Compiler`/`Schemas`/`UrlLoader` model, no `referencing` registry; tree-shaped error output |
| `valico` | **4.0.0** | MIT | 2023-05-13 | 23,580,384 / 1,260,932 | No release for ~3 years 7 months; edition 2018 | **Not viable**: `SchemaVersion` has only `Draft7` and `Draft2019_09` (docs.rs `valico::json_schema::SchemaVersion`), no draft 2020-12 |

(`schemars` 1.2.3 is a schema *generator*, not a validator, so it is excluded.)

### `jsonschema` 0.66.1 — coverage and gaps

Verified from `https://docs.rs/jsonschema/0.66.1/jsonschema/` and crate metadata:

- Supported drafts: Draft 4, 6, 7, 2019-09, 2020-12; all Evidex schema files declare `https://json-schema.org/draft/2020-12/schema` at line 2, and `Draft::Draft202012` exists in the API.
- Covers every keyword actually used: type arrays, `$ref` (local + registry), `$defs`, `enum`, `const`, `pattern` (uses `fancy-regex`), `format`, `minLength`, `minItems`, `minimum`, `properties`/`required`/`items`, boolean and schema `additionalProperties`, `uniqueItems`, `allOf`, `if`/`then`, `oneOf`, `not`.
- Error API exposes `ValidationError::kind()` (structured operands, e.g. `ValidationErrorKind::Minimum { limit }`), `instance_path()`, `absolute_keyword_location()`, and `Display`. The crate's own Display examples do not all match Python's `e.message` wording: `"name" is a required property` matches Python's message for a required property, but Rust's minimum example is `/n: 1 is less than the minimum of 5`. Rust can render Python-compatible strings from `kind()` and `instance_path()`, but that needs an explicit formatter per keyword and golden tests against the recorded `schema_errors` strings. Do not assume Display parity.
- Python sorts by `list(e.absolute_path)`. Rust must reproduce this ordering (lexicographic by path components, with integer components sorting before string components and the root first) and the path rendering (`(root)` at the root, otherwise components joined by `/`).
- Format gap: drafts 2019-09/2020-12 treat `format` as annotation by default. Enabling `should_validate_formats(true)` validates *all* known formats, and the crate's `known_formats` includes `date`, `uri`, `iri` (docs show `.known_formats(Draft::Draft202012).contains(&"iri")`). That would reject bad `uri`/`iri` values that Python Evidex currently accepts. Options include pre-processing the four bundled schemas to remove/neutralise `format` on `uri`/`iri`, or registering only the desired checks. This needs a deliberate compatibility decision.
- Default features include `resolve-http`, `resolve-file`, `tls-aws-lc-rs`, `idna` (Cargo metadata via crates.io). Evidex loads all resource schemas from package data and needs no network retrieval, so `default-features = false` is the candidate configuration (must be build-verified; `idna` is only needed for `idn-email`/`idn-hostname`, neither of which Evidex uses).
- Unknown schema name: Python `resources.files("evidex.schemas").joinpath(f"{name}.schema.json")` raises `FileNotFoundError` with a filesystem path (`_files.py:140`). Any Rust implementation must decide how to surface that (recorded cases include 221 such calls, see below).

### `boon` 0.6.1 — coverage and gaps

- Supports 2020-12 per the docs.rs crate root. It has custom format registration and JSON Schema output formats.
- Does not use the `referencing` crate registry API: it compiles schema files/strings with `Compiler`/`Schemas`, loading `$ref` targets through `UrlLoader` (HTTP/file loaders built in). Cross-file refs to `https://evidex.local/schemas/common.schema.json` would need a custom loader or in-memory wiring, plus custom `$defs` resolution.
- Error Display is a tree (`jsonschema validation failed with ... at '/billing_address': missing properties ...`), not Python's per-error `e.message`. Matching Evidex's exact list of strings would mean rewriting error rendering from `ValidationError.causes`/`ErrorKind`.
- Maintenance: latest release 2025-01-07, ~23 months before 2026-12-20. Higher integration and parity risk than `jsonschema`.

### `valico` 4.0.0 — rejected

- Docs.rs `SchemaVersion` enum exposes only `Draft7` and `Draft2019_09`; no 2020-12 support. Evidex's schemas are all 2020-12, so valico cannot serve as the validator unless the schemas are redesigned or rewritten. Last release 2023-05-13.

## Integration effort (using `jsonschema` + `referencing`)

1. Add `jsonschema = { version = "0.66.1", default-features = false }` (plus `referencing` via the re-export or `referencing = "0.66.1"`; both refer to the same release from the same repository). Embed the four schema JSON files with `include_str!`/`serde_json` (they live in `src/evidex/schemas/*.schema.json` and are small: 1,392 / 21,753 / 23,014 / 17,398 bytes).
2. Build the registry once from the four `$id`/`SCHEMA_IDS` pairs (`_files.py:112-117`), compile the requested validator once, and cache it per schema name like Python's `@cache` (`_files.py:136-151`).
3. Implement `schema_errors` formatting: validate, collect all errors, sort by `absolute_path` as Python does, render `(root)` or slash-joined path plus a Python-compatible message. Leave `ValidationFailed` rendering to Python elsewhere (it is `js_only` in `rust/files-rs/rust-anything.json`).
4. Handle formats to match Python 4.26.0: assert `date` (strict `YYYY-MM-DD`) but continue to ignore `uri`/`iri` unless the user decides to tighten behaviour. Cover the 42 non-throwing recorded `schema_errors` cases and the validator happy paths from the tests.
5. Map unknown-schema and invalid-input failures to the same Python exception classes/messages where recorded. Error message parity is only needed under `--messages`, but class parity is part of the default diff.

Estimated effort: moderate (1–2 days) for the validator wiring and the happy path. The main risk is exact Python error-string parity and the `format` behaviour decision; both are testable against recorded cases (263 `schema_errors` cases recorded in `rust/files-rs/cases.jsonl`: 221 `FileNotFoundError` from generated bad names, 42 from tests returning real error lists).

## Sources (accessed 2026-12-20 UTC)

- `https://crates.io/api/v1/crates/jsonschema`, `https://crates.io/api/v1/crates/jsonschema/versions`, `https://docs.rs/jsonschema/0.66.1/jsonschema/`, `https://docs.rs/jsonschema/0.66.1/jsonschema/struct.ValidationOptions.html`, `https://docs.rs/jsonschema/0.66.1/jsonschema/error/enum.ValidationErrorKind.html`.
- `https://crates.io/api/v1/crates/boon`, `https://crates.io/api/v1/crates/boon/versions`, `https://docs.rs/boon/0.6.1/boon/`.
- `https://crates.io/api/v1/crates/valico`, `https://crates.io/api/v1/crates/valico/versions`, `https://docs.rs/valico/4.0.0/valico/json_schema/enum.SchemaVersion.html`.
- Local evidence: `src/evidex/_files.py`, `src/evidex/schemas/*.schema.json`, `src/evidex/cli_handlers_a.py:63-64`, `tests/test_report.py:21`, `tests/test_blind_spots.py:71`, Python runs with `jsonschema` 4.26.0.

## Recommendation

**Recommendation (for decision): use `jsonschema` 0.66.1 (MIT, released 2026-12-14) with default features disabled, an explicit Python-compatible error formatter, and a date-only format policy; reject `valico` 4.0.0 (no 2020-12) and avoid `boon` 0.6.1 (stale since 2025-01-07, no `referencing` registry, different error model).**
