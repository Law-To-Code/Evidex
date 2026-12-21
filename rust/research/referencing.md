# Rust dependency research: `referencing` (Python)

Research date: **2026-12-20 UTC**. Python requires `referencing>=0.30` (`pyproject.toml:16`), pinned to `referencing==0.37.0` (`requirements.lock:92`), together with `jsonschema==4.26.0` (`requirements.lock:7`). Crates.io metadata was fetched from `https://crates.io/api/v1/crates/<name>` and `/versions`; API documentation came from `https://docs.rs/referencing/0.66.1/referencing/`.

## What Evidex needs

`src/evidex/_files.py`:

- Line 13: `from referencing import Registry` (type-checking import).
- Lines 112-117: `SCHEMA_IDS` maps four names to absolute schema IDs:
  - `common` → `https://evidex.local/schemas/common.schema.json`
  - `inventory` → `https://evidex.local/schemas/inventory.schema.json`
  - `rule-pack` → `https://evidex.local/schemas/rule-pack.schema.json`
  - `report` → `https://evidex.local/schemas/report.schema.json`
- Lines 144-151: `_registry()` loads each schema (`_schema(name)`, lines 136-141) and builds `Registry().with_resources(pairs)` where each pair is `(sid, Resource.from_contents(_schema(name)))`; the result is cached with `@cache`.
- Line 158: `Draft202012Validator(_schema(name), registry=_registry(), ...)` resolves refs through that registry.

The schemas' `$id` values match `SCHEMA_IDS` exactly (`common.schema.json:3`, `inventory.schema.json:3`, `report.schema.json:3`, `rule-pack.schema.json:3`). Every `$ref` is one of:

- local JSON Pointer, e.g. `#/$defs/finding` (`report.schema.json:29,67`), `#/$defs/currency` (`:29`), `#/$defs/card`, `#/$defs/citation` (`rule-pack.schema.json:167,190,240`);
- relative file reference to the common schema, e.g. `common.schema.json#/$defs/country` (`inventory.schema.json:79,113,167,278,369`), `common.schema.json#/$defs/id` (`:159,188,250,353,...`), `common.schema.json#/$defs/provenance` (`:214,232,...`), `common.schema.json#/$defs/result` (`report.schema.json:435`), `common.schema.json#/$defs/citation_status` (`report.schema.json:441`, `rule-pack.schema.json:448`).

Counts: 24 `$ref` lines in `inventory.schema.json`, 8 in `report.schema.json`, 20 in `rule-pack.schema.json` (52 total); no `$anchor`, no `$dynamicRef`/`$dynamicAnchor`, no external HTTP/file retrieval, no custom retrieval callback. Relative refs resolve against each schema's `$id` base URI to the registered `common` resource. That is the entire requirement: a small, offline, preloaded registry.

## Candidate Rust crates (verified 2026-12-20 UTC)

| crate | latest | license | updated | downloads (total / recent) | role |
|---|---|---|---|---|---|
| `referencing` | **0.66.1** | MIT | 2026-12-14 | 96,890,169 / 54,725,291 | Direct equivalent; same repository/version line as `jsonschema` (`Stranger6667/jsonschema`), created 2024-09-29, MSRV 1.85, edition 2021, default features empty (`retrieve-async` optional) |
| `jsonschema` (re-export) | **0.66.1** | MIT | 2026-12-14 | 153,773,855 / 62,055,282 | Re-exports `Registry`/registry types from `referencing` 0.66.1 (docs.rs `jsonschema::Registry`) |
| `fluent-uri` | 0.4.1 | MIT | 2025-11-04 | 145,790,778 / 71,551,182 | URI/IRI handling dependency of `referencing`; not a registry |
| `jsonptr` | 0.8.2 | MIT OR Apache-2.0 | 2026-08-20 | 124,241,068 / 47,893,639 | JSON Pointer (RFC 6901) library; building block only |
| `json-pointer` | 0.3.4 | MIT | 2020-09-05 | 24,372,455 / 1,530,497 | Older JSON Pointer crate; stale since 2020; not a registry replacement |

No other crates.io crate was found that provides a JSON Schema `Registry`/resource model comparable to Python `referencing`; `referencing` is the ecosystem standard (it is also what `jsonschema` uses internally).

## Coverage of Evidex's requirements

Verified from docs.rs `referencing` 0.66.1 and its `resource.rs` source:

- `Registry`, `RegistryBuilder`, `Resource`/`ResourceRef`, `Resolver`, `Resolved`, `Draft`, `Retrieve`, `DefaultRetriever`, `Uri`/`Iri` and `uri`/`meta` modules all exist.
- `Resource::from_contents(contents: Value) -> Resource` exists and its docs say: *"Create a resource whose draft comes from `$schema`, Draft 2020-12 without one. Unknown `$schema` values are treated as `Draft::Unknown`."* This matches Python `Resource.from_contents(_schema(name))` for these 2020-12 schemas (`_files.py:150`).
- Registry construction is equivalent to Python `Registry().with_resources(pairs)`:
  ```rust
  let registry = Registry::new()
      .add("https://evidex.local/schemas/common.schema.json", Resource::from_contents(common))?
      .add(...)?
      .prepare()?;
  ```
  `RegistryBuilder::add`/`extend` take a URI and an `IntoRegistryResource` (including `Resource`), and `prepare()` returns `Result<Registry, Error>`; `Registry::contains_resource`, `resolve_uri` and `resolver` are available for inspection.
- `DefaultRetriever` "always fails, used as a default when external resource fetching is not needed" — exactly Evidex's situation because all four resources are registered locally.
- `jsonschema::ValidationOptions::with_registry(&registry)` consumes a prepared registry when compiling a validator; `jsonschema` 0.66.1 re-exports the same `Registry` type, so using `jsonschema::Registry` avoids adding a second direct dependency/version skew.

## Known gaps and integration effort

- **Different API shape, no semantic gap for this use.** Python `with_resources(pairs)` corresponds to Rust `Registry::new().add(uri, resource)?.…prepare()?`; there is no `with_resources` helper. All draft/pointer/anchor logic needed by Evidex (2020-12, `$defs`, relative file refs) is present.
- **Lifetimes.** `ValidationOptions::with_registry(&'i Registry)` borrows the registry while building a validator, and `Registry::resolver` borrows it too. Keep the prepared registry in a `OnceLock`/`static` and build validators against it once, mirroring Python's `@cache` (`_files.py:136-151`). No external retrieval or async feature is needed (`default-features = false`).
- **Error types.** Python `referencing` raises Python exceptions on bad URIs/unresolvable refs; Rust returns `referencing::Error`/`UriError`, which must be mapped to the bridge's error strings if invalid schemas/refs are ever exercised. The bundled schemas are all valid and registered, so this path is unlikely in normal use (not covered by current tests).
- **No `$anchor`/dynamic-ref usage.** The crate supports those generally; Evidex does not need them.
- **Registry keys must match `$id`.** `_registry()` registers every `SCHEMA_IDS` entry unconditionally; the Rust port must embed all four schema files and register all four IDs so the relative `common.schema.json#...` refs resolve without filesystem/network access. Unknown schema name still raises `FileNotFoundError` in Python (`_files.py:140`), which is outside referencing itself.

Effort: small (a few hours) — add the dependency or use `jsonschema`'s re-export, embed the four schemas, build one prepared registry offline, and pass it to the validator options.

## Sources (accessed 2026-12-20 UTC)

- `https://crates.io/api/v1/crates/referencing`, `/referencing/versions`, `https://docs.rs/referencing/0.66.1/referencing/`, `https://docs.rs/referencing/0.66.1/referencing/struct.Registry.html`, `https://docs.rs/referencing/0.66.1/referencing/struct.Resource.html`, `https://docs.rs/referencing/0.66.1/referencing/struct.RegistryBuilder.html`, `https://docs.rs/referencing/0.66.1/src/referencing/resource.rs.html`.
- `https://docs.rs/jsonschema/0.66.1/jsonschema/struct.Registry.html`, `https://docs.rs/jsonschema/0.66.1/jsonschema/struct.ValidationOptions.html`.
- `https://crates.io/api/v1/crates/fluent-uri`, `https://crates.io/api/v1/crates/jsonptr`, `https://crates.io/api/v1/crates/json-pointer` (plus `/versions` for each).
- Local evidence: `src/evidex/_files.py:13,112-117,136-151,158`, schema `$id`/`$ref` lines listed above.

## Recommendation

**Recommendation (for decision): accept `referencing` 0.66.1 (MIT, released 2026-12-14) through `jsonschema` 0.66.1's re-export rather than as a separate direct dependency, and build one offline prepared registry from the four embedded schemas. This covers all 52 `$ref` occurrences with low integration effort and no network retrieval.**
