# Decisions

## ADR-001: Allow the canon-rs port up to 30x its Python unit

- Date: 2026-12-20
- Status: accepted (approved by the owner)
- Unit: `src/evidex/_canon.py`

Context: `canonical_bytes`, `sha256_of` and `legacy_sha256_of` have to reproduce Python's
`json.dumps` bytes exactly — sorted keys, separators, `ensure_ascii` off and on, Python float
repr, and the tagged value markers rust-anything hands a `serde_json::Value` parameter. No
Rust crate reproduces those bytes: serde_json writes different float text (`1e21`, not
`1e+21`), escapes differently and has no NaN/Infinity tokens. The port is 709 lines for a
28-line Python unit (25.3x), over the 3x gate limit.

Decision: allow `gate`'s size check up to 30x the original's lines for
`src/evidex/_canon.py`.

Consequences: the port stays byte-identical to the Python contract. Every gate verdict
prints this allowance and its reason; revisit it if a crate later covers Python's JSON text
format.
