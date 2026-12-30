# Lexproof records

Lexproof is a separate open format for the provenance of law packs: the exact quote, its official
source and hash, a named reviewer's signature over a release, and whether the source has changed
since. Evidex can export records for its rule packs and hand them, inside a bundle, to the
`lexproof` verifier.

> Note: Both the Python reference CLI (`src/evidex/lexproof.py`, `src/evidex/lexproof_check.py`,
> `src/evidex/bundle.py`, `src/evidex/setup.py`) and the pure-Rust CLI (`rust/app`,
> `rust/validation-rs`, `rust/eval-core-rs`) now implement `evidex lexproof export`,
> `evidex bundle --lexproof DIR` (with `lexproof-eu-gdpr/` / `lexproof/` auto-discovery beside a
> report or pack), `evidex verify` (calling `lexproof_core::verify_dir_at` directly in Rust and
> supporting `--require-lexproof`), and the Lexproof trust line in `evidex doctor`.
> `lexproof-core` is currently `publish = false` in the private `Law-To-Code/lexproof`
> repository, so the Rust crates use a local path dependency (`../../../lexproof/crates/lexproof-core`)
> while co-developing. Evidex's `canon-rs` remains untouched; all Lexproof digests and release
> IDs in Rust use RFC 8785 JCS via `lexproof-core`.

## Export

```sh
evidex lexproof export --source-file eur-lex.html --extract auto --out lexproof-eu-gdpr
```

The command reads the rule pack (the GDPR pack by default, or `--pack FILE`) and the source text:

- `--source-file FILE` reads raw bytes offline (20 MiB cap). `--extract auto|html|text` chooses how
  to turn them into text (`auto` uses the file type).
- `--online` fetches the EUR-Lex URL recorded in the pack's `pack.sources`. This is the only
  networked form; it restricts requests and redirects to that URL's origin (scheme, host, port),
  with a 30-second timeout and a 20 MiB cap.

Each quote in the pack (`rule.citation.quotes` or `rule.citation.quote`) is matched against the
source text after `lp-norm-v1` normalisation (NFKC; strip soft hyphen and zero-width characters;
collapse whitespace; exact substring match). Quotes not found are skipped with a warning; if none
are found the command fails and writes nothing.

The output directory holds:

| File | Contents |
|---|---|
| `citations.json` | One Lexproof citation record per quote that was found |
| `release.json` | Unsigned Lexproof release record: rules, law status, citations digest |
| `reviews.json` | `[]` — a person or `lexproof review sign` adds reviews |
| `keys.json` | `[]` — public key records |

In Rust, `citations_sha256` and the release ID are computed over RFC 8785 JCS canonical JSON via
`lexproof-core` (never Evidex's `canon-rs`). There is no reviews digest in the release and no
signature: the export is evidence for a person to review, not a signed or reviewed record. See the
Lexproof spec for the record format.

## Bundles, verification and doctor

- `evidex bundle --lexproof DIR` copies a Lexproof release directory as `lexproof/` inside the
  bundle (or finds `lexproof-eu-gdpr/` or `lexproof/` beside the report or a pack) and records its
  release id in the bundle manifest.
- `evidex verify` verifies the embedded `lexproof/` directory:
  - In **Rust**, it verifies bundle file hashes and the manifest's `release_id` (RFC 8785 JCS)
    and then calls `lexproof_core::verify_dir_at` directly (180-day currency staleness window),
    folding its verdict into verification (`invalid` or load errors fail `evidex verify`).
  - In **Python**, it runs `lexproof pack verify <bundle>/lexproof --json` using `LEXPROOF_BIN`
    or `lexproof` on `PATH`. An INVALID verdict fails verification; a missing binary is reported
    as skipped, never silently passed.
- `evidex doctor` prints a short trust line (release id, verdict, signers) for records in
  `EVIDEX_LEXPROOF_DIR`, `./lexproof-eu-gdpr/` or `./lexproof/`, or says `no Lexproof records`.

Evidence for a human to check, not legal advice.
