# Lexproof records

Lexproof is a separate open format for the provenance of law packs: the exact quote, its official
source and hash, a named reviewer's signature over a release, and whether the source has changed
since. Evidex can export records for its rule packs and hand them, inside a bundle, to the
`lexproof` verifier.

> Note: Lexproof integration is currently Python-only (`evidex lexproof export` in
> `src/evidex/lexproof.py`, `evidex bundle --lexproof` and adjacent `lexproof-eu-gdpr/` /
> `lexproof/` auto-discovery in `src/evidex/bundle.py`, `evidex doctor`'s Lexproof check in
> `src/evidex/setup.py`, and verification helpers in `src/evidex/lexproof_check.py`). It is
> not yet ported to the pure-Rust CLI (`rust/app`) or `rust/validation-rs`, and pure-Rust
> `evidex verify` currently rejects Python-built bundles containing `lexproof/` files because
> `"lexproof"` is not in `ROLES` in `rust/validation-rs/src/bundle.rs` (reporting both a
> disallowed manifest entry and an unexpected file on disk).

## Export

```sh
evidex lexproof export --source-file eur-lex.html --extract auto --out lexproof-eu-gdpr
```

The command reads the rule pack (the GDPR pack by default, or `--pack FILE`) and the source text:

- `--source-file FILE` reads raw bytes offline. `--extract auto|html|text` chooses how to turn
  them into text (`auto` uses the file type; HTML uses Python's standard HTML parser).
- `--online` fetches the EUR-Lex URL recorded in the pack's `pack.sources`. This is the only
  networked form; it opens the network block for that URL's host and port only, with a 30-second
  timeout and a 20 MiB cap.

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

The citations digest is the SHA-256 of the canonical JSON bytes of the citations sorted by id.
There is no reviews digest in the release and no signature: the export is evidence for a person
to review, not a signed or reviewed record. See the Lexproof spec for the record format.

## Bundles, verification and doctor

- `evidex bundle --lexproof DIR` copies a Lexproof release directory as `lexproof/` inside the
  bundle (or finds `lexproof-eu-gdpr/` or `lexproof/` beside the report or a pack) and records its
  release id in the bundle manifest.
- `evidex verify` runs `lexproof pack verify <bundle>/lexproof --json` when the bundle contains
  Lexproof records. The binary comes from `LEXPROOF_BIN` or `lexproof` on `PATH`. An INVALID
  verdict fails verification; a missing binary is reported as skipped, never silently passed.
- `evidex doctor` prints a short trust line (release id, verdict, signers) for records in
  `EVIDEX_LEXPROOF_DIR`, `./lexproof-eu-gdpr/` or `./lexproof/`, or says `no Lexproof records`.

The Rust app should call `lexproof-core` directly for the same checks; the Python path shells out
to the binary as the seam during the migration. Evidence for a human to check, not legal advice.
