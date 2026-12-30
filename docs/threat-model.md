# Threat model

This page says what Evidex could be tricked into doing, who might try, and what stops them. It is reviewed before every release, and the release notes say that it was. The policy for reporting a problem is in [SECURITY.md](../SECURITY.md).

Last reviewed: 2026-12-18, for version 0.1.0.dev0 (no release yet).

## What Evidex is and touches

Evidex runs on the computer of the person checking a system, or in their CI. It reads that system's files (database plans, code, Terraform, page templates). On request, it also reads one live PostgreSQL database and one live website. It writes an inventory, a report (JSON, HTML, SARIF), and an evidence bundle that can be signed. It runs OPA to evaluate the rule packs.

What must stay safe:

1. **The checked system's personal data.** Evidex must never copy values out of the system into a file, a log or an error.
2. **The checked system itself.** Evidex must never change it.
3. **The truth of the evidence.** A report or bundle must not claim more than was seen, and a changed bundle must fail `evidex verify`.
4. **The computer Evidex runs on.** Nothing it reads may make it run code or write outside the paths it was given.

## Who might attack

- **Content in the checked system.** Anyone who can put text into the repository, the database or the website: a column name, a comment, a page, a cookie, a `robots.txt`. This is the most likely source of attack, because Evidex is pointed at systems other people built.
- **A rule pack author.** A pack is code (YAML and Rego). A pack from someone else could try to reach the network, read secrets or bend results.
- **Someone who edits evidence after the fact**, to hide a failure or invent a confirmation.
- **A compromised dependency or release**, at install time.

Out of scope: someone who can already change the Evidex install, the rule packs you chose to trust, or the computer it runs on.

## The main surfaces and what stops each threat

### 1. The live PostgreSQL reader (largest surface)

| Threat | What stops it |
|---|---|
| A write to the database | Every statement runs in `BEGIN READ ONLY`. The reader runs only fixed catalogue queries and one quoted sampling query. Names are quoted by the driver. |
| Holding up the application | 30-second statement limit, 5-second lock wait, 300 seconds for all sampling. |
| Values leaking into files or errors | Sampled values stay in memory and are dropped. Server error messages, which can quote values, are never repeated. Tests check every output for planted values. |
| The database being made to reach other servers | Foreign tables are listed, never sampled. |
| The password leaking | A connection string with a password is refused; the password comes from `PGPASSWORD`, `~/.pgpass` or a named environment variable, never the command line. |
| A connection to the wrong server | `sslmode=verify-full` is advised, and the live record says whether the certificate was checked. |

The remaining risk: a superuser role can see more than it needs. The reader warns when the role is a superuser or can write, and the docs give a minimal read-only role.

### 2. The live website reader

| Threat | What stops it |
|---|---|
| Doing something on the site | GET only, no cookies sent back, no forms sent, no logins; links that look like actions are never followed. |
| Being led to another server (SSRF) | Only the exact host and port given; every other connection is blocked by `evidex.offline`, which wraps the socket calls. Proxies from the environment are ignored. |
| A slow or huge answer | 2 MB and 10 seconds per page, 20 pages by default (200 at most), one request at a time. |
| Ignoring the site owner's wishes | `robots.txt` is followed; if it cannot be read, no page is read. |
| Script or markup in a page reaching the report | Pages are parsed, never run; everything shown in HTML is escaped. |

### 3. Files from the checked repository

YAML is read with the safe loader (no object tags), and a file whose aliases expand into too many values is refused. Python code is parsed into a syntax tree, never imported or run. SQL, Terraform and templates are read as text. Nothing in the repository is executed.

### 4. Rule packs and OPA

OPA runs as a separate program, never through a shell, with an argument list and the network and environment built-in functions switched off. The combine order (when a rule may pass or fail) is fixed in Python, so a pack cannot change it. A pack that is not signed off by a lawyer is marked so on every row.

### 5. Reports and evidence bundles

Every file in a bundle is listed with its SHA-256 hash, and `evidex verify` refuses a bundle with a changed, missing or extra file. With the signing add-on, the list is signed (Ed25519). The confirmation history is a hash chain, checked at bundle time and again by `verify`. The HTML report loads nothing from the internet and runs no script.

- **Freshness and anti-replay (pure-Rust CLI):** Pure-Rust `evidex bundle` preserves `made_on` and accepts optional `--bundle-seq N` (positive integer) and `--pack-currency-digest` (canonical SHA-256 of bundled pack files and currency metadata, recomputed during verification). Pure-Rust `evidex verify` accepts both `evidex-bundle/1` and `evidex-bundle/2`; Python `evidex verify` currently checks `evidex-bundle/1` only and does not implement the extra freshness flags. `bundle_seq` is validated as a positive integer but not tracked monotonically by the stateless CLI — callers must record the highest accepted sequence number externally. Opt-in `--max-age-days N` compares the **signer-claimed** `made_on` against the **local UTC clock** (not a monotonic or trusted timestamp, so local clock skew or a dishonest signer is not defeated by `--max-age-days` alone). Opt-in `--expect-history-tip <hash>` anchors the bundle's single verified history chain to an externally stored tip hash.
- **Crypto-agility:** `signature.algorithm` remains `"ed25519"` for legacy bundles (signing raw canonical manifest bytes). The `domain_separated_message` helper (`evidex-bundle/sig/v2\0` + 4-byte big-endian length-prefixed algorithm + canonical manifest) is prepared for future hybrid post-quantum schemes such as `"ed25519+ml-dsa-65"`; those identifiers are **rejected closed** when checking signatures until an audited `#![forbid(unsafe_code)]` verifier is pinned.
- **Lexproof releases:** Pure-Rust `evidex verify` accepts `"lexproof"` in bundle `ROLES`, checks file hashes and computes the Lexproof `release_id` as SHA-256 of RFC 8785 JCS `lexproof/release.json` without `"signature"` (via `lexproof-core`, never `canon-rs`), checks `manifest.lexproof` consistency, calls `lexproof_core::verify_dir_with_signers_at` directly on the verified embedded directory (180-day currency window), folds its verdict into verification, and enforces `--require-lexproof`.

The remaining risk: an unsigned bundle proves only that it was not changed after it was made, not who made it. Sign bundles that leave your organisation.

### 6. Install and release

Dependencies are pinned with hashes in `requirements.lock` and scanned on every push (bandit, pip-audit). The release build runs on every push as a dry run, so a release is never the first time that code runs. Releases are built on GitHub's machines from a tag, with checksums, an SBOM and (once the repository is public) Sigstore signatures and build records.

## Network use

None while reading and evaluating, except the one database or website you name. `evidex get-opa` downloads OPA from GitHub only when you run it, and `evidex plan sync-github --apply` connects only to the GitHub API (and any HTTPS proxy configured in the environment). No telemetry, no update checks. Python's `offline.py` guard patches `socket` connect calls and `getaddrinfo` only; C extensions such as `libpq`, UDP `sendto`, and subprocesses are outside those hooks (OPA uses `--capabilities`).

## Review before each release

- Read this page against the changes since the last release. A new reader, a new output format or a new outside connection gets its own section.
- Check that the planted-value tests still cover every output.
- Record any problem accepted for this release, and why, in the release notes.
