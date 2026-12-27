# Contributing

## Rules and packs

- One pack file per version of one law, named after the pack id (for example `packs/eu-gdpr.yaml`). Old versions stay, so a past report can be reproduced.
- A pack binds core obligation types to articles. It may set parameters (deadlines, thresholds, exemptions) but may not add a new obligation type. If a law needs a type the core lacks, propose it in `src/evidex/core/obligation_types.yaml`. Define the type by what a system must show, without naming any law.
- Every rule cites the article and clause, quotes the text in the source language, and sets `verified` to how that text was checked: `official_text`, `unofficial_translation`, `text_extraction` or `unverified`, together with `verified_on`.
- A rule never returns `passed` where the law's condition needs a legal judgement. Such conditions go to `needs_review` with a `review_question`.
- `sign_off` stays `null` until a lawyer qualified in the jurisdiction signs. Contributors do not fill it in for themselves.

## Validation

- The person who writes a rule does not write the planted violation that tests it, and does not see the expected result before the run.
- Every confirmed false result becomes a new test case, so it stays fixed.

## Code

When you add a reader, add a list of what it cannot see to `src/evidex/core/blind_spots.yaml` in the same change. A test fails without it.

Keep every Python file at most 25,000 bytes (`tests/test_file_sizes.py` fails otherwise). GitHub file reads cut a file off near 30 KB, and a write replaces the whole file, so a larger file cannot be read and changed safely through those tools.

```
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest
```

The pure-Rust CLI (`rust/app`, 25/26 commands; `lexproof` remains Python-only) and shadow Rust ports live under `rust/` (see [rust/README.md](rust/README.md)). CI checks every `rust/*/Cargo.toml` with `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked`.
