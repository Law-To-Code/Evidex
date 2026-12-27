# Evidex

Evidex checks a software system against data-protection rules (the EU GDPR for now) and writes
evidence for a person to review. It is a command-line tool; it is evidence, not legal advice.

## Product

For privacy engineers, developers and lawyers who need to see what a system does with personal
data and where the gaps are. It must do well: read files, databases and websites offline-first,
apply rule packs, and write deterministic JSON, HTML, SARIF and evidence bundles that a person
can review. It does not give legal advice, guarantee compliance, or call any network service
except the explicit commands and flags documented in README.md (get-opa, plan sync-github
--apply, discover --site, discover --postgres).

## Design

Read docs/design/design.md and docs/design/rust-migration.md before changing behavior.
Wording that keeps the tool evidence for a lawyer is part of the interface: preserve the
disclaimers and "rules not yet checked by a lawyer" text byte-for-byte. Canonical JSON bytes,
report and CLI output format, exit codes and rule-pack semantics are a compatibility contract.
The Python package under src/evidex/ remains the reference during the migration; the pure-Rust
front door rust/app must match it byte-for-byte wherever it is wired.

## Security

Read docs/threat-model.md. What needs protecting: user files, inventories and reports; the
integrity of history chains and signed bundles; and the rights of people whose data is described
in an inventory. Input files are untrusted: enforce document size limits, YAML alias-expansion
limits, bounded parsers, no unsafe Rust, and no telemetry or hidden network calls. Secrets and
signing keys are never printed. Accepted risks and bundle signing limits are documented in the
threat model and docs/.

## Commands

- `./scripts/check.sh`: the one project check (tests plus the real CLI on throwaway data).
- `pytest -q`: the Python test suite.
- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and
  `cargo test --locked`: Rust crate gates for each crate under `rust/`, as run by CI.
- `ruff check .` and `ruff format --check .`: Python lint/format gates.

## Check your work

`./scripts/check.sh` checks everything. It runs the tests, starts the real CLI with throwaway
data, uses it and stops it. Working means: it prints `check ok` and exits 0.

- What you add or fix gets its own step in that check, through the running program. For a file it
  makes: open the file and read it back.
- It holds these rules: sign-off enforces role, order and different people without changing a
  refused record; duties never calls a duty compliant and `--fail-on-overdue` exits 1; history
  detects an edited chain entry; the CLI version matches the package.
- When it fails, fix the cause and run it again. Never skip, delete or loosen a check to make it
  pass.

## How we work

- **One agent leads:** the one the person talks to. It cuts the work into tasks, hands them on
  where that helps, follows each to the end and answers for the result.
- **The roles are kept apart.** No agent holds two of them for the same change.
- **One task, one fresh session,** on its own branch in its own worktree. The parts of one feature
  join its branch at once. The review and the full check run once, before that branch goes to main.
- **Fix the cause.** A bug fix comes with a test that failed before it. When the same kind of
  problem shows up twice, change the design instead of patching it again. Never skip, delete or
  loosen a test to make it pass.
- **A second agent, in a fresh session that did not write the change, reviews it before it
  merges,** a small fix included. It looks for what breaks, not for style. A change to what
  "Security" protects gets two reviewers.
- **After you open a pull request,** read failed checks and comments, fix the cause, and go on
  until it is through.
- **The agent merges by itself** once the check is green and the review has nothing open. A person
  decides the merge when the change touches something under "Ask first", and as long as no check
  uses the real program.
- **What the person agreed stays agreed.** Do not ask twice, and do not narrow or delay it without
  saying so.
- The last message about every change ends with either `Reviewed by: NAME, what it found` or
  `Not reviewed`.
- When a person corrects you, a review finds a real problem, or a check fails for a reason you
  should have known, add the missing fact to the file it belongs in, in the same pull request.

### Pi Roam role mapping

- **Lead** = this main agent, no edits to code.
- **Builder** = a fresh subagent per task, in its own git worktree and branch
  `openfactory-ID`, with a handover at the end.
- **Reviewer** = a fresh subagent that did not build the change, with default tools
  `read` + `pi__vcs__tools`; it uses no bash unless it must run the check. Its findings name
  `file:line` and a failing case.
- Merge only when the project's check passes, the review is clean, the workflow allows it, and no
  item under "Ask first" is touched. Never push; local merge only.

## The factory

`factory/` says how this team is set up. Read your role's page, and follow the page of the work that fits. Give what you hand on the result
wanted, what is left out and how to check it.
- `factory/roles/`: one page for each role, with what it does and never does
- `factory/workflows/`: one page for each kind of work, with its steps, who does each, and where a person comes in

It can be changed: another role, another order, another place where a person decides. To do that:
1. Read `npx --yes github:AgentlyLabs/openfactory#v1.9.0 guide factory`: it says what a page can hold.
2. Change the page, or add one.
3. Run `npx --yes github:AgentlyLabs/openfactory#v1.9.0 setup`, which adds the agent files a new role needs.
4. Run `npx --yes github:AgentlyLabs/openfactory#v1.9.0` and repair what it finds about `factory/`. Only when that is nothing is the change done.

## Ask first

Reading, tests, builds, edits in this project, branches and the merges above go without asking. Ask before you delete data, send a message,
spend money, change who has access, publish a release, or do something in production that cannot be undone.
