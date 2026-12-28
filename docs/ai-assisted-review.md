# AI-assisted review (offline bridge)

Evidex makes **zero AI/LLM calls** and sends nothing over the network. When you want an external
coding or security agent to hunt for deeper privacy failure modes that deterministic checks cannot
settle, use the four-stage offline bridge below. It follows the separation of duties used in
large-scale AI-assisted privacy reviews: deterministic grounding first, hypothesis generation in
an external agent, skeptical disproof before humans see candidates, and explicit human sign-off.

## The four stages

1. **Generate an offline review pack (`evidex review-pack`)**

   ```sh
   evidex review-pack \
     --inventory inventory.yaml \
     --pack packs/eu-gdpr.yaml \
     --source-root . \
     --git \
     -o review-pack.json
   ```

   The pack contains:
   - `inventory_summary`: structure only — **never** sampled data values (includes categories, stores
     with `erasure_lock`, flows, purposes, consents, documents, automated decisions, deletion jobs
     with `deletes`, and collection points).
   - `coverage`: open questions, unreadable/unseen items, unclassified columns, `scans`,
     `read_failures`, and reader blind spots.
   - `checks`: core check definitions (always including `dsr.deletion_reaches_all_stores`).
   - `failure_modes`: law-neutral failure patterns from `src/evidex/core/failure_modes.yaml`, each
     with `evidence_to_look_for`, `skeptic_checks`, and a plain review question.
   - `pack_rules`: rule metadata (`core_obligation`, `evaluate.review_question`) and verbatim quotes
     from `--pack` when provided (rules without quotes in the pack emit `[]`).
   - `git_commits`: optional deterministic local `git blame` metadata for `file:line` locators
     (only when both `--git` and `--source-root` are passed; shallow boundary commits are omitted).
   - `prompts`: four stage prompts (`testable_definitions`, `control_map`, `failure_mode_hunt`,
     `skeptic_disproof`), plus an optional fifth prompt (`independent_recheck`) when `--recheck`
     is passed.
   - `sarif_contract`: rules the external agent must follow when emitting SARIF 2.1.

   To read a generated pack without a terminal, pass it to `evidex screen --review-pack review-pack.json`.

2. **Run your external agent against the pack and repository**

   Have the agent follow the four `prompts` in order (and the optional fifth prompt if you passed
   `--recheck`):
   1. `testable_definitions` — turn rules and open questions into concrete system-specific checks.
   2. `control_map` — map existing and missing upstream/downstream controls as hypotheses.
   3. `failure_mode_hunt` — search the codebase using `failure_modes` and record `file:line` hits.
   4. `skeptic_disproof` — try to disprove every candidate using compensating controls, defaults,
      reachability, and tests; record a concise `skeptic_note` on each surviving lead.
   5. `independent_recheck` (optional, `--recheck`) — in a fresh pass without the proposer's
      narrative, attempt to reproduce each surviving candidate strictly from its cited `file:line`
      spans and `inventory_summary`.

   Emit surviving candidates as a **SARIF 2.1.0** file. Optionally attach three non-authoritative
   properties to each SARIF result:

   - `failure_mode` (string, max 120 chars, e.g. `fm.dsr.partial_store_coverage`)
   - `introducing_commit` (string, max 64 chars, e.g. short commit hash from `git_commits`)
   - `skeptic_note` (string, max 500 chars, summary of what the skeptic pass checked)

   When using `--recheck`, you may also attach three optional **untrusted self-reported**
   properties:

   - `proposer_id` (string, max 120 chars)
   - `skeptic_id` (string, max 120 chars)
   - `recheck_status` (`reproduced` | `unverified` | `disputed`; `import-findings add` drops invalid
     values with a warning, and `load_imports` used by `screen`, `evaluate`, `bundle`, and
     `import-findings link/unlink/list` rejects invalid values with an error)

   Evidex treats these three fields strictly as untrusted self-reported metadata: it cannot verify
   whether two passes actually used distinct models or people, and it warns if `proposer_id` and
   `skeptic_id` match. Across duplicate results and repeated scans, `recheck_status` keeps the
   stricter status (`disputed` > `unverified` > `reproduced`).

   Do **not** set `tool.driver.name` to anything starting with `Evidex`, and do **not** add any
   result property whose key starts with `evidex`.

3. **Import candidates (`evidex import-findings add`)**

   ```sh
   evidex import-findings add agent-review.sarif --imports imports.yaml
   ```

   Every imported item starts as `candidate`. Any `evidex*` property is stripped with a warning,
   and Evidex refuses SARIF whose tool name starts with `Evidex`.

   To inspect imported items and any self-reported `recheck_status`, `disputed`, `unverified`, or
   identical-ID warnings without a terminal, pass the file to:

   ```sh
   evidex screen --imports imports.yaml -o screen.html
   ```

4. **Human review and linking (`evidex import-findings link`)**

   ```sh
   evidex import-findings link imp-0123456789abcdef \
     --rule eu-gdpr/A32 \
     --by "Sam Lee" \
     --role "Privacy engineer" \
     --note "Verified backup bucket lacks lifecycle expiry" \
     --imports imports.yaml
   ```

   Pass `--imports imports.yaml` to `evidex evaluate` (and `evidex bundle`) to display the linked
   findings alongside their rule rows in the JSON and HTML reports. Bundle verification checks that
   every displayed field matches the bundled `imports.yaml`.

## What this bridge never does

- **Evidex never calls a model or sends code anywhere.** Choosing, running, and trusting an
  external agent is completely outside Evidex.
- **Imported findings never change a result.** A failing row still fails and a passing row still
  passes; linked findings (including `failure_mode`, `introducing_commit`, and `skeptic_note`)
  are displayed as supporting context for human reviewers only.
- **No AI output is treated as legal advice or proof of compliance.** Absence of agent findings
  never marks a rule compliant.

## Diff-scoped review (`--diff` / `--diff-file`)

To scope an external review to a single change before it lands (while keeping `evidex diff`
strictly for comparing finished reports):

```sh
evidex review-pack \
  --inventory inventory.yaml \
  --pack packs/eu-gdpr.yaml \
  --source-root . \
  --diff main..HEAD \
  -o review-pack.json
```

Or pass an untrusted unified patch file offline with `--diff-file change.patch` (mutually
exclusive with `--diff`; symlinks, path-traversal segments, binary hunks, control chars, and
patches over 4 MiB are rejected or skipped).

When diff-scoped, `review-pack` adds:
- `diff_scope`: changed files, hunk/line counts, skipped binary files, rejected unsafe paths,
  and newly added SQL tables cross-checked against the **global** `deletion_jobs` inventory so
  an unchanged deletion job missing a newly added table (e.g., `candidate_photos`) is still caught.
- Two additional prompt tracks under `prompts`:
  - `intent_aware_risk`: infer diff intent and target likely privacy failure mutants.
  - `dodgy_diff_delta`: treat every behavioral delta as a potential bug without assuming intent.
- `verification_stubs`: static, escaped test-template stubs (`sql`, `rego`, `pytest`,
  `http_fixture`) marked `"auto_executed": false`. Evidex **never** runs generated or imported
  test code automatically.

See also [Findings from other tools](imported-findings.md) and
[Checked explanations](explanations.md).
