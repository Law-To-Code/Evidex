# Evidex Engineering Proposal: Grounding the Roadmap in Meta Engineering's Security & Privacy Architecture

**Repository:** `Law-To-Code/Evidex` (baseline: `main` at `a247307`; PR #21 Phase 0 and PR #22 Phase 1 in progress)  
**Source:** [Meta Engineering — Security & Privacy](https://engineering.fb.com/category/security/)  
**Status:** Proposal (Phase 0 and Phase 1 PRs open; Phases 2–4 not yet implemented)

---

## 1. Executive Summary & Non-Negotiable Guardrails

Evidex has crossed a major milestone: the pure-Rust CLI ([`rust/app`](../../rust/app)) now serves 26 commands with no Python fallback (26 of 26 Python commands, including `lexproof` via `lexproof-core` path dependency while co-developing) (`f7d1a17`), `serde_yaml_ng` / `unsafe-libyaml` have been removed from every lockfile, and code is licensed under MIT (`a247307`) with rule packs under CC-BY-4.0.

Meta Engineering's 2024–2026 Security & Privacy publications converge on one thesis that fits Evidex unusually well: **privacy reliability comes from deterministic, context-rich, replayable infrastructure with strict separation between hypothesis generation, independent evaluation, and human sign-off — not from bigger prompts or black-box automation.**

### What Evidex Adopts vs. Explicitly Rejects

| Meta Engineering Pattern | Evidex Stance | Rationale |
|---|---|---|
| Context-rich evidence briefs & circular-field masking | **Adopt** | Directly fixes ambiguous discovery leads (e.g., `age` as person's age vs. cache TTL) without leaking prior human labels. |
| Source-to-sink lineage & static taint rules | **Adopt (offline, pure Rust)** | Extends existing Python cross-file resolution to SQL/Terraform/store-to-sink flows for rules like `dsr.deletion_reaches_all_stores`. |
| Deterministic-first distillation & replayable traces | **Adopt (offline, human-promoted)** | Every classification records `matched_rule`, `decision_trace`, and pinned `versions`; role-separated human sign-off approves rule promotions. |
| Decoupled evaluation, imbalanced metrics & counterfactual masking | **Adopt** | Strengthens `evidex benchmark` against rare-class blind spots and fragile single-signal guesses. |
| Diff-scoped "catching" checks & executable test templates | **Adopt (offline)** | Extends `evidex review-pack` with PR/diff scoping (separate from `evidex diff`, which compares finished reports). |
| Adversarial proposer / disprover / rebuilder review | **Adopt (external offline bridge)** | Extends [docs/ai-assisted-review.md](../ai-assisted-review.md) prompts without adding runtime LLM calls. |
| Bundle transparency, freshness & crypto-agility | **Adopt** | Hardens signed evidence bundles against replay of stale reports and prepares long-lived audits for PQC migration. |
| Runtime enforcement sidecars / blocking middleware | **Reject** | Evidex produces evidence for lawyers/DPOs; it does not sit in production request paths or enforce policy. |
| In-process AI/LLM calls, telemetry, or hidden network calls | **Reject** | Violates core trust boundary ([docs/threat-model.md](../threat-model.md)); in the Rust CLI only `get-opa`, `plan sync-github --apply` (which respects configured HTTPS proxy env vars; see [`docs/threat-model.md`](../threat-model.md#L72)), `discover --site`, and `discover --postgres` may touch the network (plus Python's `lexproof export --online` scoped to the pack's source host; see [`docs/lexproof.md`](../lexproof.md#L27)). Note that Python's `offline.py` socket guard does not cover C extensions (`libpq`), UDP `sendto`, or subprocesses. |
| Automated "compliant" badges or self-promoting rules | **Reject** | Preserves Evidex's contract: evidence, not legal advice; disclaimers and `"rules not yet checked by a lawyer"` wording stay byte-for-byte intact. |
| Unsafe C/YAML dependencies | **Reject** | Every active first-party pure-Rust crate (`rust/app` and its internal crate deps) enforces `#![forbid(unsafe_code)]` at crate root, and `serde_yaml_ng` / `unsafe-libyaml` are absent from every lockfile. (Transitive crates in `rust/app/Cargo.lock` still include `libc`, `ring`, and `cc`.) |

---

## 2. Current Baseline: What Evidex Already Implements

Before proposing new work, it is important to recognize where Evidex **already** applies Meta's published patterns:

- **AI-assisted privacy vulnerability discovery (Dec 14, 2026):** Reflected in Evidex's four-stage offline bridge ([docs/ai-assisted-review.md](../ai-assisted-review.md)) implemented in [`review_pack.rs`](../../rust/eval-core-rs/src/review_pack.rs): `evidex review-pack` (`inventory_summary`, `failure_modes.yaml`, optional local `git_commits` blame metadata, four stage prompts) → external agent emits SARIF 2.1.0 → `evidex import-findings add` (quarantined as `candidate`, strips any `evidex*` property, rejects `Evidex*` driver names) → `evidex import-findings link` (explicit human review). *Caveat:* `review-pack` currently emits `"confirmed"` flags (`review_pack.rs:110`) and free-text fields (`git_commits` summaries, `retention_period`, `lawful_basis_claimed`, `path_or_url`, `open_questions`), which Workstream 1/9 must account for carefully.
- **Deterministic discovery & bounded cross-file Python resolution:** [`classify.rs`](../../rust/discover-rs/src/classify.rs) already checks `PEOPLE_TABLES` context for `name` and combines `value_categories` with noisy-entity filtering (`NOISY_ENTITIES` share `< 0.5`). [`python_index.rs`](../../rust/discover-rs/src/python_index.rs) and [`python_code.rs`](../../rust/discover-rs/src/python_code.rs) already perform bounded cross-file call resolution (`MAX_DEPTH = 8`, `MAX_CALLERS = 25`), whereas SQL ([`rust/sql-ddl-rs`](../../rust/sql-ddl-rs), currently `CREATE TABLE` and `ALTER TABLE ... ADD [COLUMN]`) and Terraform remain isolated.
- **Deterministic evaluation & replayable records:** Offline OPA Rego evaluation ([`evaluate.rs`](../../rust/eval-core-rs/src/evaluate.rs)), hash-chained `history` ([`rust/history-rs`](../../rust/history-rs)), role/order-enforced `signoff`, and regression gates via `evidex benchmark` ([`bench.rs`](../../rust/eval-core-rs/src/bench.rs)), which already tracks `planted`, `caught`, `recall`, `failed_rows`, `true_failed_rows`, `precision`, `unsafe_passes`, and `mismatches` with hard `1.0` / `0` pass/fail gates.
- **Cryptographic integrity & independent verification:** Ed25519-signed bundle creation and PBES2-encrypted keys ([`rust/eval-core-rs/src/bundle.rs`](../../rust/eval-core-rs/src/bundle.rs), [`pbes2.rs`](../../rust/eval-core-rs/src/pbes2.rs)) using `made_on` and nested `signature.algorithm == "ed25519"`, bundle verification ([`rust/validation-rs/src/bundle.rs`](../../rust/validation-rs/src/bundle.rs), which hard-checks `format == "evidex-bundle/1"`), plus optional `lexproof` citation release verification in Python ([`lexproof.py`](../../src/evidex/lexproof.py), [`lexproof_check.py`](../../src/evidex/lexproof_check.py)).

---

## 3. Target Architecture (Offline-First Adaptation of PAI)

```mermaid
flowchart LR
    subgraph Sources["Offline & Explicit Live Inputs"]
        Code["Code / SQL / ORM / Terraform / HTML"]
        Live["Optional: --postgres / --site"]
        Diff["Git / Patch Diff"]
    end

    subgraph Discover["rust/discover-rs (Adapter + Lineage)"]
        Ops["5-Op Normalized Model<br/>(collect, read, write, transfer, delete)"]
        Brief["Evidence Brief Builder<br/>(path-scoped circular masking)"]
        Flow["Static Lineage & Taint<br/>(store <-> code <-> deletion)"]
        Rules["Deterministic Rule Engine<br/>(matched_rule + decision_trace)"]
    end

    subgraph Eval["rust/eval-core-rs & validation-rs"]
        OPA["OPA Rego Rules (network off)"]
        Bench["Decoupled Benchmark<br/>(MCC, macro-F1, rare classes, brakes)"]
        Pack["review-pack --diff<br/>(proposer / disprover / rebuilder + test stubs)"]
    end

    subgraph Trust["Evidence & Integrity"]
        Human["Human Confirmation & Sign-Off<br/>(history chain + distillation input)"]
        Bundle["Signed Bundle<br/>(made_on, seq, signature.algorithm, lexproof)"]
    end

    Code --> Ops
    Live --> Ops
    Ops --> Flow
    Flow --> Brief
    Brief --> Rules
    Rules --> OPA
    Rules --> Bench
    Diff --> Pack
    OPA --> Pack
    OPA --> Human
    Pack -. "External Agent (Offline SARIF)" .-> Human
    Human --> Bundle
    Human -. "Candidate rule proposal<br/>(holdout + shadow + signed human CAS)" .-> Rules
```

---

## 4. Workstream-by-Workstream Deep Dive

### Workstream 1 — Context-Rich Evidence Briefs & Circular-Field Masking *(library implemented in PR #22; CLI wiring pending)*
- **Meta Source:** *Privacy-Aware Infrastructure in the AI-Native Era: An Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Context beats prompts.* Structure weighted supporting and contradicting signals with provenance, and enforce **masked circular fields** so prior human confirmations never leak back into classification recommendations.
- **Current Gap in Evidex:** [`classify.rs`](../../rust/discover-rs/src/classify.rs) combines `PEOPLE_TABLES` (for `name`) and noisy-entity value filtering, but lacks contradicting signals (unit suffixes, non-people technical tables, incompatible SQL types), counterfactual fragility flags, and explicit circular-field masking.
- **Proposed Pure-Rust Design & Safeguards:**
  - Add `EvidenceBrief` in `rust/discover-rs/src/evidence_brief.rs` assembling: SQL/ORM base type, people/non-people table context (mutually exclusive so compound tables like `job_applications` or `user_settings` never emit colliding signals), sibling personal-data columns (keyed by `(source, store, table)` in O(C)), value-entity shares, and explicit **contradicting signals** (unambiguous duration suffixes, `interval` type, boolean type mismatches).
  - **Path-scoped circular-field masking** (`MAX_MASK_DEPTH`-bounded): strip unambiguous verdict keys (`confirmed`, `confirmed_by`, `answers`, `imported_findings`, `risk_acceptances`, `signoffs`, `accepted_by`, `holds_personal_data`, etc.) while path-scoping ambiguous keys (`status`, `note`, `coverage.open_questions`, questionnaire `provenance.*`) so non-verdict metadata (`law_status.status`, HTTP `status`, Terraform `status`) is preserved.
  - Because `serde_json::Value` cannot give a compile-time invariant, future wiring should introduce distinct Rust newtypes (`UnconfirmedInventory` vs `ConfirmedInventory`) before feeding `discover`, `bench`, or a versioned `review-pack` classification view (noting `review_pack.rs:110` currently includes `"confirmed"`).
  - Keep all briefs **structure-only** (never raw row values) to preserve [`docs/threat-model.md`](../threat-model.md) guarantees.
- **Success Gate:** Ambiguous fixtures (`cache_entries.age` + `ttl_secs`, `events.age_secs`, `events.age INTERVAL`, `leads.date_of_birth DATE` + `schema_version`, `job_applications.notes`) behave cleanly, and mutating verdict fields produces byte-identical masked outputs and briefs.

---

### Workstream 2 — Multi-Signal Data Lineage & Static Flow Analysis in `discover-rs`
- **Meta Sources:**
  - *How Meta discovers data flows via lineage at scale* (Jan 22, 2025) — [article](https://engineering.fb.com/2025/01/22/security/how-meta-discovers-data-flows-via-lineage-at-scale/)
  - *Protecting user data through source code analysis* — Zoncolan & Pysa (Feb 18, 2025) — [article](https://engineering.fb.com/2025/02/18/security/protecting-user-data-through-source-code-analysis/)
  - *Policy Zones: purpose limitation for batch processing systems* (Jul 23, 2025) — [article](https://engineering.fb.com/2025/07/23/security/policy-zones-meta-purpose-limitation-batch-processing-systems/) & *PAI purpose limitation* (Aug 27, 2024) — [article](https://engineering.fb.com/2024/08/27/security/privacy-aware-infrastructure-purpose-limitation-meta/)
  - *How Meta understands data at scale* (Apr 28, 2025) — [article](https://engineering.fb.com/2025/04/28/security/how-meta-understands-data-at-scale/)
- **Core Idea:** Combine static code analysis, SQL parsing, and schema/annotation propagation to build developer-usable source-to-sink lineage — and codify past privacy bug classes as reusable static rules.
- **Current Gap in Evidex:** Python already resolves cross-file calls (`MAX_DEPTH = 8`, `MAX_CALLERS = 25`), but [`rust/sql-ddl-rs`](../../rust/sql-ddl-rs) only parses `CREATE TABLE` and `ALTER TABLE ... ADD [COLUMN]`, and Terraform/SQL/code leads are not joined in one store-to-sink graph. As noted in [docs/roadmap.md](../roadmap.md#L7), deeper cross-file data-flow analysis is still deferred.
- **Proposed Pure-Rust Design & Safeguards:**
  - Introduce a bounded, cycle-safe lineage graph in `rust/discover-rs` linking: `collection_point` → `code_symbol` → `store/table.column` → `transfer/sink` and `deletion_job` → `store/table.column`.
  - Add SQL view/CTAS/`INSERT ... SELECT` propagation (`rust/sql-ddl-rs`) with `propagated_from` provenance.
  - Emit hop-by-hop `codeFlows` / `threadFlows` in [`rust/sarif-rs`](../../rust/sarif-rs) for `dsr.deletion_reaches_all_stores` and `eu-gdpr/A44-46`.
  - Enforce explicit budgets for **node count, SCC/cycle handling, edge count, alias fan-out, and path length** (not just AST depth), and **emit an explicit blind spot for every broken hop** (dynamic SQL, ORMs, triggers, stored procedures) so SARIF `codeFlows` never imply an unlisted store is untouched.
- **Success Gate:** HireFlow catches multi-hop store-to-sink and derived-table flows without new blind-spot regressions; SARIF includes valid `codeFlows` pointing to exact `file:line` spans.

---

### Workstream 3 — PrivacyLib-Style Common 5-Op Adapter Model
- **Meta Source:** *PrivacyLib: Privacy Controls at the Data Access Boundary* (Oct 27, 2026) — [article](https://engineering.fb.com/2026/10/27/security/privacylib/).
- **Core Idea:** Integrate each source **once** against a tiny set of common operations, then plug in observing/checking modules independently of source integrations.
- **Current Gap in Evidex:** Readers (Python, SQL, SQLite, ORM models, Terraform, HTML, live Postgres, live site) construct inventory fields and blind-spot notes directly.
- **Proposed Pure-Rust Design & Safeguards:**
  - Define an internal IR with 5 normalized operations adapted to offline auditing: `Collect`, `Read`, `Write`, `Transfer`, `Delete`.
  - **Preserve legally decisive typed attributes** alongside each op (e.g., hard-delete vs. soft-delete vs. anonymization vs. TTL expiry; internal RPC vs. controller-to-processor vs. cross-border transfer) plus blind-spot provenance, so the adapter never flattens distinctions a lawyer needs.
  - Keep canonical JSON inventory output **byte-for-byte compatible** by making the adapter internal to discovery before inventory serialization.
- **Success Gate:** Zero change to existing inventory/report golden bytes on HireFlow; adding a reader or check touches only one side of the interface.

---

### Workstream 4 — Deterministic-First Classification Contract, Replayable Traces & Rule Distillation Loop
- **Meta Source:** *PAI Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Determinism means replayability.* Record `matched_rule`, `decision_trace`, and pinned `versions`. Distill stable patterns into deterministic versioned rules via **holdout check → regression check → shadow mode → human-approved promotion with compare-and-swap (CAS)**.
- **Proposed Pure-Rust Design & Safeguards:**
  - Add opt-in discovery provenance sidecar fields: `matched_rule`, `decision_trace`, and `versions` (Evidex version, pack SHA-256, classifier catalog version, schema version).
  - Add an offline `evidex distill` proposal helper reading confirmed `answers` / `history` **excluding holdout cases** and emitting **shadow-mode candidate YAML** — never auto-modifying active rules.
  - **Label-poisoning defense:** require promotion to pass **role-separated `signoff`** (distinct author vs. reviewer, verified via `history` provenance so a single mislabeling or imported-finding-influenced answer cannot harden into deterministic rules) plus **semantic precedence checks** (not just raw file-hash CAS, which breaks on formatting edits and misses rule-ordering overrides).
- **Success Gate:** Re-running `discover` on pinned `versions` reproduces identical `decision_trace` bytes; promoting a candidate that fails holdout recall or reduces protection without signed human approval exits non-zero.

---

### Workstream 5 — Independent Evaluation Metrics, Counterfactual Masking & Tuning Brakes *(v2 metrics implemented in PR #22)*
- **Meta Source:** *PAI Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Decouple evaluation from optimization.* Maintain a frozen human-reviewed reference set; measure imbalanced-class metrics (MCC, macro F1, per-class recall); run counterfactual masking; and enforce deterministic brake states with explicit human escalation triggers.
- **Current Status (PR #22):** `evidex benchmark --metrics v2` (`summarise_v2` in [`bench.rs`](../../rust/eval-core-rs/src/bench.rs)) adds per-rule confusion matrices, F1, `i128`-safe MCC, `macro_f1`, `overall_mcc`, `rare_classes` (`support <= 2`), `escalation_items`, and 4 brake states (`observing`, `conserving`, `pausing`, `diagnosing`), including escalation for scored-only unexpected rules and `score_readers` regressions. Legacy `v1` stays byte-identical.
- **Remaining Phase 2+ Follow-Ups:**
  - Track `failed` vs. `needs_review` separately (currently pooled into one binary positive class, so `failed → needs_review` regressions rely on legacy `mismatches` / `planted_recall`).
  - Add frozen holdout split separation (so distillation never evaluates on training cases), optional `maintaining` + oscillation detection across historical runs, and wire `evidence_brief` counterfactual fragility into classification benchmarks.

---

### Workstream 6 — Diff-Scoped "Catching" Privacy Checks & Executable Test Templates
- **Meta Sources:**
  - *Catching Bugs Before They Land: JiTTesting's Human-on-the-Loop Approach at Full Scale* (Oct 29, 2026) — [article](https://engineering.fb.com/2026/10/29/security/catching-bugs-before-they-land-jittestings-human-on-the-loop-approach-at-full-scale/)
  - *Exploring AI-Assisted Privacy Vulnerability Discovery* (Dec 14, 2026) — [article](https://engineering.fb.com/2026/12/14/security/exploring-ai-assisted-privacy-vulnerability-discovery/)
- **Core Idea:** Focus review on **code diffs before they land** using dual workflows (*intent-aware* + *dodgy diff*) and generate **executable catching tests** before human triage.
- **Current Gap in Evidex:** [`rust/diff-rs`](../../rust/diff-rs) compares finished Evidex *reports* (not git/PR diffs), and `evidex review-pack` inspects the whole repo rather than scoping to a PR diff.
- **Proposed Pure-Rust Design & Safeguards:**
  - Add `evidex review-pack --diff <base>..<head>` (or `--diff-file <patch>`), emitting dual prompt tracks (`intent_aware_risk` and `dodgy_diff_delta`) plus **executable verification test-template stubs**.
  - **Keep the global store/deletion inventory in scope** alongside changed-file context so an unchanged deletion job missing a *newly added* table (like `candidate_photos`) is still detected.
  - Treat `--diff-file <patch>` as untrusted input (size cap, symlink/path-traversal rejection, binary-hunk skipping, control-char stripping). Escape all interpolated identifiers in generated test stubs so they cannot inject shell/SQL commands if executed by a user.
  - Evidex never executes imported test code automatically and imported findings never alter rule verdicts.

---

### Workstream 7 — Adversarial Proposer / Disprover / Rebuilder Prompts
- **Meta Sources:**
  - *Using AI to Expand the Cryptanalytic Frontiers of AEGIS-128L* (Dec 2, 2026) — [article](https://engineering.fb.com/2026/12/02/security/using-ai-to-expand-the-cryptanalytic-frontiers-of-aegis-128l/)
  - *Exploring AI-Assisted Privacy Vulnerability Discovery* (Dec 14, 2026) — [article](https://engineering.fb.com/2026/12/14/security/exploring-ai-assisted-privacy-vulnerability-discovery/)
- **Proposed Design & Safeguards:**
  - Add a fifth optional stage prompt `independent_recheck` to `review-pack` asking a separate pass to reproduce surviving candidates strictly from cited `file:line` spans and `inventory_summary`.
  - Add bounded, non-authoritative SARIF properties validated in [`rust/record-files-rs/src/imports.rs`](../../rust/record-files-rs/src/imports.rs): `proposer_id`, `skeptic_id`, and `recheck_status` (`reproduced` | `unverified` | `disputed`).
  - Treat these fields strictly as **untrusted self-reported metadata** (Evidex cannot prove two passes used distinct models/humans from a SARIF file) and display disagreement prominently when adding a **new** `--imports` flag to `evidex screen` (current `screen` accepts only `--report`, `--questions`, `--review-pack`, and `-o/--out`).

---

### Workstream 8 — Bundle Transparency, Freshness/Anti-Replay & Crypto-Agility (PQC)
- **Meta Sources:**
  - *How we're building Scam Alert on WhatsApp* (Aug 12, 2026) — [article](https://engineering.fb.com/2026/08/12/security/how-were-building-scam-alert-whatsapp/)
  - *Key Transparency Comes to Messenger* (Nov 20, 2025) — [article](https://engineering.fb.com/2025/11/20/security/key-transparency-comes-to-messenger/)
  - *Accelerating Meta's Migration to Post-Quantum Cryptography* (Dec 21, 2026) — [article](https://engineering.fb.com/2026/12/21/security/accelerating-metas-migration-to-post-quantum-cryptography/)
- **Current Gap in Evidex:** [`rust/eval-core-rs/src/bundle.rs`](../../rust/eval-core-rs/src/bundle.rs) creates `evidex-bundle/1` manifests with `made_on` and nested `signature.algorithm == "ed25519"`; [`rust/validation-rs/src/bundle.rs`](../../rust/validation-rs/src/bundle.rs) hard-checks `format == "evidex-bundle/1"` and `signature.algorithm == "ed25519"`. Optional `lexproof` bundle verification is Python-only ([`src/evidex/bundle.py`](../../src/evidex/bundle.py), [`src/evidex/lexproof_check.py`](../../src/evidex/lexproof_check.py)), and pure-Rust `evidex verify` currently rejects Python-built bundles with `lexproof/` files because `"lexproof"` is absent from `ROLES`. Public-release GitHub attestations / Sigstore signing are already documented in [`docs/releasing.md`](../releasing.md) (deferred while the repo is private).
- **Proposed Pure-Rust Design & Safeguards (requires 2 independent security reviewers per `AGENTS.md`):**
  - Keep existing field names (`made_on`, nested `signature.algorithm`); add optional manifest metadata (`bundle_seq`, `pack_currency_digest`) either via backward-compatible optional fields in `evidex-bundle/1` or explicit dual-version verification for `evidex-bundle/2`.
  - Prepare nested `signature.algorithm` for future hybrid PQ schemes (e.g., `"ed25519+ml-dsa-65"`) with strict domain separation, exact length/DER bounds, and audited `#![forbid(unsafe_code)]` crates before adoption.
  - Add optional strict flags to `evidex verify`: `--max-age-days N` (explicitly documented as comparing signer-claimed `made_on` against local clock — not a monotonic freshness guarantee), `--expect-history-tip <hash>` (requires the expected tip stored *outside* the bundle), and `--require-lexproof`.

---

### Workstream 9 — Unstructured-Data Guardrails & Pattern/Entropy Lint
- **Meta Source:** *A Framework for Anonymizing Unstructured Data* (Dec 16, 2026) — [article](https://engineering.fb.com/2026/12/16/security/a-framework-for-anonymizing-unstructured-data/).
- **Current Gap in Evidex:** Value sampling is optional (built-in patterns in Rust; Presidio is Python-only — `rust/app` rejects `--detector presidio`), and `review_pack.rs` exports `git_commits` summaries and free-text fields.
- **Proposed Pure-Rust Design & Safeguards:**
  - Expand planted-value / canary tests across `discover`, `review-pack`, `evaluate`, `html`, `sarif`, and `bundle` so planted secrets/PII in comments, commits, or samples never appear in emitted artifacts.
  - Add an optional pure-Rust `--check-output-leaks` (or `--check-residual-risk`, **clearly labeled as regex/entropy lint — not anonymization or re-identification certification**, since pattern scanning cannot detect quasi-identifiers or rare free-text names) using linear-time regexes and file-size caps, printing rule + locator without ever printing matched secrets.

---

### Workstream 10 — Pure-Rust Parity Hygiene *(mostly completed in PR #21)*
1. **Stale docs (`README.md:102`, `CONTRIBUTING.md:28`, `rust/README.md`, `rust/DECISIONS.md:473`)** — updated in PR #21.
2. **Untracked crate `target/` dirs** (`core-data-rs`, `diff-rs`, `git-blame-rs`, `html-rs`, `sarif-rs`, `sql-ddl-rs`) — ignored via `rust/.gitignore` (`/*/target/`) in PR #21.
3. **`lexproof` Python-only status & `ROLES` rejection** — resolved: `lexproof export`, `bundle --lexproof`, `verify` (calling `lexproof_core::verify_dir_at`), and `doctor` are now implemented in Rust via a local `lexproof-core` path dependency (see [`docs/lexproof.md`](../lexproof.md)); distribution/CI dependency decision remains open.
4. **Crate license metadata** — `license = "MIT"` added across all 46 `rust/*/Cargo.toml` in PR #21 (packs under `packs/` remain CC-BY-4.0 and are not embedded in Rust crates).
5. **Minor demo YAML anchor parity check** — confirm whether any `demo [inventory.yaml]` YAML anchor formatting difference between PyYAML and `rust/yaml-rs` (`emitter.rs`) is accepted or should be normalized.

---

## 5. Phased Roadmap

| Phase | Scope | Key Crates / Docs | Status / Gate |
|---|---|---|---|
| **Phase 0: Hygiene & Contracts** | Workstream 10 (docs cleanup, `rust/.gitignore`, `Cargo.toml` `license = "MIT"`, `lexproof` note) | `README.md`, `CONTRIBUTING.md`, `rust/README.md`, `rust/DECISIONS.md`, `rust/.gitignore`, `rust/*/Cargo.toml`, `docs/lexproof.md` | **PR #21 open** (1 reviewer + `./scripts/check.sh`) |
| **Phase 1: Context, Masking & Metrics** | Workstream 1 (`evidence_brief.rs`, library-only) & Workstream 5 (`benchmark --metrics v2`) | `rust/discover-rs`, `rust/eval-core-rs` (`bench.rs`), `rust/app` (`eval_cli.rs`), `scripts/check.sh` | **PR #22 open** (1 reviewer + regression tests) |
| **Phase 2: Lineage & Diff-Scoped Catching** | Workstream 2 (bounded static lineage + SQL propagation + SARIF `codeFlows`), Workstream 6 (`review-pack --diff` + test stubs), Workstream 7 (`independent_recheck` + `imports.rs` bounds + new `screen --imports`) | `rust/discover-rs`, `rust/sql-ddl-rs`, `rust/sarif-rs`, `rust/eval-core-rs`, `rust/record-files-rs` (`imports.rs`), `rust/screen-rs`, `docs/ai-assisted-review.md` | Planned (1 reviewer; 2 if parser/import boundary changes) |
| **Phase 3: Common Adapter & Distillation** | Workstream 3 (typed 5-op adapter IR) & Workstream 4 (`matched_rule` / `decision_trace` / `versions` + shadow-mode `distill` with signed human promotion) | `rust/discover-rs`, `rust/eval-core-rs`, `rust/history-rs` | Planned (2 reviewers on history/promotion paths) |
| **Phase 4: Transparency, Replay Defense & Output Lint** | Workstream 8 (bundle `bundle_seq`, `signature.algorithm` agility, `verify` strict flags) & Workstream 9 (canary suite + linear-time leak lint) | `rust/eval-core-rs` (`bundle.rs`), `rust/validation-rs` (`bundle.rs`), `docs/threat-model.md`, `docs/releasing.md` | Planned (**2 independent security reviewers**) |

### Verification Contract for Every PR
- `#![forbid(unsafe_code)]` in every active first-party pure-Rust crate, and zero `serde_yaml_ng` / `unsafe-libyaml` across every `rust/*/Cargo.lock`.
- Full Rust gates (`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`) for touched crates.
- `./scripts/check.sh` prints `check ok` and exits 0, exercising every new CLI flag/artifact end-to-end and reading generated files back.
- Disclaimers and `"rules not yet checked by a lawyer"` wording preserved byte-for-byte.
- No network access outside `get-opa`, `plan sync-github --apply`, `discover --site`, `discover --postgres`, and `lexproof export --online` (scoped to the pack's source origin).

---

## 6. Explicit Non-Goals (What Not to Build)

- **No runtime enforcement middleware or sidecar** (do not turn Evidex into an online proxy/policy engine).
- **No in-process LLM client or external API telemetry** (keep AI review strictly an offline SARIF bridge).
- **No auto-promotion of classifier rules or silent weakening of checks** (holdout + shadow + signed human approval only).
- **No "GDPR compliant" certification badge, anonymization guarantee, or legal advice wording.**
- **No automatic execution of imported test scripts or SARIF-supplied commands.**
- **No mandatory online transparency check during `evidex verify`** (offline verification stays first-class).

---

## 7. Resolved & Open Decisions

1. **`lexproof` Rust port (implemented via path dependency; distribution decision open):** `lexproof export`, `bundle --lexproof` (with beside-report/pack auto-discovery), `verify` calling `lexproof_core::verify_dir_at` (keeping `--require-lexproof`), and `doctor` Lexproof trust line are all wired in Rust. `lexproof-core` is currently `publish = false` in private `Law-To-Code/lexproof`; choose crates.io + tag, git dependency once public, or vendored copy before merging for CI.
2. **`evidence_brief` CLI wiring (Step 0):** Exposed opt-in via `evidex discover --briefs FILE` (structure-only JSON sidecar), with typed `UnconfirmedInventory` / `ConfirmedInventory` wrappers in `rust/discover-rs/src/evidence_brief.rs`.
3. **Demo YAML anchor parity (decided):** PyYAML vs. `rust/yaml-rs` (`emitter.rs`) anchor formatting differences on `demo` `inventory.yaml` are accepted as non-semantic YAML formatting differences.
4. **Deeper reference reads (decided):** Full *PrivacyLib* and *JiTTesting* articles fetched and reviewed prior to locking Phase 2/3 specs.
