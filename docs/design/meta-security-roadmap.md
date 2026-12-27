# Evidex Engineering Proposal: Grounding the Roadmap in Meta Engineering's Security & Privacy Architecture

**Repository:** `Law-To-Code/Evidex` (baseline: `main` at `a247307`)  
**Source:** [Meta Engineering — Security & Privacy](https://engineering.fb.com/category/security/)  
**Status:** Proposal (not yet implemented)

---

## 1. Executive Summary & Non-Negotiable Guardrails

Evidex has crossed a major milestone: the pure-Rust CLI ([`rust/app`](../../rust/app)) now serves 25 commands with no Python fallback (25 of 26 Python commands; `lexproof` remains Python-only) (`f7d1a17`), `serde_yaml_ng` / `unsafe-libyaml` have been removed from every lockfile, and code is licensed under MIT (`a247307`) with rule packs under CC-BY-4.0.

Meta Engineering's 2024–2026 Security & Privacy publications converge on one thesis that fits Evidex unusually well: **privacy reliability comes from deterministic, context-rich, replayable infrastructure with strict separation between hypothesis generation, independent evaluation, and human sign-off — not from bigger prompts or black-box automation.**

### What Evidex Adopts vs. Explicitly Rejects

| Meta Engineering Pattern | Evidex Stance | Rationale |
|---|---|---|
| Context-rich evidence briefs & circular-field masking | **Adopt** | Directly fixes ambiguous discovery leads (e.g., `age` as person's age vs. cache TTL) without leaking prior human labels. |
| Source-to-sink lineage & static taint rules | **Adopt (offline, pure Rust)** | Turns isolated AST/SQL/Terraform leads into concrete data-flow evidence for rules like `dsr.deletion_reaches_all_stores`. |
| Deterministic-first distillation & replayable traces | **Adopt (offline, human-promoted)** | Every classification records `matched_rule`, `decision_trace`, and pinned `versions`; humans approve rule promotions. |
| Decoupled evaluation, imbalanced metrics & counterfactual masking | **Adopt** | Strengthens `evidex benchmark` against rare-class blind spots and fragile single-signal guesses. |
| Diff-scoped "catching" checks & executable test templates | **Adopt (offline)** | Extends `evidex diff` and `evidex review-pack` to verify PR privacy deltas before merge. |
| Adversarial proposer / disprover / rebuilder review | **Adopt (external offline bridge)** | Extends [docs/ai-assisted-review.md](../ai-assisted-review.md) prompts without adding runtime LLM calls. |
| Bundle transparency, freshness & crypto-agility | **Adopt** | Hardens signed evidence bundles against replay of stale reports and prepares long-lived audits for PQC migration. |
| Runtime enforcement sidecars / blocking middleware | **Reject** | Evidex produces evidence for lawyers/DPOs; it does not sit in production request paths or enforce policy. |
| In-process AI/LLM calls, telemetry, or hidden network calls | **Reject** | Violates core trust boundary ([docs/threat-model.md](../threat-model.md)); only `get-opa`, `plan sync-github --apply`, `discover --site`, and `discover --postgres` may touch the network in the Rust CLI (plus Python's `lexproof export --online` scoped to the pack's source host; see [`docs/lexproof.md`](../lexproof.md#L18)). |
| Automated "compliant" badges or self-promoting rules | **Reject** | Preserves Evidex's contract: evidence, not legal advice; disclaimers and `"rules not yet checked by a lawyer"` wording stay byte-for-byte intact. |
| Unsafe C/YAML dependencies | **Reject** | Every active pure-Rust crate (`rust/app` and its dependencies) enforces `#![forbid(unsafe_code)]` at crate root. |

---

## 2. Current Baseline: What Evidex Already Implements

Before proposing new work, it is important to recognize where Evidex **already** applies Meta's published patterns:

- **AI-assisted privacy vulnerability discovery (Dec 14, 2026):** Directly reflected in Evidex's four-stage offline bridge ([docs/ai-assisted-review.md](../ai-assisted-review.md)) implemented in [`review_pack.rs`](../../rust/eval-core-rs/src/review_pack.rs): `evidex review-pack` (structure-only inventory, `failure_modes.yaml`, optional local `git_commits` blame metadata, four stage prompts) → external agent emits SARIF 2.1.0 → `evidex import-findings add` (quarantined as `candidate`, strips any `evidex*` property, rejects `Evidex*` driver names) → `evidex import-findings link` (explicit human review).
- **Deterministic-first evaluation & replayable records:** Deterministic discovery ([`rust/discover-rs`](../../rust/discover-rs)), offline OPA Rego evaluation ([`evaluate.rs`](../../rust/eval-core-rs/src/evaluate.rs)), hash-chained `history` ([`rust/history-rs`](../../rust/history-rs)), role/order-enforced `signoff`, and regression testing via `evidex benchmark` ([`bench.rs`](../../rust/eval-core-rs/src/bench.rs)).
- **Cryptographic integrity & independent verification:** Ed25519-signed bundle creation and PBES2-encrypted keys ([`rust/eval-core-rs/src/bundle.rs`](../../rust/eval-core-rs/src/bundle.rs), [`pbes2.rs`](../../rust/eval-core-rs/src/pbes2.rs)), bundle verification ([`rust/validation-rs/src/bundle.rs`](../../rust/validation-rs/src/bundle.rs)), plus optional `lexproof` citation release verification in Python ([`lexproof.py`](../../src/evidex/lexproof.py), [`lexproof_check.py`](../../src/evidex/lexproof_check.py)).

---

## 3. Target Architecture (Offline-First Adaptation of PAI)

```mermaid
flowchart LR
    subgraph Sources["Offline & Explicit Live Inputs"]
        Code["Code / SQL / ORM / Terraform / HTML"]
        Live["Optional: --postgres / --site"]
        Diff["Git / Report Diff"]
    end

    subgraph Discover["rust/discover-rs (Adapter + Lineage)"]
        Ops["5-Op Normalized Model\n(read, write, transfer, collect, delete)"]
        Brief["Evidence Brief Builder\n(masked circular fields)"]
        Flow["Static Lineage & Taint\n(store <-> code <-> deletion)"]
        Rules["Deterministic Rule Engine\n(matched_rule + decision_trace)"]
    end

    subgraph Eval["rust/eval-core-rs & validation-rs"]
        OPA["OPA Rego Rules (network off)"]
        Bench["Decoupled Benchmark\n(MCC, macro-F1, counterfactuals)"]
        Pack["review-pack --diff\n(proposer / disprover / rebuilder + test templates)"]
    end

    subgraph Trust["Evidence & Integrity"]
        Human["Human Confirmation & Sign-Off\n(history chain + distillation input)"]
        Bundle["Signed Bundle v2\n(freshness, seq, alg agility, lexproof)"]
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
    Human -. "Candidate rule proposal\n(holdout + shadow + human CAS)" .-> Rules
```

---

## 4. Workstream-by-Workstream Deep Dive

### Workstream 1 — Context-Rich Evidence Briefs & Circular-Field Masking
- **Meta Source:** *Privacy-Aware Infrastructure in the AI-Native Era: An Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Context beats prompts.* Structure weighted supporting and contradicting signals with provenance, and enforce **masked circular fields** as a system invariant so prior human confirmations never leak back into classification recommendations.
- **Current Gap in Evidex:** [`classify.rs`](../../rust/discover-rs/src/classify.rs) and [`detect.rs`](../../rust/discover-rs/src/detect.rs) lean heavily on isolated identifier names and regexes (e.g., conflating `age` as person's age vs. cache TTL).
- **Proposed Pure-Rust Design:**
  - Add an `EvidenceBrief` struct in `rust/discover-rs` assembling: semantic column/field type, SQL/ORM constraints, code call-sites reading/writing the field, neighboring fields in the same table/struct, Terraform store attributes, and explicit **contradicting signals** (e.g., unit suffix `_secs`/`_ms`, constant assignment, non-user table context).
  - Enforce a hard compile-time/schema invariant masking circular fields (`confirmed`, `confirmed_by`, prior `answers.yaml` verdicts, imported findings) before running classification, benchmarking, or generating `review-pack` classification inputs.
  - Keep all briefs **structure-only** (never raw row values) to preserve [`docs/threat-model.md`](../threat-model.md) guarantees.
- **Security / Threat-Model Impact:** Reduces false confidence from confirmation bias and prevents accidental feedback loops where an old mistake poisons future discovery runs.
- **Success Gate:** Planted ambiguous-identifier fixtures (`age` TTL vs. `dob`/`applicant_age`, `token` CSRF vs. auth session, `id` SKU vs. candidate ID) pass in `rust/discover-rs` tests and `evidex benchmark`, with a regression test asserting that mutating `confirmed` flags produces byte-identical classification briefs.

---

### Workstream 2 — Multi-Signal Data Lineage & Static Flow Analysis in `discover-rs`
- **Meta Sources:**
  - *How Meta discovers data flows via lineage at scale* (Jan 22, 2025) — [article](https://engineering.fb.com/2025/01/22/security/how-meta-discovers-data-flows-via-lineage-at-scale/)
  - *Protecting user data through source code analysis* — Zoncolan & Pysa (Feb 18, 2025) — [article](https://engineering.fb.com/2025/02/18/security/protecting-user-data-through-source-code-analysis/)
  - *Policy Zones: purpose limitation for batch processing systems* (Jul 23, 2025) — [article](https://engineering.fb.com/2025/07/23/security/policy-zones-meta-purpose-limitation-batch-processing-systems/) & *PAI purpose limitation* (Aug 27, 2024) — [article](https://engineering.fb.com/2024/08/27/security/privacy-aware-infrastructure-purpose-limitation-meta/)
  - *How Meta understands data at scale* (Apr 28, 2025) — [article](https://engineering.fb.com/2025/04/28/security/how-meta-understands-data-at-scale/)
- **Core Idea:** Combine static code analysis, SQL parsing, and schema/annotation propagation to build developer-usable source-to-sink lineage — and codify past privacy bug classes as reusable static rules.
- **Current Gap in Evidex:** [`python_index.rs`](../../rust/discover-rs/src/python_index.rs), [`python_code.rs`](../../rust/discover-rs/src/python_code.rs), [`rust/sql-ddl-rs`](../../rust/sql-ddl-rs), and [`terraform.rs`](../../rust/discover-rs/src/terraform.rs) produce mostly isolated leads. As noted in [docs/roadmap.md](../roadmap.md#L7), deeper cross-file data-flow analysis is still deferred.
- **Proposed Pure-Rust Design:**
  - Introduce a bounded, cycle-safe lineage graph in `rust/discover-rs` linking: `collection_point` → `code_symbol` → `store/table.column` → `transfer/sink` and `deletion_job` → `store/table.column`.
  - Add SQL column/view/CTAS/insert-select propagation (`rust/sql-ddl-rs`) so derived tables inherit semantic categories (`EmailAddress`, `PersonAge`, `SpecialCategory` candidates) with `propagated_from` provenance — mirroring Meta's semantic rich types and Policy Zones annotation propagation.
  - Emit concrete hop-by-hop `codeFlows` / `threadFlows` locations in [`rust/sarif-rs`](../../rust/sarif-rs) for rules such as `dsr.deletion_reaches_all_stores` and Art. 44–46 cross-border transfers.
  - Keep strict resource bounds (max AST depth, max graph edges, deterministic iteration order) per `AGENTS.md` untrusted-input rules.
- **Security / Threat-Model Impact:** Purely static and offline; bounded graph traversal avoids algorithmic DoS on adversarial repos.
- **Success Gate:** HireFlow benchmark catches multi-hop store-to-sink and derived-table flows without new blind-spot regressions; SARIF output includes valid `codeFlows` pointing to exact `file:line` spans.

---

### Workstream 3 — PrivacyLib-Style Common 5-Op Adapter Model
- **Meta Source:** *PrivacyLib: Privacy Controls at the Data Access Boundary* (Oct 27, 2026) — [article](https://engineering.fb.com/2026/10/27/security/privacylib/).
- **Core Idea:** Integrate each system/source **once** against a tiny set of common operations (`Read`, `Write`, `RPC`, `Request entry`, `Inline execution`), then plug in observing/checking modules independently of source integrations.
- **Current Gap in Evidex:** Readers (Python, SQL, SQLite, ORM models, Terraform, HTML, live Postgres, live site) each construct inventory fields and blind-spot notes directly, increasing per-reader duplication whenever a new check, rule pack, or language reader (e.g., TS/Go) is added.
- **Proposed Pure-Rust Design:**
  - Define a small internal IR in `rust/discover-rs` (or a new tiny crate) with 5 normalized operations adapted to Evidex's offline audit domain:
    1. `Collect` (form/request entry, API ingress)
    2. `Read` (query/load from store)
    3. `Write` (persist/copy to DB, bucket, cache, log)
    4. `Transfer` (external HTTP/SDK/RPC call, cross-region replication)
    5. `Delete` (row/object deletion, TTL, retention job, anonymization)
  - Each reader emits normalized operations + blind spots; downstream checks (inventory builder, lineage graph, core checks like `dsr.deletion_reaches_all_stores`, future law packs) consume those 5 ops uniformly.
  - Keep canonical JSON inventory output **byte-for-byte compatible** by making the adapter purely internal to discovery before inventory serialization.
- **Success Gate:** Zero change to existing inventory/report golden bytes on HireFlow; adding a new reader or check requires implementing only one side of the 5-op interface.

---

### Workstream 4 — Deterministic-First Classification Contract, Replayable Traces & Rule Distillation Loop
- **Meta Source:** *PAI Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Determinism means replayability.* Record `matched_rule`, `decision_trace`, and pinned `versions` on every decision. Distill repeated stable patterns into deterministic versioned rules (~85% deterministic path in Meta's case) via: **holdout check → blacklist/regression check → shadow mode → human-approved promotion with compare-and-swap (CAS)**.
- **Current Gap in Evidex:** Discovery leads lack a formal replay trace tying a lead back to the exact rule version, signal weights, and contradicting evidence that produced it, and repeated human corrections in `answers.yaml` / `history` do not feed a structured rule-candidate workflow.
- **Proposed Pure-Rust Design:**
  - Extend discovery provenance (opt-in JSON sidecar or additive optional field, preserving legacy canonical JSON mode) with:
    - `matched_rule` (e.g., `cls.email.sql_type_plus_name@v2`)
    - `decision_trace` (ordered supporting/contradicting signals and rule evaluation steps)
    - `versions` (Evidex binary version, rule-pack SHA-256, classifier catalog version, schema version)
  - Add an offline `evidex distill` helper (or `evidex benchmark --propose-rules`) that reads confirmed `answers` / `history` **excluding holdout cases**, proposes deterministic Stage-1 field rules and Stage-2 composite conjunction rules (requiring stability across multiple distinct fixtures), and emits a **shadow-mode candidate YAML** — never auto-modifying active rules.
  - Require explicit human review + CAS hash check on the target catalog file before promotion, especially for any change that *reduces* protection (narrower category or downgraded sensitivity).
- **Security / Threat-Model Impact:** Prevents silent classifier drift, keeps every report replayable months later during a DPO audit, and ensures no automated rule weakens detection without human sign-off.
- **Success Gate:** Re-running `discover` on the same repo + pinned `versions` reproduces identical `decision_trace` bytes; attempting to promote a candidate rule that fails holdout recall or drops protection without `--approved-by` / CAS match exits non-zero.

---

### Workstream 5 — Independent Evaluation Metrics, Counterfactual Masking & Tuning Brakes
- **Meta Source:** *PAI Asset Classification Case Study* (Jun 25, 2026) — [article](https://engineering.fb.com/2026/06/25/security/privacy-aware-infrastructure-in-the-ai-native-era-an-asset-classification-case-study/).
- **Core Idea:** *Decouple evaluation from optimization.* Maintain a frozen human-reviewed reference set; measure imbalanced-class metrics (MCC, macro F1, per-class recall, calibration); run **counterfactual masking** to detect fragile single-signal decisions; and enforce state-machine brakes (`Observing → Maintaining → Conserving → Pausing → Diagnosing`, plus oscillation detection) with explicit human escalation triggers.
- **Current Gap in Evidex:** [`bench.rs`](../../rust/eval-core-rs/src/bench.rs) currently computes per-rule precision/recall on HireFlow (29 cases), where rare sensitive categories (health, biometric, criminal, children's data) can be masked by aggregate accuracy.
- **Proposed Pure-Rust Design:**
  - Expand `evidex benchmark` (with opt-in `--metrics v2` to keep legacy JSON parity intact) to compute:
    - **MCC**, **macro F1**, and **per-class recall** (explicitly flagging rare high-cost special categories).
    - **Counterfactual masking sensitivity:** re-evaluate each classified field with one top signal masked out; tag decisions that flip as `fragile: true` for human review escalation.
    - **Frozen holdout split** strictly separated from distillation inputs.
    - **Calibration / escalation report:** flag low-confidence, fragile, rare-class, and contradicting-signal leads under a single explicit human-escalation checklist.
  - Add a CI brake gate tracking coverage-vs-recall regressions across rule-pack or classifier changes (inspired by Meta's `Observing → Conserving → Pausing → Diagnosing` state transitions — implemented purely as deterministic git/history report status, zero telemetry).
- **Success Gate:** Benchmark detects an intentionally planted regression where overall accuracy stays high while rare special-category recall drops, and flags a single-signal ambiguous field via counterfactual masking.

---

### Workstream 6 — Diff-Scoped "Catching" Privacy Checks & Executable Test Templates
- **Meta Sources:**
  - *Catching Bugs Before They Land: JiTTesting's Human-on-the-Loop Approach at Full Scale* (Oct 29, 2026) — [article](https://engineering.fb.com/2026/10/29/security/catching-bugs-before-they-land-jittestings-human-on-the-loop-approach-at-full-scale/)
  - *Exploring AI-Assisted Privacy Vulnerability Discovery* (Dec 14, 2026) — [article](https://engineering.fb.com/2026/12/14/security/exploring-ai-assisted-privacy-vulnerability-discovery/)
- **Core Idea:** Focus review on **code diffs before they land** using dual workflows (*intent-aware* privacy risk + *dodgy diff* behavioral delta) and generate **executable catching tests** (not just prose reports) vetted before reaching humans. (Meta reported 60% TP rate, 74 privacy SEVs caught, and -20% privacy SEVs in H1 2026.)
- **Current Gap in Evidex:** [`rust/diff-rs`](../../rust/diff-rs) compares finished Evidex reports, and `evidex review-pack` inspects the whole repo rather than scoping to a PR diff or generating runnable check templates.
- **Proposed Pure-Rust Design:**
  - Add `evidex review-pack --diff <base>..<head>` (or `--diff-file <patch>`), emitting:
    - Only impacted inventory nodes, lineage paths, blind spots, and `failure_modes.yaml` entries.
    - Dual prompt tracks: `intent_aware_risk` (does this PR add/alter personal-data collection, retention, sharing, or deletion?) and `dodgy_diff_delta` (silent open failures, skipped secondary stores, bypassed consent checks, removed deletion hooks).
    - **Executable test-template contracts** (deterministic stubs for SQL constraint checks, Rego assertions, pytest unit tests, or offline HTTP fixture tests) so either a developer or external agent produces a *runnable reproducing check* alongside SARIF.
  - Keep `evidex import-findings` quarantine intact: imported tests/findings never execute automatically inside Evidex and never alter rule pass/fail verdicts.
- **Security / Threat-Model Impact:** Evidex never executes untrusted imported test code; it only generates structured templates and stores reviewed references.
- **Success Gate:** Running `evidex review-pack --diff` on a synthetic HireFlow PR that adds a `candidate_photos` table without wiring it into `delete_candidate` selects `fm.dsr.partial_store_coverage`, outputs minimal scoped context, and emits an executable SQL/pytest verification stub.

---

### Workstream 7 — Adversarial Proposer / Disprover / Rebuilder Prompts
- **Meta Sources:**
  - *Using AI to Expand the Cryptanalytic Frontiers of AEGIS-128L* (Dec 2, 2026) — [article](https://engineering.fb.com/2026/12/02/security/using-ai-to-expand-the-cryptanalytic-frontiers-of-aegis-128l/) (proposer vs. disprover vs. independent rebuild)
  - *Exploring AI-Assisted Privacy Vulnerability Discovery* (Dec 14, 2026) — [article](https://engineering.fb.com/2026/12/14/security/exploring-ai-assisted-privacy-vulnerability-discovery/)
- **Core Idea:** Cross-model / multi-pass adversarial vetting sharply cuts false positives before wasting human reviewer time.
- **Current Gap in Evidex:** [docs/ai-assisted-review.md](../ai-assisted-review.md) has `failure_mode_hunt` and `skeptic_disproof` prompts, but lacks an explicit independent-verification pass and structured disagreement tracking between generator and skeptic.
- **Proposed Design:**
  - Add a fifth optional stage prompt `independent_recheck` to `review-pack` asking a *separate* agent/model pass (or human) to reproduce each surviving candidate strictly from cited `file:line` spans and the inventory summary without seeing the proposer's reasoning narrative.
  - Add optional non-authoritative SARIF properties (validated & length-bounded in [`rust/record-files-rs/src/imports.rs`](../../rust/record-files-rs/src/imports.rs)): `proposer_id`, `skeptic_id`, and `recheck_status` (`reproduced` | `unverified` | `disputed`), flagging single-model unverified items prominently in `evidex screen --imports`.
- **Success Gate:** `record-files-rs/src/imports.rs` bounds and validates the new properties, strips any `evidex*` keys, and `screen` renders disagreement visibly without changing rule verdicts.

---

### Workstream 8 — Bundle Transparency, Freshness/Anti-Replay & Crypto-Agility (PQC)
- **Meta Sources:**
  - *How we're building Scam Alert on WhatsApp* (Aug 12, 2026) — [article](https://engineering.fb.com/2026/08/12/security/how-were-building-scam-alert-whatsapp/) (transparency ledger, independent third-party Ed25519 signing, freshness/replay checks, SHA-256 manifest verification)
  - *Key Transparency Comes to Messenger* (Nov 20, 2025) — [article](https://engineering.fb.com/2025/11/20/security/key-transparency-comes-to-messenger/)
  - *Accelerating Meta's Migration to Post-Quantum Cryptography* (Dec 21, 2026) — [article](https://engineering.fb.com/2026/12/21/security/accelerating-metas-migration-to-post-quantum-cryptography/)
- **Core Idea:** Signed artifacts that lack freshness/sequence binding can be replayed silently (e.g., substituting last year's passing bundle). Long-lived audit artifacts need crypto-agility *now* so moving to post-quantum signatures doesn't break verification later.
- **Current Gap in Evidex:** [`rust/eval-core-rs/src/bundle.rs`](../../rust/eval-core-rs/src/bundle.rs) creates bundles (`make_bundle`, `make_keys`) and [`rust/validation-rs/src/bundle.rs`](../../rust/validation-rs/src/bundle.rs) verifies manifest SHA-256 hashes and optional Ed25519 signatures (`verify_bundle`). Optional `lexproof` directory verification currently exists only in Python ([`src/evidex/bundle.py`](../../src/evidex/bundle.py), [`src/evidex/lexproof_check.py`](../../src/evidex/lexproof_check.py)) and is not yet wired into the active Rust crates. Neither path has an anti-replay sequence/freshness check (`--expect-min-seq` / `--max-age-days`) or an explicit signature-algorithm suite registry prepared for hybrid PQ signatures.
- **Proposed Pure-Rust Design (requires 2 independent security reviewers per `AGENTS.md`):**
  - Add optional manifest metadata in a backward-compatible bundle schema bump: `bundle_seq` (linked to `history` chain head hash), `created_at` UTC timestamp, `pack_currency_digest`, and `signature_alg` (currently `"ed25519"`, structured for future hybrid e.g. `"ed25519+ml-dsa-65"` once audited pure-Rust crates mature).
  - Add optional verification flags to `evidex verify`: `--max-age-days N`, `--expect-history-tip <hash>`, and `--require-lexproof`.
  - Integrate public-release witnessing guidance in [`docs/releasing.md`](../releasing.md) (Sigstore/rekor-style transparency for *public Evidex releases and rule packs*, never for private user inventories).
- **Security / Threat-Model Impact:** Directly strengthens integrity guarantees in [`docs/threat-model.md`](../threat-model.md) against downgrade/replay attacks on audit bundles while maintaining strict offline verification.
- **Success Gate:** `evidex verify` rejects a validly signed stale bundle when `--max-age-days` or `--expect-history-tip` is set, while verifying existing v1 bundles cleanly with no breaking change unless strict flags are passed.

---

### Workstream 9 — Unstructured-Data Guardrails & Residual-Identifiability Checks
- **Meta Source:** *A Framework for Anonymizing Unstructured Data* (Dec 16, 2026) — [article](https://engineering.fb.com/2026/12/16/security/a-framework-for-anonymizing-unstructured-data/).
- **Core Idea:** Follow a disciplined 6-step process: remove structured metadata → detect identifiers → assess identifiability risk → transform → **measure residual identifiability** → ring-fence.
- **Current Gap in Evidex:** Evidex avoids outputting sampled values, yet optional value-sampling paths (built-in patterns / Presidio) and structured metadata exports (e.g., `git_commits`, HTML form snippets, SQL comments) benefit from explicit residual-identifiability verification and automated anti-exfiltration tests.
- **Proposed Pure-Rust Design:**
  - Expand planted-value / canary tests across `discover`, `review-pack`, `evaluate`, `html`, `sarif`, and `bundle` to guarantee that planted secrets, emails, SSNs/IDs, and free-text PII in comments/commits/samples **never** appear in emitted artifacts.
  - Add an optional pure-Rust `--check-residual-risk` diagnostic in `evidex verify` / `evidex bundle` that scans generated report text, HTML, SARIF, and `review-pack` JSON for leftover high-entropy tokens or identifier patterns (metadata/shape only, printing rule + locator, never printing the matched secret itself).
- **Security / Threat-Model Impact:** Adds defense-in-depth for the "rights of people whose data is described in an inventory" threat-model goal; zero secret leakage in output.
- **Success Gate:** Synthetic canary test verifies `bundle` / `review-pack` emits zero raw planted values and `--check-residual-risk` catches an intentionally injected email/phone/key before sharing a report with counsel.

---

### Workstream 10 — Pure-Rust Parity Hygiene (Quick Wins)
Spotted during the pure-Rust migration and MIT license switch:
1. **Stale documentation lines:** [`README.md:102`](../../README.md#L102) still says `rust/ additive shadow Rust ports (not yet imported by src/evidex/)`, which is outdated since `rust/app` is now the full CLI for 25 commands; [`rust/README.md:307`](../../rust/README.md#L307) and [`rust/DECISIONS.md:473`](../../rust/DECISIONS.md#L473) also still mention `serde_yaml_ng` in prose even though it has been removed from every `Cargo.toml` and `Cargo.lock`.
2. **Untracked crate `target/` directories:** Six crates (`core-data-rs`, `diff-rs`, `git-blame-rs`, `html-rs`, `sarif-rs`, `sql-ddl-rs`) show untracked `target/` folders in `git status` due to missing `.gitignore` coverage.
3. **`lexproof` CLI & bundle parity decision:** `evidex lexproof export` exists in [`lexproof.py`](../../src/evidex/lexproof.py) and optional `lexproof` bundle verification exists in [`src/evidex/bundle.py`](../../src/evidex/bundle.py) / [`src/evidex/lexproof_check.py`](../../src/evidex/lexproof_check.py) — decide whether to port them into `rust/app` and `rust/validation-rs`, or explicitly document them as optional Python companion tools.
4. **Crate license metadata:** Decide whether to add `license = "MIT"` across `rust/*/Cargo.toml` for consistency with the root [`LICENSE`](../../LICENSE) (changed in `a247307`).
5. **Minor demo YAML anchor parity check:** Confirm and document whether any remaining `demo [inventory.yaml]` YAML anchor formatting difference between PyYAML and `rust/yaml-rs` (`emitter.rs`) is accepted or should be normalized.

---

## 5. Phased Roadmap

| Phase | Scope | Key Crates / Docs | Effort | Review Gate |
|---|---|---|---|---|
| **Phase 0: Hygiene & Contracts** | Workstream 10 (README/docs cleanup, `.gitignore` for 6 `target/` dirs, `Cargo.toml` license metadata, `lexproof` decision) | `README.md`, `rust/README.md`, `rust/DECISIONS.md`, `.gitignore`, `rust/*/Cargo.toml`, `docs/design/` | Small (1 PR) | 1 reviewer + `./scripts/check.sh` |
| **Phase 1: Context, Masking & Metrics** | Workstream 1 (`EvidenceBrief` + circular-field masking) & Workstream 5 (`benchmark` MCC/macro-F1/rare-class recall/counterfactual masking) | `rust/discover-rs`, `rust/eval-core-rs` (`bench.rs`) | Medium (2 PRs) | 1 reviewer + benchmark regression gate |
| **Phase 2: Lineage & Diff-Scoped Catching** | Workstream 2 (bounded static lineage + SQL propagation + SARIF `codeFlows`), Workstream 6 (`review-pack --diff` + test templates), Workstream 7 (`independent_recheck` prompt + `imports.rs` bounds) | `rust/discover-rs`, `rust/sql-ddl-rs`, `rust/sarif-rs`, `rust/eval-core-rs`, `rust/record-files-rs` (`imports.rs`), `docs/ai-assisted-review.md` | Large (3 PRs) | 1 reviewer (2 if import/parser boundary changes) + HireFlow flow tests |
| **Phase 3: Common Adapter & Distillation** | Workstream 3 (internal 5-op adapter IR) & Workstream 4 (`matched_rule` / `decision_trace` / `versions` + shadow-mode `distill` proposal with CAS) | `rust/discover-rs`, `rust/eval-core-rs`, `rust/history-rs` | Large (2–3 PRs) | 1 reviewer (2 on history/CAS promotion) + byte-parity goldens |
| **Phase 4: Transparency, Replay Defense & Residual Risk** | Workstream 8 (bundle freshness/seq/alg agility + `verify` strict flags) & Workstream 9 (canary suite + `--check-residual-risk`) | `rust/eval-core-rs` (`bundle.rs`), `rust/validation-rs` (`bundle.rs`), `docs/threat-model.md`, `docs/releasing.md` | Medium (2 PRs) | **2 independent security reviewers** (touches Security-protected bundle/integrity paths) |

### Verification Contract for Every PR
- Zero `unsafe` Rust (`#![forbid(unsafe_code)]` in every active pure-Rust crate) and zero `serde_yaml_ng` / `unsafe-libyaml` across every `rust/*/Cargo.lock`.
- Full Rust gates (`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`) for touched crates.
- `./scripts/check.sh` prints `check ok` and exits 0, exercising every new CLI flag/artifact end-to-end and reading generated files back.
- Disclaimers and `"rules not yet checked by a lawyer"` wording preserved byte-for-byte.
- No network access outside `get-opa`, `plan sync-github --apply`, `discover --site`, and `discover --postgres` in the Rust CLI (and Python's `lexproof export --online`, scoped to the pack's source host).

---

## 6. Explicit Non-Goals (What Not to Build)

- **No runtime enforcement middleware or sidecar** (do not turn Evidex into an online proxy/policy engine).
- **No in-process LLM client or external API telemetry** (keep AI review strictly an offline SARIF bridge).
- **No auto-promotion of classifier rules or silent weakening of checks** (holdout + shadow + human CAS only).
- **No "GDPR compliant" certification badge or legal advice wording.**
- **No automatic execution of imported test scripts or SARIF-supplied commands.**
- **No mandatory online transparency check during `evidex verify`** (offline verification stays first-class; transparency witnessing applies to public releases/packs).

---

## 7. Open Decisions

1. **Starting slice:** Start with **Phase 0** (hygiene PR) or jump straight into **Phase 1** (Evidence Briefs + circular-field masking + `benchmark` v2 metrics)?
2. **`lexproof` CLI:** Port `evidex lexproof export` into `rust/app`, or leave it as an optional Python companion tool and document it clearly?
3. **`Cargo.toml` license field:** Add `license = "MIT"` across `rust/*/Cargo.toml` in Phase 0?
4. **Deeper blog fetches:** Do a full read of *PrivacyLib* or *JiTTesting* before locking the Phase 2/3 specs?
