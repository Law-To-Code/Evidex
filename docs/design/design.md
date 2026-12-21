# Data protection compliance tool: design

> Copied into the repository on 2026-12-14 from the working design document, and narrowed on the same day to cover GDPR only. Paths in the text that start with `law-to-code-tool/` now live under [`docs/design/sketches/`](sketches/). The sketches are design-stage drafts; the formal schemas used by the code are in [`src/evidex/schemas/`](../../src/evidex/schemas/).

> This is the technical design, written for developers and reviewers. To use the tool, start with the [guides](../index.md). Terms are explained in [Words used in Evidex](../glossary.md).

2026-12-14

## Summary

This document sets out the design of an open-source Python tool that a company runs on its own software system. The tool reports which GDPR obligations the system meets, which it fails, and which need a lawyer's judgement. The first and only rule pack is for the GDPR (Regulation (EU) 2016/679). The core stays jurisdiction-neutral, so that a later pack can be added without new code, but this repository covers GDPR alone.

The design rests on five decisions.

- **Three results, never yes/no.** Each rule ends as *passed* (with the evidence), *failed* (with the article and the exact gap) or *needs review* (with the question for a lawyer). A *not applicable* result records why a rule does not apply. The tool never returns *passed* where the law's condition needs a legal judgement, such as a balancing test, "unlikely to result in a risk" or whether a ground is adequate.
- **One neutral core, one pack.** A jurisdiction-neutral core defines 15 obligation types by what a system must show. The GDPR pack binds those types to GDPR articles, deadlines, thresholds and exemptions. The legal content lives in the pack, not in the code.
- **Facts carry their source.** Every item in the data inventory records where it came from (file and line, table and column, network trace, screenshot or the user's answer) and whether a person confirmed it. A rule can only pass on facts the tool saw or the user confirmed.
- **Citations carry their status.** Each rule cites the exact clause and records how that text was checked: official text, unofficial translation, text extraction, or unverified. The report shows this status beside every finding.
- **Validation does not rely on the builder.** A benchmark of reference systems with planted violations measures precision and recall per rule, and lawyers label results independently.

The HR worked example shows the GDPR results on a real case. GDPR sets no fixed retention period, so a system that keeps rejected CVs with no deletion path gets *needs review* under Art 5(1)(e), with the missing deletion job reported as a gap.

What stayed unverified is listed in the last section. In short, the GDPR articles the design relies on were checked against the official text, and the articles marked "not checked" in Part 3 still need to be read. Working files (schemas and the excerpt pack) are in the project folder under `law-to-code-tool/`.

## Architecture overview

```mermaid
flowchart LR
  A[1. Scoping] --> B[2. Discovery]
  B --> C[3. Data inventory]
  C --> D[4. Pack loading]
  D --> E[5. Evaluation]
  E --> F[6. Report]
```

The tool runs in six stages. Scoping asks whether GDPR is in play, in which role, and for which people. Discovery reads the company's own artifacts and writes what it finds into a data inventory, where every fact keeps its source. The evaluator loads the core obligation types and the GDPR pack, decides which rules apply, runs each rule's checks against the inventory, and writes the report.

**Why Rego is the runtime.** Open Policy Agent's docs describe Rego as "inspired by Datalog" and extended "to support structured document models such as JSON" (openpolicyagent.org, read 2026-12-14). The inventory is a JSON document, so each rule's `applies_when`, `passed_if` and `failed_if` are Rego queries over it, and OPA can be called from Python. Two other formats sit beside Rego. LegalRuleML is an OASIS Standard (30 August 2021) whose deontic operators are Obligation, Permission, Prohibition and Right, and each rule's `modality` uses those four words so packs can be exported to it. Catala is "a domain-specific language for deriving faithful-by-construction algorithms from legislative texts" with default logic for exceptions (its GitHub README, Apache 2.0). It suits rules that compute a number, such as a deadline with exceptions. The README does not list a Python backend, so Catala is an optional layer, not the runtime, until that is confirmed.

**Modules.** `evidex.scope` (questionnaire), `evidex.discover.*` (one collector per artifact type), `evidex.inventory` (schema, merge, provenance), `evidex.packs` (loader, version and effective-date selection, citation status), `evidex.eval` (OPA calls, result combiner), `evidex.report` (JSON, HTML, SARIF for code findings). The combiner applies one fixed order: *not applicable* if `applies_when` is false; *failed* if any `failed_if` holds on confirmed facts; *needs review* if any judgement predicate holds or a needed fact is missing; *passed* only if `passed_if` holds and nothing above fired.

## Part 1: Scoping

Scoping decides whether the GDPR pack runs and in which role. It asks only what the tool cannot see in the code, and stores each answer as a confirmed fact with the date and the person who answered.

**Questions asked of the user.**

1. Where is the company established (each country, and whether it is a branch, subsidiary or the head office)?
2. For each processing purpose, is the company deciding why and how (controller), acting on a client's instructions (processor), or both?
3. In which countries are the people whose data the system holds, and does the company target them on purpose (job ads, language versions, local currency)?
4. Headcount band, for the Art 30(5) exemption.
5. Does the system process data of children, and from what age?

The tool also proposes answers from discovery, for example data-subject countries from phone prefixes or UI locales, but marks these as *unconfirmed* until the user accepts them.

**How territorial scope is encoded.** The pack has a `scope.territorial` block: a Rego predicate over the scoping answers and the inventory, plus the citation. Three outcomes are possible: *applies*, *does not apply*, or *needs review* with a question. Targeting and monitoring tests are judgements, so they never resolve to *applies* on their own.

| Pack | Text | Encoded as | Check status |
|---|---|---|---|
| GDPR | Art 3(1) establishment in the Union; Art 3(2)(a) offering goods or services to data subjects in the Union; Art 3(2)(b) "monitoring of their behaviour as far as their behaviour takes place within the Union"; Art 27(1) representative where Art 3(2) applies | `applies` if an EU establishment processes the data; `needs_review` if EU-located subjects are targeted or monitored; Art 27 rule activates on the Art 3(2) path | Official text (EUR-Lex) |

**Thresholds and exemptions** are also scoping facts. GDPR Art 30(5) frees organisations with fewer than 250 persons from keeping records of processing unless the processing is likely to result in a risk, is not occasional, or includes special categories or criminal data (official text).

The pack selects its text by date: each pack file carries `effective_from` and `effective_to`, and a run on a given date loads the version in force that day. Old versions stay in the repository so a past report can be reproduced.

## Part 2: System discovery and the data inventory

Discovery builds the data inventory from the company's real artifacts. Each collector writes facts, and each fact records where it came from, which collector found it, a confidence level, and whether a person confirmed it.

| Artifact | Collector | What it finds | Automatic or confirmed |
|---|---|---|---|
| Source code | Semgrep rules (taint mode), optionally CodeQL | Where personal data enters (form handlers, upload endpoints), where it goes (DB writes, HTTP clients, log calls, third-party SDKs), automated decision code paths | Automatic; flows marked medium confidence until confirmed |
| Database schema and samples | Schema reader + Presidio on sampled rows | Tables and columns holding personal data, special categories, rows older than a retention period | Automatic for schema; samples only with the user's consent and inside their environment |
| Infrastructure as code and cloud config | Terraform / CloudFormation / Kubernetes parsers | Storage regions, encryption at rest, TTL or lifecycle rules, backups | Automatic |
| Network traffic from a test run | mitmproxy addon | Third-party calls, destination hosts, data sent before consent | Automatic on a staging run the user drives |
| Deployed UI | Headless browser capture | Notice text and its placement, consent checkboxes, rights request links | Automatic capture; the reading is a check, not a fact |
| Documents | Upload | Privacy notice, records of processing, DPIA, breach runbook, processor contracts, transfer records | User supplies; tool records version and date |
| Organisation facts | Scoping questionnaire | Establishments, roles, headcount band, DPO appointment, agreements with candidates | User confirms; never inferred as final |

**What the named tools can and cannot do** (each checked against its own documentation on 2026-12-14):

- **Semgrep taint mode** uses `pattern-sources`, `pattern-sinks` and `pattern-sanitizers`. Its docs say "Interprocedural taint analysis is a Semgrep Pro feature", so the open-source engine follows data within one function. A flow that crosses functions or files needs Semgrep Pro, CodeQL, or a user confirmation. The report states which engine ran.
- **CodeQL** publishes a taint-tracking library for Python. Its licence terms for scanning a company's private code were not checked in this design; the project has to check them before CodeQL becomes a default.
- **Presidio Analyzer** combines pattern matching, named-entity models and context words to find personal data in text (Data Privacy Stack's Presidio docs; the old microsoft.github.io pages now redirect there). A scan that finds nothing never proves that nothing is there, so Presidio can raise a fact but never clear one.
- **mitmproxy** addons are Python classes or modules with `request` and `response` hooks, which is enough to log every outbound call during a test run.
- **DPV** (W3C Data Privacy Vocabulary 2.1, Final Community Group Report of 16 March 2025) has a GDPR extension at `https://w3id.org/dpv/legal/eu/gdpr#` with article-level concepts such as `A6-1-b`, `A15` and `A22-3-a`, plus DPIA and transfer concepts. The GDPR pack links its rules to these concepts.

**Inventory format.** The full schema is in `law-to-code-tool/schemas/inventory-format.yaml`. Its top-level parts are:

```yaml
inventory:
  system: {name, version, scanned_at, scan_scope}
  organisation: {establishments, headcount_band}
  data_subjects: [{id, category, countries, is_child_possible}]
  data_categories: [{id, dpv, sensitive: {gdpr}, stores}]
  stores: [{id, type, region, encryption_at_rest, ttl_days, provenance}]
  flows: [{id, from, to, data_categories, destination_country, vendor, mechanism, provenance}]
  purposes: [{id, description, lawful_basis_claimed, data_categories}]
  consents: [{purpose, capture_point, record_table, withdraw_endpoint, provenance}]
  automated_decisions: [{id, component, inputs, output, human_review_step, provenance}]
  documents: [{kind, path_or_url, version}]
fact_provenance:
  source: code|schema|iac|traffic|ui|document|user_answer
  locator: file:line | table.column | HAR entry | URL
  collector: semgrep|codeql|presidio|mitmproxy|iac-parser|questionnaire
  confidence: high|medium|low
  confirmed_by: user|null
```

The `sensitive` flag is set by the pack's mapping, not by the collector. A background-check result is a criminal-records category under GDPR Art 10, and a health declaration is a special category under Art 9.

**What the tool cannot see** goes into a `coverage.not_seen` list in every report: code outside the scanned repositories, batch jobs, vendor-side processing, paper records, and anything behind a login the test run did not reach.

## Part 3: Common core, rule-pack format and the GDPR pack

**How the core was built.** A core type is defined by a question and the kinds of evidence that can answer it, never by one law's wording. The GDPR pack maps each type onto GDPR articles and carries the specific parameters (deadlines, thresholds, exemptions). Keeping the types neutral means the legal content stays in the pack, where a lawyer can review it.

| Core type | Question the system must answer | GDPR |
|---|---|---|
| lawful_basis | Does each purpose have a recorded legal ground? | Art 6(1) |
| notice | Is the person told the required items before or at collection? | Art 13(1)-(2) "at the time when personal data are obtained" |
| consent | Where consent is used, is it captured, specific, provable, withdrawable? | Art 6(1)(a); the consent-conditions article not checked |
| data_subject_rights | Can each right be exercised within the deadline? | Art 12(3): one month, extendable by two further months |
| security | Are measures in place for the data held? | Security article not checked |
| breach_notification | Can the authority be told within the deadline? | Art 33(1): 72 hours after becoming aware, unless unlikely to result in a risk |
| cross_border_transfer | Does data leave the EEA, and is a ground in place? | Art 45(1) adequacy; other transfer grounds not re-read |
| retention | Is each category deleted when its period ends? | Art 5(1)(e) |
| records_of_processing | Is a record kept with the required fields? | Art 30, exemption 30(5) |
| dpo | Is a DPO appointed where required? | Art 37(1) |
| impact_assessment | Is an impact assessment done where required? | Art 35(1), 35(3)(a) |
| automated_decision_making | Are solely automated decisions identified and safeguarded? | Art 22(1), 22(3) |
| sensitive_data | Is special-category or criminal data processed only on a permitted ground? | Art 9(2)(b) employment; Art 10 criminal data |
| children_data | Is children's data handled under the special rules? | Children's article not checked |
| processor_contract | Does each processor get data only under a contract? | Processor article not checked |

**Rule-pack format.** Each pack is one YAML file per law version (`schemas/rule-pack-format.yaml`). A rule looks like this:

```yaml
- id: eu-gdpr/A22-1
  core_obligation: automated_decision_making
  modality: right               # LegalRuleML: obligation | prohibition | permission | right
  citation:
    article: "22"
    clause: "1"
    quote: "The data subject shall have the right not to be subject to a decision based solely on automated processing, including profiling, which produces legal effects concerning him or her or similarly significantly affects him or her."
    verified: official_text     # official_text | unofficial_translation | text_extraction | unverified
    verified_on: 2026-12-14
  applies_when: 'count(input.automated_decisions) > 0'
  checks: [adm.solely_automated_path, adm.human_review_step, adm.contest_channel]
  evaluate:
    passed_if: every decision path has a human review step, or an Art 22(2) exception is recorded with Art 22(3) safeguards
    failed_if: a solely automated rejection with no human step and no recorded exception
  dpv: https://w3id.org/dpv/legal/eu/gdpr#A22-1
```

The pack header names the instrument and the Official Journal reference, gives `effective_from` and `effective_to`, lists each source URL with a hash of the text read, and includes a `sign_off` block that stays empty until a lawyer signs. A pack without sign-off can run, but every finding it produces carries the label "pack not signed off".

**The excerpt pack.** An excerpt pack covering the HR example is in `law-to-code-tool/packs/eu-gdpr.yaml`. It holds only the rules the example needs, not the full Regulation.

## Part 4: Checks per obligation type

A check is a small, named test that turns artifacts into evidence. Checks know nothing about the law. A rule in the pack lists the checks it uses and says how their results combine, and passes each check the parameters it needs (for example a deadline).

Each check returns one of four values: `found` (evidence that the control exists), `missing` (evidence that it does not, such as a store with no TTL and old rows), `unclear` (some evidence, not enough), or `not_run` (the collector could not reach the artifact). Only `found` and `missing` can drive *passed* or *failed*. `unclear` and `not_run` always lead to *needs review*, and the report says why.

| Core type | Checks | Technique | Can it reach *passed* alone? |
|---|---|---|---|
| lawful_basis | `purpose.inventory_complete`, `purpose.basis_recorded` | Inventory query (Rego); documents | No. Choosing a ground is a legal judgement; the tool checks that one is recorded per purpose |
| notice | `notice.shown_before_submit`, `notice.items_present` | Headless browser capture of the form flow; item list from the pack matched against the notice text | Yes for presence and timing; the quality of the wording goes to review |
| consent | `consent.capture_at_point`, `consent.record_persisted`, `consent.withdraw_path`, `consent.not_preticked` | Browser capture; Semgrep for the write of a consent record; DB schema | Yes, when the pack's form requirements are all checkable |
| data_subject_rights | `dsr.endpoint_exists`, `dsr.workflow_sla`, `dsr.deletion_reaches_all_stores` | Code and routes; ticket or workflow config; inventory join of stores per category | Partly: SLA settings can pass; whether deletion reaches backups usually needs review |
| security | `sec.encryption_at_rest`, `sec.public_buckets`, `sec.access_policy` | IaC and cloud config parsers | Yes for config facts; "appropriate" measures go to review |
| breach_notification | `breach.runbook_present`, `breach.deadline_matches_pack`, `breach.alerting_wired` | Document check against the pack's `deadline_hours` and trigger; alerting config | Yes for the process; whether a given incident needed notice is never decided by the tool |
| cross_border_transfer | `xfer.store_region`, `xfer.observed_destinations`, `xfer.vendor_country`, `xfer.mechanism_recorded` | IaC regions; mitmproxy log of outbound hosts; vendor list; documents | Fails on an unrecorded transfer; a recorded ground goes to review |
| retention | `retention.ttl_configured`, `retention.deletion_job`, `retention.db_age_sample` | IaC lifecycle rules; scheduled jobs in code; SQL count of rows older than the period | The period itself goes to review, since Art 5(1)(e) sets none; a missing deletion path is reported as a gap |
| records_of_processing | `ropa.present`, `ropa.fields_complete`, `ropa.matches_inventory` | Document parse; diff against discovered categories and flows | Yes for completeness and match |
| dpo | `dpo.declared`, `dpo.qualifications_recorded` | Questionnaire; documents | Yes for declaration; qualifications go to review |
| impact_assessment | `dpia.present`, `dpia.covers_processing` | Documents; inventory triggers (automated decisions, special categories) | No. Whether an assessment is adequate is a judgement |
| automated_decision_making | `adm.solely_automated_path`, `adm.human_review_step`, `adm.contest_channel` | Semgrep for code paths where a model score leads to a status change with no human step; UI capture | Fails on a solely automated rejection with no safeguard; otherwise review |
| sensitive_data | `sens.columns_detected`, `sens.ground_recorded`, `sens.consent_explicit` | Presidio on samples; schema names; pack mapping of categories | Fails when special-category data has no recorded ground; the ground's validity goes to review |
| children_data | `child.age_field`, `child.guardian_flow` | Schema; UI capture | Yes for presence of the flow |
| processor_contract | `proc.vendor_has_contract` | mitmproxy destinations joined with the contract register | Fails on a vendor receiving data with no contract record |

**Example of a Semgrep taint rule** used by `adm.solely_automated_path`. It flags a candidate status change that is fed by a screening score in the same function. A cross-function flow needs the Pro engine, CodeQL or user confirmation, as Part 2 explains.

```yaml
rules:
  - id: evidex-adm-auto-reject
    mode: taint
    languages: [python]
    message: Candidate status set from a model score with no human step
    severity: WARNING
    pattern-sources:
      - pattern: screening_model.score(...)
    pattern-sinks:
      - pattern: $C.status = "rejected"
    pattern-sanitizers:
      - pattern: queue_for_human_review(...)
```

The rule above is a design sketch; it has not been run. Pattern names such as `screening_model.score` are placeholders that a project-specific config would set.

## Report format

The report has one section for the GDPR pack, with one row per rule. Every row shows the result, the article, the evidence or the gap, the question for a lawyer where there is one, and how the cited text was checked. The full schema is in `schemas/report-format.yaml`. The tool writes JSON as the source of truth, an HTML view for people, and SARIF for code-level findings, so that findings appear in a developer's normal code-scanning view.

```yaml
report:
  run: {tool_version, packs: [{id, version_of_text, sign_off_status}], inventory_hash, date}
  scope_decisions:
    - {pack: eu-gdpr, applies: applies, reason: "Head office in Germany; Art 3(1) establishment", citation: "Art 3(1)"}
  findings:
    - rule_id: eu-gdpr/A22-1
      law: GDPR (Regulation (EU) 2016/679)
      article: "Art. 22(1)"
      core_obligation: automated_decision_making
      result: failed
      evidence: [{fact_id: adm.screening.auto_reject, locator: "svc/screening.py:142", excerpt: "status = 'rejected' when score < 0.4"}]
      gap: "Candidates are rejected on a model score with no human step and no recorded Art 22(2) exception."
      review_question: null
      citation_status: official_text
      coverage_note: "Semgrep OSS traces data within one function only."
  coverage: {not_seen: ["vendor-side processing", "batch jobs outside scanned repos"]}
  summary_by_law: {passed: n, failed: n, needs_review: n, not_applicable: n}
```

Three reading rules are printed at the top of every report:

1. A *passed* result means the tool found evidence of the control. It is not legal advice and does not mean the system complies.
2. A *needs review* result is a question for a lawyer, not a soft failure.
3. A finding from a pack that is not signed off, or a clause whose text was not checked against the official version, says so on its row.

## Part 5: Worked example, an HR recruitment platform

**The system.** HireFlow is a made-up recruitment platform run by a small company headquartered in Germany. It posts job ads aimed at Germany and France. It collects CVs, contact details, interview notes, assessment scores, ID document scans, a health declaration and background-check results. CVs are stored in object storage in Frankfurt (eu-central-1), and so is the main database. A US-based CV-parsing service screens CVs, and code at `svc/screening.py:142` rejects candidates whose score is below 0.4 with no human step. The apply form has a consent checkbox, but no table stores the consent. Nothing deletes rejected candidates' data. The inventory is in `examples/hr-recruitment-inventory.yaml`.

**Scoping.** GDPR applies under Art 3(1), because the head office in Germany processes the data in the context of its activities.

**Results for the six scenarios.**

| Scenario | GDPR |
|---|---|
| Retention of rejected candidates' CVs | **Needs review.** Art 5(1)(e) sets no fixed period. Question: "What period is necessary for rejected candidates' CVs, and why?" A missing deletion job is reported as a gap. |
| Notice at the point of application | **Failed** if the browser capture shows no notice before submit; Art 13 requires it "at the time when personal data are obtained". |
| Consent at application | **Needs review.** Consent in recruitment raises the question whether it can be freely given; other Art 6(1) grounds may fit. Art 88 leaves employment rules, including recruitment, to Member State law. |
| Automated CV screening | **Failed.** Art 22(1) and 22(3): a solely automated rejection with no human intervention, no way to give a view or contest. Art 35(3)(a) DPIA trigger fires; DPIA missing. |
| Background checks | **Needs review.** Art 10 allows criminal data processing only "under the control of official authority or when ... authorised by Union or Member State law". Question: "Which law authorises this check for this role?" |
| Transfer to a vendor outside the EEA | **Needs review**: data leaves for the US vendor; no transfer ground recorded, so the gap is reported, but the choice of ground is for review. |

The example shows the main design claim. One inventory and one set of neutral checks produce article-linked results, and each *failed* or *needs review* result traces to the clause that caused it.

## Part 6: Validation that does not rely on the builder

The people who write the rules cannot be the only ones who judge them. Validation has three parts, and the pack is released only when all three pass.

**1. Reference systems with planted violations.** The benchmark has a few small open-source reference systems: the HR recruitment platform, an online shop and a clinic booking app. Each starts as a clean baseline that a lawyer has reviewed. Variants are then made by mutation: each mutation operator plants one violation tied to one rule, such as removing a deletion job, moving a bucket outside the EEA, dropping the consent write, or replacing a human review step with an automatic status change. A ground-truth file records, for each variant, the expected result per rule. Mutations are written by someone other than the rule author, and the rule author does not see the ground truth before the run.

**2. Metrics per rule.**

| Metric | What it measures | Release gate (proposed) |
|---|---|---|
| False pass rate | *passed* on a variant where a violation was planted | 0 on the benchmark; any false pass blocks release |
| Recall on *failed* | Planted violations the rule reports as *failed* or *needs review* | At least 0.9 per rule |
| Precision on *failed* | *failed* results that match a planted violation | At least 0.9 per rule |
| Review rate | Share of results that are *needs review* on the clean baseline | Reported, no gate; a rising rate means checks are too weak |
| Coverage | Share of rules that reached a result other than `not_run` | Reported per collector |

The gate numbers are proposals for the project to set; they are not drawn from any standard.

**3. Lawyer sign-off.** Two lawyers or DPOs qualified in EU data protection law label a sample of findings without seeing the tool's result. Agreement between them is measured (for example with Cohen's kappa) before their labels are compared with the tool's. Each reviewer also checks every `citation.quote` against the official text and changes its `verified` status. The pack's `sign_off` block records who signed, their role, the date and the scope. In the HR example, the retention variant must give *needs review* under GDPR; a *failed* result would mean the rule reads a fixed period into Art 5(1)(e) that the text does not contain.

**Regression.** Every confirmed false result becomes a new variant in the benchmark, so it stays fixed. When the law changes, the old pack version stays in the repository and the benchmark runs against both versions to show what changed.

## Verification log and open items

**Checked against official texts on 2026-12-14.**

- GDPR, EUR-Lex, OJ L 119, 4.5.2016 (EUR-Lex lists the consolidated version of 04/05/2016 and says "This act has been changed"): Art 2(1), 3(1)-(3), 5(1)(e), 6(1) opening, 9(2)(b), 10, 12(3), 13(1)-(2) openings, 22(1) and (3), 27(1), 30(5), 33(1), 35(1)-(3)(a), 37(1)(a)-(b), 45(1) opening, 88(1).

**Not verified.**

- GDPR articles marked "not checked" in Part 3 (consent conditions, security, children, processor, transfer grounds other than Art 45(1)), and whether any 2025-2026 amendment changed GDPR.
- Whether Catala has a Python backend, and CodeQL's licence terms for private code.
- The Semgrep rule and all Rego in this document are design sketches and have not been run.

**Tools checked against their own documentation on 2026-12-14.** Semgrep taint mode (docs.semgrep.dev), Presidio Analyzer (Data Privacy Stack docs), mitmproxy addons (docs.mitmproxy.org), OPA policy language (openpolicyagent.org), LegalRuleML Core 1.0 (OASIS), Catala (GitHub README), DPV 2.1 GDPR extension and EU legal index (w3c-cg.github.io). CodeQL was checked only for the existence of a Python taint-tracking library.

**Decisions for the project owner.**

1. Runtime rule language: Rego as the engine with LegalRuleML-style modalities (this design), or Catala first once a Python backend is confirmed.
2. Whether to rely on Semgrep's open-source engine only (one-function taint), or support Semgrep Pro or CodeQL for cross-file flows.
3. Who signs off the pack: two qualified reviewers are proposed.
4. The release gate numbers in Part 6.
