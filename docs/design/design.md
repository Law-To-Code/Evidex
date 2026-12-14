# Data protection compliance tool: design

> Copied into the repository on 2026-12-14 from the working design document. Paths in the text that start with `law-to-code-tool/` now live under [`docs/design/sketches/`](sketches/). The sketches are design-stage drafts; the formal schemas used by the code are in [`src/ltc/schemas/`](../../src/ltc/schemas/).

2026-12-14

## Summary

This document designs an open-source Python tool that a company runs on its own software system. The tool reports, law by law, which data protection obligations the system meets, which it fails, and which need a lawyer's judgement. It is built to take any data protection law. GDPR, Vietnam's Law 91/2025/QH15 with Decree 356/2025/NĐ-CP, and Thailand's PDPA B.E. 2562 are the first three rule packs.

The design rests on five decisions.

- **Three results, never yes/no.** Each rule ends as *passed* (with the evidence), *failed* (with the article and the exact gap) or *needs review* (with the question for a lawyer). A *not applicable* result records why a rule does not apply. The tool never returns *passed* where the law's condition needs a legal judgement, such as a balancing test, "unlikely to result in a risk" or whether a ground is adequate.
- **One core, many packs.** A jurisdiction-neutral core defines 15 obligation types by what a system must show. Each law is a versioned rule pack that binds those types to its own articles, deadlines, thresholds and exemptions. A new law needs a new pack, not new code.
- **Facts carry their source.** Every item in the data inventory records where it came from (file and line, table and column, network trace, screenshot or the user's answer) and whether a person confirmed it. A rule can only pass on facts the tool saw or the user confirmed.
- **Citations carry their status.** Each rule cites the exact clause and records how that text was checked: official text, unofficial translation, text extraction, or unverified. The report shows this status beside every finding.
- **Validation does not rely on the builder.** A benchmark of reference systems with planted violations measures precision and recall per rule. Lawyers in each jurisdiction label results independently, and a differential test checks that results change across laws only where the laws differ.

The HR worked example shows the laws diverging on a real case. Vietnam Art 25(1)(c) requires deleting a rejected candidate's information unless the candidate agreed otherwise, so a system that keeps rejected CVs with no agreement *fails* under Vietnam. GDPR sets no fixed period, so the same system gets *needs review* under GDPR Art 5(1)(e). Thailand gets the same result, pending a check of the Thai text.

What stayed unverified is listed in the last section. In short, the GDPR and Vietnam Law 91 articles the design relies on were read in the official texts. Vietnam Law 91 Art 1 to 22 and Decree 356 were read only in secondary forms. The whole Thailand pack rests on an unofficial English translation. Working files (schemas and the three excerpt packs) are in the project folder under `law-to-code-tool/`.

## Architecture overview

```mermaid
flowchart LR
  A[1. Scoping] --> B[2. Discovery]
  B --> C[3. Data inventory]
  C --> D[4. Pack loading]
  D --> E[5. Evaluation]
  E --> F[6. Report]
```

The tool runs in six stages. Scoping asks which laws, roles and people are in play. Discovery reads the company's own artifacts and writes what it finds into a data inventory, where every fact keeps its source. The evaluator loads the core obligation types and the rule packs for the laws in scope, decides which rules apply, runs each rule's checks against the inventory, and writes the report.

**Why Rego is the runtime.** Open Policy Agent's docs describe Rego as "inspired by Datalog" and extended "to support structured document models such as JSON" (openpolicyagent.org, read 2026-12-14). The inventory is a JSON document, so each rule's `applies_when`, `passed_if` and `failed_if` are Rego queries over it, and OPA can be called from Python. Two other formats sit beside Rego. LegalRuleML is an OASIS Standard (30 August 2021) whose deontic operators are Obligation, Permission, Prohibition and Right, and each rule's `modality` uses those four words so packs can be exported to it. Catala is "a domain-specific language for deriving faithful-by-construction algorithms from legislative texts" with default logic for exceptions (its GitHub README, Apache 2.0). It suits rules that compute a number, such as a deadline with exceptions. The README read does not list a Python backend, so Catala is an optional layer and not the runtime until that is checked.

**Modules.** `ltc.scope` (questionnaire), `ltc.discover.*` (one collector per artifact type), `ltc.inventory` (schema, merge, provenance), `ltc.packs` (loader, version and effective-date selection, citation status), `ltc.eval` (OPA calls, result combiner), `ltc.report` (JSON, HTML, SARIF for code findings). The combiner applies one fixed order: *not applicable* if `applies_when` is false; *failed* if any `failed_if` holds on confirmed facts; *needs review* if any judgement predicate holds or a needed fact is missing; *passed* only if `passed_if` holds and nothing above fired.

## Part 1: Scoping

Scoping decides which packs run and in which role. It asks only what the tool cannot see in the code, and stores each answer as a confirmed fact with the date and the person who answered.

**Questions asked of the user.**

1. Where is the company established (each country, and whether it is a branch, subsidiary or the head office)?
2. For each processing purpose, is the company deciding why and how (controller), acting on a client's instructions (processor), or both?
3. In which countries are the people whose data the system holds, and does the company target them on purpose (job ads, language versions, local currency)?
4. Size answers needed by packs: headcount band and enterprise size class under each law that uses one.
5. Does the system process data of children, and from what age?

The tool also proposes answers from discovery, for example data-subject countries from phone prefixes or UI locales, but marks these as *unconfirmed* until the user accepts them.

**How territorial scope is encoded.** Each pack has a `scope.territorial` block: a Rego predicate over the scoping answers and the inventory, plus the citation. Three outcomes are possible: *applies*, *does not apply*, or *needs review* with a question. Targeting and monitoring tests are judgements, so they never resolve to *applies* on their own.

| Pack | Text | Encoded as | Check status |
|---|---|---|---|
| GDPR | Art 3(1) establishment in the Union; Art 3(2)(a) offering goods or services to data subjects in the Union; Art 3(2)(b) "monitoring of their behaviour as far as their behaviour takes place within the Union"; Art 27(1) representative where Art 3(2) applies | `applies` if an EU establishment processes the data; `needs_review` if EU-located subjects are targeted or monitored; Art 27 rule activates on the Art 3(2) path | Official text (EUR-Lex) |
| Vietnam | Art 1 and 2 (scope, foreign entities) | Placeholder predicate; result is always `needs_review` until the gazette text is read | Unverified: only an unofficial English text was read |
| Thailand | s.5 para 1: the Act "applies to the collection, use, or disclosure of Personal Data by a Data Controller or a Data Processor that is in the Kingdom of Thailand"; s.5 para 2 (controllers outside Thailand) | `applies` for a Thai-based controller or processor; para 2 predicate left `needs_review` | Unofficial English translation; para 2 not read |

**Thresholds and exemptions** are also scoping facts. Vietnam Art 38(2) lets small enterprises and startups choose not to apply Art 21, Art 22 and Art 33(2) for five years from 1 January 2026, and Art 38(3) exempts household businesses and micro-enterprises from the same articles. Neither applies to an enterprise that provides data processing services, "trực tiếp xử lý dữ liệu cá nhân nhạy cảm" (directly processes sensitive data) or processes data of a large number of subjects (official gazette text). Decree 356 Art 41 sets that large number at 100,000 data subjects (read through a text extraction of the Ministry of Justice file, to be rechecked). GDPR Art 30(5) frees organisations with fewer than 250 persons from records of processing unless the processing is likely to result in a risk, is not occasional, or includes special categories or criminal data (official text). Thailand s.39 has a similar small-organisation exception set by Committee rules (unofficial translation).

The pack selects its text by date: each pack file carries `effective_from` and `effective_to`, and a run on a given date loads the version in force that day. Old versions stay in the repository so a past report can be reproduced.

## Part 2: System discovery and the data inventory

Discovery builds the data inventory from the company's real artifacts. Each collector writes facts, and each fact keeps where it came from, which collector found it, a confidence level, and whether a person confirmed it.

| Artifact | Collector | What it finds | Automatic or confirmed |
|---|---|---|---|
| Source code | Semgrep rules (taint mode), optionally CodeQL | Where personal data enters (form handlers, upload endpoints), where it goes (DB writes, HTTP clients, log calls, third-party SDKs), automated decision code paths | Automatic; flows marked medium confidence until confirmed |
| Database schema and samples | Schema reader + Presidio on sampled rows | Tables and columns holding personal data, sensitive categories, rows older than a retention period | Automatic for schema; samples only with the user's consent and inside their environment |
| Infrastructure as code and cloud config | Terraform / CloudFormation / Kubernetes parsers | Storage regions, encryption at rest, TTL or lifecycle rules, backups | Automatic |
| Network traffic from a test run | mitmproxy addon | Third-party calls, destination hosts, data sent before consent | Automatic on a staging run the user drives |
| Deployed UI | Headless browser capture | Notice text and its placement, consent checkboxes, rights request links | Automatic capture; the reading is a check, not a fact |
| Documents | Upload | Privacy notice, records of processing, DPIA, breach runbook, processor contracts, transfer dossiers | User supplies; tool records version and date |
| Organisation facts | Scoping questionnaire | Establishments, roles, size class, DPO appointment, agreements with candidates | User confirms; never inferred as final |

**What the named tools can and cannot do** (each checked against its own documentation on 2026-12-14):

- **Semgrep taint mode** uses `pattern-sources`, `pattern-sinks` and `pattern-sanitizers`. Its docs say "Interprocedural taint analysis is a Semgrep Pro feature", so the open-source engine follows data within one function. A flow that crosses functions or files needs Semgrep Pro, CodeQL, or a user confirmation. The report states which engine ran.
- **CodeQL** publishes a taint-tracking library for Python. Its licence terms for scanning a company's private code were not checked in this design; the project has to check them before CodeQL becomes a default.
- **Presidio Analyzer** combines pattern matching, named-entity models and context words to find personal data in text (Data Privacy Stack's Presidio docs; the old microsoft.github.io pages now redirect there). A scan that finds nothing never proves that nothing is there, so Presidio can raise a fact but never clear one.
- **mitmproxy** addons are Python classes or modules with `request` and `response` hooks, which is enough to log every outbound call during a test run.
- **DPV** (W3C Data Privacy Vocabulary 2.1, Final Community Group Report of 16 March 2025) has a GDPR extension at `https://w3id.org/dpv/legal/eu/gdpr#` with article-level concepts such as `A6-1-b`, `A15` and `A22-3-a`, plus DPIA and transfer concepts. The 2.1 EU legal page lists extensions for Great Britain, India and the United States, and none for Vietnam or Thailand. The Vietnam and Thailand packs therefore need their own namespace for article concepts.

**Inventory format.** The full schema is in `law-to-code-tool/schemas/inventory-format.yaml`. Its top-level parts are:

```yaml
inventory:
  system: {name, version, scanned_at, scan_scope}
  organisation: {establishments, headcount_band, enterprise_size_class}
  data_subjects: [{id, category, countries, is_child_possible}]
  data_categories: [{id, dpv, sensitive: {gdpr, vn, th}, stores}]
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

The `sensitive` flags are set by each pack's mapping, not by the collector. A background-check result is a criminal-records category under GDPR Art 10 and Thailand s.26, but under Decree 356 Art 4(1)(g) the sensitive category reads "Dữ liệu về tội phạm, vi phạm pháp luật được thu thập, lưu trữ bởi các cơ quan thực thi pháp luật" (data collected and stored by law enforcement agencies). Whether an employer's copy falls inside that wording is a question for a lawyer, so the Vietnam flag for that category starts as *needs review*.

**What the tool cannot see** goes into a `coverage.not_seen` list in every report: code outside the scanned repositories, batch jobs, vendor-side processing, paper records, and anything behind a login the test run did not reach.

## Part 3: Common core, rule-pack format and the first three packs

**How the core was built.** The obligation types come from setting the three laws' texts side by side and keeping what each law asks a system to show. A type is defined by a question and the kinds of evidence that can answer it, never by one law's wording. Where only one law has a duty (Vietnam Art 25 on recruitment, Art 30(4) on AI risk classification), it still maps onto a core type (retention, consent, automated decision-making) and the pack carries the specific parameter.

| Core type | Question the system must answer | GDPR | Vietnam | Thailand (unofficial translation) |
|---|---|---|---|---|
| lawful_basis | Does each purpose have a recorded legal ground? | Art 6(1) | Art 25(1)(a) for the recruitment purpose; cases without consent not read in the official text | s.24 |
| notice | Is the person told the required items before or at collection? | Art 13(1)-(2) "at the time when personal data are obtained" | Not read in the official text | s.23 "prior to or at the time of such collection" |
| consent | Where consent is used, is it captured, specific, provable, withdrawable? | Art 6(1)(a); the consent-conditions article not checked | Art 25(1)(b) candidate consent required; general consent rules not read in the official text | s.19 |
| data_subject_rights | Can each right be exercised within the deadline? | Art 12(3): one month, extendable by two further months | Decree 356 Art 5: acknowledge in 2 working days; access and correction 10 days; deletion 20 days; withdrawal or restriction 15 days (text extraction) | s.30: access within 30 days |
| security | Are measures in place for the data held? | Security article not checked | Art 30(3) for AI and cloud; Decree 356 Art 12(4) cloud encryption (text extraction) | Not read |
| breach_notification | Can the authority be told within the deadline? | Art 33(1): 72 hours after becoming aware, unless unlikely to result in a risk | Art 23(1): 72 hours from discovery, where the breach may harm national defence, security or order, or a person's life, health, honour, dignity or property | s.37(4): without delay and, where feasible, within 72 hours, unless unlikely to result in a risk |
| cross_border_transfer | Does data leave, and is a ground or filing in place? | Art 45(1) adequacy; other transfer grounds not re-read | Decree 356 Art 17(1): foreign cloud storage counts as transfer; Art 18(4) dossier within 60 days (text extraction); Law article not read in the official text | s.28 |
| retention | Is each category deleted when its period ends? | Art 5(1)(e) | Art 25(1)(c) delete rejected candidates' data unless agreed; Art 25(2)(b)-(c) for employees | s.33(1) erasure right |
| records_of_processing | Is a record kept with the required fields? | Art 30, exemption 30(5) | No equivalent found in the parts read | s.39 |
| dpo | Is a DPO or PDP function appointed where required? | Art 37(1) | Art 33(2) appoint qualified staff or hire a service; Decree 356 Art 13(2) qualifications; Art 38(2)-(3) exemptions | s.41 |
| impact_assessment | Is an impact assessment done and filed where required? | Art 35(1), 35(3)(a) | Art 21 dossier (clauses 3-7 official; clauses 1-2 unverified) | None found in the sections read |
| automated_decision_making | Are solely automated decisions identified and safeguarded? | Art 22(1), 22(3) | Art 30(4) risk classification of AI processing | None found in the sections read |
| sensitive_data | Is sensitive data processed only on a permitted ground? | Art 9(2)(b) employment; Art 10 criminal data | Art 26(1)(a) health consent; Decree 356 Art 4(1) list (text extraction) | s.26 explicit consent; includes criminal records |
| children_data | Is children's data handled under the special rules? | Children's article not checked | Art 24(2): consent of the child aged 7 or over and the representative, for publishing private information | Not read |
| processor_contract | Does each processor get data only under a contract? | Processor article not checked | Art 37(2)(a) | Not read |

**Rule-pack format.** Each pack is one YAML file per law version (`schemas/rule-pack-format.yaml`). A rule looks like this:

```yaml
- id: vn-pdpl-2025/A25-1-c
  core_obligation: retention
  modality: obligation          # LegalRuleML: obligation | prohibition | permission | right
  citation:
    article: "25"
    clause: "1(c)"
    quote: "Phải xóa, hủy thông tin đã cung cấp của người dự tuyển trong trường hợp không tuyển dụng, trừ trường hợp có thỏa thuận khác với người đã dự tuyển"
    verified: official_text     # official_text | unofficial_translation | text_extraction | unverified
    verified_on: 2026-12-14
  applies_when: 'input.purposes[_].id == "recruitment"'
  checks: [retention.rejected_candidate_deletion_path, retention.db_age_sample, consent.talent_pool_agreement]
  evaluate:
    passed_if: deletion path exists and runs, or a recorded candidate agreement covers kept records
    failed_if: rejected candidates' data kept with no deletion path and no agreement
  dpv: null                     # no DPV legal extension for Vietnam in DPV 2.1
```

The pack header names the instrument, the gazette or journal reference, `effective_from` and `effective_to`, each source URL with a hash of the text read, and a `sign_off` block that stays empty until a lawyer in that jurisdiction signs. A pack without sign-off can run, but every finding it produces carries the label "pack not signed off".

**The three packs.** Excerpt packs covering the HR example are in `law-to-code-tool/packs/`: `eu-gdpr.yaml`, `vn-pdpl-2025.yaml` and `th-pdpa-2019.yaml`. They hold only the rules the example needs, not the full laws. Every Thailand rule carries `verified: unofficial_translation`, and the pack header says the Thai Royal Gazette text has not been read.

## Part 4: Checks per obligation type

A check is a small, named test that turns artifacts into evidence. Checks know nothing about any law. A rule in a pack lists the checks it needs and says how their results combine. The same check (for example `retention.db_age_sample`) serves GDPR, Vietnam and Thailand rules with different parameters.

Each check returns one of four values: `found` (evidence that the control exists), `missing` (evidence that it does not, such as a store with no TTL and old rows), `unclear` (some evidence, not enough), or `not_run` (the collector could not reach the artifact). Only `found` and `missing` can drive *passed* or *failed*. `unclear` and `not_run` always lead to *needs review*, and the report says why.

| Core type | Checks | Technique | Can it reach *passed* alone? |
|---|---|---|---|
| lawful_basis | `purpose.inventory_complete`, `purpose.basis_recorded` | Inventory query (Rego); documents | No. Choosing a ground is a legal judgement; the tool checks that one is recorded per purpose |
| notice | `notice.shown_before_submit`, `notice.items_present` | Headless browser capture of the form flow; item list from the pack matched against the notice text | Yes for presence and timing; the quality of the wording goes to review |
| consent | `consent.capture_at_point`, `consent.record_persisted`, `consent.withdraw_path`, `consent.not_preticked` | Browser capture; Semgrep for the write of a consent record; DB schema | Yes, when the pack's form requirements are all checkable |
| data_subject_rights | `dsr.endpoint_exists`, `dsr.workflow_sla`, `dsr.deletion_reaches_all_stores` | Code and routes; ticket or workflow config; inventory join of stores per category | Partly: SLA settings can pass; whether deletion reaches backups usually needs review |
| security | `sec.encryption_at_rest`, `sec.public_buckets`, `sec.access_policy` | IaC and cloud config parsers | Yes for config facts; "appropriate" measures go to review |
| breach_notification | `breach.runbook_present`, `breach.deadline_matches_pack`, `breach.alerting_wired` | Document check against the pack's `deadline_hours` and trigger; alerting config | Yes for the process; whether a given incident needed notice is never decided by the tool |
| cross_border_transfer | `xfer.store_region`, `xfer.observed_destinations`, `xfer.vendor_country`, `xfer.mechanism_recorded`, `xfer.dossier_filed` | IaC regions; mitmproxy log of outbound hosts; vendor list; documents | Fails on an unrecorded transfer; a recorded ground or exemption goes to review |
| retention | `retention.ttl_configured`, `retention.deletion_job`, `retention.db_age_sample`, `retention.rejected_candidate_deletion_path` | IaC lifecycle rules; scheduled jobs in code; SQL count of rows older than the period | Yes when the pack sets a fixed rule (Vietnam Art 25(1)(c)); otherwise the period itself goes to review |
| records_of_processing | `ropa.present`, `ropa.fields_complete`, `ropa.matches_inventory` | Document parse; diff against discovered categories and flows | Yes for completeness and match |
| dpo | `dpo.declared`, `dpo.qualifications_recorded` | Questionnaire; documents | Yes for declaration; qualifications go to review |
| impact_assessment | `dpia.present`, `dpia.covers_processing`, `dpia.filed` | Documents; inventory triggers (automated decisions, sensitive data) | No. Whether an assessment is adequate is a judgement |
| automated_decision_making | `adm.solely_automated_path`, `adm.human_review_step`, `adm.contest_channel`, `adm.risk_classification_document` | Semgrep for code paths where a model score leads to a status change with no human step; UI capture | Fails on a solely automated rejection with no safeguard; otherwise review |
| sensitive_data | `sens.columns_detected`, `sens.ground_recorded`, `sens.consent_explicit` | Presidio on samples; schema names; pack mapping of categories | Fails when sensitive data has no recorded ground; the ground's validity goes to review |
| children_data | `child.age_field`, `child.guardian_flow` | Schema; UI capture | Yes for presence of the flow |
| processor_contract | `proc.vendor_has_contract` | mitmproxy destinations joined with the contract register | Fails on a vendor receiving data with no contract record |

**Example of a Semgrep taint rule** used by `adm.solely_automated_path`. It flags a candidate status change that is fed by a screening score in the same function. A cross-function flow needs the Pro engine, CodeQL or user confirmation, as Part 2 explains.

```yaml
rules:
  - id: ltc-adm-auto-reject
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

The report has one section per law in scope and one row per rule. Every row shows the result, the article, the evidence or the gap, the question for a lawyer where there is one, and how the cited text was checked. The full schema is in `schemas/report-format.yaml`. The tool writes JSON as the source of truth, an HTML view for people, and SARIF for code-level findings, so that findings appear in a developer's normal code-scanning view.

```yaml
report:
  run: {tool_version, packs: [{id, version_of_text, sign_off_status}], inventory_hash, date}
  scope_decisions:
    - {pack: eu-gdpr, applies: needs_review, reason: "Job ads target Germany; Art 3(2)(a) targeting test", citation: "Art 3(2)(a)"}
  findings:
    - rule_id: vn-pdpl-2025/A25-1-c
      law: Vietnam Law 91/2025/QH15
      article: "Art. 25(1)(c)"
      core_obligation: retention
      result: failed
      evidence: [{fact_id: store.pg_main.ttl, locator: "infra/rds.tf:4", excerpt: "no lifecycle rule"}]
      gap: "Rejected candidates' records have no deletion path and no recorded candidate agreement."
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

**The system.** HireFlow is a made-up recruitment platform run by a small company headquartered in Vietnam. It posts job ads aimed at Vietnam, Thailand and Germany. It collects CVs, contact details, interview notes, assessment scores, ID document scans, a health declaration and background-check results. CVs are stored in object storage in Singapore (ap-southeast-1); the main database runs in Frankfurt (eu-central-1). A US-based CV-parsing service screens CVs, and code at `svc/screening.py:142` rejects candidates whose score is below 0.4 with no human step. The apply form has a consent checkbox, but no table stores the consent. Nothing deletes rejected candidates' data. The inventory is in `examples/hr-recruitment-inventory.yaml`.

**Scoping.** Vietnam applies through the head office; under Art 38(2) the company is a small enterprise, but it directly processes sensitive data (health, and possibly criminal data), so the five-year opt-out from Art 21, 22 and 33(2) does not apply. GDPR gets *needs review*: there is no EU establishment, but ads aimed at Germany raise the Art 3(2)(a) targeting question, and with it the Art 27 representative. Thailand gets *needs review* because the s.5 para 2 text for controllers outside Thailand was not read.

**Results for the five scenarios.**

| Scenario | GDPR | Vietnam | Thailand (unofficial translation) |
|---|---|---|---|
| Retention of rejected candidates' CVs | **Needs review.** Art 5(1)(e) sets no fixed period. Question: "What period is necessary for rejected candidates' CVs, and why?" A missing deletion job is reported as a gap. | **Failed.** Art 25(1)(c) requires deletion when the candidate is not hired, unless agreed. Evidence: no TTL in `infra/rds.tf:4`, no deletion job, no agreement record. | **Needs review.** s.33(1) gives an erasure right when data is no longer necessary; no fixed period found in the sections read. |
| Notice at the point of application | **Failed** if the browser capture shows no notice before submit; Art 13 requires it "at the time when personal data are obtained". | **Needs review.** The notice article was not read in the official text; the rule is a placeholder. | Same check as GDPR under s.23 ("prior to or at the time of such collection"). |
| Consent at application | **Needs review.** Consent in recruitment raises the question whether it can be freely given; other Art 6(1) grounds may fit. Art 88 leaves employment rules, including recruitment, to Member State law. | **Failed.** Art 25(1)(b) requires the candidate's consent. The checkbox exists but no consent record is stored, so consent cannot be shown. | **Needs review.** s.24 lists grounds without consent; s.19 sets the consent form. |
| Automated CV screening | **Failed.** Art 22(1) and 22(3): a solely automated rejection with no human intervention, no way to give a view or contest. Art 35(3)(a) DPIA trigger fires; DPIA missing. | **Failed** for Art 30(4): no document classifies the AI processing by risk level. Human-review duties not found in the parts read. | **Needs review.** No equivalent provision found in the sections read. |
| Background checks | **Needs review.** Art 10 allows criminal data processing only "under the control of official authority or when ... authorised by Union or Member State law". Question: "Which law authorises this check for this role?" | **Needs review.** Decree 356 Art 4(1)(g) names crime data "collected and stored by law enforcement agencies"; whether the employer's copy falls in it is a legal question. Health declaration: **Failed** under Art 26(1)(a) if no consent record exists. | **Needs review.** s.26 puts criminal records among sensitive data needing explicit consent unless an exception applies. |
| Transfer to cloud and vendors abroad | **Needs review** if GDPR applies: data leaves for the US vendor; no transfer ground recorded, so the gap is reported, but the choice of ground is for review. | **Failed** if no dossier is on file: Decree 356 Art 17(1) treats storage on foreign servers as a transfer, and Art 18(4) gives 60 days to file. The Art 17(3)(d) exemption for cross-border HR management goes to review: "Does it cover job applicants, or only employees?" | **Needs review** under s.28: depends on the destination's standard or an exception. |

The example shows the main design claim. One inventory and one set of checks produce different results per law, and each difference traces to a difference in the text: a fixed deletion rule in Vietnam against a necessity test in GDPR, a consent requirement in Vietnam against a choice of grounds in GDPR, and an AI-specific duty in Vietnam against an automated-decision right in GDPR.

## Part 6: Validation that does not rely on the builder

The people who write the rules cannot be the only ones who judge them. Validation has four parts, and a pack is released only when all four pass.

**1. Reference systems with planted violations.** The benchmark has a few small open-source reference systems: the HR recruitment platform, an online shop and a clinic booking app. Each starts as a clean baseline that a lawyer has reviewed. Variants are then made by mutation: each mutation operator plants one violation tied to one rule, such as removing a deletion job, moving a bucket to another region, dropping the consent write, or replacing a human review step with an automatic status change. A ground-truth file records, for each variant and each law, the expected result per rule. Mutations are written by someone other than the rule author, and the rule author does not see the ground truth before the run.

**2. Metrics per rule.**

| Metric | What it measures | Release gate (proposed) |
|---|---|---|
| False pass rate | *passed* on a variant where a violation was planted | 0 on the benchmark; any false pass blocks release |
| Recall on *failed* | Planted violations the rule reports as *failed* or *needs review* | At least 0.9 per rule |
| Precision on *failed* | *failed* results that match a planted violation | At least 0.9 per rule |
| Review rate | Share of results that are *needs review* on the clean baseline | Reported, no gate; a rising rate means checks are too weak |
| Coverage | Share of rules that reached a result other than `not_run` | Reported per collector |

The gate numbers are proposals for the project to set; they are not drawn from any standard.

**3. Lawyer sign-off per pack.** Two lawyers or DPOs qualified in the jurisdiction label a sample of findings without seeing the tool's result. Agreement between them is measured (for example with Cohen's kappa) before their labels are compared with the tool's. Each reviewer also checks every `citation.quote` against the official text and changes its `verified` status. The pack's `sign_off` block records who signed, their role, the date and the scope.

**4. Differential test across laws.** The same variant runs under all three packs. The test fails when results differ between two laws and the difference cannot be traced to a parameter or clause that differs between their packs, or when results match where the packs differ. In the HR example, the retention variant must give *failed* under Vietnam and *needs review* under GDPR; a *failed* under GDPR would mean the rule reads a fixed period into Art 5(1)(e) that the text does not contain.

**Regression.** Every confirmed false result becomes a new variant in the benchmark, so it stays fixed. When a law changes, the old pack version stays in the repository and the benchmark runs against both versions to show what changed.

## Verification log and open items

**Checked against official texts on 2026-12-14.**

- GDPR, EUR-Lex, OJ L 119, 4.5.2016 (EUR-Lex lists the consolidated version of 04/05/2016 and says "This act has been changed"): Art 2(1), 3(1)-(3), 5(1)(e), 6(1) opening, 9(2)(b), 10, 12(3), 13(1)-(2) openings, 22(1) and (3), 27(1), 30(5), 33(1), 35(1)-(3)(a), 37(1)(a)-(b), 45(1) opening, 88(1).
- Vietnam Law 91/2025/QH15, Công báo No. 971+972, 24-7-2025 (issued 26 June 2025, in force 1 January 2026): Art 21(3)-(7), 23 to 39 in full.

**Read in a secondary form, to be rechecked.**

- Decree 356/2025/NĐ-CP: read through an automated text extraction of the Ministry of Justice file (vbpl.moj.gov.vn), which returned short excerpts and summaries, not full verbatim clauses. Covers Art 4(1), 5(2)-(4), 12(4), 13(2), 17(1) and (3), 18(4)-(5), 28(1), 41, 42(1). Issue date 31 December 2025 and effective date 1 January 2026 come from the same extraction.
- Thailand PDPA B.E. 2562: every section cited (5, 19, 23, 24, 26, 28, 30, 33, 37(4), 39, 41) comes from an English text marked "(Unofficial Translation)" on every page, hosted by Mahidol University. The Thai text in the Royal Gazette was not read. Subordinate rules of the Personal Data Protection Committee were not read.

**Not verified.**

- Vietnam Law 91 Art 1 to 20, 21(1)-(2) and 22, including scope, definitions, rights, consent rules, exceptions to consent, cross-border transfer and the impact-assessment dossier. Only an unofficial English text was seen; the gazette viewer would not load those pages.
- GDPR articles marked "not checked" in Part 3 (consent conditions, security, children, processor, transfer grounds other than Art 45(1)), and whether any 2025-2026 amendment changed GDPR.
- Whether Catala has a Python backend, and CodeQL's licence terms for private code.
- The Semgrep rule and all Rego in this document are design sketches and have not been run.

**Tools checked against their own documentation on 2026-12-14.** Semgrep taint mode (docs.semgrep.dev), Presidio Analyzer (Data Privacy Stack docs), mitmproxy addons (docs.mitmproxy.org), OPA policy language (openpolicyagent.org), LegalRuleML Core 1.0 (OASIS), Catala (GitHub README), DPV 2.1 GDPR extension and EU legal index (w3c-cg.github.io). CodeQL was checked only for the existence of a Python taint-tracking library.

**Decisions for the project owner.**

1. Runtime rule language: Rego as the engine with LegalRuleML-style modalities (this design), or Catala first once a Python backend is confirmed.
2. A namespace for Vietnam and Thailand article concepts, since DPV 2.1 has none.
3. Whether to rely on Semgrep's open-source engine only (one-function taint), or support Semgrep Pro or CodeQL for cross-file flows.
4. Who signs off each pack: two qualified reviewers per jurisdiction are proposed.
5. The release gate numbers in Part 6.

