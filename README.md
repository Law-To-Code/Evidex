# ltc-comply

`ltc` is an open-source Python tool that a company runs on its own software system. It reads the system (code, database schema, infrastructure config, test-run traffic, the deployed UI and the company's documents), builds a data inventory, and reports, law by law and rule by rule, what it found against each data protection obligation.

It is built to take any data protection law. A jurisdiction-neutral core defines the obligation types, and each law is a versioned rule pack. GDPR is the first pack. Vietnam (Law 91/2025/QH15 with Decree 356/2025/NĐ-CP) and Thailand (PDPA B.E. 2562) follow, to test that the core holds.

> [!IMPORTANT]
> **Evidence, not legal advice.** The report is evidence for a lawyer or data protection officer to assess. A *passed* result means the tool found evidence of a control. It does not mean the system complies with any law, and nothing the tool produces is legal advice. See [DISCLAIMER.md](DISCLAIMER.md).

## Status

Pre-alpha, past step 5 of the [roadmap](docs/roadmap.md). The repository has the formal schemas, the core obligation types, a law-neutral check catalogue, the first GDPR pack (five rules, **not signed off**: its quotes were compared with EUR-Lex by machine and still need a person's check), and discovery: `ltc discover` reads SQL schemas, SQLite databases and ORM models, finds personal data, reads Python code, Terraform files and HTML templates for outside calls, automated rejections, deletion jobs, storage settings and forms, and asks short questions for what it cannot see (see [docs/discovery.md](docs/discovery.md)), and evaluation: `ltc evaluate` runs the GDPR rules through Open Policy Agent and writes a JSON report with an HTML view (see [docs/evaluation.md](docs/evaluation.md)). Because the pack is not signed off, every row of the report says so. A made-up recruitment platform with planted violations ([benchmark/hireflow](benchmark/hireflow/README.md)) checks on every change that the tool catches each one and fails nothing else; its labels still need a lawyer's review.

## How it works

```mermaid
flowchart LR
  A[1. Scoping] --> B[2. Discovery]
  B --> C[3. Data inventory]
  C --> D[4. Pack loading]
  D --> E[5. Evaluation]
  E --> F[6. Report]
```

1. **Scoping** asks only what the code cannot show: where the company is established, whether it acts as controller or processor, which countries' people it targets, its size class, and whether children's data is in play.
2. **Discovery** reads the company's own artifacts. Each collector writes facts into the inventory.
3. **The inventory** keeps, for every fact, where it came from (file and line, table and column, network trace, screenshot or the user's answer), which collector found it, a confidence level and whether a person confirmed it.
4. **Pack loading** picks the packs for the laws in scope, in the version in force on the run date.
5. **Evaluation** runs each rule's checks against the inventory. Rules are written as Rego and run by Open Policy Agent.
6. **The report** is JSON as the source of truth, with HTML for people and SARIF for code-level findings.

### Four results, never yes/no

| Result | Meaning |
|---|---|
| `passed` | Evidence of the control was found, and the evidence is listed. |
| `failed` | The article and the exact gap. |
| `needs_review` | A question for a lawyer. It is not a soft failure. |
| `not_applicable` | The reason the rule does not apply. |

The tool never returns `passed` where the law's condition needs a legal judgement, such as a balancing test, "unlikely to result in a risk" or whether a ground is adequate. The report schema enforces the shape of each result: a `passed` row must list evidence, a `failed` row must state the gap, and a `needs_review` row must carry its question.

### Citations carry their status

Every rule cites the exact article and clause, quotes the text in the source language, and records how that text was checked: `official_text`, `unofficial_translation`, `text_extraction` or `unverified`. A pack carries a `sign_off` block that stays empty until a lawyer qualified in that jurisdiction signs it. An unsigned pack can run, but every finding it produces says so.

## Repository layout

```
src/ltc/
  core/          jurisdiction-neutral obligation types (obligation_types.yaml) and result enums
  schemas/       JSON Schemas: inventory, rule pack, report (plus shared definitions)
  scope/         short questions for what discovery cannot see, and applying the answers
  discover/      collectors: SQL schemas, SQLite, ORM models, value sampling
  inventory/     inventory loading and reference checks
  packs/         rule-pack loading and binding to the core
  eval/          law-neutral checks, the OPA runner and the fixed-order combiner
  bench/         benchmark runner: precision and recall per rule against planted violations
  report/        report validation and the HTML view (SARIF later)
  cli.py         `ltc` command line
packs/           shipped rule packs: one YAML file per law version, with its Rego logic beside it
examples/        example inventories (HireFlow, a made-up HR recruitment platform)
benchmark/       made-up systems with planted violations, and the cases that score the tool
docs/design/     the design document and its design-stage sketches
tests/           pytest suite and fixtures
```

## Quick start

Requires Python 3.10 or later, and [Open Policy Agent](https://www.openpolicyagent.org/docs/latest/#running-opa) 1.x on `PATH` for `ltc evaluate`.

```
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest
ltc validate inventory examples/hireflow/inventory.yaml
ltc validate pack packs/eu-gdpr.yaml
ltc discover --name Demo --ddl tests/fixtures/discover/hr_schema.sql -o inventory.yaml --questions questions.yaml
ltc discover --name HireFlow --ddl benchmark/hireflow/app/db/schema.sql --store hireflow_db \
  --code benchmark/hireflow/app --iac benchmark/hireflow/infra --ui benchmark/hireflow/app/templates \
  -o hireflow.yaml --questions hireflow-questions.yaml
ltc evaluate --inventory inventory.yaml --pack packs/eu-gdpr.yaml -o report.json --html report.html
ltc benchmark benchmark/hireflow
```

Without OPA, the tests that need it are skipped; set `LTC_REQUIRE_OPA=1` to make them fail instead (CI does).

## Design

The full design, including the HR recruitment worked example and the validation plan, is in [docs/design/design.md](docs/design/design.md). The design-stage schema sketches and the three excerpt packs (GDPR, Vietnam, Thailand) are in [docs/design/sketches/](docs/design/sketches/). The excerpt packs are drafts for the worked example and are not shipped packs.

Two changes from the sketches were made when the schemas were formalised:

- The inventory's `sensitive` flags are keyed by rule-pack id (for example `eu-gdpr: true`) instead of fixed `gdpr`, `vn` and `th` fields, so that no law is built into the inventory format.
- Report rows carry `pack_signed_off` and, for `not_applicable`, a `not_applicable_reason`, and every report starts with the three reading rules.

## Licensing (proposed, not yet confirmed)

The proposed split is:

- **Code** under the [Apache License 2.0](LICENSE).
- **Rule packs** (files in `packs/`) under [Creative Commons Attribution 4.0 International](LICENSES/CC-BY-4.0.txt), so that others can reuse the legal mappings with credit.

The project owner has not yet confirmed this choice. The licence files are in place so the split is visible, and they will be changed if a different choice is made. The repository stays private until the first GDPR rules have been reviewed by a second lawyer.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: a rule change needs a citation with its checked status, and a pack is released only after lawyer sign-off and a passing benchmark.
