# Discovery (roadmap step 3)

Discovery reads a system's own artifacts and writes a draft data inventory. It then lists the short questions that only a person can answer. The answers go back in as facts confirmed by that person.

```sh
ltc discover --name HireFlow \
  --ddl db/schema.sql \
  --models app/models \
  --store main_db \
  -o inventory.yaml --questions questions.yaml

# answer the questions in answers.yaml, then run again with the answers
ltc discover --name HireFlow --ddl db/schema.sql --models app/models --store main_db \
  --answers answers.yaml -o inventory.yaml --questions questions.yaml
```

## What it reads

| Source | Option | What it finds | Provenance |
|---|---|---|---|
| SQL files | `--ddl FILE` | `CREATE TABLE` columns and `ALTER TABLE ... ADD COLUMN` | `schema`, `file:line (table.column)` |
| SQLite database | `--sqlite FILE` | tables and columns, opened read-only | `schema`, `file:table.column` |
| ORM models | `--models PATH` | SQLAlchemy `Column` / `mapped_column` and Django `models.*Field`, read with `ast`, never imported | `code`, `file:line (table.column)` |

Each source is its own store unless `--store ID` says they are all one database seen several ways.

## How columns become data categories

Column names are split into words and matched against the law-neutral catalogue in `src/ltc/core/data_categories.yaml` (28 categories, such as `contact_details`, `government_id`, `health`, `criminal_record`, `cv_document`, `assessment_result`). The longest match wins, so `tax_id` is a government ID and not financial data. A bare `name` counts only in a table about people.

A name match is a lead, not a finding: it is marked `medium`, or `low` for generic words such as `notes` or `score`, and `confirmed_by: null`. Whether a category is sensitive is never decided here. Each rule pack maps categories to its own law's classes.

Columns no rule matched are listed in `coverage.unclassified_columns`. They are not proven to hold no personal data.

## Looking at values (optional)

`--sample N` reads up to N values from each text column of a SQLite database, inside the environment where `ltc` runs. A detector looks at them and `ltc` keeps only counts of what it found. No value is written to the inventory, the questions or anywhere else, and the tests check this.

- `--detector patterns` (default): e-mail addresses, phone numbers, payment card numbers (Luhn check), IBANs (mod-97 check) and IPv4 addresses. Standard library only.
- `--detector presidio`: Microsoft Presidio Analyzer. Install with `pip install "ltc[presidio]"` and a spaCy model, then pass `--spacy-model en_core_web_sm` (or leave it out for Presidio's default, `en_core_web_lg`). Names, places and nationalities found by Presidio's language model count only when at least half of the sampled values agree. Presidio's URL recogniser tries to download the public suffix list from publicsuffix.org on first use and falls back to a bundled copy when it cannot. No column values are sent.

Sample only with the company's agreement. Finding nothing in a sample never clears a column.

## The questions

The tool asks only what it cannot see, in one question per topic, without naming any law:

- where the company is established, whether it is controller or processor, which countries it aims at, its size, and whether it has a DPO
- whose data the system holds, where they live, and whether any could be children
- what each purpose is, which data it uses and what ground it relies on
- how long each kind of data is kept and what deletes it
- where each database is hosted and whether it is encrypted at rest
- which outside services receive data, where, and under what transfer arrangement
- whether any decision about a person is made with no human involved
- which of the column-name guesses are wrong

The answers file names who answered and when. Every answer becomes a fact with source `user_answer` and `confirmed_by` set to that person. Rejecting a guess removes it; every guess not rejected becomes confirmed. A collector can add a fact but never clear one. Only a person can.

```yaml
answered_by: Jane Doe (DPO)
answered_on: 2026-12-14
answers:
  org.establishments: [{country: VN, role: head_office}]
  org.role: controller
  retention:
    cv_document: {period: "6 months after the application is closed", deleted_by: "nightly cleanup job"}
  confirm_categories:
    reject: ["db/schema.sql:33 (health_declarations.medical_notes)"]
```

Unanswered questions stay in `coverage.open_questions`. In step 4, a rule that needs one of those facts goes to review.

## What discovery cannot see yet

`coverage.not_seen` lists it in every inventory: data flows in code or network traffic, storage settings in infrastructure code, the user interface, documents, and anything outside the scanned paths. These are the planned collectors (Semgrep taint rules, IaC parsers, mitmproxy, headless browser capture, document upload). Until they exist, the questions cover the same ground.
