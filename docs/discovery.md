# Discovery

Discovery is the first step: `evidex discover` reads a system's own files and writes a draft inventory, the list of personal data the system holds, where it goes and why. It then lists the short questions that only a person can answer. The answers go back in as facts confirmed by that person.

This page explains in detail what the tool reads and how. It is for developers and reviewers. For the steps alone, see [Check your own system](your-system.md). Terms are explained in [Words used in Evidex](glossary.md).

A few technical words on this page: *DDL* is the SQL that creates database tables. An *ORM model* is a Python class that describes a database table (SQLAlchemy and Django use them). *Provenance* is the record of where a fact came from. The tool reads Python files with Python's own `ast` module, which reads code without running it.

```sh
evidex discover --name HireFlow \
  --ddl db/schema.sql \
  --models app/models \
  --code app --iac infra --ui app/templates \
  --store main_db \
  -o inventory.yaml --questions questions.yaml

# answer the questions in answers.yaml, then run again with the answers
evidex discover --name HireFlow --ddl db/schema.sql --models app/models \
  --code app --iac infra --ui app/templates --store main_db \
  --answers answers.yaml -o inventory.yaml --questions questions.yaml
```

## What it reads

| Source | Option | What it finds | Where the fact is recorded as coming from |
|---|---|---|---|
| SQL files | `--ddl FILE` | `CREATE TABLE` columns and `ALTER TABLE ... ADD COLUMN` | `schema`, `file:line (table.column)` |
| SQLite database | `--sqlite FILE` | tables and columns, opened read-only | `schema`, `file:table.column` |
| Running PostgreSQL database | `--postgres CONN` | tables and columns from the database's catalogue, in a read-only transaction; the rest of its structure goes into the live record ([Live sources](live-sources.md)) | `schema`, `postgresql://host:port/db/schema (table.column)` |
| ORM models | `--models PATH` | SQLAlchemy `Column` / `mapped_column` and Django `models.*Field`, read with `ast`, never imported | `code`, `file:line (table.column)` |
| Python code | `--code PATH` | outside calls, score-based rejections and deletion jobs (see below), read with `ast`, never run | `code`, `file:line` |
| Terraform | `--iac PATH` | storage and databases on AWS, Google Cloud and Azure: region and country, public access, encryption at rest, expiry rules | `iac`, `file:line` |
| HTML templates | `--ui PATH` | forms, the fields they collect, and whether the page links to a privacy notice | `ui`, `file:line` |
| Running website | `--site URL` | the same from the pages a visitor sees (GET only, same host, follows robots.txt); content and form data sent to other sites as flows; cookies, security headers and HTTPS in `web_checks` ([Live sources](live-sources.md)) | `ui` or `traffic`, `page-address:line` |

Each schema source is its own store unless `--store ID` says they are all the same database seen several ways. A Terraform resource with the same name as that store adds its settings to that store.

## The readers

The code, infrastructure and template readers fill in what the questions would otherwise ask. Each finding is a lead with `confirmed_by: null`, exactly like a column-name guess, until a person confirms it.

- **Outside calls** (`flows`): calls through `requests`, `httpx`, `urllib` or `aiohttp`, or a client's `get`/`post`/... method, to an address written in the code (a literal, a constant, an f-string, `+`, `urljoin` or `.format`). Local and private-network addresses are skipped. The fields in the payload, or the function's parameters, become data categories.
  - The reader follows names across functions and files: a constant imported from a settings module (also with relative imports), a settings class attribute, the default of `os.getenv(NAME, default)`, and a helper that takes the address or the payload as an argument. It goes up to four calls back to the place where the address and the data meet, and the finding points to that line. A client such as `httpx.Client(base_url=...)` kept on `self` in `__init__` is followed too, so `self.client.post("/send", ...)` gets the base address.
  - An outside call whose address it cannot work out (read from an environment variable with no default, from an object it cannot follow, or through more than four calls) is not dropped. It goes to `coverage.not_seen` as "an outside call whose address the reader could not work out: file:line" with the reason, and the recipients question lists it for a person to answer.
  - A score that is compared inside a helper function (`if not passes(app): app.status = "rejected"`) counts as a score-based rejection; the decision says which helper.
- **Score-based rejections** (`automated_decisions`): an `if` that compares a score, rating, rank, probability or match and, in that branch, sets a status to something like rejected, or calls `reject`, `decline` or `disqualify`. If the branch also mentions review, a queue, a recruiter or an approval, the human step is left unknown; otherwise it is recorded as absent.
- **Deletion jobs** (`deletion_jobs`): `delete`, `purge` or `truncate` calls, and `DELETE` or `TRUNCATE` statements, on a table the schema shows, with the age from a `timedelta`. The tables show which data categories each job deletes.
- **Infrastructure** (`stores`): Terraform resources `aws_s3_bucket` (with its separate ACL, policy, public access block, encryption and lifecycle resources), `aws_db_instance`, `aws_rds_cluster`, `google_storage_bucket` (with IAM and ACL resources), `google_sql_database_instance`, and `azurerm_storage_account` with its containers. Regions map to countries through `src/evidex/core/regions.yaml`, which leaves out locations that span several countries and is not yet checked against the providers' current lists. Settings left out take the provider's documented default, and the inventory says so: S3 has encrypted new objects by default since January 2023; RDS is unencrypted and private unless set.
- **Forms** (`collection_points`): every `<form>` in an HTML template, its fields (hidden fields, buttons and tokens left out) and whether the page links to a privacy notice. The reader follows `{% extends %}` and `{% include %}` to the layout, so a footer link counts. If a layout it needs is missing, the reader records that it could not tell.

A reader never overwrites a value that is already known, never clears a fact, and never decides that data is personal: a bucket found only in Terraform has `holds_personal_data: null` until someone says what it holds.

## How columns become data categories

Column names are split into words and matched against the law-neutral catalogue in `src/evidex/core/data_categories.yaml` (28 categories, such as `contact_details`, `government_id`, `health`, `criminal_record`, `cv_document`, `assessment_result`). The longest match wins, so `tax_id` is a government ID and not financial data. A bare `name` counts only in a table about people.

A name match is a lead, not a finding: it is marked `medium`, or `low` for generic words such as `notes` or `score`, and `confirmed_by: null`. Whether a category is sensitive is never decided here. Each rule pack maps categories to its own law's classes.

Columns that no rule matched are listed in `coverage.unclassified_columns`. Nothing proves that they hold no personal data.

## Looking at values (optional)

`--sample N` reads up to N values from each text column of a SQLite or PostgreSQL database, inside the environment where `evidex` runs. A detector looks at them and `evidex` keeps only counts of what it found. No value is written to the inventory, the questions or anywhere else, and the tests check this.

- `--detector patterns` (default): e-mail addresses, phone numbers, payment card numbers (Luhn check), IBANs (mod-97 check) and IPv4 addresses. Standard library only.
- `--detector presidio`: Microsoft Presidio Analyzer, an optional add-on. Install it with `pip install -e ".[presidio]"` and install a spaCy language model yourself, for example `python -m spacy download en_core_web_sm`. Evidex uses that small model (about 15 MB once installed) unless you pass `--spacy-model`; Presidio's own default is a large one (several hundred MB). Evidex never lets Presidio download anything while it runs: a missing model stops with a message saying how to install it, and Evidex tells Presidio to use the bundled list of web domains instead of fetching one from the internet. Names, places and nationalities found by Presidio's language model count only when at least half of the sampled values agree. No column values are sent anywhere.

Sample only with the company's agreement. Finding nothing in a sample never clears a column.

## The questions

The tool asks only what it cannot see, in one question per topic, without naming any law:

- where the company is established, whether it is controller or processor, which countries it aims at, its size, and whether it has a DPO
- whose data the system holds, where they live, and whether any could be children
- what each purpose is, which data it uses and what legal reason it relies on
- how long each kind of data is kept and what deletes it
- where each database is hosted and whether it is stored encrypted
- which outside services receive data, where, and what legal safeguard covers sending it there
- whether any decision about a person is made without a person involved
- for each thing a reader found, only what the files cannot show: the country and arrangement behind an outside call, the effect of a decision and whether it can be contested, what a bucket holds
- which of the readers' findings are wrong (`confirm_findings`)
- which of the column-name guesses are wrong

The answers file names who answered and when. Every answer becomes a fact with source `user_answer` and `confirmed_by` set to that person. Rejecting a guess removes it; every guess not rejected becomes confirmed. A collector can add a fact but never clear one. Only a person can.

```yaml
answered_by: Jane Doe (DPO)
answered_on: 2026-12-14
answers:
  org.establishments: [{country: DE, role: head_office}]
  org.role: controller
  retention:
    cv_document: {period: "6 months after the application is closed", deleted_by: "nightly cleanup job"}
  confirm_categories:
    reject: ["db/schema.sql:33 (health_declarations.medical_notes)"]
  flow.cvparse.example: {vendor: CV-parsing service, destination_country: IN, mechanism: null}
  confirm_findings:
    reject: ["store:cv_bucket"]   # a bucket policy outside these files blocks public reads
```

`confirm_findings` works like `confirm_categories`: each item it lists can be rejected by its key (`store:ID`, `flow:ID`, `decision:ID`, `job:ID`, `form:ID`), and every item not rejected becomes confirmed by the person who answered. Rejecting a finding removes it; for a store the person has described, the rejection instead makes the reader's settings unknown again. In evaluation, a failure that rests on an unconfirmed finding goes to review, with the gap named.

Both questions also take a listed form, `{confirm: [...], reject: [...]}`, that names each item. Each item is written without its line number, as `job:cleanup.run: deletes from cv_files (data: cv_document; after 183 days)`. Only the items listed are confirmed, and an item whose finding has changed no longer matches, so its question opens again. [Automatic runs](automatic-runs.md) use only this form.

Unanswered questions stay in `coverage.open_questions`. When the rules are checked, a rule that needs one of those facts goes to review.

## What discovery cannot see yet

`coverage.not_seen` lists what discovery cannot see in every inventory. With the readers on, the list is: outside calls whose address is set only when the system runs (settings files, environment variables) or passes through more than four calls (each one is listed by file and line), code in languages other than Python, network traffic, Terraform modules and state, infrastructure the reader does not know or that was changed by hand, pages built by JavaScript, consent boxes and privacy links worded in ways the reader does not recognise, documents, and anything outside the scanned paths. The code reader follows names and arguments, not every value through the program: data that is stored and read back later, passed through a queue, or built in a loop is not followed, so a flow can still be missed. Without a reader for a source, its whole area is listed as not seen and the questions cover it.

Each reader also publishes a fixed list of what it cannot see, in [`blind_spots.yaml`](../src/evidex/core/blind_spots.yaml). Every report copies the list for each reader that ran, under "What each reader cannot see". A reader with no list still gets an entry, which says that what it did not report is unknown. A test fails if a reader in the code has no list, so a new reader cannot ship without one.

The planned next collectors are Semgrep taint rules for cross-function flows, traffic capture, headless browser capture of rendered pages, and document upload.
