# Check your own system

This page runs `evidex` on your own system, in four steps. Try the [Quickstart](quickstart.md) first, so you know what the output looks like.

`evidex` only reads. It opens databases read-only and sends nothing anywhere. With `--postgres` it connects to the one database you name, and with `--site` to the one website you name, and to nothing else.

## 1. Point the tool at your files

Run `evidex discover` with the parts of your system you have. Give at least one:

| Option | What to give it | What the tool looks for |
|---|---|---|
| `--ddl FILE` | an SQL file that creates your tables | columns that hold personal data |
| `--sqlite FILE` | a SQLite database | the same, from the database itself |
| `--postgres CONN` | a running PostgreSQL database you run (read-only; see [Live sources](live-sources.md)) | the same, from the live database, plus who may read each table |
| `--models PATH` | Python database models (SQLAlchemy or Django) | the same, from the models |
| `--code PATH` | your Python code | outside services that receive data, decisions made by code, jobs that delete data |
| `--iac PATH` | your Terraform files | where data is stored, and whether it is encrypted or open to anyone |
| `--ui PATH` | your HTML pages or templates | forms, and whether they link to a privacy notice |
| `--site URL` | a running website you run (reads pages only; see [Live sources](live-sources.md)) | the same as `--ui`, from the pages a visitor sees, plus cookies set before consent, security headers, HTTPS and content loaded from other sites |

You can repeat an option for more files or folders. For example:

```sh
evidex discover --name "My HR app" \
  --ddl db/schema.sql --code app --iac infra --ui app/templates \
  -o inventory.yaml --questions questions.yaml
```

If your SQL file, models and Terraform all describe the same database, add `--store main_db` so the tool treats them as one database. Use the database's name from Terraform. When the tool sees a database in your SQL or models and another in your Terraform, it prints a note suggesting `--store`, because it cannot tell on its own whether they are the same.

The tool writes two files:

- `inventory.yaml`: the list of personal data it found, where it goes and why. Each fact says where the tool found it (file and line). A fact with `confirmed_by: null` is something the tool read and nobody has confirmed yet.
- `questions.yaml`: what only a person at your company can answer.

## 2. Answer the questions

Open `questions.yaml`. Each question has an `id`, the question itself, and an `example_answer` that shows the shape of the answer.

Write your answers in a new file, for example `answers.yaml`. Put your name, today's date, and each answer under its question's `id`:

```yaml
answered_by: Jane Doe (Data Protection Officer)
answered_on: 2026-12-14
answers:
  org.establishments: [{country: DE, role: head_office}]
  org.role: controller
  retention:
    cv_document: {period: "6 months after the application is closed", deleted_by: "nightly cleanup job"}
  confirm_findings: none
```

Two questions are about what the tool found in your files:

- `confirm_findings` lists what the code, Terraform and HTML readers found. Answer `none` if all of it is right. To say a finding is wrong, list it under `reject`, for example `{reject: ["store:cv_bucket"]}`. Every finding you don't reject counts as confirmed by you.
- `confirm_categories` lists the kinds of personal data the tool guessed from column names. It works the same way.

For [automatic runs](automatic-runs.md), confirm each item by name instead of answering `none`, so that anything the tool finds later stays open until you have seen it. Each run writes the list for you in `answers-needed.yaml`.

A rule can only fail on facts a person has confirmed. Until you answer, findings that rest on unconfirmed facts go to review instead.

You don't have to answer everything at once. Unanswered questions stay open, and the rules that need them go to review.

## 3. Run discover again with your answers

Run the same command, adding `--answers`:

```sh
evidex discover --name "My HR app" \
  --ddl db/schema.sql --code app --iac infra --ui app/templates \
  --answers answers.yaml -o inventory.yaml --questions questions.yaml
```

It prints how many questions are still open. Repeat steps 2 and 3 until you have answered what you can.

## 4. Check the rules and read the report

```sh
evidex evaluate --inventory inventory.yaml --html report.html
```

This uses the GDPR rules in the repository. Open `report.html` in your web browser. [Read the report](quickstart.md#read-the-report) explains each part.

Options you may need:

- `--date YYYY-MM-DD` checks the law as it stood on that date. The default is today.
- `--pack FILE` uses another rule pack. Repeat it for more than one.
- `-o FILE` names the JSON report (default `report.json`).

## When something goes wrong

| Message | What to do |
|---|---|
| `OPA (Open Policy Agent), the program that runs the rules, was not found` | Run `evidex get-opa`, then `evidex doctor`. |
| `evidex: command not found` | Activate your virtual environment: `. .venv/bin/activate` (Windows: `.venv\Scripts\activate`). |
| `give at least one --ddl, --sqlite, --models, --code, --iac or --ui source` | Tell `evidex discover` which files to read. |
| `no rule pack given` | This install has no GDPR rule pack. Reinstall Evidex (`pip install -e .` in the repository folder), or pass `--pack packs/eu-gdpr.yaml`. |
| A message about your answers file | It names the question id and what is wrong. Compare your answer with that question's `example_answer`. |

Still stuck? Run `evidex doctor` and `evidex COMMAND --help`.

Next: [Words used in Evidex](glossary.md)
