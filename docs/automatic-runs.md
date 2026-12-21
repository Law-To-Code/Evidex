# Automatic runs

`evidex run` does the whole check in one command, so a schedule or a CI job can run it with nobody at the keyboard. It reads a settings file and does what you would otherwise type step by step:

1. **Discover.** It reads the files the settings name, and the running database and website when the settings name them, then adds the saved answers.
2. **Evaluate.** It checks the rules and writes `report.json`, `report.html` and `report.sarif`.
3. **Bundle.** It puts the evidence in a bundle, signed when a key is set.
4. **Compare.** It compares the report with the last run and writes `diff.md` and `diff.json`.
5. **Summarise.** It writes `summary.md`, a short page for a CI job summary, and exits with a status that says whether a person is needed.

```sh
evidex run --config evidex.yaml
```

Try it on HireFlow, the made-up app that comes with Evidex:

```sh
evidex run --config examples/hireflow-run/evidex.yaml
```

The first run exits with status 3: HireFlow has four planted failures, and with no earlier run every failure counts as new. Run it again and it compares with the first run, finds nothing has changed and exits with 0.

## A run never guesses

A person still decides what the tool cannot know. The run only re-uses answers a person has already given, and only for exactly what that person saw:

- **New questions stay open.** When the system shows something nobody has answered (a new outside service, a new form, a new database), the question goes into `answers-needed.yaml`, the rules that rest on it go to review, and the run exits with status 2.
- **Confirmations only count as listed.** Answers to `confirm_findings` and `confirm_categories` count only in the listed form, which names every item the person confirmed. A run ignores the short form `confirm_findings: none` and says so in the summary, because it would also confirm things found after the answer was written.
- **A changed finding is asked again.** Each listed item says what was found, for example `job:cleanup.run: deletes from cv_files (data: cv_document; after 183 days)`. When the code changes to 400 days, the old item no longer matches. The summary says the answer was not used, and the question is open again. Line numbers are left out, so moving code around does not reopen anything.
- **A broken answer is skipped, not fatal.** An answer that no longer fits its question is left out with a note, and only that question stays open. The rest of the run goes on.

The listed form looks like this:

```yaml
answered_by: Jane Doe (DPO)
answered_on: 2026-12-14
answers:
  confirm_findings:
    confirm:
      - "job:cleanup.run: deletes from cv_files (data: cv_document; after 183 days)"
      - "flow:mailservice.example: the code sends data to api.mailservice.example (data: name, contact_details)"
    reject:
      - "store:cv_bucket: region 'eu-central-1'; country 'DE'; public True; encryption_at_rest True"
  confirm_categories:
    confirm:
      - "db/schema.sql (candidates.email): contact_details"
    reject: []
```

You don't have to write these lines yourself. Each run that has open questions writes `answers-needed.yaml`, with every current item already listed and every answer commented out. To answer:

1. Write your name and role in `answered_by` and today's date in `answered_on`.
2. For each question you can answer, remove the `#` at the start of its answer lines and write the real answer. Move any wrong item from `confirm` to `reject`.
3. Save the file next to your other answers, add it under `answers:` in the settings, and commit it.

The file counts for nothing until you have filled in `answered_by` and `answered_on`. A run refuses an answers file without them.

## Exit status

| Status | Meaning | What to do |
|---|---|---|
| 0 | Done, and nothing needs a person. | Nothing. |
| 1 | The run could not finish (bad settings, a missing key, OPA missing, a database that would not answer). Nothing is kept from a run that did not finish. | Read the message. |
| 2 | A person needs to answer or confirm something. | Fill in `answers-needed.yaml` from the run folder. |
| 3 | The result got worse than the last run, as `fail_on` sets. | Read `summary.md` and `diff.md`. |

When 2 and 3 both apply, the status is 3 and the summary says both.

## The settings file

Paths are relative to the settings file, except the sources, which are relative to `root`.

```yaml
evidex_run: 1                    # the settings format
system: {name: HireFlow, version: "2.3.0"}
root: .                          # the system's folder; reports name files relative to it
sources:
  ddl: [app/db/schema.sql]
  store: hireflow_db             # the database the DDL describes
  code: [app]
  iac: [infra]
  ui: [app/templates]
  postgres_env: [EVIDEX_DB]      # a live database: the name of a variable holding the connection
  sites: [https://hireflow.example/]
answers: [compliance/answers.yaml]
date: 2026-12-14                 # check the law as on this date; leave out for today
output: evidex-runs              # each run gets a dated folder in here
fail_on: new-failures
questions: any
signing:
  key_env: EVIDEX_SIGNING_KEY    # the variable holding the private key
  required: true
```

| Setting | What it does |
|---|---|
| `system` | The system's name (needed) and version. |
| `root` | The folder the sources are in. Defaults to the settings file's folder. |
| `sources` | What to read. File sources: `ddl`, `sqlite`, `models`, `code`, `iac`, `ui`, with `store` naming the database a DDL file describes. Live sources: `postgres` (connection strings with no password), `postgres_env` (names of variables that hold a connection string) and `sites`. Options: `sample`, `detector`, `spacy_model`, `site_delay`, `site_pages`, `site_ca`, as in [Live sources](live-sources.md). |
| `answers` | Saved answers files. They are applied in the order listed. |
| `acceptances` | Accepted-risk files (see [Accepted risk](accepted-risk.md)). An accepted row is not a new failure while its record holds; an expired, lapsed or doubled one, or one dated after the run, needs a person. |
| `imports` | One imported findings file (see [Findings from other tools](imported-findings.md)). Linked findings show next to their row and go into the bundle; they never change a result. |
| `retention` | One retention schedule file (see [Retention schedule](retention-schedule.md)). It is compared with each store's expiry and locks, adds notes to the storage limitation row, and goes into the bundle; it never changes a result. |
| `duties` | One periodic duties log (see [Periodic duties](periodic-duties.md)). Each duty is checked on the run's date; the run prints those not on time. It never changes a result. |
| `packs` | Rule packs. Defaults to the GDPR pack that comes with Evidex. |
| `date` | Check the law as on this date. Leave it out to check today's law. |
| `output` | Where run folders go. Defaults to `evidex-runs` beside the settings. |
| `baseline` | A report or run folder to compare with. Defaults to the newest finished run in `output`. |
| `fail_on` | When the result counts as worse (status 3): `new-failures` (a rule fails that did not before; the default), `worse` (also a new review), `any-change`, `failures` (any rule fails, compared or not) or `never`. With no earlier run, every failed rule is new. |
| `questions` | `any` (the default): any open question needs a person. `new`: only a question that was not open in the last run. Use `new` while you work through a backlog of answers, so the job fails only on something new. |
| `signing` | `key_env` (a variable holding the private key) or `key_file`, and `required` (true when a key is named). A required key that is missing stops the run before it reads anything. |

### No secrets in the settings

The settings name where a secret is, never the secret. A run refuses a settings file that holds a password, a passphrase, a token or a private key, or a connection string or web address with a password or user name in it. Put each secret in an environment variable (in CI, a secret) and name the variable:

- the signing key: `signing.key_env`, and `EVIDEX_KEY_PASSPHRASE` for its passphrase;
- a database: `sources.postgres_env`, or `PGPASSWORD` with a connection string that has no password.

No output repeats a secret. The summary names a live database as `PostgreSQL from $EVIDEX_DB`.

## What a run writes

Each run gets its own folder, `evidex-runs/2026-12-17T031700Z` (the start time, in UTC), or the folder given with `--run-dir`, which must be new or empty.

| File | What it is |
|---|---|
| `summary.md` | What happened and what needs a person, for a CI job summary or a pull request. |
| `run-summary.json` | The same, for a program: status, open and new questions, answers not used, the bundle and the comparison. |
| `report.json`, `report.html`, `report.sarif` | The report, as in [Evaluation](evaluation.md), and SARIF for code scanning. |
| `inventory.yaml`, `questions.yaml` | What discovery found, and the open questions. |
| `answers-needed.yaml` | The open questions as an answers file to fill in. Only when questions are open. |
| `diff.md`, `diff.json` | What changed since the last run. Only when there was one to compare with. |
| `bundle/` | The evidence bundle. Check it with `evidex verify bundle/`. |
| `live-record.json` | What the live readers read, when there were live sources. |
| `settings.yaml` | A copy of the settings the run used. |

## Command options

- `--config FILE`: the settings file (default `evidex.yaml`).
- `--run-dir DIR`: write the run here instead of a dated folder in `output`.
- `--baseline FILE`: compare with this report or run folder.
- `--files-only`: read only the files, not the live database or website. Use it on pull requests.
- `--no-sign`: don't sign the bundle, even if the settings name a key.
- `--opa PATH`: the OPA program, if it is not where `evidex get-opa` put it.

## A GitHub Actions job

[`examples/github-actions/evidex.yml`](../examples/github-actions/evidex.yml) is a ready-made job. Copy it to `.github/workflows/evidex.yml` in the repository of the system you check, and put your settings in `evidex.yaml` at the top of that repository. It runs:

- every Monday, on a schedule;
- on every push to `main`;
- on every pull request, reading only the files, with no secrets and no signing;
- when someone starts it by hand.

Each run compares with the newest finished run on `main` (for a pull request, on the branch it goes into), keeps its whole folder as an artifact named `evidex-<date>-run<number>`, shows the findings in the repository's Security tab, and writes the summary to the run's page. The job fails with status 2 when a person needs to answer something and with status 3 when the result got worse.

### Secrets to set

Add these under **Settings > Secrets and variables > Actions**. Keep them in an environment named `evidex`, and under **Settings > Environments > evidex > Deployment branches** let only `main` use it. A pull request can change the workflow file, so an environment that only `main` may use is what keeps the secrets away from code nobody has reviewed.

| Secret | When you need it |
|---|---|
| `EVIDEX_SIGNING_KEY` | To sign each bundle. The whole private key file from `evidex keygen`. Give reviewers the `.pub` file. |
| `EVIDEX_KEY_PASSPHRASE` | If you made the key with `evidex keygen --passphrase`. |
| `EVIDEX_DB` | If the settings read a live database with `postgres_env: [EVIDEX_DB]`. A connection string for a role that can only read, on a copy of the database if you can. See [Live sources](live-sources.md). |
| `PGPASSWORD` | If the database password is not in `EVIDEX_DB`. |

### Good to know

- **Pin the version.** The job installs the Evidex named in `EVIDEX_PACKAGE`. Pin it to a release or commit you have checked, so a new version never changes your results without you seeing it first. Evidex is not on PyPI yet.
- **Code scanning** is free on public repositories. A private repository needs GitHub Code Security. Without it, the upload step gives a warning and the job goes on.
- **How long artifacts are kept.** GitHub keeps artifacts for up to 90 days on public repositories and up to 400 on private ones. If you must keep evidence longer, copy the bundles to your own archive.
- **Scheduled jobs** can start a little late. In a public repository, GitHub turns off the schedule after 60 days with no activity.
- **A run is evidence for a person to review, not legal advice.** A passing job means no rule failed on what the tool could see. Read `report.html` for what it could not see.
