# Quickstart

This page runs `evidex` once on a made-up app and shows how to read the report. Install it first: see [Installation](installation.md).

## Run the demo

HireFlow is a made-up recruitment platform in `benchmark/hireflow`. It has five GDPR problems built in on purpose, so you can see what the tool finds. Run:

```sh
evidex demo
```

It prints:

```
Step 1 of 3: reading HireFlow's database plan, code, cloud settings and web pages
  Found 9 kinds of personal data, 2 outside services, 2 automated decisions, 2 forms.
  19 questions are left that only a person at the company can answer.
Step 2 of 3: adding the answers from HireFlow's data protection officer (made up)
  0 questions are still open.
Step 3 of 3: checking the system against the GDPR rules
  Rules failed: 4. Need a person to review: 1. Passed: 0. Do not apply: 0.

Done. Open evidex-demo/report.html in your web browser to read the report.
To run the same steps yourself, see 'Run the same steps yourself' in docs/quickstart.md.
```

The three steps are the same ones you follow on your own system:

1. **Read the files.** The tool reads HireFlow's database plan, Python code, Terraform cloud settings and HTML pages. It writes what it found to `evidex-demo/draft-inventory.yaml` and the questions to `evidex-demo/questions.yaml`.
2. **Add the answers.** A person at the company answers the questions. For the demo, the answers are already written in `evidex-demo/answers.yaml`. The tool adds them and writes the full list to `evidex-demo/inventory.yaml`.
3. **Check the rules.** The tool checks five GDPR rules and writes `evidex-demo/report.html` (for people) and `evidex-demo/report.json` (for other programs).

To write the files somewhere else, use `evidex demo --out FOLDER`.

## Run the same steps yourself

`evidex demo` runs the commands below for you. To run them one by one, start in the repository folder after `evidex demo` has written `evidex-demo/answers.yaml`. They give the same result as the demo.

```sh
mkdir my-run
evidex discover --name HireFlow --version 2.3.0 --store hireflow_db \
  --ddl benchmark/hireflow/app/db/schema.sql --code benchmark/hireflow/app \
  --iac benchmark/hireflow/infra --ui benchmark/hireflow/app/templates \
  -o my-run/draft-inventory.yaml --questions my-run/questions.yaml
evidex discover --name HireFlow --version 2.3.0 --store hireflow_db \
  --ddl benchmark/hireflow/app/db/schema.sql --code benchmark/hireflow/app \
  --iac benchmark/hireflow/infra --ui benchmark/hireflow/app/templates \
  --answers evidex-demo/answers.yaml \
  -o my-run/inventory.yaml --questions my-run/questions-left.yaml
evidex evaluate --inventory my-run/inventory.yaml --date 2026-12-14 \
  -o my-run/report.json --html my-run/report.html
```

(On Windows, put each command on one line without the `\`.)

Three options make the result match the demo:

- `--store hireflow_db`: HireFlow's SQL file and its Terraform describe the same database. Without this option the tool counts them as two, asks about both, and the made-up answers cover only one. `evidex discover` prints a note suggesting `--store` when it sees this.
- `--version 2.3.0`: puts the same HireFlow version in the report as the demo does.
- `--date 2026-12-14`: checks the law as it stood on the day the demo was written. Leave it out to check against today's law.

## Read the report

Open `evidex-demo/report.html` in your web browser. From top to bottom, it shows:

1. **How to read this report.** Four short rules. The most important one: the report is evidence for a person to review, not legal advice.
2. **Laws checked.** Which law, which version of its text, whether a lawyer has checked the rules, and whether the law applies to this system and why. HireFlow has its head office in Germany, so the GDPR applies.
3. **Results.** How many rules failed, need review, passed or do not apply.
4. **Findings, one per rule.** The most serious come first.
5. **What this run did not look at.** Read this part too. Finding nothing does not prove there is nothing to find.
6. **Words used in this report.** Short explanations of the terms.

Each finding has these parts:

| Part | What it tells you |
|---|---|
| **What is wrong or missing** | The problem, in one or two sentences. |
| **Why a person needs to review it** | What the tool cannot decide alone. |
| **Question for a lawyer** | The legal question to answer, when there is one. |
| **What the tool checked** | Each check as a question and its answer: Yes, No, Not sure, or Not checked in this version. |
| **Where the tool found it** | The file and line, or the answer, behind the finding, and who confirmed it. |

For example, HireFlow's privacy notice finding says:

> **Failed** Telling people about their data (privacy notice)
>
> **What is wrong or missing:** The privacy notice does not tell people: any decision made with no person involved, how it works and what it means for the person; how long the data is kept, or how that is decided; that data goes to another country, and on what safeguard; the right to complain to the data protection authority. The privacy notice is not shown before people send their data. These form pages have no link to it: apply.
>
> **What the tool checked:** Is the privacy notice shown, or linked, before people send their data? No. Is it known what the privacy notice says? Yes.

## What the demo found

| Rule | Result | Why |
|---|---|---|
| Keeping data only as long as needed (Article 5(1)(e)) | Needs review | Nothing deletes most kinds of data. The GDPR sets no fixed period, so a person decides what is long enough. This rule always goes to review. |
| Privacy notice (Article 13) | Failed | The notice leaves out four items, and the application form has no link to it. |
| Decisions made by a computer alone (Article 22) | Failed | `app/screening.py` rejects low scores with no person involved, and people cannot challenge it. |
| Security (Article 32) | Failed | The bucket that stores CVs can be read by anyone without signing in. |
| Sending data to other countries (Articles 44 to 46) | Failed | CVs go to a parsing service in India with no legal safeguard written down. |

Next: [Check your own system](your-system.md)
