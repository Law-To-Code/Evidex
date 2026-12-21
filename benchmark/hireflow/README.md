# HireFlow benchmark

HireFlow is a made-up recruitment platform, built to have data protection violations on purpose. It is not a real company or system. The tool must catch every planted violation, and must not fail a rule where it should pass or pass one where it should fail. The tests run this benchmark on every change.

```
evidex benchmark benchmark/hireflow
```

## The made-up system

| File | What it is |
|---|---|
| [app/db/schema.sql](app/db/schema.sql) | The main database: candidates, CV files, applications, interviews, health declarations |
| [app/screening.py](app/screening.py) | Rejects low scores with no person involved |
| [app/integrations/cv_parser.py](app/integrations/cv_parser.py) | Sends every CV to a parsing service in India, through a helper in another file and an address kept in settings |
| [app/config.py](app/config.py) | The parsing service's address, read from an environment variable with a default |
| [app/integrations/http_client.py](app/integrations/http_client.py) | The upload helper the CV parser goes through |
| [app/jobs/cleanup.py](app/jobs/cleanup.py) | Deletes CVs after six months, and nothing else |
| [app/templates/apply.html](app/templates/apply.html) | Application form; the privacy link comes only after submitting |
| [infra/storage.tf](infra/storage.tf) | The CV bucket, readable by anyone |
| [infra/database.tf](infra/database.tf) | Near miss: the main database, in Frankfurt, encrypted and private |
| [app/review_queue.py](app/review_queue.py) | Near miss: a low score only flags an application; a recruiter decides |
| [app/integrations/mailer.py](app/integrations/mailer.py) | Near miss: e-mail through a service in Ireland |
| [app/templates/contact.html](app/templates/contact.html) | Near miss: a form with the privacy link on the page |
| [app/integrations/webhook.py](app/integrations/webhook.py) | An outside call whose address is set only when the system runs; the readers must list it for a person, not drop it |

Most cases read only the schema; for the rest they give the owner's answers, as a real company would answer the questions. In the cases marked `readers: true`, the code, Terraform and template readers also run over these files. The owner's answers cover only what the files cannot show.

## Planted violations

| Rule | Where | What | Expected |
|---|---|---|---|
| Art 5(1)(e) | app/jobs/cleanup.py | Only CVs are ever deleted | needs review, with the gap named (this rule cannot fail) |
| Art 13 | app/templates/apply.html | Notice shown after submitting; leaves out retention, the right to complain and the automated rejection | failed |
| Art 22 | app/screening.py | Solely automated rejection, no human step, no way to contest | failed |
| Art 32 | infra/storage.tf | CV bucket readable by anyone | failed |
| Art 44-46 | app/integrations/cv_parser.py | CVs sent to India with no safeguard and no derogation | failed |

## Cases

[cases.yaml](cases.yaml) has 29 cases:

- **clean**: every control in place. Only the notice rule can pass, and it does.
- **as-shipped**: HireFlow as the code behaves, with every violation.
- **as-read**: the same, with the readers on. The owner states only these things: where the CV parser's data goes, what the rejection means for candidates, what the bucket holds and which notice items exist, and then confirms what the readers found. Every violation is caught.
- **as-read-unconfirmed**: the same, but nobody has confirmed the readers' findings. Every violation goes to review with its gap named; none passes.
- **as-read-rejected**: the owner rejects the finding that the CV bucket is public. Art 32 no longer fails, and does not pass either.
- **One violation each**: for example a notice without the DPO contact, a transfer that the notice does not mention, or an automated rejection under the contract exception (still failed, because Art 22(3) safeguards are missing).
- **Near misses** that must not fail: a transfer under standard clauses, to the United States (partial adequacy), or on an Art 49 derogation; a bucket hosted in India; an unencrypted database; automated rejections with a human check, a way to contest, an unconfirmed effect, or a law that authorises them; a purpose on legitimate interests.
- **Scope**: the same violations in a company that is only in the United States (the GDPR does not apply, so every rule comes out as not applicable), and in a United States company advertising jobs in Germany (scope goes to review, and the failures still show).
- **nothing-answered**: only the schema is read. The tool must not guess either way.

## Scores

For each rule, the benchmark reports:

- **recall**: planted violations caught, out of all planted;
- **precision**: failed rows that match a planted violation, out of all failed rows;
- **unsafe passes**: a rule that passed where its label says it should not.

The benchmark also fails on any result that differs from the label.

The readers are scored on their own, before anyone answers a question: each of the five planted violations must be found in the file that holds it (`reader_expected` in cases.yaml), and a finding that points at a violation in any other file counts as a false alarm. Today they find all five, with no false alarm on the four near-miss files.

> [!IMPORTANT]
> The labels were written by the tool's author and have **not** been reviewed by a lawyer. A 100% score means the tool matches these labels, not that the labels are right. A GDPR lawyer checks them in step 6, together with the rules. The numbers come from 29 small cases, so they show the rules behave as designed; they do not measure accuracy on real systems.

Building this benchmark found one error in the rules: the notice rule required an explanation of automated decisions even when a person reviews every decision. Art 13(2)(f) refers to decisions under Art 22(1) and (4), which are solely automated, so the item is now required only for those decisions.
