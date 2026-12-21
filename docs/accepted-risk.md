# Accepted risk

Sometimes a team knows a rule fails and decides to live with it for a while, for example until a fix ships next quarter. `evidex accept` writes that decision down: who made it, their role, why, and when they will decide again.

An acceptance **never changes a result**. The row stays *failed* or *needs review*, the counts stay the same, and the report shows the row as "accepted risk" next to the decision. Nothing passes because someone accepted it.

## Write an acceptance

```sh
evidex accept --report report.json --rule eu-gdpr/A22 \
  --by "Dana Lee" --role "Data protection officer" \
  --reason "Manual review is being added in Q1; until then every rejection is re-read." \
  --review-by 2027-03-31
```

This adds a record to `acceptances.yaml` (or the file given with `-f`). The record copies the row's **facts fingerprint** from the report: a hash of the rule, its result, the facts it used and the answers to its checks.

Rules for a record:

- Only a row that failed or needs review can be accepted.
- The reason must be a real sentence (at least 10 characters).
- The review date must be after the decision and at most a year after it.
- One rule has at most one record in a file.

## Use the acceptances

```sh
evidex evaluate ... --acceptances acceptances.yaml
```

In an automatic run, list the files in the settings:

```yaml
acceptances: [compliance/acceptances.yaml]
```

Each record ends up in one of these states, shown in the report, the HTML view and the run summary:

| State | What it means |
|---|---|
| accepted | The record covers the row as it is now. Within 30 days of the review date the note says it is due for review. |
| expired | The report's date is after the review date. The record covers nothing until someone decides again. |
| lapsed | The row's facts changed since the decision (a new store, a different check answer, a different result). The decision was about something else, so it covers nothing. |
| not_yet_given | The report's date is before the decision's accepted_on date, so the decision did not cover the row then (seen when an older report is checked again). |
| not_needed | The rule no longer fails or needs review. |
| no_such_rule | The rule is not in this report. |
| duplicate | Another record already covers the same row, under the rule's old or new id. Remove one. |

## How other parts use it

- **Automatic runs:** a row whose acceptance still holds does not count as a new failure or a worse result. An expired or lapsed acceptance, a second record for the same row, or one dated after the run needs a person, so the run says so.
- **SARIF:** an accepted row carries a suppression with the reason, so GitHub's Security tab can hide it while it holds.
- **Diff:** `evidex diff` shows when an acceptance's state changed.
- **Bundle:** `evidex bundle --acceptances FILE` puts the records in the evidence bundle. The bundle refuses records that do not match the report.

## For the lawyer

Which laws expect such decisions to be recorded, by whom, and how often, has not been checked. The tool only keeps the record and checks that it still matches the facts.
