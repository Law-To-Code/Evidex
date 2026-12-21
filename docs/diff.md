# What changed between two reports

`evidex diff OLD.json NEW.json` compares two JSON reports and says what changed: rules that now fail, rules that no longer fail, results that need a person's review, changed evidence, and changes in what the tool could not see. Use it after fixing something to show that the fix worked, or in CI to stop a change that makes things worse.

```sh
evidex diff last-week/report.json report.json
```

## What it shows

Each rule appears once, under the first heading that fits:

| Heading | What it means |
|---|---|
| Now failing | The rule fails now and did not fail before, or is new and fails. |
| Now need a person to review | The rule is new, or it passed or did not apply before, and it now needs review. |
| No longer failing | The rule failed before and does not now. |
| No longer need review | The rule needed review and is now settled. |
| Result changed | Any other change of result, such as from passed to does not apply. |
| New rules | The rule is only in the new report, and it passed or does not apply. |
| Gone from the new report | The rule is only in the old report. Its result is unknown, so this is **not** a fix. The diff says whether the rule left the pack, or whether the law was not checked. |
| Same result, different details | The result is the same, but the gap, evidence, who confirmed it, or a check's answer changed. |

The end of the output counts results by law in both runs. It also lists changes in what the tool did not see, in checks it could not run, in questions nobody answered, and in what each reader cannot see.

The diff also warns when the two reports are hard to compare: different versions of a law's text, a law checked in only one run, different Evidex versions, different system names, or an "old" report dated after the "new" one. When the two runs read the same inventory, a change comes from the rule pack or the answers, not from the system, and the diff says so.

## Output formats

- `--format text` (default): plain text for a terminal.
- `--format markdown`: for a pull request comment or a CI summary. Everything from the reports is escaped.
- `--format json`: for other programs. The `findings` list holds one entry per changed rule with `change` and `direction` (`worse`, `better`, `same` or `unknown`).

`-o FILE` writes to a file instead of the screen.

## Using it in CI

`--fail-on` sets when the command exits with status 1:

| Value | Exit status 1 when |
|---|---|
| `new-failures` | A rule fails now that did not fail before. |
| `worse` | Any rule that moved to a worse result (failed is worse than needs review, which is worse than passed or does not apply), or any new rule that fails or needs review. |
| `any-change` | Anything at all changed. |

Without `--fail-on`, the command exits with 0 when it can read both reports. It exits with 2 when a report is missing or not a valid Evidex report, as the Unix `diff` command does.

On GitHub Actions, this writes the change to the job summary and fails the job on a new failure:

```sh
evidex diff baseline/report.json report.json --format markdown >> "$GITHUB_STEP_SUMMARY"
evidex diff baseline/report.json report.json --fail-on new-failures
```

Keep the baseline report somewhere the job can read it, such as the last run on the main branch.

## Limits

The diff compares what the two reports say. It does not run the rules again, and it cannot tell whether a change in the system is a real fix or a change in what the tool could read. A rule that left the report has an unknown result, and the diff never counts it as fixed.
