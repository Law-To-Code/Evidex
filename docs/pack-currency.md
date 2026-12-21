# Is the rule pack up to date?

A rule pack is a copy of a law taken on a date. Laws change, and a pack does not notice by itself. Evidex therefore checks each pack against the date of the run and says when a person should compare the pack with the law again. The check uses only what the pack records, so it works offline.

You see the result in three places:

- **`evidex doctor`** has a line "GDPR rule pack up to date". A warning or a note there does not make `doctor` fail.
- **`evidex evaluate`** prints a line for each pack that is not current, and writes the result into the report under `run.packs[].currency`.
- **The HTML report** shows a box at the top for any pack that may be out of date or that has something to check, and the "Laws checked" table has a "Pack up to date?" column.

SARIF output copies the same `currency` block into its run properties.

## The three results

| Result | What it means |
|---|---|
| **current** | Nothing the pack records says it is out of date. This is not proof: Evidex cannot see a change to the law that nobody has written into the pack. |
| **notice** | Something to check, but the pack still describes the law in force today. For example, a change to the law is proposed, or the pack stops applying within 90 days. |
| **out of date** | The pack may no longer match the law. The run still goes ahead, and every report shows the warning. |

## What makes a pack out of date

| Code | Result | When |
|---|---|---|
| `source_old` | out of date | The newest `sources[].retrieved_on` is older than the review period (below). |
| `source_date_unknown` | out of date | No source has a `retrieved_on` date. |
| `no_longer_in_force` | out of date | The pack's `effective_to` date has passed. |
| `ends_soon` | notice | `effective_to` is within 90 days. |
| `change_in_force` | out of date | A change in `known_changes` is adopted and its `effective_from` has passed. |
| `change_coming` | notice | A change is adopted and starts later, or its start date is not known yet. |
| `change_proposed` | notice | A change is only proposed. |
| `newer_version_in_force` | out of date | Another pack file in the same folder has the same `id` and a later `effective_from`, and that date has passed. |
| `newer_version` | notice | That newer version starts later. |

## The review period

The newest source may be up to 180 days old by default. A pack can set its own period with `review_every_days`, and a run can set it with `--max-source-age DAYS` on `evidex evaluate` or `evidex doctor`. The run's value wins over the pack's.

## Recording changes to the law

A pack lists changes it knows of under `known_changes`:

```yaml
known_changes:
  - summary: "What the change does, in plain words."
    status: proposed          # or adopted
    effective_from: null      # a date once it is known
    source: https://...       # optional
    checked_on: 2026-12-16    # when someone last checked its status
```

The shipped GDPR pack lists the Digital Omnibus proposal, which would change the breach reporting rule in Article 33. It is not law yet, so `doctor` and every report show a note, not a warning. When it is adopted, change `status` to `adopted` and add `effective_from`; from that date the pack will show as out of date until its rules are updated.

## What to do about a warning

1. Read the warning: it names the source, date or change that caused it.
2. Compare the pack's quotes and rules with the law as it stands now.
3. Update the pack, its `retrieved_on` dates and `known_changes`, and run the tests (see [Contributing](../CONTRIBUTING.md)).

A lawyer should review any change to a rule before the pack is released.
