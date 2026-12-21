# Retention schedule

GDPR Article 5(1)(e) says personal data is kept no longer than its purpose needs. It sets no
fixed period, so Evidex cannot decide how long is too long. The storage limitation row always
needs a person to review it.

A retention schedule gives that person something firm to compare. It lists one period for each
data category, the reason for it, and who confirmed it. Evidex compares each period with what
discovery saw on the stores that hold the category:

- the **expiry rule** (an S3 lifecycle expiration, a Cloud Storage delete rule), and
- any **lock that refuses deletion**: an S3 Object Lock default retention, a Cloud Storage
  retention policy, a legal hold on an S3 object, or a Cloud Storage default event-based hold.

A lock matters for erasure requests (Article 17). While a lock holds, the data cannot be deleted,
even when a person asks. A lock longer than the period, or a legal hold, is shown as an erasure
conflict. If the schedule names an exception for that category, the report says that a lawyer
should check that it covers the lock. If it names none, the report says that an erasure request
could not be met in time.

The comparison never changes a result. It adds notes to the storage limitation row and a table
to the report.

## The file

```yaml
evidex_retention: 1
categories:
  - category: cv_document          # a data category id from the inventory
    period_days: 180
    starts: collection             # the default; or words such as "after the job closes"
    basis: "Kept six months after the application in case a candidate claims discrimination."
    erasure_exceptions:
      - "Art 17(3)(e): legal claims"
    confirmed_by: "Dana Lee, DPO"
    confirmed_on: 2026-12-01
```

`confirmed_by` and `confirmed_on` go together. An entry without them is still compared, and the
report says the period is not confirmed by anyone.

## Use it

```sh
evidex evaluate --inventory inventory.yaml --pack packs/eu-gdpr.yaml \
  --retention retention.yaml --out report.json --html report.html
evidex bundle ... --retention retention.yaml --out bundle/
```

In `evidex.yaml`, add `retention: retention.yaml`. A bundle made from a report that compared a
schedule must carry the schedule file, with the same periods.

## What each comparison says

| State | Meaning |
|---|---|
| `matches` | The store deletes after the period. |
| `expiry_longer` | The store keeps data longer than the period. |
| `expiry_shorter` | The store deletes sooner than the period. |
| `no_expiry_seen` | No expiry rule was found on the store. A deletion job in code may still exist. |
| `different_start` | The period does not count from collection; the store's expiry counts from when each object is written, so a person compares the two. |
| `not_scheduled` | The inventory holds the category, but the schedule has no period for it. |
| `not_in_inventory` | The schedule names a category the inventory does not hold. |

Beside each state, the lock is one of `within_period`, `longer_than_period`, `legal_hold` or `length_unknown` (a lock was found but its length could not be read, for example a variable with no value; a person checks it).

## For the lawyer

These points are not decided by Evidex and need legal review:

- whether each period is necessary for its purpose;
- whether a named erasure exception (for example Article 17(3)(b) or (e)) really applies to the
  data under the lock;
- whether a lock kept for a legal duty in one country is a lawful reason to refuse erasure under
  another law the system falls under.

Evidex reads Object Lock and retention policies from Terraform only. A lock set in the cloud
console, or by a backup product, is not seen.
