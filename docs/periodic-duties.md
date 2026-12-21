# Periodic duties

Some duties are about keeping something up to date, not about the system at one moment:
reviewing an impact assessment, reviewing the records of processing, training staff, checking
that a deletion job ran. Evidex checks a small dated log of these acts against how often each is
due.

Each duty gets one of four states. Evidex never says "compliant": the log can show that an act
happened on time, not that it was done well.

| State | Meaning |
|---|---|
| `on_time` | Every gap between acts, and the time since the last act, is within the period. |
| `gapped` | The duty is not late now, but at least one gap was longer than the period. |
| `overdue` | The time since the last act is longer than the period, or no act that can be counted is logged and the duty has a `since` date more than one period ago. |
| `unknown` | No act that can be counted is logged, and no `since` date shows that one was due, so nothing can be said. |

An act with no person named, or dated after the day of the check, is left out of the calculation
and counted separately. A log cannot look better than its evidence.

## The file

```yaml
evidex_duties: 1
duties:
  - id: ropa_review
    title: Review the records of processing
    every_days: 365
    basis: "Company policy; GDPR Art 30 sets no review period."
    law: eu-gdpr
    article: "30"
    since: 2025-01-01        # optional: the first gap counts from this day
    owner: "Sam Ortiz"
    done:
      - {date: 2025-11-02, by: "Sam Ortiz", evidence: "minutes 2025-11"}
      - {date: 2026-10-30, by: "Sam Ortiz"}
```

The key for each act's day is `date`, not `on`, because YAML reads a bare `on` as "true".

## Use it

```sh
evidex duties duties.yaml --on 2026-12-18 --fail-on-overdue
evidex evaluate ... --duties duties.yaml --out report.json --html report.html
evidex bundle ... --duties duties.yaml --out bundle/
```

In `evidex.yaml`, add `duties: duties.yaml`. In a report, each duty is checked on the report's
date. A bundle made from a report that shows duties must carry the same log, and the states are
worked out again from it.

## For the lawyer

`every_days` and `basis` come from the company, not from Evidex. The GDPR sets no fixed review
period for most of these acts. Other laws may set one: for example, Vietnam's rules on keeping
impact assessment files up to date. Those periods are **to check** against the current official
text before they are written into a log or a rule pack.
