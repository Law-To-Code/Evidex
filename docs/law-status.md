# Where the law stands: draft, adopted or in force

Each rule pack can say where its law stands, in `law_status` at the top of the pack:

```yaml
pack:
  law_status:
    status: in_force          # draft, enacted, in_force or repealed
    adopted_on: 2016-04-27    # not for a draft
    applies_from: 2018-05-25
    repealed_on: null         # needed when status is repealed
    checked_on: 2026-12-18    # when a person last checked these dates
```

The report shows it in plain words in the "Laws checked" table: for example "In force and
applying since 2018-05-25", or "Adopted on …, but it applies only from …" when the date you
check is before the law applies.

## A pack built on a draft law

Several data protection laws in Southeast Asia have been drafts for a long time, and a team may
want to see where the law stands before it is final. A pack can be built on a draft
(`status: draft`). Then:

- **nothing passes.** A row that would pass becomes "needs review", because the text can change
  before it is adopted;
- **a failure says it is against the draft:** the gap starts with "Against the draft text:";
- every row carries `against_draft: true`, and the web page shows a warning on the row.

A draft has no `adopted_on` date, and a repealed law needs `repealed_on`; the pack is refused
otherwise.

A pack that records no status is read as in force (the way packs were read before this field
existed), and the report says the status is not recorded.

## For the lawyer to check

The GDPR pack's dates (adopted 27 April 2016, applies from 25 May 2018, Art 99(2)) were checked by
a computer against the published text, not by a lawyer. Please confirm them.
