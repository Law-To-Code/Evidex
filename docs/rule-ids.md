# Rule ids: stable, renamed with a warning, never reused

Records outside the report refer to rules by id: accepted risks, the fix plan, imported findings linked to a rule, and `evidex diff`. If a rule's id changed silently, those records would stop counting. So rule ids follow three rules.

1. **An id is stable.** A rule keeps its id when its wording, its checks or its citation change. Ids are `PACK/ARTICLE` (for example `eu-gdpr/A13`) and only change when the rule itself is split, merged or moved to another article.
2. **A renamed id keeps working, with a warning.** The pack lists the old id under `renamed_rules`. For at least two releases, and until the next time the pack is signed off, every record that uses the old id is matched to the new rule and the output says to update it.
3. **An old id is never reused.** Once listed under `renamed_rules`, the old id may not name a rule again. `evidex validate pack` refuses a pack that does so.

## How to rename a rule

```yaml
renamed_rules:
  - from: eu-gdpr/A44
    to: eu-gdpr/A44-46
    date: 2026-12-01
    reason: "The rule now covers Articles 44 to 46."
```

`from` must not be a rule in the pack any more, `to` must be one, and each old id is listed once. Both start with the pack's id.

## What happens to records under the old id

| Record | What Evidex does |
|---|---|
| Accepted risk | It covers the new rule's row. The facts are compared under the old id, so an unchanged row stays accepted. The report and the run's output say to update the record. |
| Fix plan item | The item moves to the new rule and keeps its owner, due date and history, with a line added to the history. If the new rule already has an item, the old one stays as it is and says why. |
| Imported finding | It is shown with the new rule's row, and the report counts it under `linked_to_renamed_rule` until it is linked again. |
| `evidex diff` | The old and new rows are compared as one rule, with a note. |

## Removing a rule

A rule that is removed, not renamed, is not listed under `renamed_rules`. Records that use its id are reported as covering nothing (an accepted risk becomes `no_such_rule`; a plan item stays open until a person closes it), so nobody mistakes them for still counting.
