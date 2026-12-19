# Rule cards in plain words

A rule card explains one rule to someone who is not a lawyer: what the law asks, why it matters, what to do, how much work it is, and the mistakes people often make. The HTML report shows each card under its finding, headed "In plain words".

A card explains. It never changes a result, and the evaluator reads nothing in it.

## Where cards live

Cards sit in the rule pack, under each rule:

```yaml
rules:
  - id: eu-gdpr/A13
    # ...
    cards:
      - language: en
        plain_english: "Tell people what you do with their data when you collect it."
        why_it_matters: "People cannot use their rights if they do not know."
        what_to_do:
          - "Show the notice before the form is sent."
        effort: {size: small, note: "An afternoon to update the form."}
        misconceptions:
          - "A link in the footer alone is often not enough."
        written_by: "Name of the author"
        reviewed_by: null
        reviewed_on: null
```

| Field | Meaning |
|---|---|
| `language` | A language tag such as `en`, `vi` or `km`. One card per language per rule. |
| `plain_english` | What the rule asks, in a few sentences. The field keeps this name in every language. |
| `why_it_matters` | What can go wrong for the business and for people. |
| `what_to_do` | One or more steps. |
| `effort` | `small`, `medium` or `large`, with an optional note. Optional. |
| `misconceptions` | Common mistakes. Optional. |
| `written_by` | Who wrote the card. |
| `reviewed_by`, `reviewed_on` | The lawyer who reviewed it and the date. Both or neither. |

`evidex` refuses a pack with two cards in the same language for one rule, or with a reviewer and no date (or a date and no reviewer).

## Who writes them

Cards are written by people, and a lawyer reviews them. Evidex never writes a card and calls no AI to make one. Until `reviewed_by` and `reviewed_on` are set, the HTML says the card is a draft that a lawyer has not reviewed, so the reader takes it as a guide and not as legal advice.

The five GDPR rules ship with draft English cards that the Evidex maintainers drafted with an AI assistant. None is reviewed yet. Above each card, a comment in `packs/eu-gdpr.yaml` lists the articles, guidelines and cases its wording was checked against (by an automated reader, on 2026-12-19), so the reviewing lawyer can start from them.

## In the report

The evaluator copies the rule's cards into its finding, under `cards`. The JSON report keeps them, so another tool can show them too. `evidex diff` ignores them: a new card is not a change in the result.
