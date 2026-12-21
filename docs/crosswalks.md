# Crosswalks between laws

A crosswalk says how the articles of one law relate to the articles of another, for example
GDPR Art 13 (information at collection) and the article of another law that asks for the same
thing. With a crosswalk, each row of a GDPR report also shows its counterparts in the other law.

One wrong link, or one link read the wrong way round, would mislead every report built on it, so
a crosswalk file follows four rules.

## 1. One list of relationships

Read a link as "<from article> **is** <relationship> <to article>":

| Relationship | Means | Read the other way round |
|---|---|---|
| `equivalent` | says the same | `equivalent` |
| `related` | is about the same subject | `related` |
| `intersects` | overlaps in part | `intersects` |
| `subset` | covers part of what the other covers | `superset` |
| `superset` | covers all of the other, and more | `subset` |
| `stricter` | asks more | `less_strict` |
| `less_strict` | asks less | `stricter` |
| `no_counterpart` | has nothing like it in the other law (one side only) | `no_counterpart` |

`evidex crosswalk FILE --reverse` reads the file from the other law and turns every relationship
round as above. Each link keeps its confidence.

## 2. A reviewer and a date for each link

Each link has `confidence` (high, medium or low) and `reviewed_by` with `reviewed_on`. A link
without a reviewer is shown everywhere as "NOT reviewed by a lawyer". Give both fields or
neither.

## 3. Every article must exist

Each side lists every article id of its law (`articles: "1-99"`, or a list of ids and ranges
such as `["1-30", "12a"]`). A link to an article that is not in that list is refused, and the
tests load every file in `crosswalks/`, so the build fails.

## 4. A crosswalk never changes a result

```
evidex evaluate --inventory inventory.yaml --crosswalk crosswalks/eu-gdpr__xx-law.yaml
```

adds `counterparts` to each GDPR row and a `crosswalks` summary showing how many links a lawyer
checked. The results and counts stay as they were. Add `--crosswalk FILE` to `evidex bundle` to
keep the file with the evidence.

## Example

```yaml
evidex_crosswalk: 1
from: {law: eu-gdpr, articles: "1-99"}
to:
  law: xx-sample
  instrument: "Sample Data Law"
  articles: "1-30"
  source: {url: https://example.org/law, read_on: 2026-12-18}
links:
  - {from: "13", to: "11", relationship: equivalent, confidence: high,
     reviewed_by: "A. Lawyer", reviewed_on: 2026-12-18}
  - {from: "22", to: null, relationship: no_counterpart, confidence: medium}
```

## For the lawyer

No real crosswalk ships yet: the links from the GDPR to Vietnam, Thailand and Cambodia need a
lawyer to write and check them against the official texts.
