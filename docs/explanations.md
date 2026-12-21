# Checked explanations

Evidex calls no AI. But people will ask an AI model to explain a rule, and SMEs find plain explanations useful. `evidex explain` lets you keep such an explanation next to the report only if every sentence is tied to the law's own words, as the rule pack quotes them.

```sh
evidex explain explanation.yaml --pack packs/eu-gdpr.yaml
evidex evaluate ... --explanation explanation.yaml      # shown under the rule's row
```

## The file

```yaml
evidex_explanation: 1
rule: eu-gdpr/A13
language: en                 # a language tag: en, vi, km, th, ...
written_by: "The model's name and version, or a person's name"
prompt_sha256: null          # optional: the hash of the prompt, to repeat the run
claims:
  - text: "When you collect data from a person, you must tell them why you will use it."
    cites:
      - ref: "13(1)(c)"
        quote: "the purposes of the processing for which the personal data are intended"
```

A `ref` is one of the `ref`s in the rule's `citation.quotes`. For a rule with a single `quote`, the ref is the article (`"5"`) or the article with its clause (`"5(1)(e)"` for Article 5, clause 1(e)).

## What is checked

The file is refused, with every reason listed, unless:

1. **Each claim is one sentence.** Sentence ends are read in many scripts: `. ! ?`, the Khmer khan `។` and `៕`, the Devanagari danda `।`, the CJK full stop `。`, the Arabic question mark `؟`. A full stop between digits (`5.1`) or after a short form such as `Art.` or `e.g.` does not end a sentence.
2. **Each claim cites at least one quote.**
3. **Each cited quote is found, word for word, in the pack's quote for that ref.** A quote from another paragraph does not count, and neither does a quote with words left out (`[...]` or `...`). The quote must start and end on whole words, so "lawful processing" cannot be cut out of "unlawful processing". In scripts written without spaces between words, such as Khmer and Thai, where one word ends and the next begins cannot be seen from the characters, so this part is not checked there; a person reads the quote instead.
4. **Each cited quote is long enough to show what the claim rests on**: at least 12 characters (not counting spaces), or the whole of the pack's quote.

Before comparing, both sides are put in Unicode NFC form, so Vietnamese typed with separate tone marks (NFD) matches the pack. Runs of white space count as one space. The zero-width space, the word joiner and the byte order mark are ignored, because Khmer text often has zero-width spaces between words. The zero-width joiner and non-joiner are kept, because they change how some scripts are read.

## What is not checked

It does not check whether a sentence is a fair reading of the words it cites. "You never need consent", citing a real quote, passes the check. The HTML says so under every explanation: Evidex checked the citations; a lawyer has not checked the meaning. An explanation never changes a result.

Compare an explanation with the rule's [card](rule-cards.md), which a lawyer reviews, before relying on it.
