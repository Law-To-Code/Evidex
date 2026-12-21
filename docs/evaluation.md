# Evaluation and the report

This page explains how `evidex evaluate` decides each rule and what goes in the report. It is for reviewers and developers. If you only want to run the tool, see [Check your own system](your-system.md). Terms are explained in [Words used in Evidex](glossary.md).

`evidex evaluate` checks an inventory against one or more rule packs and writes the report.

```
evidex evaluate --inventory inventory.yaml --html report.html
```

Without `--pack`, it uses the GDPR pack in the repository (`packs/eu-gdpr.yaml`).

It needs OPA (Open Policy Agent) 1.x, the program that runs the rules. `evidex get-opa` downloads it. The tool looks for OPA in this order: `--opa PATH`, the `EVIDEX_OPA` environment variable, `opa` on your `PATH`, then the copy that `evidex get-opa` saved in `~/.evidex/bin`. `--date YYYY-MM-DD` checks the law as it stood on that date; a rule pack that was not in force then is refused.

In the JSON report the four results are written `passed`, `failed`, `needs_review` and `not_applicable`. The HTML report shows them as Passed, Failed, Needs review and Does not apply.

## How a rule is decided

Three parts, each with one job:

1. **Checks that work for any law** (Python, [src/evidex/eval/facts.py](../src/evidex/eval/facts.py)). Each check answers one question about the system and returns one of `found` (yes), `missing` (no), `unclear` (not sure) or `not_run` (not checked in this version), along with the evidence behind it and whether a person confirmed those facts. A check the tool cannot run yet (for example backups, or traffic to outside services) returns `not_run`, never `missing`.
2. **The law** (Rego, one file per pack, for example [packs/eu-gdpr.rego](../packs/eu-gdpr.rego)). For each rule it says whether the rule applies, which checks a failure rests on and what is missing, which checks a pass rests on, and why a lawyer must look. It also decides whether the law applies at all (for the GDPR, Art 3).
3. **The fixed order** (Python, [src/evidex/eval/\_\_init\_\_.py](../src/evidex/eval/__init__.py)). No pack can change it:
   1. `not_applicable` if the rule does not apply;
   2. `failed` if the failure holds **and every check it rests on was confirmed by a person**; a failure on unconfirmed facts becomes `needs_review`, with a line saying which facts need confirming;
   3. `needs_review` if any judgement or unknown fact is reported, or a needed check gave no answer;
   4. `passed` only if the pack's rule has `passed_if`, the Rego says it passes, and nothing above fired.

   Anything else is `needs_review`. The tool never passes by default.

If the law's scope is `no`, every rule of that pack is `not_applicable`, with the scope reason. If the scope is `needs_review`, the rules still run, and every row says the scope is still open.

## What the five GDPR rules do in this version

| Rule | Can fail when | Can pass | Always reviewed because |
|---|---|---|---|
| Art 5(1)(e) storage limitation | never | never | the GDPR sets no fixed period |
| Art 13 notice | no notice, notice shown after submit, or a required item is missing | yes | only if a purpose relies on legitimate interests or the system makes solely automated decisions |
| Art 22 automated decisions | a decision has no human step, the owner confirms a significant effect, there is no way to contest, and no Art 22(2)(b) claim | never | safeguards and exceptions are judgements |
| Art 32 security | a store holding personal data can be read by anyone | never | "appropriate to the risk" is a judgement |
| Art 44-46 transfers | a recipient outside the EEA, not on the adequacy list, with no safeguard and no derogation | never | adequacy coverage, safeguards and derogations are judgements |

Notes for the reviewer:

- Art 13 is treated as applying whenever the inventory holds personal data. Data obtained from someone other than the person (Art 14) is not covered yet.
- Which Art 13 items are required depends on the facts: the DPO contact if a DPO is named, legitimate interests if a purpose relies on them, recipients if there is a flow, transfer information if data leaves the EEA, consent withdrawal if a purpose relies on consent, and the logic of automated decisions if a decision is solely automated (Art 13(2)(f) refers to Art 22(1) and (4)). The items are law-neutral ids listed in [src/evidex/core/notice_items.yaml](../src/evidex/core/notice_items.yaml).
- A store hosted outside the EEA goes to review, not to failure, because whether it is a transfer depends on who the controller and the host are.
- The adequacy list in the pack was read from the Commission's page on 2026-12-16 by a computer (`text_extraction`), not checked by a person. It is used only to choose between `failed` and `needs_review`, and every row that relies on it says so. The partial decisions (Canada, the United States) always go to review, and the review says what each decision covers.
- Facts from the code, Terraform and template readers count only once a person has confirmed them (`confirm_findings`); until then a failure that rests on them goes to review with the gap named. A form whose page has no link to a privacy notice makes "shown before submit" missing, whatever the notice answer says, unless the person rejects that finding. A deletion job found in code counts as something that deletes the categories its tables hold; the reader can never show that nothing deletes a category. A store found only in Terraform, which anyone can read but whose contents nobody has described, puts Art 32 in review.
- Special category and criminal data are mapped to law-neutral categories in the pack's `category_classes` (Art 9(1), Art 10; citations unverified). An automated decision that uses them gets an Art 22(4) review line.

## The report

The JSON report validates against [report.schema.json](../src/evidex/schemas/report.schema.json). Each row carries the rule, article, result, evidence (locators, never data values), the gap, the question for a lawyer and the reasons behind it, the checks used and their outcomes, the citation status and whether the pack is signed off. Evidence lists only what the result rests on: one entry per file line and fact, with every check it backs and who confirmed it (the HTML says "not confirmed by a person yet" where nobody has). A failed row lists only the stores, flows or decisions the failure is about, which the pack's Rego returns as `about`; a reader finding points to the line that set the fact (for a bucket, the ACL line), not to the answer that confirmed it. The `coverage` block lists what the inventory did not see, the questions nobody answered, the checks this version cannot run, and, for each reader that ran, what that reader cannot see (`blind_spots`).

The HTML view shows the same report for people, in plain words: each check appears as its question and answer (for example "Can anyone read stored data without signing in? Yes."), and the page ends with a short glossary. It is a single file with no scripts, and every value from the scanned system is escaped, so it cannot run code from the system.

## SARIF for code scanning

`evidex evaluate --sarif evidex.sarif --source-root .` also writes the failed and needs-review rows as a SARIF 2.1.0 file, so they show up in a developer's code scanning view (GitHub, GitLab, VS Code's SARIF viewer). `evidex sarif report.json -o evidex.sarif` does the same from a saved report. The JSON report stays the source of truth; SARIF is a view of it.

- A failed row becomes a result with `kind: fail` and `level: error`.
- A needs-review row becomes a result with `kind: review`. SARIF then allows only `level: none`, so some viewers show these as notes or hide them by default. The JSON and HTML reports always list them.
- Passed and does-not-apply rows are left out.
- Each result is placed at the file lines in its evidence. With `--source-root`, paths under that folder are written relative to it, which is what code scanning expects. Evidence that is not a file line, such as an answer or a web page, is named in the message.
- Evidence that is not a file line leaves a result with no location, and GitHub code scanning does not show a result without one. The command prints how many results that affects, and the SARIF file records the count under `results_without_location`.
- Each result has a `partialFingerprints` value made from the rule and its evidence, so code scanning recognises the same result from one run to the next.
- Each rule carries the law, the article, how the citation was checked, whether the pack is signed off, and a line saying the result is evidence for a person to review, not legal advice.

## Keeping the evidence together

A report is only useful as evidence if a reviewer can tell it has not changed since it was written, and can see which facts it rests on.

`evidex bundle --report report.json --inventory inventory.yaml --answers answers.yaml -o evidence/` copies the report, the inventory, each answer file and each rule pack with its Rego into a new folder, and writes `manifest.json`. The manifest lists every file with its SHA-256 hash, the report's date, packs and totals. For every fact in the inventory that a person confirmed, it names who confirmed it, on what date and in which answer file. It also counts the facts nobody has confirmed yet. The command refuses to make a bundle if the report was written from a different inventory (it compares the report's `inventory_hash`), or if the packs given are not the ones the report used.

`evidex verify evidence/` hashes every file again and reports any file that was changed, removed or added since the bundle was made, any link in the folder, and a manifest that does not list exactly one report, one inventory and at least one pack. The bundle is built in a temporary folder and moved into place only when complete, so a failed run leaves nothing behind.

To sign a bundle, make a key pair once with `evidex keygen -o evidex-key --passphrase` (an Ed25519 key; the private key is readable only by you and, with `--passphrase`, encrypted, so a copied key file alone cannot sign; in scripts, give the passphrase in `EVIDEX_KEY_PASSPHRASE`) and add `--key evidex-key` to `evidex bundle`. A reviewer then runs `evidex verify evidence/ --public-key evidex-key.pub`, with the public key they got from you by a route they trust. Signing and checking signatures need the optional `cryptography` package: `pip install 'evidex[sign]'`. Everything works offline.

Without `--public-key`, `evidex verify` does not check a signature: anyone who changes the files can also write a new unsigned manifest. Give `--public-key` whenever the bundle came from someone else.

What this does not prove: that the facts are true, that the person named really confirmed them (the name comes from the answer file), or who holds the key. A signature only shows that whoever holds the private key made this manifest.

## Facts about each law

A rule pack can carry a `regime` block: facts about the law as a whole, such as the regulator, the deadline for reporting a breach, the rights people have, when a data protection officer or an impact assessment is needed, and the fines. These facts never decide a result. The report copies them under `laws`, the HTML shows them under "About the law", and `evidex laws PACK...` prints them side by side, one fact at a time, so two laws can be compared. Every fact cites its article and says how that citation was checked. The GDPR pack's facts are summaries. An automated reader compared them point by point on 2026-12-16 with the text as adopted, and they are marked `text_extraction` (compared by a computer, not yet by a person) until a lawyer reads each article in the Official Journal (see [gdpr-pack-notes.md](gdpr-pack-notes.md)). Every shipped pack must have a regime block; a test checks it.

## New questions and answers

Discovery now also asks where else personal data is kept (file buckets, backups, spreadsheets), about the privacy notice (where it is, whether people see it before they submit, which items it has) and whether each store can be read without signing in. The examples for outside recipients and automated decisions show the new fields: `derogation_claimed`, `contest_channel`, `significant_effect` and `exception_claimed`.
