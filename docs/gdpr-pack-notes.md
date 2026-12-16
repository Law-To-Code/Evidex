# Notes on the GDPR pack (v0.1, 2026-12-14)

These notes are for the lawyer who reviews `packs/eu-gdpr.yaml` before sign-off (roadmap step 6).

## How the quotes were checked

Every quote in the pack was compared, clause by clause, with the EUR-Lex consolidated English text of Regulation (EU) 2016/679 (CELEX 02016R0679-20160504) by an automated reader. It reported each quote as identical. To test the reader, control quotes with planted errors were also sent: a changed number in Art 33(1), an added clause in Art 3(1) and two dropped words in Art 45(8). It caught all three. Quote marks and apostrophes were not compared.

So every citation is marked `text_extraction`, not `official_text`. Before sign-off, a person should check each quote against the Official Journal text, check whether any later act changed these articles (EUR-Lex marks the Regulation as changed), and then change the status.

## How each rule decides

| Rule | Can pass | Can fail | Otherwise |
|---|---|---|---|
| Art 5(1)(e) storage limitation | no | no | always needs review, with the missing deletion controls listed as the gap |
| Art 13 notice | yes, when the notice is shown before submit and every required item is present | yes, when the notice or a required item is missing and Art 13(4) is not claimed | needs review for unclear checks, a claimed Art 13(4), legitimate interests or automated-decision logic |
| Art 22 automated decisions | no | yes, when a solely automated decision the user confirms is significant has no human step and no way to contest, and Art 22(2)(b) is not claimed | needs review |
| Art 32 security | no | yes, when a store holding personal data is publicly readable | needs review, since "appropriate to the risk" is a judgement |
| Art 44 to 46 transfers | no | yes, when data goes outside the EEA to a country with no adequacy decision, no mechanism is recorded and no Art 49 derogation is claimed | needs review |

## Choices a reviewer may want to change

- **Art 5(1)(e) never fails.** The design's excerpt had a `failed_if` for "no TTL and no deletion job". The design's own worked example and validation section say the opposite: the GDPR sets no fixed period, so the tool cannot decide that data is kept too long. The pack follows the worked example and lists the missing controls as the gap on the review row.
- **Art 13 is the only rule that can pass.** It passes on presence and timing only. Whether the wording is clear enough is not checked.
- **Art 22 fails only after the user confirms significance**, and not when Art 22(2)(b) is claimed, because the safeguards then come from the authorising law.
- **Art 22(3) safeguards**: the rule fails only when both the human step and the contest channel are missing. A system with one but not the other goes to review.
- **The adequacy list is unverified.** It was written from knowledge, not read from the Commission's page, and is used only to choose between failed and needs review, never to pass. Canada and the United States are partial and always go to review. Brazil was left out as uncertain.
- **The EEA list** counts Iceland, Liechtenstein and Norway as inside, through the EEA Agreement. The incorporation decision was not re-checked.
- **Art 3(2)** (targeting and monitoring) is cited but not quoted, and always goes to review.
- **The regime block** (regulator, breach deadlines, rights, DPO, impact assessment, records, representative, fines, thresholds) was written from the article numbers, not read from EUR-Lex. Every citation in it is `unverified`. A reviewer should read Articles 2(2)(c), 7(3), 13 to 22, 27, 30, 33, 34, 35, 37, 51, 77 and 83 against each summary and change the status.
