# Notes on the GDPR pack (v0.1, 2026-12-14)

These notes are for the lawyer who reviews `packs/eu-gdpr.yaml` before sign-off (roadmap step 6).

## How the quotes were checked

An automated reader compared every quote in the pack, clause by clause, with the EUR-Lex consolidated English text of Regulation (EU) 2016/679 (CELEX 02016R0679-20160504). It reported each quote as identical. To test the reader, control quotes with planted errors were also run through it: a changed number in Art 33(1), an added clause in Art 3(1) and two dropped words in Art 45(8). It caught all three. Quote marks and apostrophes were not compared.

So every citation is marked `text_extraction`, not `official_text`. Before sign-off, a person should check each quote against the Official Journal text, check whether any later act changed these articles (EUR-Lex marks the Regulation as changed), and then update the status.

## How each rule decides

| Rule | Can pass | Can fail | Otherwise |
|---|---|---|---|
| Art 5(1)(e) storage limitation | no | no | always needs review, with the missing deletion controls listed as the gap |
| Art 13 notice | yes, when the notice is shown before submit and every required item is present | yes, when the notice or a required item is missing and Art 13(4) is not claimed | needs review for unclear checks, a claimed Art 13(4), legitimate interests or automated-decision logic |
| Art 22 automated decisions | no | yes, when a solely automated decision the user confirms is significant has no human step and no way to contest, and Art 22(2)(b) is not claimed | needs review |
| Art 32 security | no | yes, when a store holding personal data is publicly readable | needs review, since "appropriate to the risk" is a judgement |
| Art 44 to 46 transfers | no | yes, when data goes outside the EEA to a country with no adequacy decision, no mechanism is recorded and no Art 49 derogation is claimed | needs review |

## Choices a reviewer may want to change

- **Art 5(1)(e) never fails.** The design's excerpt had a `failed_if` for "no TTL and no deletion job". The design's own worked example and validation section say the opposite. The GDPR sets no fixed period, so the tool cannot decide that data is kept too long. The pack follows the worked example and lists the missing controls as the gap on the review row.
- **Art 13 is the only rule that can pass.** It passes on presence and timing only. Whether the wording is clear enough is not checked.
- **Art 22 fails only after the user confirms significance**, and not when Art 22(2)(b) is claimed, because the safeguards then come from the authorising law.
- **Art 22(3) safeguards**: the rule fails only when both the human step and the contest channel are missing. A system with one but not the other goes to review.
- **The adequacy list was read from the Commission's adequacy page on 2026-12-16** by an automated reader and is marked `text_extraction`. Brazil was added (decision adopted January 2026). The European Patent Organisation is also on that page, but it is an international organisation, not a country, so it is not in the list. The list is used only to choose between failed and needs review, never to pass. Canada and the United States are partial and always go to review.
- **The EEA list** counts Iceland, Liechtenstein and Norway as inside, through the EEA Agreement. The EFTA Secretariat says the GDPR entered into force there on 20 July 2018 under EEA Joint Committee Decision No 154/2018; the decision itself was not read.
- **Art 3(2)** (targeting and monitoring) is cited but not quoted, and always goes to review.
- **The regime block** (regulator, breach deadlines, rights, DPO, impact assessment, records, representative, fines, thresholds) was checked by an automated reader twice on 2026-12-16, point by point, against the text as adopted (OJ L 119, as reproduced on legislation.gov.uk). EUR-Lex itself could not be read from the tool's network. The first check corrected six facts: the regulator is "one or more" authorities per Member State and the lead authority comes from Art 56(1); the DPO duty covers public bodies, excludes courts acting judicially and can be widened by national law (Art 37(4)); records apply to processors too (Art 30(2)); the fine tiers follow the articles listed in Art 83(4) and (5), plus Art 83(6) and (7); the scope covers the EEA and Art 3(2); all four Art 2(2) exclusions are named. The second check tightened four more: Art 22(2) wording (necessary for a contract; law with suitable safeguards), Art 35(3)(a) ("systematic and extensive evaluation"), Art 30(5) ("employing fewer than 250 persons") and Art 83(5) (Member State rules under Chapter IX, and refusing a regulator access). It also added "without prejudice to Art 55" to the lead authority. Every regime citation is now `text_extraction` with `verified_on: 2026-12-16`, not `official_text`, because no person has read it in the Official Journal. A reviewer who does that can change the status.
- **Digital Omnibus.** The Commission's proposal (COM(2025) 837, 19 November 2025) would change Art 33 so that only breaches likely to result in a high risk are notified to the regulator, within 96 hours. The Council agreed its mandate on 21 October 2026. As of 2026-12-16, Parliament's joint ITRE-LIBE committee had not voted (a vote was expected in early 2027) and no trilogue had started, so the 72-hour rule is still the law. Recheck before release.
