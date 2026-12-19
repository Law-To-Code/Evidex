# The breach clock

When a personal data breach happens, the GDPR asks the controller to tell the regulator without undue delay and, where feasible, within 72 hours of becoming aware of it (Art 33(1)). `evidex breach-clock` counts those hours from the events a person records. It is a measurement, not legal advice: whether a breach must be notified, and whether a later notice is justified, is for a lawyer.

## The incident file

```yaml
evidex_incident: 1
id: INC-2026-07
title: Laptop with candidate CVs lost
events:
  - {kind: detected, at: 2026-12-18T08:10:00+07:00, by: Service desk ticket 4411}
  - {kind: aware, at: 2026-12-18T10:00:00+07:00, by: Dana Lee, confirmed_by: Dana Lee (DPO)}
  - {kind: notified_regulator, at: 2026-12-20T09:00:00+07:00, by: Dana Lee}
readiness:                       # optional
  contact: Dana Lee, data protection officer
  runbook: breach-runbook.md     # relative to the incident file
  last_tested: 2026-10-01
  test_every_days: 365
```

Event kinds: `detected`, `aware`, `contained`, `notified_regulator`, `notified_people`, `decided_no_notice`. Every time needs its time zone. Write `at: unknown` when an event happened but its time is not known yet.

## Run it

```sh
evidex breach-clock incident.yaml                       # as of now
evidex breach-clock incident.yaml --as-of 2026-12-19T12:00:00+07:00 --format json
```

For each notice (to the regulator, to the people affected) the clock reports one of four states. It never guesses:

| State | What it means |
|---|---|
| computed | The hours could be counted: when the clock started, the deadline, the hours passed, and whether the notice was in time or how many hours are left. |
| events_unresolved | An event the clock needs has no time yet, or is recorded twice with different times. |
| events_reversed | The events are in an impossible order, such as becoming aware before the breach was detected, or a notice before the start. |
| source_incomplete | The file or the pack lacks what the clock needs: no start event, nobody recorded as confirming it, or no deadline in hours in the pack. |

The clock starts at the event the rule pack names (`clock_starts`); for the GDPR pack that is `aware`. The start event needs `confirmed_by`, because the start decides everything else. Each result carries a hash of how the clock was counted (start, stop, hours, citation), so two results can be compared.

The GDPR pack has 72 hours for the regulator and no fixed hours for people (Art 34 says "without undue delay"), so the clock for people reports `source_incomplete` and says why.

`readiness` reports whether a contact is named, the runbook exists next to the incident file, and the last test is recent.

## For the lawyer

- The start event for the GDPR (`aware`) comes from the pack's reading of Art 33(1). When exactly a controller "becomes aware" is a legal question; the tool uses the time the incident file records and who confirmed it.
- Other laws (for example Vietnam, Thailand and Cambodia) will need their own deadlines and start events in their packs. No pack records them yet. What an automated reader found on 2026-12-19, for the pack lawyer to confirm before any pack uses it:

| Law | Deadline to the regulator | Clock starts | Source read | Still to check |
|---|---|---|---|---|
| Vietnam, Law on Personal Data Protection No. 91/2025/QH15 (in force 1 January 2026, Art 38(1)) | At the latest 72 hours ("chậm nhất là 72 giờ"), to the specialised personal data protection agency, Art 23(1) | When the violation is discovered ("kể từ khi phát hiện hành vi vi phạm") | Official Gazette (Công báo) No. 971+972 of 24 July 2025 | Art 23(1) applies only where the violation may harm national defence, security, social order, or a person's life, health, honour, dignity or property. A processor tells the controller "kịp thời" (promptly). Whether Decree 356/2025/ND-CP adds details was not read. The older Decree 13/2023 counted from when the violation occurred. |
| Thailand, Personal Data Protection Act B.E. 2562 (2019), s 37(4) | Without delay and, where feasible, within 72 hours | When the controller becomes aware of the breach | An English translation marked unofficial, with no translator named | Not read in the Thai text. No notice is needed if the breach is unlikely to result in a risk; data subjects are told without delay if the risk is high. The PDPC's own notification on breach criteria and procedure was not read. |
| Cambodia | None found | None found | DLA Piper, Data Protection Laws of the World (page dated 13 February 2026), a secondary source | No primary text found. The Law on Personal Data Protection was still a draft as of that page, so no enacted breach deadline exists to record. Check whether the law has been adopted since. |
