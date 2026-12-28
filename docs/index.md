# Evidex guides

`evidex` checks a software system against the GDPR and writes a report of evidence for a person to review. It does not give legal advice.

## Getting started

1. [Installation](installation.md): what you need, how to install, and how to check it worked.
2. [Quickstart](quickstart.md): run the tool on HireFlow, a made-up recruitment app, and read the report.
3. [Check your own system](your-system.md): the four steps on your own files, and what to do when something goes wrong.
4. [Words used in Evidex](glossary.md): short explanations of the terms.

## How it works

- [Discovery](discovery.md): what the tool reads, how it spots personal data, and the questions it asks.
- [Live sources](live-sources.md): reading a running database and website in read-only mode, and the limits that keep it safe.
- [Evaluation](evaluation.md): how each rule is decided, and what is in the report.
- [What changed between two reports](diff.md): `evidex diff`, and how to use it in CI.
- [Automatic runs](automatic-runs.md): `evidex run`, the whole check in one command, and a ready-made GitHub Actions job.
- [Accepted risk](accepted-risk.md): writing down a decision to live with a failed rule for now, without changing the result.
- [The fix plan](fix-plan.md): one item per problem, closed only by a later report, with CSV and GitHub issues.
- [The breach clock](breach-clock.md): counting the hours against a breach notice deadline.
- [Read failures and scan counts](read-failures.md): what each reader could and could not read, and the questions a rule never decides.
- [Where the law stands](law-status.md): draft, adopted or in force, and why nothing passes against a draft.
- [Findings from other tools](imported-findings.md): importing SARIF from security tools, linked to a rule by a person.
- [Crosswalks between laws](crosswalks.md): how one law's articles relate to another's, each link reviewed by a lawyer or marked as not reviewed.
- [Confirmation history](confirmation-history.md): an append-only, hash-chained record of who confirmed each fact, checked by `evidex history verify`.
- [Periodic duties](periodic-duties.md): reviews, training and deletion runs, checked as on time, gapped, overdue or unknown.
- [Sign-off steps](signoff.md): an ordered set of approvals for a rule pack or impact assessment, by different people, for one version of the file.
- [Retention schedule](retention-schedule.md): the periods a person confirmed, compared with each store's expiry and any lock that refuses erasure.
- [The offline screen](screen.md): one page to read the report and answer the open questions, with no terminal.
- [Checked explanations](explanations.md): explanations from a person or an AI model, kept only if every sentence cites the law's words as quoted in the pack.
- [AI-assisted review](ai-assisted-review.md): export an offline review pack for an external agent, keep only skeptic-filtered SARIF leads, and link them as a person.
- [Shadow-mode rule distillation](distill.md): proposing candidate rules from confirmed history, binding holdout cases, and the promotion gates.
- [Lexproof records](lexproof.md): export citation and release records for a pack, carry them in a bundle, and verify them with the lexproof binary.
- [Rule cards in plain words](rule-cards.md): what each rule asks, why it matters and what to do, written by people and reviewed by a lawyer.
- [Is the rule pack up to date?](pack-currency.md): the warnings for a pack whose law may have changed.
- [Notes on the GDPR pack](gdpr-pack-notes.md): for the lawyer who reviews the rules.
- [HireFlow](../benchmark/hireflow/README.md): the made-up app with planted problems that tests the tool.

## The project

- [Roadmap](roadmap.md): what is done and what comes next.
- [Design document](design/design.md): the full design.
- [Rust migration plan](design/rust-migration.md): why and how the CLI moves to a Rust binary, in waves.
- [Meta security & privacy roadmap](design/meta-security-roadmap.md): engineering proposal adapting Meta's Security & Privacy patterns to offline-first Evidex.
- [Disclaimer](../DISCLAIMER.md): evidence, not legal advice.
- [Security policy](../SECURITY.md): how to report a security problem.
- [Threat model](threat-model.md): what Evidex could be tricked into doing, by whom, and what stops it.
- [Continuity plan and end of life](continuity.md): what happens if a maintainer or a pack reviewer stops, or the project ends.
- [Rule ids](rule-ids.md): stable ids, renames that keep old records working, and ids never reused.
- [Releasing](releasing.md): how a release is built, signed and checked.
- [Contributing](../CONTRIBUTING.md): how to change a rule or the code.
