# Rule packs

A rule pack holds the rules for one law in a form the tool can run, with quotes from the law. Shipped rule packs live here, one YAML file per version of one law. Each file must validate against `src/evidex/schemas/rule-pack.schema.json`, and the test suite checks every file in this folder.

`eu-gdpr.yaml` holds the first five GDPR rules (step 2 of the [roadmap](../docs/roadmap.md)). It is not signed off; [docs/gdpr-pack-notes.md](../docs/gdpr-pack-notes.md) says how its quotes were checked and what a reviewer must look at. A design-stage GDPR excerpt pack is in [docs/design/sketches/packs](../docs/design/sketches/packs/); it is a draft, not the shipped pack.

A pack can set `review_every_days` (how old its newest source may be before Evidex warns) and list changes to its law under `known_changes`. See [Is the rule pack up to date?](../docs/pack-currency.md).

Rule packs are licensed under Creative Commons Attribution 4.0 International ([CC BY 4.0](../LICENSES/CC-BY-4.0.txt)); see the README's licensing section.
