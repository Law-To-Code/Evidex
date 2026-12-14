# Rule packs

Shipped rule packs live here, one YAML file per version of one law. Each must validate against `src/ltc/schemas/rule-pack.schema.json`, and the test suite checks every file in this folder.

`eu-gdpr.yaml` holds the first five GDPR rules (step 2 of the [roadmap](../docs/roadmap.md)). It is not signed off; [docs/gdpr-pack-notes.md](../docs/gdpr-pack-notes.md) says how its quotes were checked and what a reviewer must look at. Design-stage excerpt packs for GDPR, Vietnam and Thailand are in [docs/design/sketches/packs](../docs/design/sketches/packs/); they are drafts, not shipped packs.

Rule packs are licensed under Creative Commons Attribution 4.0 International ([CC BY 4.0](../LICENSES/CC-BY-4.0.txt)); see the README's licensing section.
