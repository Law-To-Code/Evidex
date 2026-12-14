# Roadmap

GDPR first. Each step ends with tests that run on every change.

1. **Repository skeleton** (done): README, licence files, the "evidence, not legal advice" notice, formal schemas for the inventory, rule packs and reports, the jurisdiction-neutral core obligation types, the package layout, and CI running the tests.
2. **GDPR pack, first five rules**: storage limitation (Art 5(1)(e)), notice to candidates (Art 13), automated decisions (Art 22), security (Art 32) and transfers abroad (Art 44 to 46). Each rule quotes its article from EUR-Lex and records its citation status. Done: see [packs/eu-gdpr.yaml](../packs/eu-gdpr.yaml) and [the notes on the pack](gdpr-pack-notes.md). Not signed off.
3. **Discovery**: reading the database schema, Presidio to find personal data, and short questions for whatever the code cannot show. Done in this version: SQL, SQLite and ORM model readers, a law-neutral category catalogue, optional value sampling (built-in patterns or Presidio), and the questions and answers loop. See [discovery.md](discovery.md). Readers for Python code, Terraform and HTML templates were added after step 5 (below); the code reader also follows calls across functions and files and lists outside calls it cannot trace; deeper data-flow analysis (Semgrep or CodeQL), traffic, rendered pages and documents come later, and until then the questions cover that ground.
4. **Evaluator and report**: OPA runs the rules, and the tool writes a JSON and an HTML report. Done: `ltc evaluate` runs the five GDPR rules and decides whether the GDPR applies (Art 3); results combine in a fixed order where a failure must rest on facts a person confirmed. See [evaluation.md](evaluation.md). SARIF output comes later.
5. **A test HR app**: a small made-up recruitment platform with violations planted on purpose. The tool must catch every one, and the tests check this on each change. Done: [benchmark/hireflow](../benchmark/hireflow/README.md), 29 cases with precision and recall per rule. Its labels are not yet reviewed by a lawyer.
   - **Readers** (added after step 5, at the owner's request): Python code (outside calls, score-based rejections, deletion jobs), Terraform (storage and databases on AWS, Google Cloud and Azure) and HTML templates (forms and privacy links). Their findings stay unconfirmed until a person confirms them. See [discovery.md](discovery.md#the-readers). The benchmark now also runs them over HireFlow's files.
   - **Code flows** (added after the readers, at the owner's request): the Python reader follows addresses and data through helper functions, settings modules and client classes in other files, and lists the outside calls it cannot trace. HireFlow's CV upload now goes through a helper in another file; the earlier reader missed it, this one finds it.
6. **Review**: a second GDPR lawyer checks the five rules. Then Vietnam goes in as the test that the core holds.

## Open decisions (from the design)

- Runtime rule language: Rego with LegalRuleML-style modalities, or Catala once a Python backend is confirmed.
- A namespace for Vietnam and Thailand article concepts, since DPV 2.1 has none.
- Semgrep open-source only (taint within one function), or also Semgrep Pro or CodeQL for cross-file flows. CodeQL's licence terms for private code are unchecked.
- Who signs off each pack: two qualified reviewers per jurisdiction are proposed.
- The release gate numbers in the design's validation section.
- Licensing: Apache-2.0 for code and CC BY 4.0 for packs is proposed and not yet confirmed.
