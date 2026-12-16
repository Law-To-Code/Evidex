# Roadmap

What is done and what comes next. The tool covers the GDPR first. Each step ends with automated tests that run on every change.

1. **Repository skeleton** (done): README, licence files, the "evidence, not legal advice" notice, formal schemas for the inventory, rule packs and reports, the jurisdiction-neutral core obligation types, the package layout, and CI running the tests.
2. **GDPR pack, first five rules**: storage limitation (Art 5(1)(e)), notice to candidates (Art 13), automated decisions (Art 22), security (Art 32) and transfers abroad (Art 44 to 46). Each rule quotes its article from EUR-Lex and records its citation status. Done: see [packs/eu-gdpr.yaml](../packs/eu-gdpr.yaml) and [the notes on the pack](gdpr-pack-notes.md). Not signed off.
3. **Discovery**: reading the database schema, Presidio to find personal data, and short questions for whatever the code cannot show. Done in this version: SQL, SQLite and ORM model readers, a law-neutral category catalogue, optional value sampling (built-in patterns or Presidio), and the questions and answers loop. See [discovery.md](discovery.md). Readers for Python code, Terraform and HTML templates were added after step 5 (below); the code reader also follows calls across functions and files and lists outside calls it cannot trace; deeper data-flow analysis (Semgrep or CodeQL), traffic, rendered pages and documents come later, and until then the questions cover that ground.
4. **Evaluator and report**: OPA runs the rules, and the tool writes a JSON and an HTML report. Done: `evidex evaluate` runs the five GDPR rules and decides whether the GDPR applies (Art 3); results combine in a fixed order where a failure must rest on facts a person confirmed. See [evaluation.md](evaluation.md). `--sarif` also writes failed and needs-review rows as SARIF for code scanning.
5. **A test HR app**: a small made-up recruitment platform with violations planted on purpose. The tool must catch every one, and the tests check this on each change. Done: [benchmark/hireflow](../benchmark/hireflow/README.md), 29 cases with precision and recall per rule. Its labels are not yet reviewed by a lawyer.
   - **Readers** (added after step 5, at the owner's request): Python code (outside calls, score-based rejections, deletion jobs), Terraform (storage and databases on AWS, Google Cloud and Azure) and HTML templates (forms and privacy links). Their findings stay unconfirmed until a person confirms them. See [discovery.md](discovery.md#the-readers). The benchmark now also runs them over HireFlow's files.
   - **Code flows** (added after the readers, at the owner's request): the Python reader follows addresses and data through helper functions, settings modules and client classes in other files, and lists the outside calls it cannot trace. HireFlow's CV upload now goes through a helper in another file; the earlier reader missed it, this one finds it.
   - **Plain language and easy setup** (added after the code flows, at the owner's request): plain wording in the report, the command line and the guides; `evidex get-opa` to download OPA, `evidex doctor` to check the install, and `evidex demo` to run every step on HireFlow. See [Installation](installation.md).
   - **Privacy, security and footprint** (added after the setup work, at the owner's request): `evidex` collects nothing and blocks network connections in every command except `evidex get-opa`; OPA runs the rules with network calls and environment reads switched off; Presidio uses a small model that you install yourself; dependencies are pinned with checksums in `requirements.lock`; CI runs bandit and pip-audit. See [the README](../README.md#privacy-evidex-collects-nothing).
   - **Before a first public release** (added after the Evidentia comparison, at the owner's request): every report lists what each reader cannot see (`blind_spots`); each rule pack carries facts about its law as a whole (`regime`) and `evidex laws` prints them side by side; `--sarif` writes findings for code scanning; `evidex bundle` and `evidex verify` keep the report and its files together with hashes and an optional Ed25519 signature. See [evaluation.md](evaluation.md). The GDPR regime facts are not yet reviewed by a lawyer.
   - **Live sources** (added after the pre-release work, at the owner's request): `--postgres` reads a running PostgreSQL database in a read-only transaction and gives the same inventory as its SQL file, with grants, row-level security and security settings in a live record that `evidex bundle --live-record` keeps. A reader for a running website comes next; MySQL waits until it can be tested against a real server. See [Live sources](live-sources.md).
6. **Review**: a second GDPR lawyer checks the five rules.

## Decided

- Licensing (14 December 2026): Apache-2.0 for code, CC BY 4.0 for rule packs.

## Open decisions (from the design)

- Runtime rule language: Rego with LegalRuleML-style modalities, or Catala once a Python backend is confirmed.
- Semgrep open-source only (taint within one function), or also Semgrep Pro or CodeQL for cross-file flows. CodeQL's licence terms for private code are unchecked.
- Who signs off the GDPR pack: two qualified reviewers are proposed.
- The release gate numbers in the design's validation section.
