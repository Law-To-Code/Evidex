# Evidex

`evidex` checks a software system against data protection law and writes a report of what it found. It runs entirely on your own computer. For now it covers one law: the EU General Data Protection Regulation (GDPR).

> [!IMPORTANT]
> **Evidence, not legal advice.** The report is evidence for a lawyer or data protection officer to assess. A *passed* result means the tool found evidence that a control is in place. It does not mean the system complies with any law, and nothing the tool produces is legal advice. See [DISCLAIMER.md](DISCLAIMER.md).

## What it does

1. **Reads your system's files.** The tool reads your database plan (SQL files or a SQLite database), Python code, Terraform cloud settings and HTML pages. It can also read a running PostgreSQL database, read-only, and check what a live website shows a first-time visitor ([Live sources](docs/live-sources.md)). From these sources it lists the personal data the system holds, where that data goes, and what decides things about people. This list is called the *inventory*.
2. **Asks what it cannot see.** Some facts are in no file: for example, how long you keep CVs, or which country an outside service works from. The tool turns these into short questions for a person at your company to answer.
3. **Checks the GDPR rules.** The tool checks five GDPR rules and gives each one of four results: *failed*, *needs review*, *passed* or *does not apply*. Where the law needs a person's judgement, it never gives a plain yes or no.
4. **Writes a report.** The report is a web page, plus a JSON file for other programs. Each finding says what is wrong or missing, where the tool found it, and who confirmed it.
5. **Keeps the evidence together.** `evidex bundle` puts the report and the files it rests on in one folder, with a hash for each file, and can sign it. `evidex verify` shows whether anything has changed since. `--sarif` writes findings for code scanning tools.
6. **Shows what changed.** `evidex diff` compares two reports and can fail a CI job when a rule starts failing ([guide](docs/diff.md)). Every report also warns when a rule pack may be out of date ([guide](docs/pack-currency.md)).
7. **Runs on its own.** `evidex run` does the whole check in one command from a settings file, for a schedule or a CI job. It never guesses: anything new that needs a person's answer stops the job and is listed for them. A ready-made GitHub Actions job runs it weekly and on every change ([guide](docs/automatic-runs.md)).

## Who it is for

- **Developers** who build or run a system that handles personal data, such as a recruitment platform.
- **Privacy officers and lawyers** who need evidence about a system to review.

You don't need a legal or technical background to read the report. Each result is explained in plain words, and the report ends with a short list of the terms it uses.

## What it does not do

- It does not give legal advice or certify that a system complies with the law.
- It does not change your system. It only reads files, and it opens databases read-only.
- It does not see everything. It reads Python code only, and it does not watch the system run. Every report lists what the tool did not look at.
- It does not send your data anywhere. Everything runs on your computer (see [Privacy](#privacy-evidex-collects-nothing)).
- The GDPR rules have **not been checked by a lawyer yet**, and every report says so.

## Privacy: Evidex collects nothing

- **No telemetry.** `evidex` has no analytics, crash reports, usage counts or update checks, and it never sends anything about you or your system to anyone.
- **It works offline.** Every command except `evidex get-opa` and `evidex plan sync-github --apply` blocks Python `socket` TCP connections and `getaddrinfo` lookups while it runs. With `--postgres` or `--site`, the block opens only for the one database or website you name (note: C extensions such as `libpq` are outside Python's `socket` hooks; use a container or network namespace for hard isolation). With `plan sync-github --apply`, it opens only for the GitHub API and any HTTPS proxy set in the environment. If anything inside `evidex`, or an add-on it uses, tries to connect, the command stops with a message instead.
- **The rules cannot reach the network.** `evidex` runs the rules in OPA with network calls and environment-variable reads switched off, so a rule pack cannot send data out or read your secrets.
- **One download, only when you ask.** `evidex get-opa` downloads OPA from GitHub when you run it, checks its checksum, and sends nothing about you. You can skip it and use a copy of OPA you already have.
- **Installing uses the internet once.** `pip install` fetches the packages `evidex` needs from PyPI, as any Python install does. `evidex` itself adds nothing to that.

The optional Presidio add-on needs a language model that you install yourself; `evidex` never downloads it while it runs (see [Installation](docs/installation.md#optional-presidio)).

## Security

- **It only reads.** `evidex` never runs your code; it reads it as text. It opens databases read-only and refuses any statement that writes, and it changes none of your files except the report it writes where you tell it to. (For a SQLite database that another program has open in WAL mode, SQLite itself updates its small `-shm` index file, as it does for any reader; the data is never touched.)
- **It reads only what you point it at.** A link inside your folder that points elsewhere, for example to a file in your home folder, is skipped.
- **Hostile files are refused.** A YAML file built to expand into billions of values is refused at once, and a database table the tool cannot read is listed in the report instead of stopping the run.
- **The report is safe to open.** It escapes everything it shows, and it tells your browser to run no scripts and load nothing from the internet.
- **The rules run boxed in.** OPA runs the rules without network calls or access to environment variables.
- **The OPA download is checked twice.** `evidex get-opa` accepts OPA only if it matches both the checksum published with it and the checksum recorded in `evidex` itself.
- **Few, pinned dependencies.** `requirements.lock` pins each dependency to an exact version and checksum, so you can install exactly what was tested (see [Installation](docs/installation.md#install-exactly-the-tested-versions-optional)).
- **Checked on every change.** CI runs `bandit` (a code security scanner), `pip-audit` (known flaws in dependencies) and the demo with the network switched off.

To report a security problem, see [SECURITY.md](SECURITY.md). Releases are built by a public workflow, signed with Sigstore, and come with a software bill of materials ([Releasing](docs/releasing.md)).

## Quick start

You need Python 3.10 or newer and Git. Then copy and paste these commands:

```sh
git clone https://github.com/Law-To-Code/Evidex.git
cd Evidex
python -m venv .venv
. .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -e .
evidex get-opa                   # downloads OPA, the program that runs the rules
evidex doctor                    # checks that everything is installed
evidex demo                      # runs the tool on HireFlow, a made-up recruitment app
```

Then open `evidex-demo/report.html` in your web browser.

- Step by step, with what each command prints: [Installation](docs/installation.md) and [Quickstart](docs/quickstart.md).
- To check your own system: [Check your own system](docs/your-system.md).
- All the guides: [docs/index.md](docs/index.md).

## The four results

| Result | What it means |
|---|---|
| **Failed** | The tool found confirmed evidence that something the law requires is missing. The finding says exactly what. |
| **Needs review** | The tool cannot decide alone. A lawyer or privacy officer has to look at it. This is a question, not a softer kind of failure. |
| **Passed** | The tool found evidence that the control is in place, and lists it. This is not proof of compliance. |
| **Does not apply** | The rule is not relevant to this system, for the reason given. |

A rule fails only when a person at the company has confirmed the facts it rests on. Until then, what the tool read in files is only a lead, and the finding goes to review.

## Status

Early test version (pre-alpha). The tool checks five GDPR rules: keeping data no longer than needed (Article 5(1)(e)), the privacy notice (Article 13), decisions made by a computer alone (Article 22), security (Article 32) and sending data to other countries (Articles 44 to 46). Their quotes from the law were compared with the official EUR-Lex text by a computer and still need a person's check. A second lawyer will review the rules before the first release. See the [roadmap](docs/roadmap.md).

## Repository layout

```
src/evidex/       the Python package (the `evidex` command)
packs/            the GDPR rules: eu-gdpr.yaml (rules and quotes) and eu-gdpr.rego (logic)
crosswalks/       mappings between laws (see docs/crosswalks.md)
benchmark/        HireFlow, a made-up recruitment app with planted problems, used to test the tool
examples/         an example inventory
docs/             guides, reference pages and the design document
tests/            automated tests
rust/             additive shadow Rust ports (not yet imported by src/evidex/)
```

## Licensing

- **Code** under the [Apache License 2.0](LICENSE).
- **Rule packs** (files in `packs/`) under [Creative Commons Attribution 4.0 International](LICENSES/CC-BY-4.0.txt), so others can reuse them with credit.

See [NOTICE](NOTICE). The repository stays private until a second lawyer has reviewed the first GDPR rules.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: a rule change needs a quote from the law with a note on how it was checked, and a rule pack is released only after a lawyer signs it off and the HireFlow test passes.
