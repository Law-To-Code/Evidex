# Installation

This page installs `evidex` and checks that it works. It takes about five minutes.

## What you need first

- **Python 3.10 or newer.** Check with `python --version` (on some computers, `python3 --version`). If you don't have it, install it from [python.org](https://www.python.org/downloads/).
- **Git**, to copy the repository. Check with `git --version`.
- **An internet connection** for the install. After that, `evidex` runs offline.

`evidex` works on Linux, macOS and Windows.

## 1. Copy the repository

```sh
git clone https://github.com/Law-To-Code/Evidex.git
cd Evidex
```

The repository is private for now, so your GitHub account needs access to it.

## 2. Install Evidex

Create a separate Python environment for it (a *virtual environment*), then install:

```sh
python -m venv .venv
. .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -e .
```

`pip install -e .` installs `evidex` from the folder you copied, so it uses the GDPR rules and the HireFlow demo in that folder, including any changes you make to them. A package built from the repository (`pip install .`, or a release file) carries its own copy of both. Each time you open a new terminal, run the `activate` line again before you use `evidex`.

Apart from `evidex get-opa` (and optional live readers or `evidex plan sync-github --apply`), this is the only step that uses the internet: pip fetches the small set of packages `evidex` needs (about 7 MB in total). After that, `evidex` works offline and blocks Python `socket` connections and `getaddrinfo` lookups while it runs. It collects nothing about you.

### Install exactly the tested versions (optional)

`requirements.lock` lists every package `evidex` needs, with an exact version and checksum. When you install from it, pip refuses any file that differs from the one that was tested:

```sh
pip install --require-hashes -r requirements.lock
pip install --no-deps -e .
```

## 3. Get OPA

OPA (Open Policy Agent) is the program that runs the rules. It is a single file. This command downloads the version `evidex` is tested with from GitHub, checks it against both the checksum OPA publishes and the checksum recorded in `evidex`, and saves it to `~/.evidex/bin`. It sends nothing about you or your system:

```sh
evidex get-opa
```

It prints:

```
Downloading OPA 1.4.2 from GitHub...
Saved OPA 1.4.2 to /home/you/.evidex/bin/opa and checked its checksum.
Next: run `evidex doctor`.
```

If you already have OPA 1.x on your `PATH`, you can skip this step. To use a copy somewhere else, pass `--opa PATH` to the commands, or set the `EVIDEX_OPA` environment variable.

## 4. Check that it worked

```sh
evidex doctor
```

When everything is ready, it prints:

```
[      ok] Python: 3.12.4
[      ok] evidex: 0.1.0.dev0
[      ok] GDPR rule pack: /home/you/Evidex/packs/eu-gdpr.yaml
[      ok] OPA (runs the rules): 1.4.2 at /home/you/.evidex/bin/opa
[optional] Presidio: not installed
           Only needed for `--detector presidio`. Install it with `pip install -e .[presidio]`.
[optional] Signing (cryptography): not installed
           Only needed for `evidex keygen`, `evidex bundle --key` and `evidex verify --public-key`. Install it with `pip install -e .[sign]`.

All set. Try `evidex demo` next.
```

A line marked `missing` says what is missing and how to fix it. Fix it, then run `evidex doctor` again.

## Optional: Presidio

Presidio is a Microsoft library that spots personal data, such as names, in database values. `evidex` only needs it when you use `--sample` with `--detector presidio` (see [Discovery](discovery.md#looking-at-values-optional)). It is large (about 280 MB with its libraries, plus 15 MB for the small English model), so it is not installed by default:

```sh
pip install -e ".[presidio]"
python -m spacy download en_core_web_sm
```

The second line downloads a small English language model (about 15 MB). `evidex` uses that model by default and never downloads a model itself while it runs: if the model is missing, it stops and tells you to run the command above.

## Optional: signing evidence bundles

`evidex bundle` and `evidex verify` hash files with Python alone. To sign a bundle or check a signature, install the `cryptography` package:

```sh
pip install -e ".[sign]"
```

See [Keeping the evidence together](evaluation.md#keeping-the-evidence-together).

## For developers

To run the tests and the code checks:

```sh
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

Next: [Quickstart](quickstart.md)
