# Installation

This page installs `ltc` and checks that it works. It takes about five minutes.

## What you need first

- **Python 3.10 or newer.** Check with `python --version` (on some computers, `python3 --version`). If you don't have it, install it from [python.org](https://www.python.org/downloads/).
- **Git**, to copy the repository. Check with `git --version`.
- **An internet connection** for the install. After that, `ltc` runs offline.

`ltc` works on Linux, macOS and Windows.

## 1. Copy the repository

```sh
git clone https://github.com/silence-guy/LTC-Comply.git
cd LTC-Comply
```

The repository is private for now, so your GitHub account needs access to it.

## 2. Install ltc

Make a separate Python environment for it (a *virtual environment*), then install:

```sh
python -m venv .venv
. .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -e .
```

`pip install -e .` installs `ltc` from the folder you copied, so it can find the GDPR rules and the HireFlow demo in it. Each time you open a new terminal, run the `activate` line again before you use `ltc`.

This is the only step that uses the internet apart from `ltc get-opa`: pip fetches the few small packages `ltc` needs (about 7 MB in all). After that, `ltc` works offline and blocks network connections while it runs. It collects nothing about you.

### Install exactly the tested versions (optional)

`requirements.lock` lists every package `ltc` needs with an exact version and checksum. Installing from it means pip refuses any file that differs from the one that was tested:

```sh
pip install --require-hashes -r requirements.lock
pip install --no-deps -e .
```

## 3. Get OPA

OPA (Open Policy Agent) is the program that runs the rules. It is one file. This command downloads the version `ltc` is tested with from GitHub, checks it against the checksum OPA publishes, and saves it in `~/.ltc/bin`. It sends nothing about you or your system, and it is the only `ltc` command that connects to the internet:

```sh
ltc get-opa
```

It prints:

```
Downloading OPA 1.4.2 from GitHub...
Saved OPA 1.4.2 to /home/you/.ltc/bin/opa and checked its checksum.
Next: run `ltc doctor`.
```

Already have OPA 1.x on your `PATH`? Then you can skip this step. To use a copy somewhere else, pass `--opa PATH` to the commands, or set the `LTC_OPA` environment variable.

## 4. Check that it worked

```sh
ltc doctor
```

When everything is ready, it prints:

```
[      ok] Python: 3.12.4
[      ok] ltc: 0.1.0.dev0
[      ok] GDPR rule pack: /home/you/LTC-Comply/packs/eu-gdpr.yaml
[      ok] OPA (runs the rules): 1.4.2 at /home/you/.ltc/bin/opa
[optional] Presidio: not installed
           Only needed for `--detector presidio`. Install it with `pip install -e .[presidio]`.

All set. Try `ltc demo` next.
```

A line marked `missing` says how to fix it. Fix it, then run `ltc doctor` again.

## Optional: Presidio

Presidio is a Microsoft library that spots personal data, such as names, in database values. `ltc` only needs it if you use `--sample` with `--detector presidio` (see [Discovery](discovery.md#looking-at-values-optional)). It is large (about 280 MB with its libraries, plus 15 MB for the small English model), so it is not installed by default:

```sh
pip install -e ".[presidio]"
python -m spacy download en_core_web_sm
```

The second line downloads a small English language model (about 15 MB). `ltc` uses that small model by default and never downloads a model itself while it runs: if the model is missing, it stops and tells you the command above.

## For developers

To run the tests and the code checks:

```sh
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

Next: [Quickstart](quickstart.md)
