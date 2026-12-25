"""Help to get started: `evidex get-opa` downloads OPA, `evidex doctor` checks the install.

OPA (Open Policy Agent) is the program that runs the rules in a rule pack. It is one file,
published on GitHub for each computer type. `evidex get-opa` downloads the version this tool is
tested with into ~/.evidex/bin and checks it against the checksum that OPA publishes with it.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import platform
import re
import stat
import subprocess  # nosec B404 - runs only `opa version`, never a shell
import sys
import tempfile
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import evidex

OPA_VERSION = "1.4.2"
OPA_URL = "https://github.com/open-policy-agent/opa/releases/download/v{version}/{asset}"

# OPA's file name on GitHub for each (operating system, processor). The static Linux builds
# need no other libraries.
OPA_ASSETS = {
    ("linux", "amd64"): "opa_linux_amd64_static",
    ("linux", "arm64"): "opa_linux_arm64_static",
    ("darwin", "amd64"): "opa_darwin_amd64",
    ("darwin", "arm64"): "opa_darwin_arm64_static",
    ("windows", "amd64"): "opa_windows_amd64.exe",
}
# SHA-256 of each OPA_VERSION file, copied from OPA's release page when this version was
# chosen. A download must match both this list and the checksum file published next to
# it, so a file swapped on the release page later is refused too.
OPA_SHA256 = {
    "opa_linux_amd64_static": "2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f",
    "opa_linux_arm64_static": "facd6a9ea375c6299701f86b90b470e52305c5726c4f136e2980fa6123ae9613",
    "opa_darwin_amd64": "5509df39af8bbfb6518f05c7f32966ffc19e6af9f4657ca2fb30405d6256ff7c",
    "opa_darwin_arm64_static": "e6cc4a691625958c3ad315eac8a51838ab8a1c13372777736342021fbc6b8cc3",
    "opa_windows_amd64.exe": "9c047d572dceebaf54c540c16ddf8c811504b9d511b6ce00287ae8933508aa56",
}
_MACHINES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


class SetupError(RuntimeError):
    """A setup step could not finish. The message says what to do."""


def evidex_home() -> Path:
    """Where Evidex keeps its own files: EVIDEX_HOME, or .evidex in your home folder."""
    return Path(os.environ.get("EVIDEX_HOME") or Path.home() / ".evidex")


def opa_install_path() -> Path:
    return evidex_home() / "bin" / ("opa.exe" if sys.platform.startswith("win") else "opa")


def opa_asset(system: str | None = None, machine: str | None = None) -> str:
    """OPA's file name for this computer."""
    system = (system or platform.system()).lower()
    machine = _MACHINES.get((machine or platform.machine()).lower(), (machine or platform.machine()))
    try:
        return OPA_ASSETS[(system, machine)]
    except KeyError:
        raise SetupError(
            f"There is no ready-made OPA download for this computer ({system}, {machine}). "
            "Install OPA 1.x yourself (see docs/installation.md) and pass --opa PATH or set EVIDEX_OPA."
        ) from None


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        if not newurl.startswith("https://"):
            raise SetupError(f"The download was redirected to an address that is not https: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url: str) -> bytes:
    """Download one file over https. Sends no information about you or your system."""
    if not url.startswith("https://"):
        raise SetupError(f"Refusing to download from an address that is not https: {url}")
    opener = urllib.request.build_opener(_HttpsOnly)
    with opener.open(url, timeout=60) as resp:  # nosec B310 - https only, checked above and on redirect
        return resp.read()


def download_opa(
    dest: Path | None = None,
    version: str = OPA_VERSION,
    asset: str | None = None,
    fetch: Callable[[str], bytes] = _fetch,
    pinned: dict[str, str] | None = None,
) -> Path:
    """Download OPA, check its SHA-256 checksum, and save it as a program you can run.

    The file must match the checksum OPA publishes and, for OPA_VERSION, the checksum
    recorded in this file (`pinned`, OPA_SHA256 by default).
    """
    asset = asset or opa_asset()
    if pinned is None:
        pinned = OPA_SHA256 if version == OPA_VERSION else {}
    dest = Path(dest) if dest else opa_install_path()
    url = OPA_URL.format(version=version, asset=asset)
    try:
        expected = fetch(url + ".sha256").decode("ascii", "replace").split()[0].lower()
        binary = fetch(url)
    except OSError as exc:
        raise SetupError(
            f"Could not download OPA from {url}: {exc}. Check your internet connection, or "
            "download that file yourself and pass --opa PATH."
        ) from exc
    actual = hashlib.sha256(binary).hexdigest()
    known = pinned.get(asset)
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or actual != expected or (known and actual != known):
        raise SetupError(
            "The downloaded OPA file does not match the checksum OPA published, so it was not "
            "saved. Try again later, or download it yourself."
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
        tmp.write(binary)
    tmp_path = Path(tmp.name)
    tmp_path.chmod(tmp_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.replace(tmp_path, dest)
    return dest


def opa_version(binary: str) -> str | None:
    """The version that `opa version` reports, or None if it does not run."""
    try:
        proc = subprocess.run(  # nosec B603 - fixed arguments, no shell
            [binary, "version"], capture_output=True, text=True, timeout=30, check=False
        )
    except OSError:
        return None
    m = re.search(r"^Version:\s*(\S+)", proc.stdout, re.M)
    return m.group(1) if proc.returncode == 0 and m else None


def repo_root() -> Path | None:
    """The cloned repository, when Evidex was installed from it with `pip install -e .`."""
    root = Path(evidex.__file__).resolve().parents[2]
    return root if (root / "packs" / "eu-gdpr.yaml").is_file() else None


def _bundled() -> Path:
    """The copies of the rule packs and HireFlow inside the installed package (see pyproject.toml)."""
    return Path(evidex.__file__).resolve().parent / "data"


def packs_dir() -> Path | None:
    """The folder of shipped rule packs: the cloned repository's, else the installed package's."""
    root = repo_root()
    if root is not None:
        return root / "packs"
    bundled = _bundled() / "packs"
    return bundled if (bundled / "eu-gdpr.yaml").is_file() else None


def hireflow_dir() -> Path | None:
    """HireFlow, the made-up app used by `evidex demo`: from the repository, else the package."""
    root = repo_root()
    for folder in ([root / "benchmark" / "hireflow"] if root else []) + [_bundled() / "hireflow"]:
        if (folder / "cases.yaml").is_file():
            return folder
    return None


def default_pack() -> Path | None:
    folder = packs_dir()
    return folder / "eu-gdpr.yaml" if folder else None


def doctor_checks(opa: str | None = None, max_source_age: int | None = None) -> list[dict[str, Any]]:
    """Each check: name, ok (True, False, None for an optional part, or "warning"), detail, fix.

    A warning does not stop the tool from running; it says something a person should check.
    """
    from evidex.eval import OpaMissing, find_opa

    checks: list[dict[str, Any]] = []
    py = sys.version_info
    checks.append(
        {
            "name": "Python",
            "ok": py >= (3, 10),
            "detail": f"{py.major}.{py.minor}.{py.micro}",
            "fix": "Install Python 3.10 or newer from python.org.",
        }
    )
    checks.append({"name": "evidex", "ok": True, "detail": evidex.__version__, "fix": ""})
    pack = default_pack()
    checks.append(
        {
            "name": "GDPR rule pack",
            "ok": pack is not None,
            "detail": str(pack) if pack else "not found",
            "fix": "Reinstall Evidex (the rule pack comes with it), or pass --pack with a rule pack file.",
        }
    )
    if pack is not None:
        checks.append(_currency_check(pack, max_source_age))
    try:
        binary = find_opa(opa)
    except OpaMissing:
        checks.append(
            {
                "name": "OPA (runs the rules)",
                "ok": False,
                "detail": "not found",
                "fix": "Run `evidex get-opa` to download it.",
            }
        )
    else:
        version = opa_version(binary)
        good = bool(version) and version.split(".")[0] == "1"
        checks.append(
            {
                "name": "OPA (runs the rules)",
                "ok": good,
                "detail": f"{version or 'does not run'} at {binary}",
                "fix": f"This tool needs OPA 1.x. Run `evidex get-opa` to download OPA {OPA_VERSION}.",
            }
        )
    presidio = importlib.util.find_spec("presidio_analyzer") is not None
    checks.append(
        {
            "name": "Presidio",
            "ok": True if presidio else None,
            "detail": "installed" if presidio else "not installed",
            "fix": "Only needed for `--detector presidio`. Install it with `pip install -e .[presidio]`.",
        }
    )
    pg = importlib.util.find_spec("psycopg") is not None
    checks.append(
        {
            "name": "PostgreSQL driver (psycopg)",
            "ok": True if pg else None,
            "detail": "installed" if pg else "not installed",
            "fix": "Only needed for `evidex discover --postgres`. Install it: `pip install -e .[postgres]`.",
        }
    )
    signing = importlib.util.find_spec("cryptography") is not None
    checks.append(
        {
            "name": "Signing (cryptography)",
            "ok": True if signing else None,
            "detail": "installed" if signing else "not installed",
            "fix": "Only needed for `evidex keygen`, `evidex bundle --key` and `evidex verify --public-key`. "
            "Install it with `pip install -e .[sign]`.",
        }
    )
    checks.append(_lexproof_check())
    return checks


def _lexproof_check() -> dict[str, Any]:
    """The Lexproof release records in the default place, checked when present."""
    from evidex.lexproof_check import find_lexproof_dir, verify_lexproof_dir

    name = "Lexproof records"
    folder = find_lexproof_dir()
    if folder is None:
        return {
            "name": name,
            "ok": None,
            "detail": "no Lexproof records",
            "fix": "Optional: run `evidex lexproof export --source-file FILE --out lexproof-eu-gdpr`.",
        }
    info = verify_lexproof_dir(folder)
    signers = ", ".join(info.get("signers") or []) or "none"
    release_id = info.get("release_id") or "unknown"
    status = info.get("status", "error")
    detail = f"{folder}: release {release_id}; verdict {status}; signers: {signers}"
    if status == "verified":
        return {"name": name, "ok": True, "detail": detail, "fix": ""}
    if status == "verified_with_warnings":
        return {
            "name": name,
            "ok": "warning",
            "detail": detail,
            "fix": "Run `lexproof pack verify <dir>` to see the warnings.",
        }
    if status == "invalid":
        return {
            "name": name,
            "ok": False,
            "detail": detail,
            "fix": "Run `lexproof pack verify <dir>` to see what failed.",
        }
    return {
        "name": name,
        "ok": "warning",
        "detail": detail + f" ({info.get('detail') or 'not checked'})",
        "fix": "Set LEXPROOF_BIN or put `lexproof` on PATH to check the Lexproof records.",
    }


def _currency_check(pack_path: Path, max_source_age: int | None) -> dict[str, Any]:
    """Is the GDPR pack still current today? A warning, never a failure: the pack still runs."""
    import datetime as dt

    from evidex._files import ValidationFailed
    from evidex.packs import load_pack
    from evidex.packs.currency import CURRENT, other_versions, pack_currency

    name = "GDPR rule pack up to date"
    try:
        pack = load_pack(pack_path)
    except (ValidationFailed, OSError, ValueError) as exc:
        return {"name": name, "ok": False, "detail": f"the pack does not load: {exc}", "fix": ""}
    cur = pack_currency(
        pack, dt.date.today(), max_age_days=max_source_age, other_versions=other_versions(pack_path)
    )
    if cur["status"] == CURRENT:
        detail = (
            f"law text read on {cur['newest_source_read_on']}; "
            f"check again within {cur['max_source_age_days']} days of that"
        )
        return {"name": name, "ok": True, "detail": detail, "fix": ""}
    out_of_date = cur["status"] == "out_of_date"
    return {
        "name": name,
        "ok": "warning" if out_of_date else "note",
        "detail": " ".join(w["message"] for w in cur["warnings"]),
        "fix": (
            "The pack still runs, and every report shows this warning. See docs/pack-currency.md."
            if out_of_date
            else "Nothing to fix now: every report lists this note. See docs/pack-currency.md."
        ),
    }
