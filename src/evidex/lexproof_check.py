"""Read and verify a Lexproof release directory with the `lexproof` binary.

Evidex keeps a clear seam: it exports Lexproof records (`evidex lexproof export`) and asks the
Lexproof CLI to check them. The binary is `LEXPROOF_BIN` if set, else `lexproof` on PATH.
When it is missing the check is reported as skipped, never silently passed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess  # nosec B404 - runs the lexproof verifier with fixed arguments
from pathlib import Path
from typing import Any

from evidex.lexproof import jcs_bytes


def find_lexproof_bin() -> str | None:
    """The lexproof binary from LEXPROOF_BIN or PATH, or None when there is none."""
    env = os.environ.get("LEXPROOF_BIN")
    if env:
        path = Path(env)
        return str(path) if path.is_file() and os.access(path, os.X_OK) else None
    return shutil.which("lexproof")


def read_release_dir(path: str | Path) -> dict[str, Any] | None:
    """Best-effort facts from release.json and reviews.json: release id, pack, signers."""
    folder = Path(path)
    try:
        release = json.loads((folder / "release.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(release, dict):
        return None
    body = {k: v for k, v in release.items() if k != "signature"}
    signers: list[str] = []
    try:
        reviews = json.loads((folder / "reviews.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        reviews = []
    if isinstance(reviews, list):
        for review in reviews:
            if not isinstance(review, dict) or review.get("decision") not in (
                "approved",
                "approved_with_notes",
            ):
                continue
            reviewer = review.get("reviewer")
            name = reviewer.get("name") if isinstance(reviewer, dict) else None
            if isinstance(name, str) and name.strip() and name.strip() not in signers:
                signers.append(name.strip())
    return {
        "release_id": hashlib.sha256(jcs_bytes(body)).hexdigest(),
        "pack": release.get("pack"),
        "version": release.get("version"),
        "signed": "signature" in release,
        "signers": signers,
    }


def verify_lexproof_dir(path: str | Path, binary: str | None = None) -> dict[str, Any]:
    """Run `lexproof pack verify <dir> --json` and return a small verdict dictionary.

    status is one of: verified, verified_with_warnings, invalid, skipped, error.
    It never raises for a missing binary; it reports skipped with a plain message.
    """
    folder = Path(path)
    facts = read_release_dir(folder) or {}
    info: dict[str, Any] = {
        "status": "skipped",
        "release_id": facts.get("release_id"),
        "signers": list(facts.get("signers") or []),
        "detail": "",
        "checks": [],
    }
    exe = binary or find_lexproof_bin()
    if exe is None:
        info["detail"] = "lexproof binary not found (set LEXPROOF_BIN or put lexproof on PATH)"
        return info
    try:
        proc = subprocess.run(  # nosec B603 - fixed arguments, no shell
            [exe, "pack", "verify", str(folder), "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except FileNotFoundError:
        info["detail"] = "lexproof binary not found (set LEXPROOF_BIN or put lexproof on PATH)"
        return info
    except (OSError, subprocess.SubprocessError) as exc:
        info["status"] = "error"
        info["detail"] = f"could not run lexproof: {exc}"
        return info
    verdict: Any = None
    try:
        verdict = json.loads(proc.stdout)
    except ValueError:
        pass
    if not isinstance(verdict, dict) or not isinstance(verdict.get("status"), str):
        info["status"] = "error"
        text = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        info["detail"] = text[:300]
        return info
    status = str(verdict["status"])
    info["status"] = status if status in ("verified", "verified_with_warnings", "invalid") else "error"
    if info["status"] in ("invalid", "error"):
        info["signers"] = []
    if isinstance(verdict.get("release_id"), str) and verdict["release_id"]:
        info["release_id"] = verdict["release_id"]
    checks = verdict.get("checks")
    info["checks"] = [c for c in checks if isinstance(c, dict)] if isinstance(checks, list) else []
    if info["status"] == "invalid":
        fails = []
        for check in info["checks"]:
            if check.get("status") == "fail":
                messages = "; ".join(str(m) for m in check.get("messages") or [])
                fails.append(f"{check.get('name')}: {messages}".strip(": "))
        info["detail"] = "; ".join(fails)[:500] or "the release did not verify"
    elif info["status"] in ("verified", "verified_with_warnings"):
        warnings = []
        for check in info["checks"]:
            if check.get("status") == "warn":
                messages = "; ".join(str(m) for m in check.get("messages") or [])
                warnings.append(f"{check.get('name')}: {messages}".strip(": "))
        if info["status"] == "verified_with_warnings":
            info["detail"] = "; ".join(warnings)[:500]
    return info


def format_verdict_line(info: dict[str, Any]) -> str:
    """One plain line reporting the Lexproof verdict, release id and signers."""
    signers = ", ".join(info.get("signers") or []) or "none"
    release_id = info.get("release_id") or "unknown"
    status = info.get("status", "error")
    if status == "verified":
        head = "verified"
    elif status == "verified_with_warnings":
        head = "verified with warnings"
    elif status == "invalid":
        head = "INVALID"
    elif status == "skipped":
        head = "skipped"
    else:
        head = "could not verify"
    line = f"lexproof: {head}; release {release_id}; signers: {signers}"
    if status not in ("verified",) and info.get("detail"):
        line += f"; {info['detail']}"
    return line


def find_lexproof_dir() -> Path | None:
    """The Lexproof release directory doctor checks: EVIDEX_LEXPROOF_DIR, else the default."""
    env = os.environ.get("EVIDEX_LEXPROOF_DIR")
    if env:
        candidate = Path(env)
        return candidate if candidate.is_dir() and (candidate / "release.json").is_file() else None
    for candidate in (Path.cwd() / "lexproof-eu-gdpr", Path.cwd() / "lexproof"):
        if candidate.is_dir() and (candidate / "release.json").is_file():
            return candidate
    return None
