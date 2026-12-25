"""A tamper-evident evidence bundle, and the check that it has not changed since.

`evidex bundle` copies the files a report rests on into one folder: the report, the inventory,
the answer files, each rule pack with its Rego, and the live record when the inventory was read
from a running database or website. It writes `manifest.json`, which lists every
file with its SHA-256 hash and records who confirmed each fact in the inventory and on what
date. With `--key`, it also signs the manifest with an Ed25519 key (`manifest.sig`).

`evidex verify` hashes every file again and checks the signature. It catches a file that was
changed, added or removed after the bundle was made, and a report that was written from a
different inventory.

What this does not prove: that the facts are true, that the person named really confirmed
them (the name comes from the answer file), or who holds the key. A signature only shows that
whoever holds the private key made this manifest. Keep the private key somewhere only the
person signing can read, and give reviewers the public key by a route you trust.

Everything here works offline. Signing needs the optional `cryptography` package
(`pip install 'evidex[sign]'`); hashing and checking hashes do not.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from evidex import __version__
from evidex._canon import canonical_bytes
from evidex._files import load_document
from evidex.bundle_checks import _check_duties as _check_duties
from evidex.bundle_checks import _check_imports as _check_imports
from evidex.bundle_checks import _check_records as _check_records
from evidex.bundle_checks import _check_retention as _check_retention
from evidex.bundle_checks import _check_signoffs as _check_signoffs
from evidex.bundle_checks import _history_problems as _history_problems
from evidex.bundle_common import PASSPHRASE_ENV as PASSPHRASE_ENV
from evidex.bundle_common import BundleError as BundleError
from evidex.bundle_keys import _crypto as _crypto
from evidex.bundle_keys import _load_private_key as _load_private_key
from evidex.bundle_keys import _load_public_key as _load_public_key
from evidex.bundle_keys import _new_passphrase as _new_passphrase
from evidex.bundle_keys import _passphrase as _passphrase
from evidex.bundle_keys import _public_hex as _public_hex
from evidex.bundle_keys import load_signing_key as load_signing_key
from evidex.bundle_keys import make_keys as make_keys
from evidex.eval import inventory_hash, inventory_hash_matches
from evidex.inventory import load_inventory
from evidex.packs import load_pack, rego_path
from evidex.report import load_report

FORMAT = "evidex-bundle/1"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
# Record files a person keeps next to a run; each is copied as it is, hashed, and checked where
# the report rests on it (see `_check_records`).
RECORD_ROLES = (
    "acceptances",
    "plan",
    "incident",
    "duties",
    "history",
    "imports",
    "signoff",
    "crosswalk",
    "retention",
)
ROLES = ("report", "inventory", "answers", "pack", "rules", "live", "lexproof", *RECORD_ROLES)
# How many files of each role a manifest must list: (at least, at most).
ROLE_COUNTS = {
    "report": (1, 1),
    "inventory": (1, 1),
    "pack": (1, None),
    "history": (0, 1),
    "retention": (0, 1),
    "duties": (0, 1),
}
_WHO_ON = re.compile(r"^(.*\S) \((\d{4}-\d{2}-\d{2})\)$")


def canonical(manifest: dict[str, Any]) -> bytes:
    """The exact bytes that are signed: sorted keys, no spaces, UTF-8."""
    return canonical_bytes(manifest)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _is_fact_record(node: dict[str, Any]) -> bool:
    """A record that says where a fact came from: it names `confirmed_by`, or it is a provenance
    record (source, locator, collector) that leaves `confirmed_by` out, which means nobody has."""
    return "confirmed_by" in node or {"source", "locator", "collector"} <= node.keys()


def _walk(node: Any, path: str, out: list[tuple[str, dict[str, Any]]]) -> None:
    if isinstance(node, dict):
        if _is_fact_record(node):
            out.append((path or "/", node))
        # A store's `confirmed` record (a person confirmed its hosting facts) replaces the tool's
        # own `provenance` record, as in the evaluator; counting both would call it open.
        confirmed = node.get("confirmed")
        superseded = isinstance(confirmed, dict) and bool(confirmed.get("confirmed_by"))
        for key, value in node.items():
            if superseded and key == "provenance":
                continue
            _walk(value, f"{path}/{key}", out)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _walk(value, f"{path}/{i}", out)


def confirmations(inv: dict[str, Any], answers: dict[str, dict[str, Any]]) -> tuple[list[dict], int]:
    """Who confirmed each fact in the inventory, and when; plus how many facts nobody confirmed.

    Evidex records a confirmation as "Name (YYYY-MM-DD)", taken from an answer file's
    `answered_by` and `answered_on`. `answers` maps the names of the answer files in the bundle
    to their contents; each row names the file whose person and date match, if one does.
    """
    by_person = {
        (str(d.get("answered_by", "")).strip(), str(d.get("answered_on", "")).strip()): name
        for name, d in answers.items()
    }
    found: list[tuple[str, dict[str, Any]]] = []
    _walk(inv, "", found)
    rows, open_ = [], 0
    for where, node in found:
        raw = node.get("confirmed_by")
        if not raw:
            open_ += 1
            continue
        m = _WHO_ON.match(str(raw))
        who, on = (m.group(1), m.group(2)) if m else (str(raw), None)
        row: dict[str, Any] = {"fact": where, "confirmed_by": who, "confirmed_on": on}
        if node.get("locator"):
            row["locator"] = node["locator"]
        row["answer_file"] = by_person.get((who, on or ""))
        rows.append(row)
    rows.sort(key=lambda r: r["fact"])
    return rows, open_


def _copy(src: Path, out: Path, role: str, used: set[str]) -> tuple[dict[str, Any], Path]:
    if not src.is_file():
        raise BundleError(f"{src}: no such file")
    name = f"{role}/{src.name}"
    if name in used:
        raise BundleError(f"two {role} files are both named {src.name}")
    used.add(name)
    dest = out / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    return {"role": role, "name": name, "sha256": _sha256(dest), "bytes": dest.stat().st_size}, dest


def make_bundle(
    out_dir: str | Path,
    *,
    report: str | Path,
    inventory: str | Path,
    packs: list[str | Path],
    answers: list[str | Path] = (),
    key: str | Path | None = None,
    made_on: str | None = None,
    live_records: list[str | Path] = (),
    signer: Any = None,
    records: list[tuple[str, str | Path]] = (),
    lexproof: str | Path | None = None,
) -> dict[str, Any]:
    """Copy the files into `out_dir`, write the manifest, and sign it if a key is given.

    The bundle is built in a temporary folder next to `out_dir` and moved into place only when
    it is complete, so a failure never leaves a half-made bundle. Every check runs on the copies,
    so a file that changes while the bundle is made cannot slip past them. `signer` is a key
    already loaded with `load_signing_key`, instead of a key file.
    """
    out = Path(out_dir)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise BundleError(f"{out} is not empty; give a new folder")
    if not packs:
        raise BundleError("give at least one rule pack")
    if key and signer is not None:
        raise BundleError("give a key file or a loaded key, not both")
    if key:
        signer = _load_private_key(key)

    out.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{out.name}.", dir=out.parent))
    try:
        manifest = _build(
            work, report, inventory, packs, answers, made_on, signer, live_records, records, lexproof
        )
        if out.exists():
            out.rmdir()  # empty, checked above
        work.rename(out)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return manifest


def _find_lexproof_beside(report, packs) -> Path | None:
    """A Lexproof release directory beside the report or a pack, if one is there."""
    bases = [Path(report).parent, *(Path(p).parent for p in packs)]
    for base in bases:
        for name in ("lexproof-eu-gdpr", "lexproof"):
            candidate = base / name
            if candidate.is_dir() and (candidate / "release.json").is_file():
                return candidate
    return None


def _copy_lexproof(src: Path, work: Path, used: set[str], files: list) -> dict[str, Any]:
    """Copy a Lexproof release directory as lexproof/ and return its manifest block."""
    if src.is_symlink() or not src.is_dir():
        raise BundleError(f"{src}: not a Lexproof release directory")
    if not (src / "release.json").is_file():
        raise BundleError(f"{src}: release.json is missing from the Lexproof release directory")
    from evidex.lexproof_check import read_release_dir

    facts = read_release_dir(src)
    if not facts or facts.get("release_id") is None:
        raise BundleError(f"{src}: release.json cannot be read as a Lexproof release")
    copied = 0
    for path in sorted(src.rglob("*")):
        if path.is_symlink():
            raise BundleError(f"{path}: a link, not a file in the Lexproof release")
        if not path.is_file():
            continue
        rel = path.relative_to(src).as_posix()
        name = f"lexproof/{rel}"
        if name in used:
            raise BundleError(f"two lexproof files are both named {rel}")
        used.add(name)
        dest = work / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        files.append(
            {"role": "lexproof", "name": name, "sha256": _sha256(dest), "bytes": dest.stat().st_size}
        )
        copied += 1
    if not copied:
        raise BundleError(f"{src}: the Lexproof release directory is empty")
    return {"dir": "lexproof", "release_id": facts["release_id"]}


def _build(
    work: Path, report, inventory, packs, answers, made_on, signer, live_records=(), records=(), lexproof=None
) -> dict[str, Any]:
    used: set[str] = set()
    rep_entry, rep_copy = _copy(Path(report), work, "report", used)
    inv_entry, inv_copy = _copy(Path(inventory), work, "inventory", used)
    rep = load_report(rep_copy)
    inv = load_inventory(inv_copy)
    have, made = inventory_hash(inv), rep["run"]["inventory_hash"]
    if not inventory_hash_matches(inv, made):
        raise BundleError(
            f"the report was not written from this inventory (report has {made}, inventory is {have})"
        )
    files = [rep_entry, inv_entry]
    answer_docs = {}
    for a in answers:
        entry, dest = _copy(Path(a), work, "answers", used)
        files.append(entry)
        answer_docs[dest.name] = load_document(dest)
    pack_ids = []
    for p in packs:
        entry, dest = _copy(Path(p), work, "pack", used)
        files.append(entry)
        pack = load_pack(dest)
        pack_ids.append(pack["pack"]["id"])
        # The Rego sits next to the original pack, so find it there and copy it.
        rego = rego_path(pack, p)
        if rego is not None:
            files.append(_copy(rego, work, "rules", used)[0])
    report_ids = sorted(p["id"] for p in rep["run"]["packs"])
    if sorted(pack_ids) != report_ids:
        given = sorted(pack_ids)
        raise BundleError(f"the report used packs {report_ids}, but these packs were given: {given}")
    live = _add_live(work, inv, live_records, used, files)
    copied: list[tuple[str, Path]] = []
    for role, path in records:
        if role not in RECORD_ROLES:
            raise BundleError(f"unknown record kind {role!r}; use one of {', '.join(RECORD_ROLES)}")
        entry, dest = _copy(Path(path), work, role, used)
        files.append(entry)
        copied.append((role, dest))
    for one in ("history", "retention", "duties"):
        if sum(role == one for role, _ in copied) > 1:
            raise BundleError(f"give one {one} file; a bundle holds at most one")
    _check_records(rep, copied)
    _check_signoffs(
        rep,
        [p for role, p in copied if role == "signoff"],
        {e["sha256"] for e in files if e["role"] == "pack"},
    )
    for role, p in copied:
        if role == "history":
            problems = _history_problems(p, inv)
            if problems:
                raise BundleError(
                    problems[0]
                    + (f" (and {len(problems) - 1} more)" if len(problems) > 1 else "")
                    + "; run `evidex history record` first"
                )
    lexproof_meta = None
    chosen_lexproof = Path(lexproof) if lexproof is not None else _find_lexproof_beside(report, packs)
    if chosen_lexproof is not None:
        lexproof_meta = _copy_lexproof(chosen_lexproof, work, used, files)
    rows, open_ = confirmations(inv, answer_docs)
    manifest: dict[str, Any] = {
        "format": FORMAT,
        "made_on": made_on or dt.date.today().isoformat(),
        "tool_version": __version__,
        "report": {
            "date": rep["run"]["date"],
            "inventory_hash": made,
            "packs": rep["run"]["packs"],
            "summary_by_law": rep.get("summary_by_law", {}),
        },
        "files": files,
        **({"live_sources": live} if live else {}),
        **({"lexproof": lexproof_meta} if lexproof_meta else {}),
        "confirmations": rows,
        "facts_not_confirmed": open_,
        "note": (
            "Hashes show whether a file changed after this bundle was made. They do not show that "
            "the facts are true. Evidence for a person to review, not legal advice."
        ),
    }
    if signer is not None:
        manifest["signature"] = {"algorithm": "ed25519", "public_key": _public_hex(signer.public_key())}
    (work / MANIFEST).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if signer is not None:
        sig = signer.sign(canonical(manifest))
        (work / SIGNATURE).write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="ascii")
    return manifest


def _add_live(work: Path, inv: dict[str, Any], records, used: set[str], files: list) -> list[dict[str, Any]]:
    """Copy the live records and check that they cover every live source the inventory names.

    A fact read from a running system can only be checked against what the system showed at the
    time, so an inventory with live sources is not bundled without its live record.
    """
    from evidex.discover.live import load_live_record

    scope = inv.get("system", {}).get("scan_scope") or {}
    wanted = set(scope.get("environments") or [])
    reads = {(x.get("target"), x.get("read_at")) for x in scope.get("live_reads") or []}
    seen: list[dict[str, Any]] = []
    for r in records:
        entry, dest = _copy(Path(r), work, "live", used)
        try:
            doc = load_live_record(dest)
        except ValueError as exc:
            raise BundleError(str(exc)) from exc
        for src in doc["sources"]:
            if src["target"] not in wanted:
                raise BundleError(
                    f"{Path(r).name}: the live record covers {src['target']}, not named in the inventory"
                )
            if reads and (src["target"], src.get("read_at")) not in reads:
                raise BundleError(
                    f"{Path(r).name}: the live record of {src['target']} is from another reading "
                    f"({src.get('read_at')}) than the one the inventory was made from; give the live "
                    "record written by the same `evidex discover` run"
                )
            seen.append({"target": src["target"], "kind": src.get("kind"), "read_at": src.get("read_at")})
        files.append(entry)
    missing = sorted(wanted - {s["target"] for s in seen})
    if missing:
        raise BundleError(
            "the inventory was read from running systems ("
            + ", ".join(missing)
            + "); give the live record that `evidex discover` wrote with --live-record FILE"
        )
    return seen


@dataclass
class Verification:
    ok: bool = True
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    signed: bool = False
    signature_checked: bool = False
    lexproof: dict[str, Any] | None = None

    def fail(self, text: str) -> None:
        self.ok = False
        self.problems.append(text)


def _manifest_problem(manifest: Any) -> str | None:
    """Why a manifest cannot be checked at all, or None if its shape is usable."""
    if not isinstance(manifest, dict):
        return f"{MANIFEST} is not a JSON object"
    if manifest.get("format") != FORMAT:
        return f"unknown bundle format {manifest.get('format')!r}"
    files = manifest.get("files")
    if not isinstance(files, list) or not all(
        isinstance(e, dict) and isinstance(e.get("name"), str) and isinstance(e.get("sha256"), str)
        for e in files
    ):
        return f"{MANIFEST} has no usable list of files"
    report = manifest.get("report")
    if not isinstance(report, dict) or not isinstance(report.get("inventory_hash"), str):
        return f"{MANIFEST} does not record which inventory the report came from"
    return None


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token}")


def verify_bundle(folder: str | Path, public_key: str | Path | None = None) -> Verification:
    """Check every file's hash, look for files added or removed, and check the signature."""
    root = Path(folder).resolve()
    v = Verification()
    manifest_path = root / MANIFEST
    sig_path = root / SIGNATURE
    if manifest_path.is_symlink() or sig_path.is_symlink():
        v.fail(f"{MANIFEST} or {SIGNATURE} is a symlink, not a file in the bundle")
        return v
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"), parse_constant=_reject_constant)
    except (OSError, ValueError) as exc:
        v.fail(f"cannot read {MANIFEST}: {exc}")
        return v
    problem = _manifest_problem(manifest)
    if problem:
        v.fail(problem)
        return v

    files = manifest["files"]
    for role, (least, most) in ROLE_COUNTS.items():
        n = sum(e.get("role") == role for e in files)
        if n < least or (most is not None and n > most):
            v.fail(
                f"the manifest lists {n} {role} file(s); a bundle has "
                + (f"exactly {least}" if least == most else f"at least {least}")
            )

    listed = set()
    for entry in files:
        name = entry["name"]
        path = root / name
        raw_parts = name.split("/")
        posix_name = PurePosixPath(name).as_posix()
        if (
            entry.get("role") not in ROLES
            or not path.resolve().is_relative_to(root)
            or PurePosixPath(name).parts[:1] != (entry.get("role"),)
            or any(part in ("..", ".", "") for part in raw_parts)
            or "\\" in name
        ):
            v.fail(f"{name}: not a file this bundle may list")
            continue
        if posix_name in listed:
            v.fail(f"{name}: listed more than once in {MANIFEST}")
            continue
        listed.add(posix_name)
        if path.is_symlink():
            v.fail(f"{name}: is a link to another file, not a file in the bundle")
        elif not path.is_file():
            v.fail(f"{name}: missing")
        elif _sha256(path) != entry["sha256"]:
            v.fail(f"{name}: changed since the bundle was made")
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if rel in (MANIFEST, SIGNATURE) or rel in listed:
            continue
        if p.is_symlink():
            v.fail(f"{rel}: a link added after the bundle was made")
        elif p.is_file():
            v.fail(f"{rel}: added after the bundle was made")

    inv_entry = next((e for e in files if e.get("role") == "inventory"), None)
    if inv_entry and (root / inv_entry["name"]).is_file() and not (root / inv_entry["name"]).is_symlink():
        try:
            inv_doc = load_document(root / inv_entry["name"])
        except (OSError, ValueError, yaml.YAMLError) as exc:
            v.fail(f"{inv_entry['name']}: cannot be read: {exc}")
        else:
            if not inventory_hash_matches(inv_doc, manifest["report"]["inventory_hash"]):
                v.fail("the report was not written from the inventory in this bundle")
            for e in files:
                hp = root / e["name"]
                if e.get("role") == "history" and hp.is_file() and not hp.is_symlink():
                    for line in _history_problems(hp, inv_doc):
                        v.fail(line)

    sig_path = root / SIGNATURE
    v.signed = "signature" in manifest or sig_path.exists()
    if not v.signed and public_key is not None:
        v.fail("not signed, but you asked to check a signature")
    elif not v.signed:
        v.notes.append("not signed: the hashes show the files match the manifest, not who made it")
    elif public_key is None:
        v.notes.append("signed, but the signature was not checked: give --public-key with a key you trust")
    else:
        _check_signature(v, manifest, sig_path, public_key)

    lp_meta = manifest.get("lexproof")
    lp_dir = root / "lexproof"
    if lp_meta is not None:
        if not isinstance(lp_meta, dict) or not isinstance(lp_meta.get("release_id"), str):
            v.fail("the manifest's lexproof block is not usable")
        elif lp_dir.is_dir() and not lp_dir.is_symlink():
            from evidex.lexproof_check import read_release_dir

            facts = read_release_dir(lp_dir)
            if facts and facts.get("release_id") != lp_meta["release_id"]:
                v.fail("the Lexproof release id does not match the manifest")
    if lp_dir.is_symlink():
        v.fail("lexproof: is a link, not a directory in the bundle")
    elif lp_dir.is_dir():
        from evidex.lexproof_check import verify_lexproof_dir

        info = verify_lexproof_dir(lp_dir)
        v.lexproof = info
        if info["status"] == "invalid":
            v.fail("lexproof: the release does NOT verify: " + (info.get("detail") or "invalid"))
        elif info["status"] == "error":
            v.fail("lexproof: the verifier could not check it: " + (info.get("detail") or "error"))
        elif info["status"] == "skipped":
            v.notes.append("lexproof: skipped: " + (info.get("detail") or "binary not found"))
        elif info["status"] == "verified_with_warnings":
            v.notes.append("lexproof: verified with warnings")
        else:
            v.notes.append("lexproof: verified")
    return v


def _check_signature(
    v: Verification, manifest: dict[str, Any], sig_path: Path, public_key: str | Path
) -> None:
    trusted = _load_public_key(public_key)  # raises BundleError if cryptography is missing
    from cryptography.exceptions import InvalidSignature

    block = manifest.get("signature")
    if not isinstance(block, dict) or block.get("algorithm") != "ed25519" or not sig_path.is_file():
        v.fail("the signature is incomplete: the manifest and manifest.sig must both be there")
        return
    if block.get("public_key") != _public_hex(trusted):
        v.fail("signed with a different key from the one you trust")
        return
    try:
        sig = base64.b64decode(sig_path.read_text(encoding="ascii").strip(), validate=True)
        trusted.verify(sig, canonical(manifest))
    except (OSError, ValueError, InvalidSignature):
        v.fail("the signature does not match the manifest")
        return
    v.signature_checked = True
