"""A tamper-evident evidence bundle, and the check that it has not changed since.

`evidex bundle` copies the files a report rests on into one folder: the report, the inventory,
the answer files and each rule pack with its Rego. It writes `manifest.json`, which lists every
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evidex import __version__
from evidex._files import load_document
from evidex.eval import inventory_hash
from evidex.packs import load_pack, rego_path

FORMAT = "evidex-bundle/1"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
ROLES = ("report", "inventory", "answers", "pack", "rules")
_WHO_ON = re.compile(r"^(.*\S) \((\d{4}-\d{2}-\d{2})\)$")


class BundleError(ValueError):
    pass


def canonical(manifest: dict[str, Any]) -> bytes:
    """The exact bytes that are signed: sorted keys, no spaces, UTF-8."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _walk(node: Any, path: str, out: list[tuple[str, dict[str, Any]]]) -> None:
    if isinstance(node, dict):
        if "confirmed_by" in node:
            out.append((path or "/", node))
        for key, value in node.items():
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


def _copy(src: Path, out: Path, role: str, used: set[str]) -> dict[str, Any]:
    if not src.is_file():
        raise BundleError(f"{src}: no such file")
    name = f"{role}/{src.name}"
    if name in used:
        raise BundleError(f"two {role} files are both named {src.name}")
    used.add(name)
    dest = out / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    return {"role": role, "name": name, "sha256": _sha256(dest), "bytes": dest.stat().st_size}


def make_bundle(
    out_dir: str | Path,
    *,
    report: str | Path,
    inventory: str | Path,
    packs: list[str | Path],
    answers: list[str | Path] = (),
    key: str | Path | None = None,
    made_on: str | None = None,
) -> dict[str, Any]:
    """Copy the files into `out_dir`, write the manifest, and sign it if a key is given."""
    out = Path(out_dir)
    if out.exists() and any(out.iterdir()):
        raise BundleError(f"{out} is not empty; give a new folder")
    rep = load_document(report)
    inv = load_document(inventory)
    have, made = inventory_hash(inv), rep.get("run", {}).get("inventory_hash")
    if have != made:
        raise BundleError(
            f"the report was not written from this inventory (report has {made}, inventory is {have})"
        )
    pack_ids = sorted(load_pack(p)["pack"]["id"] for p in packs)
    report_ids = sorted(p["id"] for p in rep["run"]["packs"])
    if pack_ids != report_ids:
        raise BundleError(f"the report used packs {report_ids}, but these packs were given: {pack_ids}")
    signer = _load_private_key(key) if key else None

    out.mkdir(parents=True, exist_ok=True)
    used: set[str] = set()
    files = [_copy(Path(report), out, "report", used), _copy(Path(inventory), out, "inventory", used)]
    answer_docs = {}
    for a in answers:
        files.append(_copy(Path(a), out, "answers", used))
        answer_docs[Path(a).name] = load_document(a)
    for p in packs:
        files.append(_copy(Path(p), out, "pack", used))
        rego = rego_path(load_pack(p), p)
        if rego is not None:
            files.append(_copy(rego, out, "rules", used))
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
        "confirmations": rows,
        "facts_not_confirmed": open_,
        "note": (
            "Hashes show whether a file changed after this bundle was made. They do not show that "
            "the facts are true. Evidence for a person to review, not legal advice."
        ),
    }
    if signer is not None:
        manifest["signature"] = {"algorithm": "ed25519", "public_key": _public_hex(signer.public_key())}
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if signer is not None:
        sig = signer.sign(canonical(manifest))
        (out / SIGNATURE).write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="ascii")
    return manifest


@dataclass
class Verification:
    ok: bool = True
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    signed: bool = False
    signature_checked: bool = False

    def fail(self, text: str) -> None:
        self.ok = False
        self.problems.append(text)


def verify_bundle(folder: str | Path, public_key: str | Path | None = None) -> Verification:
    """Check every file's hash, look for files added or removed, and check the signature."""
    root = Path(folder)
    v = Verification()
    try:
        manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        v.fail(f"cannot read {MANIFEST}: {exc}")
        return v
    if manifest.get("format") != FORMAT:
        v.fail(f"unknown bundle format {manifest.get('format')!r}")
        return v

    listed = set()
    for entry in manifest.get("files", []):
        name = entry["name"]
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()) or entry.get("role") not in ROLES:
            v.fail(f"{name}: not a file this bundle may list")
            continue
        listed.add(name)
        if not path.is_file():
            v.fail(f"{name}: missing")
        elif _sha256(path) != entry["sha256"]:
            v.fail(f"{name}: changed since the bundle was made")
    present = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.name not in (MANIFEST, SIGNATURE)
    }
    for extra in sorted(present - listed):
        v.fail(f"{extra}: added after the bundle was made")

    inv_entry = next((e for e in manifest.get("files", []) if e["role"] == "inventory"), None)
    if inv_entry and (root / inv_entry["name"]).is_file():
        have = inventory_hash(load_document(root / inv_entry["name"]))
        if have != manifest["report"]["inventory_hash"]:
            v.fail("the report was not written from the inventory in this bundle")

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
    return v


def _check_signature(
    v: Verification, manifest: dict[str, Any], sig_path: Path, public_key: str | Path
) -> None:
    from cryptography.exceptions import InvalidSignature

    trusted = _load_public_key(public_key)
    if manifest.get("signature", {}).get("public_key") != _public_hex(trusted):
        v.fail("signed with a different key from the one you trust")
        return
    try:
        sig = base64.b64decode(sig_path.read_text(encoding="ascii").strip(), validate=True)
        trusted.verify(sig, canonical(manifest))
    except (OSError, ValueError, InvalidSignature):
        v.fail("the signature does not match the manifest")
        return
    v.signature_checked = True


def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise BundleError("signing needs the cryptography package: pip install 'evidex[sign]'") from exc
    return serialization, ed25519


def _public_hex(key: Any) -> str:
    serialization, _ = _crypto()
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + raw.hex()


def _load_private_key(path: str | Path) -> Any:
    serialization, ed25519 = _crypto()
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise BundleError(f"{path}: not an Ed25519 private key")
    return key


def _load_public_key(path: str | Path) -> Any:
    serialization, ed25519 = _crypto()
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise BundleError(f"{path}: not an Ed25519 public key")
    return key


def make_keys(private_path: str | Path) -> tuple[Path, Path, str]:
    """Write a new Ed25519 key pair: the private key (readable only by you) and `<name>.pub`."""
    serialization, ed25519 = _crypto()
    priv_path, pub_path = Path(private_path), Path(str(private_path) + ".pub")
    for p in (priv_path, pub_path):
        if p.exists():
            raise BundleError(f"{p} already exists; not overwriting a key")
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    priv_path.touch(mode=0o600)
    priv_path.write_bytes(pem)
    pub_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return priv_path, pub_path, _public_hex(key.public_key())
