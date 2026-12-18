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
import getpass
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from evidex import __version__
from evidex._canon import canonical_bytes
from evidex._files import load_document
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
ROLES = ("report", "inventory", "answers", "pack", "rules", "live", *RECORD_ROLES)
# How many files of each role a manifest must list: (at least, at most).
ROLE_COUNTS = {
    "report": (1, 1),
    "inventory": (1, 1),
    "pack": (1, None),
    "history": (0, 1),
    "retention": (0, 1),
    "duties": (0, 1),
}
PASSPHRASE_ENV = "EVIDEX_KEY_PASSPHRASE"  # nosec B105 - the name of an environment variable
_WHO_ON = re.compile(r"^(.*\S) \((\d{4}-\d{2}-\d{2})\)$")


class BundleError(ValueError):
    pass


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
        manifest = _build(work, report, inventory, packs, answers, made_on, signer, live_records, records)
        if out.exists():
            out.rmdir()  # empty, checked above
        work.rename(out)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return manifest


def _build(
    work: Path, report, inventory, packs, answers, made_on, signer, live_records=(), records=()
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


def _check_records(rep: dict[str, Any], copied: list[tuple[str, Path]]) -> None:
    """The report's accepted risks must come from acceptance files in the bundle, as they are."""
    from evidex._records import RecordError
    from evidex.acceptances import load_acceptances

    listed = {a["record"]: a for a in rep.get("risk_acceptances") or []}
    files = [p for role, p in copied if role == "acceptances"]
    if listed and not files:
        raise BundleError(
            "the report lists accepted risks; add the acceptances file they came from "
            "(--acceptances), so the bundle shows who accepted what"
        )
    try:
        have = {a["id"]: a for a in load_acceptances(files)} if files else {}
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    missing = sorted(set(listed) - set(have))
    if missing:
        raise BundleError(
            f"the report lists accepted risk(s) {', '.join(missing)}, but the acceptances file(s) given "
            "do not hold them; give the file the report was made with"
        )
    for rid, a in listed.items():
        if have[rid]["rule"] != a["rule_id"] or have[rid]["review_by"] != a.get("review_by"):
            raise BundleError(f"accepted risk {rid} differs between the acceptances file and the report")
    _check_imports(rep, [p for role, p in copied if role == "imports"])
    _check_retention(rep, [p for role, p in copied if role == "retention"])
    _check_duties(rep, [p for role, p in copied if role == "duties"])


def _check_signoffs(rep: dict[str, Any], files: list[Path], pack_hashes: set[str]) -> None:
    """Sign-offs the report shows must come from records in the bundle; an approved pack must be
    the very pack file in the bundle."""
    from evidex._records import RecordError
    from evidex.signoff import load_signoff, status

    try:
        loaded = [load_signoff(f) for f in files]
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    shown = rep.get("signoffs") or []
    if shown and not files:
        raise BundleError("the report shows sign-offs; add the sign-off record(s) it used (--signoff)")
    for s in shown:
        so = next(
            (
                x
                for x in loaded
                if (x["subject"]["sha256"], x["subject"]["title"]) == (s["subject_sha256"], s["title"])
            ),
            None,
        )
        if so is None:
            raise BundleError(f"sign-off {s['title']!r}: no sign-off record in the bundle covers it")
        again = status(so, subject_path=Path("/nonexistent"))
        if (again["decided"], again["people"]) != (s["decided"], s["people"]):
            raise BundleError(f"sign-off {s['title']!r} differs between its record and the report")
        if s["state"] == "approved" and s["kind"] == "rule_pack" and s["subject_sha256"] not in pack_hashes:
            raise BundleError(
                f"sign-off {s['title']!r} approves another version of the pack than the one in this bundle"
            )


def _check_duties(rep: dict[str, Any], files: list[Path]) -> None:
    """A report that shows periodic duties must carry the log they came from, giving the same states."""
    import datetime as dt

    from evidex._records import RecordError
    from evidex.duties import check_duties, load_duties

    shown = rep.get("periodic_duties") or []
    if not shown:
        return
    if len(files) != 1:
        raise BundleError("the report shows periodic duties; add the one duties file it used (--duties)")
    try:
        on = dt.date.fromisoformat(shown[0]["checked_on"])
        again = {d["id"]: d for d in check_duties(load_duties(files[0]), on)}
    except (RecordError, ValueError) as exc:
        raise BundleError(str(exc)) from exc
    for d in shown:
        if again.get(d["id"]) != d:
            raise BundleError(f"periodic duty {d['id']} differs between the duties file and the report")


def _history_problems(history: Path, inv: dict[str, Any]) -> list[str]:
    """A history in a bundle must have an unbroken chain and hold the inventory's confirmations."""
    from evidex.history import HistoryError, read_history, unrecorded

    try:
        entries = read_history(history)
    except HistoryError as exc:
        return [str(exc)]
    return [f"confirmation history: {line}" for line in unrecorded(entries, inv)]


def _check_retention(rep: dict[str, Any], files: list[Path]) -> None:
    """A report that compared a retention schedule must carry that schedule, with the same periods."""
    from evidex._records import RecordError
    from evidex.retention import load_schedule

    rows = rep.get("retention_schedule") or []
    if not rows:
        return
    if len(files) != 1:
        raise BundleError(
            "the report compares a retention schedule; add the one schedule file it used (--retention)"
        )
    try:
        periods = {e["category"]: e["period_days"] for e in load_schedule(files[0])["categories"]}
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    for r in rows:
        if r["state"] != "not_scheduled" and periods.get(r["category"]) != r.get("period_days"):
            raise BundleError(
                f"retention schedule: {r['category']} differs between the schedule file and the report"
            )


def _check_imports(rep: dict[str, Any], files: list[Path]) -> None:
    """Linked findings the report shows must come from the imports file in the bundle, as linked."""
    from evidex._records import RecordError
    from evidex.imports import load_imports

    shown = {
        i["id"]: (f["rule_id"], i["linked_by"])
        for f in rep.get("findings") or []
        for i in f.get("supporting_imports") or []
    }
    if not shown:
        return
    if not files:
        raise BundleError(
            "the report shows findings imported from other tools; add the imports file they came "
            "from (--imports), so the bundle shows who linked them"
        )
    have: dict[str, tuple[str, str]] = {}
    try:
        for p in files:
            for i in load_imports(p)["items"]:
                if i["status"] == "linked":
                    have[i["id"]] = (i["linked_to"], i["linked_by"])
    except RecordError as exc:
        raise BundleError(str(exc)) from exc
    wrong = sorted(k for k, v in shown.items() if have.get(k) != v)
    if wrong:
        raise BundleError(
            f"imported finding(s) {', '.join(wrong)} are not linked that way in the imports file given; "
            "give the file the report was made with"
        )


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


def verify_bundle(folder: str | Path, public_key: str | Path | None = None) -> Verification:
    """Check every file's hash, look for files added or removed, and check the signature."""
    root = Path(folder).resolve()
    v = Verification()
    try:
        manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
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
        if (
            entry.get("role") not in ROLES
            or not path.resolve().is_relative_to(root)
            or PurePosixPath(name).parts[:1] != (entry.get("role"),)
            or any(part in ("..", ".") for part in PurePosixPath(name).parts)
            or "\\" in name
        ):
            v.fail(f"{name}: not a file this bundle may list")
            continue
        listed.add(PurePosixPath(name).as_posix())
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


def _passphrase(path: str | Path) -> bytes:
    """The passphrase for an encrypted private key: from EVIDEX_KEY_PASSPHRASE, or asked for."""
    given = os.environ.get(PASSPHRASE_ENV)
    if given:
        return given.encode("utf-8")
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(f"passphrase for {path}: ").encode("utf-8")
    raise BundleError(f"{path} is protected by a passphrase; set {PASSPHRASE_ENV} or run this in a terminal")


def _load_private_key(path: str | Path) -> Any:
    return load_signing_key(Path(path).read_bytes(), str(path))


def load_signing_key(data: bytes, label: str) -> Any:
    """An Ed25519 private key from PEM bytes, such as a key kept in a CI secret. `label` names
    where it came from in messages (a file, or an environment variable), never its contents."""
    serialization, ed25519 = _crypto()
    path = label
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except TypeError:  # the key is encrypted
        try:
            key = serialization.load_pem_private_key(data, password=_passphrase(path))
        except ValueError as exc:
            raise BundleError(f"{path}: wrong passphrase, or not a private key") from exc
    except ValueError as exc:
        raise BundleError(f"{path}: not a PEM private key") from exc
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise BundleError(f"{path}: not an Ed25519 private key")
    return key


def _load_public_key(path: str | Path) -> Any:
    serialization, ed25519 = _crypto()
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except ValueError as exc:
        raise BundleError(f"{path}: not a PEM public key") from exc
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise BundleError(f"{path}: not an Ed25519 public key")
    return key


def _new_passphrase() -> bytes:
    given = os.environ.get(PASSPHRASE_ENV)
    if given:
        return given.encode("utf-8")
    if sys.stdin is None or not sys.stdin.isatty():
        raise BundleError(f"set {PASSPHRASE_ENV}, or run this in a terminal to type a passphrase")
    first = getpass.getpass("passphrase for the new key: ")
    if not first:
        raise BundleError("the passphrase is empty")
    if getpass.getpass("type it again: ") != first:
        raise BundleError("the two passphrases differ")
    return first.encode("utf-8")


def make_keys(private_path: str | Path, *, passphrase: bool = False) -> tuple[Path, Path, str]:
    """Write a new Ed25519 key pair: the private key (readable only by you) and `<name>.pub`.

    With `passphrase`, the private key is encrypted with a passphrase from EVIDEX_KEY_PASSPHRASE
    or typed in the terminal, so a copied key file alone cannot sign.
    """
    serialization, ed25519 = _crypto()
    priv_path, pub_path = Path(private_path), Path(str(private_path) + ".pub")
    for p in (priv_path, pub_path):
        if p.exists():
            raise BundleError(f"{p} already exists; not overwriting a key")
    key = ed25519.Ed25519PrivateKey.generate()
    encryption = (
        serialization.BestAvailableEncryption(_new_passphrase())
        if passphrase
        else serialization.NoEncryption()
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    # O_EXCL: never write into a file that appeared since the check above.
    try:
        fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise BundleError(f"{priv_path} already exists; not overwriting a key") from exc
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    try:
        fd = os.open(pub_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise BundleError(f"{pub_path} already exists; not overwriting a key") from exc
    with os.fdopen(fd, "wb") as f:
        f.write(
            key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    return priv_path, pub_path, _public_hex(key.public_key())
