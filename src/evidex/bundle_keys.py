"""Key loading, creation and signing helpers for `evidex.bundle`."""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path
from typing import Any

from evidex.bundle_common import PASSPHRASE_ENV, BundleError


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
