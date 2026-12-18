"""One way to turn data into bytes for hashing and signing.

Every hash and signature in Evidex (the inventory hash, finding ids, the bundle manifest, the
confirmation history, the breach clock) goes through `canonical_bytes`, so the same data always
gives the same bytes on every machine: keys sorted, no spaces, UTF-8, dates written as ISO text.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any


def _plain(value: Any) -> str:
    if isinstance(value, (dt.date, dt.datetime, dt.time)):
        return value.isoformat()
    return str(value)


def canonical_bytes(data: Any) -> bytes:
    """The exact bytes that are hashed or signed: sorted keys, no spaces, UTF-8."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_plain).encode(
        "utf-8"
    )


def sha256_of(data: Any) -> str:
    """'sha256:' and the hex SHA-256 of the data's canonical bytes."""
    return "sha256:" + hashlib.sha256(canonical_bytes(data)).hexdigest()


def legacy_sha256_of(data: Any) -> str:
    """The hash that Evidex 0.x wrote before `canonical_bytes`: non-ASCII letters escaped as \\uXXXX.

    Kept only so that reports and bundles made before the change still check out.
    """
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()
