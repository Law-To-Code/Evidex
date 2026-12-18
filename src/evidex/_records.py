"""Small helpers for the record files a person keeps next to a run (accepted risks, the fix
plan, incidents, duty logs, sign-offs): read them, check their keys, read dates and names."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

import yaml

from evidex._files import load_document


class RecordError(ValueError):
    """A record file is not in the expected form. The message says where and how to fix it."""


def read_record_file(path: str | Path, fmt_key: str, version: int) -> dict[str, Any]:
    """Load a YAML or JSON record file whose top level carries `fmt_key: version`."""
    path = Path(path)
    try:
        doc = load_document(path)
    except OSError as exc:
        raise RecordError(f"{path}: cannot be read ({exc.strerror or exc})") from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise RecordError(f"{path}: not valid YAML or JSON ({exc})") from exc
    if not isinstance(doc, dict):
        raise RecordError(f"{path}: must be a mapping that starts with {fmt_key}: {version}")
    if doc.get(fmt_key) != version:
        raise RecordError(f"{path}: {fmt_key}: this version of Evidex reads format {version}")
    return doc


def known(doc: dict[str, Any], keys: tuple[str, ...], where: str) -> None:
    extra = sorted(str(k) for k in doc if k not in keys)
    if extra:
        raise RecordError(f"{where}: unknown key(s) {', '.join(extra)}; use only {', '.join(keys)}")


def text(doc: dict[str, Any], key: str, where: str, *, required: bool = True) -> str | None:
    value = doc.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise RecordError(f"{where}: {key}: missing; give it as text")
        return None
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise RecordError(f"{where}: {key}: give it as text")
    return str(value).strip()


def date(doc: dict[str, Any], key: str, where: str, *, required: bool = True) -> dt.date | None:
    value = doc.get(key)
    if value is None or value == "":
        if required:
            raise RecordError(f"{where}: {key}: missing; give a date as YYYY-MM-DD")
        return None
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise RecordError(f"{where}: {key}: {value!r} is not a date; use YYYY-MM-DD") from exc


def moment(doc: dict[str, Any], key: str, where: str, *, required: bool = True) -> dt.datetime | None:
    """A date and time with its time zone, such as 2026-12-18T09:30:00+07:00."""
    value = doc.get(key)
    if value is None or value == "":
        if required:
            raise RecordError(f"{where}: {key}: missing; give a date and time with its zone")
        return None
    try:
        when = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordError(
            f"{where}: {key}: {value!r} is not a date and time; use e.g. 2026-12-18T09:30:00+07:00"
        ) from exc
    if when.tzinfo is None or when.utcoffset() is None:
        raise RecordError(
            f"{where}: {key}: {value!r} has no time zone, so the hours cannot be counted; "
            "add one, e.g. +07:00 or Z"
        )
    return when


def items(doc: dict[str, Any], key: str, where: str) -> list[dict[str, Any]]:
    value = doc.get(key) or []
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise RecordError(f"{where}: {key}: give a list of entries")
    return value


def write_yaml(path: Path, doc: Any, header: str = "") -> None:
    path.write_text(
        header + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8"
    )
