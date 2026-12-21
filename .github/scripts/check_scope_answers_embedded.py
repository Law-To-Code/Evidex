#!/usr/bin/env python3
"""Keep `scope-answers-rs`'s embedded notice ids and schemas equal to the Python data.

`rust/scope-answers-rs/src/port.rs` hard-codes the notice-item ids and compact copies of the
inventory and common schemas (without their descriptions/titles/metadata). That port must not
silently drift when `src/evidex/core/notice_items.yaml` or `src/evidex/schemas/*.schema.json`
change: this check runs in CI and fails on any difference.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PORT = ROOT / "rust/scope-answers-rs/src/port.rs"
NOTICE_YAML = ROOT / "src/evidex/core/notice_items.yaml"
SCHEMAS = {
    "INVENTORY_SCHEMA_TEXT": ROOT / "src/evidex/schemas/inventory.schema.json",
    "COMMON_SCHEMA_TEXT": ROOT / "src/evidex/schemas/common.schema.json",
}
# The port keeps the validation keywords only; prose and document metadata are stripped.
IGNORED_KEYS = {"description", "title", "$schema", "$id", "examples", "default"}


def strip_prose(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: strip_prose(item)
            for key, item in value.items()
            if key not in IGNORED_KEYS
        }
    if isinstance(value, list):
        return [strip_prose(item) for item in value]
    return value


def embedded_const(text: str, name: str) -> str:
    match = re.search(rf'const {name}: &str = r#"(.*?)"#;', text, re.S)
    if not match:
        raise SystemExit(f"{PORT}: missing const {name}")
    return match.group(1)


def main() -> int:
    text = PORT.read_text(encoding="utf-8")
    failures: list[str] = []

    match = re.search(r"const NOTICE_ITEMS: \[&str; \d+\] = \[(.*?)\];", text, re.S)
    if not match:
        failures.append(f"{PORT}: missing const NOTICE_ITEMS")
    else:
        embedded_ids = re.findall(r'"([^"]+)"', match.group(1))
        source_ids = re.findall(
            r"^\s*-\s*\{id:\s*([^,}\s]+)", NOTICE_YAML.read_text(encoding="utf-8"), re.M
        )
        if embedded_ids != source_ids:
            failures.append(
                "NOTICE_ITEMS differs from src/evidex/core/notice_items.yaml ids\n"
                f"  port:   {embedded_ids}\n  source: {source_ids}"
            )

    for name, path in SCHEMAS.items():
        try:
            embedded = json.loads(embedded_const(text, name))
        except (ValueError, SystemExit) as error:
            failures.append(f"{name}: cannot parse embedded JSON ({error})")
            continue
        source = strip_prose(json.loads(path.read_text(encoding="utf-8")))
        if embedded != source:
            failures.append(
                f"{name} differs from {path.relative_to(ROOT)} after stripping "
                f"{sorted(IGNORED_KEYS)}"
            )

    if failures:
        print("scope-answers-rs embedded data check failed:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("scope-answers-rs embedded notice ids and schemas match src/evidex data")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
