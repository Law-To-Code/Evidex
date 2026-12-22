"""Loading YAML/JSON files and validating them against the bundled schemas."""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from referencing import Registry

# The C loader (part of PyYAML wheels) is several times faster and is still a
# safe loader: it builds only plain data, never Python objects.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
# The C dumper writes the same bytes as SafeDumper for the documents dump_yaml
# accepts (printable ASCII strings, allow_unicode), several times faster.
_YAML_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)


# YAML aliases (*name) reuse a part of the file. A few lines of nested aliases can stand
# for billions of values once expanded, which would freeze the computer. Real files stay
# far below this many values even with every alias expanded.
MAX_YAML_VALUES = 2_000_000


class YamlTooLarge(ValueError):
    """Raised when a YAML file would expand into too many values."""


def _expanded_size(data: Any) -> int:
    """How many values the data holds once every alias is expanded, counted cheaply."""
    sizes: dict[int, int] = {}
    in_progress: set[int] = set()
    stack: list[tuple[Any, bool]] = [(data, False)]
    while stack:
        node, done = stack.pop()
        if not isinstance(node, (dict, list)):
            continue
        key = id(node)
        if key in sizes:
            continue
        if done:
            in_progress.discard(key)
            total = 1
            children = node.items() if isinstance(node, dict) else ((None, v) for v in node)
            for k, v in children:
                total += sizes.get(id(k), 1) if isinstance(k, (dict, list)) else 1
                total += sizes.get(id(v), 1) if isinstance(v, (dict, list)) else 1
                if total > MAX_YAML_VALUES:
                    sizes[key] = total
                    return total
            sizes[key] = total
        elif key not in in_progress:
            in_progress.add(key)
            stack.append((node, True))
            children = node.items() if isinstance(node, dict) else ((None, v) for v in node)
            for k, v in children:
                if isinstance(k, (dict, list)) and id(k) not in sizes and id(k) not in in_progress:
                    stack.append((k, False))
                if isinstance(v, (dict, list)) and id(v) not in sizes and id(v) not in in_progress:
                    stack.append((v, False))
    return sizes.get(id(data), 1) if isinstance(data, (dict, list)) else 1


def load_yaml(text: str) -> Any:
    """Parse YAML safely, with the fast C loader when it is installed.

    Refuses files whose aliases expand into more than MAX_YAML_VALUES values.
    """
    data = yaml.load(text, Loader=_YAML_LOADER)  # nosec B506 - always a safe loader
    if _expanded_size(data) > MAX_YAML_VALUES:
        raise YamlTooLarge(
            f"This YAML file expands into more than {MAX_YAML_VALUES:,} values through its "
            "aliases (*name), so Evidex did not read it. It may be built to slow the computer down."
        )
    return data


def _ascii_plain(data: Any) -> bool:
    """True when the document is mappings, lists and scalars only, all text printable ASCII.

    The C dumper and SafeDumper write the same bytes for such documents. Outside
    that range they differ (non-ASCII escaping, control characters, wrapping), so
    those documents must take the pure Python dumper.
    """
    stack: list[Any] = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    return False
                stack.append(key)
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            if not (node.isascii() and node.isprintable()):
                return False
        elif node is None or isinstance(node, (bool, int, float)):
            continue
        else:
            return False
    return True


def dump_yaml(data: Any, **kwargs: Any) -> str:
    """Write YAML safely, with the fast C dumper when that gives the same bytes.

    Takes the same options as `yaml.safe_dump` and writes the same bytes. The C
    dumper is used only for mappings and lists of printable ASCII text and plain
    numbers, booleans or nulls, with `allow_unicode` on; anything else goes
    through the pure Python dumper.
    """
    if isinstance(data, (dict, list)) and kwargs.get("allow_unicode") and _ascii_plain(data):
        dumper = _YAML_DUMPER
    else:
        dumper = yaml.SafeDumper
    return yaml.dump(data, Dumper=dumper, **kwargs)


SCHEMA_IDS = {
    "common": "https://evidex.local/schemas/common.schema.json",
    "inventory": "https://evidex.local/schemas/inventory.schema.json",
    "rule-pack": "https://evidex.local/schemas/rule-pack.schema.json",
    "report": "https://evidex.local/schemas/report.schema.json",
}


class ValidationFailed(ValueError):
    """Raised when a document does not match its schema or its own references."""

    def __init__(self, kind: str, errors: list[str]):
        self.kind = kind
        self.errors = errors
        super().__init__(f"{kind}: {len(errors)} problem(s)\n" + "\n".join(f"  - {e}" for e in errors))


MAX_DOCUMENT_BYTES = 20_000_000


def load_document(path: str | Path) -> Any:
    """Load YAML or JSON. Dates become ISO strings so documents validate as JSON."""
    p = Path(path)
    if p.stat().st_size > MAX_DOCUMENT_BYTES:
        raise YamlTooLarge(f"{p}: file is larger than {MAX_DOCUMENT_BYTES:,} bytes")
    text = p.read_text(encoding="utf-8")
    data = json.loads(text) if str(p).endswith(".json") else load_yaml(text)
    return json.loads(json.dumps(data, default=str))


@cache
def _schema(name: str) -> dict:
    from importlib import resources

    raw = resources.files("evidex.schemas").joinpath(f"{name}.schema.json").read_text(encoding="utf-8")
    return json.loads(raw)


@cache
def _registry() -> Registry:
    from referencing import Registry, Resource

    pairs = []
    for name, sid in SCHEMA_IDS.items():
        pairs.append((sid, Resource.from_contents(_schema(name))))
    return Registry().with_resources(pairs)


def schema_errors(name: str, document: Any) -> list[str]:
    """Return readable schema errors for a document, empty if it is valid."""
    from jsonschema import Draft202012Validator, FormatChecker

    validator = Draft202012Validator(_schema(name), registry=_registry(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}" for e in errors]
