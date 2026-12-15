"""Loading YAML/JSON files and validating them against the bundled schemas."""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

# The C loader (part of PyYAML wheels) is several times faster and is still a
# safe loader: it builds only plain data, never Python objects.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load_yaml(text: str) -> Any:
    """Parse YAML safely, with the fast C loader when it is installed."""
    return yaml.load(text, Loader=_YAML_LOADER)  # nosec B506 - always a safe loader


SCHEMA_IDS = {
    "common": "https://ltc.local/schemas/common.schema.json",
    "inventory": "https://ltc.local/schemas/inventory.schema.json",
    "rule-pack": "https://ltc.local/schemas/rule-pack.schema.json",
    "report": "https://ltc.local/schemas/report.schema.json",
}


class ValidationFailed(ValueError):
    """Raised when a document does not match its schema or its own references."""

    def __init__(self, kind: str, errors: list[str]):
        self.kind = kind
        self.errors = errors
        super().__init__(f"{kind}: {len(errors)} problem(s)\n" + "\n".join(f"  - {e}" for e in errors))


def load_document(path: str | Path) -> Any:
    """Load YAML or JSON. Dates become ISO strings so documents validate as JSON."""
    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text) if str(path).endswith(".json") else load_yaml(text)
    return json.loads(json.dumps(data, default=str))


@cache
def _schema(name: str) -> dict:
    raw = resources.files("ltc.schemas").joinpath(f"{name}.schema.json").read_text(encoding="utf-8")
    return json.loads(raw)


@cache
def _registry() -> Registry:
    pairs = []
    for name, sid in SCHEMA_IDS.items():
        pairs.append((sid, Resource.from_contents(_schema(name))))
    return Registry().with_resources(pairs)


def schema_errors(name: str, document: Any) -> list[str]:
    """Return readable schema errors for a document, empty if it is valid."""
    validator = Draft202012Validator(_schema(name), registry=_registry(), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}" for e in errors]
