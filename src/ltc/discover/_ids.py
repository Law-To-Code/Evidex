from __future__ import annotations

import re


def slug(text: str) -> str:
    """Turn a name into an inventory id: lower case, [a-z0-9_.-], starting with a letter or digit."""
    s = re.sub(r"[^a-z0-9_.-]+", "_", text.strip().lower()).strip("_.-")
    return s or "unnamed"


def tokens(name: str) -> list[str]:
    """Split snake_case, kebab-case, dotted and camelCase names into lower-case tokens."""
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    parts = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", parts)
    return [t for t in re.split(r"[^A-Za-z0-9]+", parts.lower()) if t]
