"""Read SQLAlchemy and Django model classes from Python source, without importing it.

Finds `x = Column(...)`, `x = db.Column(...)`, `x: Mapped[...] = mapped_column(...)` and
`x = models.SomethingField(...)` in class bodies. The table name is `__tablename__`,
Django's `Meta.db_table`, or the class name.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

from evidex.discover import Collected, Column
from evidex.discover._ids import slug
from evidex.discover.readers import problem

_COLUMN_CALLS = {"Column", "mapped_column"}
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "migrations"}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _field_type(call: ast.Call, name: str) -> str:
    if name in _COLUMN_CALLS and call.args:
        return _call_name(call.args[0]).lower() or "unknown"
    return name.lower()


def _is_field(value: ast.AST) -> str | None:
    name = _call_name(value)
    if not isinstance(value, ast.Call):
        return None
    if name in _COLUMN_CALLS:
        return name
    if name.endswith("Field") and isinstance(value.func, ast.Attribute):
        return name
    if name in {"ForeignKey", "OneToOneField"} and isinstance(value.func, ast.Attribute):
        return name
    return None


def _table_for(cls: ast.ClassDef) -> str:
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__tablename__" for t in stmt.targets
        ):
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                return stmt.value.value
        if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
            for inner in stmt.body:
                if (
                    isinstance(inner, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "db_table" for t in inner.targets)
                    and isinstance(inner.value, ast.Constant)
                ):
                    return str(inner.value.value)
    return cls.name


def _files(root: Path, errors: list[str]) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        errors.append(f"{root}: the folder does not exist or cannot be opened")
    for _ in os.walk(root, onerror=lambda e: errors.append(f"{e.filename}: {problem(e)}")):
        pass
    return sorted(
        p
        for p in root.rglob("*.py")
        if not (set(p.relative_to(root).parts) & _SKIP_DIRS) and p.resolve().is_relative_to(root.resolve())
    )


def read_models(root: str | Path, store_id: str | None = None) -> Collected:
    root = Path(root)
    store = store_id or slug(root.stem if root.is_file() else root.name) + "_models"
    found = Collected(store, "relational_database", str(root), "code", "model-reader")
    errors: list[str] = []
    for path in _files(root, errors):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
        except (SyntaxError, ValueError, OSError) as exc:
            # A file it cannot read may hold models: say so, never skip it quietly.
            found.failures.append({"reader": "model-reader", "target": str(path), "problem": problem(exc)})
            continue
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            table = None
            for stmt in cls.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                ):
                    target, value = stmt.targets[0].id, stmt.value
                elif (
                    isinstance(stmt, ast.AnnAssign)
                    and isinstance(stmt.target, ast.Name)
                    and stmt.value is not None
                ):
                    target, value = stmt.target.id, stmt.value
                else:
                    continue
                kind = _is_field(value)
                if kind is None or target.startswith("__"):
                    continue
                table = table or _table_for(cls)
                found.columns.append(
                    Column(
                        table,
                        target,
                        _field_type(value, kind),
                        f"{path}:{stmt.lineno}",
                        "code",
                        "model-reader",
                        store,
                    )
                )
    for e in errors:
        target, _, why = e.partition(": ")
        found.failures.append({"reader": "model-reader", "target": target, "problem": why})
    return found
