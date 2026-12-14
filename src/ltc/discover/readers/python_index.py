"""A small index of a Python project, so the code reader can follow names across files.

Files are parsed with `ast`; nothing is imported or run. The index knows each module's
constants, imports, functions and classes, and which function calls which. It can work out
the text a name holds when that text is written somewhere in the project: in the same
function, a module constant, a constant imported from another file, a class attribute, an
attribute set in `__init__`, a default in `os.getenv`, or an argument that a caller passes in.

What it cannot work out it reports as unknown, with a reason, and never guesses.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

MAX_DEPTH = 8  # how deep one name may lead through other names
MAX_CALLERS = 25  # call sites followed for one function


class _Need:
    """The value depends on an argument of the outermost function: follow its callers."""

    def __repr__(self) -> str:
        return "NEED"


NEED = _Need()


@dataclass(eq=False)
class FuncInfo:
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: ModuleInfo
    cls: ClassInfo | None = None
    params: list[str] = field(default_factory=list)  # without self and cls
    defaults: dict[str, ast.AST] = field(default_factory=dict)
    local: dict[str, ast.AST] = field(default_factory=dict)  # last value assigned to each name

    @property
    def label(self) -> str:
        owner = f"{self.cls.name}." if self.cls else ""
        return f"{self.module.key}.{owner}{self.name}"


@dataclass(eq=False)
class ClassInfo:
    name: str
    module: ModuleInfo
    attrs: dict[str, ast.AST] = field(default_factory=dict)  # class body assignments
    self_attrs: dict[str, tuple[ast.AST, FuncInfo]] = field(default_factory=dict)  # self.x = ... in methods
    methods: dict[str, FuncInfo] = field(default_factory=dict)


@dataclass(eq=False)
class ModuleInfo:
    key: str  # dotted name relative to the scanned folder
    path: Path
    tree: ast.Module
    consts: dict[str, ast.AST] = field(default_factory=dict)
    imports: dict[str, tuple[str, str | None]] = field(default_factory=dict)  # name -> (module, attr)
    functions: dict[str, FuncInfo] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)


@dataclass(eq=False)
class Frame:
    """Where a node is read: a function (or module level) and, when known, who called it."""

    module: ModuleInfo
    func: FuncInfo | None = None
    parent: Frame | None = None
    call: ast.Call | None = None  # the call in `parent` that entered this frame

    def top(self) -> Frame:
        f = self
        while f.parent is not None:
            f = f.parent
        return f

    def with_caller(self, caller: Frame, call: ast.Call) -> Frame:
        """A copy of this chain whose outermost frame was called from `caller` by `call`."""
        if self.parent is None:
            return Frame(self.module, self.func, caller, call)
        return Frame(self.module, self.func, self.parent.with_caller(caller, call), self.call)

    def depth(self) -> int:
        return 0 if self.parent is None else 1 + self.parent.depth()


def dotted(node: ast.AST) -> list[str]:
    """['self', 'session', 'post'] for self.session.post; [] for anything not a plain chain."""
    out: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            out.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            out.append(node.id)
            return out[::-1]
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return out[::-1]


def _module_key(path: Path, root: Path) -> str:
    rel = path.relative_to(root) if root.is_dir() else Path(path.name)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    prefix = [root.name] if root.is_dir() else []
    return ".".join(prefix + parts) or path.stem


def _assigned(body: list[ast.stmt]) -> dict[str, ast.AST]:
    out: dict[str, ast.AST] = {}
    for stmt in body:
        for node in ast.walk(stmt):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
            ):
                out[node.targets[0].id] = node.value
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                out[node.target.id] = node.value
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name):
                        out[item.optional_vars.id] = item.context_expr
    return out


def _func(
    node: ast.FunctionDef | ast.AsyncFunctionDef, module: ModuleInfo, cls: ClassInfo | None
) -> FuncInfo:
    a = node.args
    positional = a.posonlyargs + a.args
    params = [x.arg for x in positional + a.kwonlyargs if x.arg not in ("self", "cls")]
    defaults: dict[str, ast.AST] = {}
    for arg, default in zip(positional[len(positional) - len(a.defaults) :], a.defaults, strict=False):
        defaults[arg.arg] = default
    for arg, default in zip(a.kwonlyargs, a.kw_defaults, strict=False):
        if default is not None:
            defaults[arg.arg] = default
    return FuncInfo(node.name, node, module, cls, params, defaults, _assigned(node.body))


def _index_module(module: ModuleInfo) -> None:
    pkg = module.key.split(".")
    is_pkg = module.path.name == "__init__.py"
    for stmt in module.tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            module.consts[stmt.targets[0].id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            module.consts[stmt.target.id] = stmt.value
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                module.imports[local] = (alias.name if alias.asname else alias.name.split(".")[0], None)
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level:
                base = pkg if is_pkg else pkg[:-1]
                base = base[: len(base) - (stmt.level - 1)] if stmt.level > 1 else base
                source = ".".join(base + ([stmt.module] if stmt.module else []))
            else:
                source = stmt.module or ""
            for alias in stmt.names:
                module.imports[alias.asname or alias.name] = (source, alias.name)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module.functions[stmt.name] = _func(stmt, module, None)
        elif isinstance(stmt, ast.ClassDef):
            cls = ClassInfo(stmt.name, module)
            for item in stmt.body:
                if (
                    isinstance(item, ast.Assign)
                    and len(item.targets) == 1
                    and isinstance(item.targets[0], ast.Name)
                ):
                    cls.attrs[item.targets[0].id] = item.value
                elif (
                    isinstance(item, ast.AnnAssign)
                    and isinstance(item.target, ast.Name)
                    and item.value is not None
                ):
                    cls.attrs[item.target.id] = item.value
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cls.methods[item.name] = _func(item, module, cls)
            for method in cls.methods.values():
                for node in ast.walk(method.node):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            chain = dotted(target)
                            if len(chain) == 2 and chain[0] == "self" and isinstance(target, ast.Attribute):
                                # __init__ wins over other methods: it is what an instance starts with
                                if chain[1] not in cls.self_attrs or method.name == "__init__":
                                    cls.self_attrs[chain[1]] = (node.value, method)
            module.classes[stmt.name] = cls


class Project:
    """Every readable .py file under one folder, indexed."""

    def __init__(self, files: list[tuple[Path, ast.Module]], root: Path):
        self.modules: dict[str, ModuleInfo] = {}
        for path, tree in files:
            m = ModuleInfo(_module_key(path, root), path, tree)
            _index_module(m)
            self.modules[m.key] = m
        self.reason = ""  # why the last lookup came back unknown
        self.use_defaults = False
        self.callers: dict[int, list[tuple[Frame, ast.Call]]] = {}
        for m in self.modules.values():
            for fn in self.functions(m):
                for node in ast.walk(fn.node):
                    if isinstance(node, ast.Call):
                        target = self.callee(node, Frame(m, fn))
                        if target is not None and target is not fn:
                            self.callers.setdefault(id(target), []).append((Frame(m, fn), node))

    # ------------------------------------------------------------------ lookups

    @staticmethod
    def functions(m: ModuleInfo) -> list[FuncInfo]:
        return list(m.functions.values()) + [f for c in m.classes.values() for f in c.methods.values()]

    def module(self, name: str) -> ModuleInfo | None:
        """The module an import names, matching from the right: app.config finds config."""
        if name in self.modules:
            return self.modules[name]
        parts = name.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in self.modules:
                return self.modules[".".join(parts[i:])]
        hits = [m for k, m in self.modules.items() if k.endswith("." + name)]
        return hits[0] if len(hits) == 1 else None

    def member(self, m: ModuleInfo, name: str, depth: int = 0):
        """What a module-level name is: ('node', node, frame), a module, a class or a function."""
        if depth > MAX_DEPTH:
            return None
        if name in m.functions:
            return m.functions[name]
        if name in m.classes:
            return m.classes[name]
        if name in m.consts:
            return ("node", m.consts[name], Frame(m))
        if name in m.imports:
            source, attr = m.imports[name]
            if attr is None:
                return self.module(source)
            target = self.module(source)
            if target is not None:
                found = self.member(target, attr, depth + 1)
                if found is not None:
                    return found
            return self.module(f"{source}.{attr}")
        return None

    def lookup(self, name: str, frame: Frame):
        fn = frame.func
        if fn is not None:
            if name in fn.local:
                return ("node", fn.local[name], frame)
            if name in fn.params or name in fn.defaults:
                return ("param", name)
        return self.member(frame.module, name)

    def obj(self, node: ast.AST, frame: Frame, depth: int = 0):
        """What an expression refers to: a module, a class, ('instance', class) or None."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Name):
            if node.id == "self" and frame.func is not None and frame.func.cls is not None:
                return ("instance", frame.func.cls)
            found = self.lookup(node.id, frame)
            if isinstance(found, tuple) and found[0] == "node":
                return self.obj(found[1], found[2], depth + 1)
            return found if isinstance(found, (ModuleInfo, ClassInfo)) else None
        if isinstance(node, ast.Attribute):
            owner = self.obj(node.value, frame, depth + 1)
            found = self._attr(owner, node.attr, frame, depth + 1)
            if isinstance(found, tuple) and found[0] == "node":
                return self.obj(found[1], found[2], depth + 1)
            return found if isinstance(found, (ModuleInfo, ClassInfo)) else None
        if isinstance(node, ast.Call):
            target = self.obj(node.func, frame, depth + 1)
            if isinstance(target, ClassInfo):
                return ("instance", target)
        return None

    def _attr(self, owner, name: str, frame: Frame, depth: int):
        if isinstance(owner, ModuleInfo):
            return self.member(owner, name, depth)
        cls = owner[1] if isinstance(owner, tuple) and owner[0] == "instance" else owner
        if isinstance(cls, ClassInfo):
            if name in cls.methods:
                return cls.methods[name]
            if isinstance(owner, tuple) and name in cls.self_attrs:
                value, method = cls.self_attrs[name]
                return ("node", value, Frame(cls.module, method))
            if name in cls.attrs:
                return ("node", cls.attrs[name], Frame(cls.module))
        return None

    def callee(self, call: ast.Call, frame: Frame) -> FuncInfo | None:
        """The project function a call runs, when the reader can tell."""
        func = call.func
        if isinstance(func, ast.Name):
            found = self.lookup(func.id, frame)
        elif isinstance(func, ast.Attribute):
            found = self._attr(self.obj(func.value, frame), func.attr, frame, 0)
        else:
            return None
        if isinstance(found, ClassInfo):
            return found.methods.get("__init__")
        return found if isinstance(found, FuncInfo) else None

    @staticmethod
    def argument(call: ast.Call, fn: FuncInfo, name: str) -> ast.AST | None:
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        positional = [p for p in fn.params if p not in {a.arg for a in fn.node.args.kwonlyargs}]
        if name in positional:
            i = positional.index(name)
            args = [a for a in call.args if not isinstance(a, ast.Starred)]
            if i < len(args):
                return args[i]
        return None

    # ------------------------------------------------------------------ values

    def text(self, node: ast.AST | None, frame: Frame, depth: int = 0):
        """The text a node holds, as far as the code shows it: a str, None (unknown) or NEED."""
        if node is None or depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return self._name_text(node.id, frame, depth)
        if isinstance(node, ast.Attribute):
            if dotted(node)[:2] == ["os", "environ"]:
                self.reason = "read from an environment variable"
                return None
            owner = self.obj(node.value, frame)
            found = self._attr(owner, node.attr, frame, depth + 1)
            if isinstance(found, tuple) and found[0] == "node":
                if found[2] is frame:
                    return self.text(found[1], found[2], depth + 1)
                return self.settle(found[1], found[2], depth + 1)
            self.reason = f"read from {'.'.join(dotted(node)) or 'an object'}, which the reader cannot trace"
            return None
        if isinstance(node, ast.Subscript):
            if dotted(node.value)[-2:] == ["os", "environ"] or dotted(node.value)[-1:] == ["environ"]:
                self.reason = "read from an environment variable"
            return None
        if isinstance(node, ast.JoinedStr):
            out = ""
            for v in node.values:
                if isinstance(v, ast.Constant):
                    out += str(v.value)
                    continue
                inner = self.text(v.value, frame, depth + 1) if isinstance(v, ast.FormattedValue) else None
                if inner is None or inner is NEED:
                    return (inner if "://" not in out else out) or None
                out += inner
            return out or None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.text(node.left, frame, depth + 1)
            if left is None or left is NEED:
                return left
            right = self.text(node.right, frame, depth + 1)
            return left + (right if isinstance(right, str) else "")
        if isinstance(node, ast.Call):
            chain = dotted(node.func)
            if chain[-1:] == ["urljoin"] and node.args:
                base = self.text(node.args[0], frame, depth + 1)
                if isinstance(base, str) and len(node.args) > 1:
                    tail = self.text(node.args[1], frame, depth + 1)
                    return base.rstrip("/") + "/" + tail.lstrip("/") if isinstance(tail, str) else base
                return base
            if chain[-1:] in (["getenv"], ["get"]) and (chain[-1] == "getenv" or chain[-2:-1] == ["environ"]):
                default = (
                    node.args[1]
                    if len(node.args) > 1
                    else next((k.value for k in node.keywords if k.arg == "default"), None)
                )
                if default is None:
                    self.reason = "read from an environment variable"
                    return None
                return self.text(default, frame, depth + 1)
            if chain == ["str"] and node.args:
                return self.text(node.args[0], frame, depth + 1)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("rstrip", "strip", "lstrip"):
                return self.text(node.func.value, frame, depth + 1)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                base = self.text(node.func.value, frame, depth + 1)
                return base.split("{")[0] or None if isinstance(base, str) else base
        self.reason = "built in a way the reader does not follow"
        return None

    def _name_text(self, name: str, frame: Frame, depth: int):
        found = self.lookup(name, frame)
        if isinstance(found, tuple) and found[0] == "node":
            return self.text(found[1], found[2], depth + 1)
        if isinstance(found, tuple) and found[0] == "param":
            fn = frame.func
            if frame.parent is not None and frame.call is not None and fn is not None:
                arg = self.argument(frame.call, fn, name)
                if arg is not None:
                    return self.text(arg, frame.parent, depth + 1)
            elif not self.use_defaults:
                return NEED
            if fn is not None and name in fn.defaults:
                return self.text(fn.defaults[name], Frame(frame.module), depth + 1)
            self.reason = "passed in by a caller outside the scanned code"
            return None
        self.reason = f"{name} is defined outside the scanned code"
        return None

    def settle(self, node: ast.AST, frame: Frame, depth: int = 0):
        """The text of a node in a frame outside the current chain, such as an attribute set in
        __init__: the first caller that gives a value, else the defaults. Never NEED."""
        value = self.text(node, frame, depth)
        if value is not NEED:
            return value
        top = frame.top()
        for caller, call in self.callers.get(id(top.func), [])[:MAX_CALLERS] if top.func else []:
            value = self.text(node, frame.with_caller(caller, call), depth)
            if isinstance(value, str):
                return value
        saved, self.use_defaults = self.use_defaults, True
        try:
            value = self.text(node, frame, depth)
        finally:
            self.use_defaults = saved
        return None if value is NEED else value

    def node_of(self, node: ast.AST, frame: Frame, depth: int = 0):
        """Follow a name to the expression it was assigned, through callers: (node, frame)."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Name):
            found = self.lookup(node.id, frame)
            if isinstance(found, tuple) and found[0] == "node":
                return self.node_of(found[1], found[2], depth + 1)
            if isinstance(found, tuple) and found[0] == "param" and frame.parent is not None and frame.func:
                arg = self.argument(frame.call, frame.func, node.id) if frame.call is not None else None
                if arg is not None:
                    return self.node_of(arg, frame.parent, depth + 1)
            return (node, frame)
        if isinstance(node, ast.Attribute):
            found = self._attr(self.obj(node.value, frame), node.attr, frame, depth + 1)
            if isinstance(found, tuple) and found[0] == "node":
                return self.node_of(found[1], found[2], depth + 1)
        return (node, frame)

    def chains(self, frame: Frame, resolve, depth: int = 0):
        """Yield (frame, value) for each chain of callers that gives `resolve` a value.

        `resolve(frame)` returns a value, None or NEED. On NEED the reader follows each caller
        of the outermost function, up to a few levels; with no caller, defaults are used.
        """
        value = resolve(frame)
        if value is not NEED:
            yield frame, value
            return
        top = frame.top()
        callers = self.callers.get(id(top.func), []) if top.func is not None else []
        if callers and depth < 4:
            for caller, call in callers[:MAX_CALLERS]:
                yield from self.chains(frame.with_caller(caller, call), resolve, depth + 1)
            return
        self.use_defaults = True
        try:
            value = resolve(frame)
        finally:
            self.use_defaults = False
        yield frame, None if value is NEED else value
