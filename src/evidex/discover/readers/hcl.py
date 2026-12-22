"""A small reader for Terraform's HCL syntax, enough to find resources and their settings.

It parses blocks, attributes, strings (with ${...} interpolation kept as text), heredocs,
lists, objects and comments. Expressions it does not understand (function calls, conditionals,
for expressions) are kept as their source text, so a reader can see them but never mistakes
them for a value. It never runs Terraform and never reads state.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


class HclError(ValueError):
    pass


@dataclass
class Block:
    type: str
    labels: list[str]
    line: int
    attrs: dict[str, Any] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def get(self, key: str, default: Any = None) -> Any:
        return self.attrs.get(key, default)

    def children(self, type_: str) -> list[Block]:
        return [b for b in self.blocks if b.type == type_]


@dataclass(frozen=True)
class Expr:
    """An expression kept as source text: a reference, function call or anything else."""

    text: str

    def __str__(self) -> str:
        return self.text


_TOKEN = re.compile(
    r"""
    (?P<ws>[ \t\r]+)
  | (?P<comment>\#[^\n]*|//[^\n]*|/\*.*?\*/)
  | (?P<nl>\n)
  | (?P<heredoc><<-?(?P<tag>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\n)
  | (?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_\-]*)
  | (?P<punct>==|!=|<=|>=|&&|\|\||=>|\.\.\.|[{}\[\]()=,:.?!<>+\-*/%])
    """,
    re.VERBOSE | re.DOTALL,
)


def _tokens(text: str) -> list[tuple[str, Any, int]]:
    out: list[tuple[str, Any, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j, depth, buf = i + 1, 0, []
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    buf.append(text[j : j + 2])
                    j += 2
                    continue
                if c == "$" and text.startswith("${", j):
                    depth += 1
                    buf.append("${")
                    j += 2
                    continue
                if c == "}" and depth:
                    depth -= 1
                elif c == '"' and not depth:
                    break
                elif c == "\n" and not depth:
                    raise HclError(f"line {line}: unterminated string")
                buf.append(c)
                j += 1
            raw = "".join(buf)
            out.append(("string", _unescape(raw), line))
            line += raw.count("\n")
            i = j + 1
            continue
        m = _TOKEN.match(text, i)
        if not m:
            raise HclError(f"line {line}: unexpected character {ch!r}")
        kind = m.lastgroup if m.lastgroup != "tag" else "heredoc"
        if m.group("heredoc"):
            tag = m.group("tag")
            end = re.compile(rf"^[ \t]*{re.escape(tag)}[ \t]*$", re.MULTILINE)
            em = end.search(text, m.end())
            if not em:
                raise HclError(f"line {line}: heredoc {tag} never ends")
            body = text[m.end() : em.start()]
            out.append(("string", body, line))
            line += 1 + body.count("\n")
            i = em.end()
            continue
        val = m.group(0)
        if kind == "nl":
            out.append(("nl", None, line))
            line += 1
        elif kind == "comment":
            line += val.count("\n")
        elif kind != "ws":
            out.append((kind, val, line))
        i = m.end()
    out.append(("eof", None, line))
    return out


_ESCAPES = {"\\\\": "\\", '\\"': '"', "\\n": "\n", "\\t": "\t", "\\r": "\r"}
_ESCAPE_RE = re.compile(r'\\[\\"ntr]')
MAX_DEPTH = 64


def _unescape(s: str) -> str:
    return _ESCAPE_RE.sub(lambda m: _ESCAPES[m.group(0)], s)


class _Parser:
    def __init__(self, text: str):
        self.toks = _tokens(text)
        self.i = 0
        self.depth = 0

    def peek(self, skip_nl: bool = False) -> tuple[str, Any, int]:
        j = self.i
        while skip_nl and self.toks[j][0] == "nl":
            j += 1
        return self.toks[j]

    def take(self) -> tuple[str, Any, int]:
        t = self.toks[self.i]
        self.i += 1
        return t

    def skip_nl(self) -> None:
        while self.toks[self.i][0] == "nl":
            self.i += 1

    def body(self, closing: str | None) -> tuple[dict[str, Any], list[Block]]:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise HclError("nesting is too deep")
        try:
            return self._body(closing)
        finally:
            self.depth -= 1

    def _body(self, closing: str | None) -> tuple[dict[str, Any], list[Block]]:
        attrs: dict[str, Any] = {}
        blocks: list[Block] = []
        while True:
            self.skip_nl()
            kind, val, line = self.peek()
            if kind == "eof":
                if closing:
                    raise HclError(f"line {line}: missing {closing}")
                return attrs, blocks
            if kind == "punct" and val == closing:
                self.take()
                return attrs, blocks
            if kind == "punct" and val == ",":  # separators between object items
                self.take()
                continue
            if kind not in ("ident", "string"):
                raise HclError(f"line {line}: expected a name, got {val!r}")
            self.take()
            nk, nv, _ = self.peek()
            if nk == "punct" and nv in ("=", ":"):
                self.take()
                attrs[str(val)] = self.expr()
                continue
            labels: list[str] = []
            while self.peek()[0] in ("string", "ident"):
                labels.append(str(self.take()[1]))
            ok, ov, ol = self.take()
            if not (ok == "punct" and ov == "{"):
                raise HclError(f"line {ol}: expected {{ after block {val}")
            b_attrs, b_blocks = self.body("}")
            blocks.append(Block(str(val), labels, line, b_attrs, b_blocks))

    def expr(self) -> Any:
        """Parse one value; anything it does not model comes back as Expr(source text)."""
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise HclError("nesting is too deep")
        try:
            return self._expr()
        finally:
            self.depth -= 1

    def _expr(self) -> Any:
        self.skip_nl()
        kind, val, line = self.peek()
        if kind == "punct" and val == "[":
            self.take()
            items = []
            while True:
                self.skip_nl()
                if self.peek()[1] == "]":
                    self.take()
                    break
                items.append(self.expr())
                self.skip_nl()
                if self.peek()[1] == ",":
                    self.take()
            return self._rest(items)
        if kind == "punct" and val == "{":
            self.take()
            attrs, blocks = self.body("}")
            return self._rest(attrs if not blocks else {**attrs, "_blocks": blocks})
        if kind == "string":
            self.take()
            return self._rest(val)
        if kind == "number":
            self.take()
            return self._rest(float(val) if any(c in val for c in ".eE") else int(val))
        if kind == "ident" and val in ("true", "false", "null"):
            self.take()
            return self._rest({"true": True, "false": False, "null": None}[val])
        return Expr(self._raw())

    def _rest(self, value: Any) -> Any:
        """If more of the expression follows (an operator, a call), keep it all as text."""
        kind, val, _ = self.peek()
        if kind in ("nl", "eof") or (kind == "punct" and val in (",", "]", "}", ")")):
            return value
        return Expr(f"{value!r} {self._raw()}")

    def _raw(self) -> str:
        parts: list[str] = []
        depth = 0
        while True:
            kind, val, _ = self.peek()
            if kind == "eof":
                break
            if depth == 0 and (kind == "nl" or (kind == "punct" and val in (",", "]", "}", ")"))):
                break
            self.take()
            if kind == "nl":
                continue
            if kind == "punct" and val in "([{":
                depth += 1
            elif kind == "punct" and val in ")]}":
                depth -= 1
            parts.append(f'"{val}"' if kind == "string" else str(val))
        return " ".join(parts).replace(" . ", ".").replace(" (", "(").replace("( ", "(").replace(" )", ")")


def parse_hcl(text: str) -> list[Block]:
    """Return the top-level blocks of an HCL file."""
    _, blocks = _Parser(text).body(None)
    return blocks
