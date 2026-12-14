"""Read Python source for outside services, automated decisions and deletion jobs.

Files are parsed with `ast` and never imported or run. The reader looks inside one function
at a time, so a call that builds its address in another module, or a decision split across
functions, is missed. Missing something is reported as not seen, never as absent.

- Outside services: `requests`, `httpx`, `urllib` and session or client calls whose address
  is a literal, a module constant or an f-string starting with one. Local and internal hosts
  are skipped. What is sent is guessed from payload keys and the function's parameter names.
- Decisions: an `if` that compares a score-like value with a threshold and, in that branch,
  sets a status to a rejection or calls something named reject or decline. If the branch also
  calls something that sounds like a person's step (review, approve, queue, escalate), the
  human step is left unknown instead of absent.
- Deletion jobs: a function that calls delete, purge or truncate on a known table, or runs a
  DELETE statement on one, with the retention period when a `timedelta(days=N)` is used.
"""

from __future__ import annotations

import ast
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

from ltc.discover._ids import slug, tokens
from ltc.discover.readers import DecisionFinding, DeletionFinding, Findings, FlowFinding, walk

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen", "stream"}
HTTP_MODULES = {"requests", "httpx", "urllib", "aiohttp"}
CLIENT_WORDS = {"session", "client", "http", "api", "requests", "httpx"}
PAYLOAD_KWARGS = ("json", "data", "files", "params", "content")
INTERNAL_SUFFIXES = (".local", ".internal", ".localhost", ".svc", ".cluster.local", ".lan", ".corp")

SCORE_WORDS = {
    "score",
    "rating",
    "rank",
    "ranking",
    "probability",
    "prediction",
    "risk",
    "fit",
    "match",
    "confidence",
}
STATUS_WORDS = {"status", "state", "decision", "outcome", "result", "stage"}
REJECT_PATTERN = re.compile(
    r"reject|declin|screen(ed)?_?out|disqualif|deny|denied|unsuccessful|not_selected", re.I
)
REJECT_CALL_WORDS = {"reject", "decline", "disqualify", "deny"}
HUMAN_WORDS = {
    "review",
    "reviewer",
    "human",
    "manual",
    "approve",
    "approval",
    "escalate",
    "queue",
    "recruiter",
    "assign",
}

DELETE_CALLS = {"delete", "delete_many", "bulk_delete", "purge", "destroy", "truncate", "delete_where"}
SQL_DELETE = re.compile(r"\b(?:DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+[\"`]?([A-Za-z_][A-Za-z0-9_.]*)", re.I)


def _is_test_file(path: Path) -> bool:
    return (
        path.name.startswith("test_")
        or path.name.endswith("_test.py")
        or path.name == "conftest.py"
        or "tests" in path.parts
    )


def _dotted(node: ast.AST) -> list[str]:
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


def _constants(tree: ast.Module) -> dict[str, ast.AST]:
    out: dict[str, ast.AST] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            out[stmt.targets[0].id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            out[stmt.target.id] = stmt.value
    return out


def _text(node: ast.AST | None, consts: dict[str, ast.AST], depth: int = 0) -> str | None:
    """The string a node evaluates to, if it starts with literal text the reader can see."""
    if node is None or depth > 5:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in consts:
        return _text(consts[node.id], consts, depth + 1)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                inner = _text(v.value, consts, depth + 1)
                if inner is None:
                    parts.append("\0")  # unknown from here on
                    break
                parts.append(inner)
        return "".join(parts).split("\0")[0] or None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _text(node.left, consts, depth + 1)
        if left is None:
            return None
        right = _text(node.right, consts, depth + 1)
        return left + (right or "")
    if isinstance(node, ast.Call) and _dotted(node.func)[-1:] == ["urljoin"] and node.args:
        return _text(node.args[0], consts, depth + 1)
    return None


def _outside_host(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    if host in ("localhost", "0.0.0.0") or "." not in host or host.endswith(INTERNAL_SUFFIXES):
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return None if (ip.is_private or ip.is_loopback or ip.is_link_local) else host


def _flow_id(host: str) -> str:
    for prefix in ("api.", "www."):
        if host.startswith(prefix) and host.count(".") > 1:
            host = host[len(prefix) :]
    return slug(host)


def _http_call(call: ast.Call) -> bool:
    chain = _dotted(call.func)
    if not chain or chain[-1].lower() not in HTTP_METHODS:
        return False
    if len(chain) == 1:
        return chain[0] == "urlopen"
    owners = {t for part in chain[:-1] for t in tokens(part)}
    return bool(chain[0] in HTTP_MODULES or owners & CLIENT_WORDS)


def _url_arg(call: ast.Call) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == "url":
            return kw.value
    method = _dotted(call.func)[-1].lower()
    if method == "request" and len(call.args) >= 2:
        return call.args[1]
    return call.args[0] if call.args else None


def _payload_fields(call: ast.Call) -> list[str]:
    out: list[str] = []
    for kw in call.keywords:
        if kw.arg in PAYLOAD_KWARGS and isinstance(kw.value, ast.Dict):
            for key, value in zip(kw.value.keys, kw.value.values, strict=False):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    out.append(key.value)
                if isinstance(value, ast.Name):
                    out.append(value.id)
        elif kw.arg in PAYLOAD_KWARGS and isinstance(kw.value, ast.Name):
            out.append(kw.value.id)
    return out


def _params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    return [a.arg for a in args if a.arg not in ("self", "cls")]


def _names_in(nodes: list[ast.stmt]) -> set[str]:
    out: set[str] = set()
    for stmt in nodes:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call):
                out.update(_dotted(node.func))
    return out


def _score_side(test: ast.AST) -> str | None:
    if not (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE))
    ):
        return None
    for side in (test.left, test.comparators[0]):
        chain = _dotted(side)
        if chain and set(tokens(chain[-1])) & SCORE_WORDS:
            return ".".join(chain)
    return None


def _rejection(branch: list[ast.stmt]) -> str | None:
    for stmt in branch:
        for node in ast.walk(stmt):
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                for target in node.targets:
                    chain = _dotted(target)
                    if (
                        chain
                        and set(tokens(chain[-1])) & STATUS_WORDS
                        and REJECT_PATTERN.search(node.value.value)
                    ):
                        return f"{chain[-1]} = {node.value.value}"
            if isinstance(node, ast.Call):
                chain = _dotted(node.func)
                if chain and set(tokens(chain[-1])) & REJECT_CALL_WORDS:
                    return f"{'.'.join(chain)}()"
    return None


def _decisions(path: Path, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[DecisionFinding]:
    out = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.If):
            continue
        score = _score_side(node.test)
        if not score:
            continue
        for branch in (node.body, node.orelse):
            output = _rejection(branch)
            if not output:
                continue
            human = {t for name in _names_in(branch) for t in tokens(name)} & HUMAN_WORDS
            out.append(
                DecisionFinding(
                    id=slug(f"{path.stem}.{fn.name}"),
                    locator=f"{path}:{node.lineno}",
                    component=f"{path}:{fn.name}",
                    score=score,
                    output=output,
                    human_review_step=None if human else False,
                )
            )
    return out


def _days(node: ast.AST, consts: dict[str, ast.AST]) -> int | None:
    if isinstance(node, ast.Name) and node.id in consts:
        return _days(consts[node.id], consts)
    if isinstance(node, ast.Call) and _dotted(node.func)[-1:] == ["timedelta"]:
        for kw in node.keywords:
            if kw.arg == "days" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                return kw.value.value
            if kw.arg == "weeks" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                return 7 * kw.value.value
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
            return node.args[0].value
    return None


def _table_of(name: str, tables: set[str]) -> str | None:
    low = name.lower()
    for cand in (low, low + "s", re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower() + "s"):
        if cand in tables:
            return cand
    return None


def _deletion(
    path: Path, fn: ast.FunctionDef | ast.AsyncFunctionDef, tables: set[str], consts: dict[str, ast.AST]
) -> DeletionFinding | None:
    hit: list[str] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            chain = _dotted(node.func)
            if chain and chain[-1].lower() in DELETE_CALLS:
                for part in chain[:-1] + [n for a in node.args for n in _dotted(a)]:
                    t = _table_of(part, tables)
                    if t and t not in hit:
                        hit.append(t)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for m in SQL_DELETE.finditer(node.value):
                t = _table_of(m.group(1).split(".")[-1], tables)
                if t and t not in hit:
                    hit.append(t)
    if not hit:
        return None
    days = None
    for node in ast.walk(fn):
        days = _days(node, consts) if isinstance(node, (ast.Name, ast.Call)) else None
        if days is not None:
            break
    return DeletionFinding(slug(f"{path.stem}.{fn.name}"), f"{path}:{fn.lineno}", hit, days)


def read_python(root: str | Path, tables: set[str] = frozenset()) -> Findings:
    """Read every .py file under root. `tables` are the table names discovery already knows."""
    found = Findings(readers_run=["code-python"])
    flows: dict[str, FlowFinding] = {}
    tables = {t.lower() for t in tables}
    for path in walk(root, (".py",)):
        if _is_test_file(path):
            continue
        found.files_read += 1
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError, ValueError) as exc:
            found.unreadable.append(f"{path}: {exc}")
            continue
        consts = _constants(tree)
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and _http_call(node):
                    host = _outside_host(_text(_url_arg(node), consts))
                    if not host:
                        continue
                    fields = _payload_fields(node) or _params(fn)
                    flow = flows.setdefault(
                        _flow_id(host), FlowFinding(_flow_id(host), host, f"{path}:{node.lineno}")
                    )
                    flow.fields += [f for f in fields if f not in flow.fields]
            found.decisions += _decisions(path, fn)
            job = _deletion(path, fn, tables, consts) if tables else None
            if job:
                found.deletions.append(job)
    found.flows = list(flows.values())
    return found
