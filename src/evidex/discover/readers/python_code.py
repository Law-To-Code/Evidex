"""Read Python source for outside services, automated decisions and deletion jobs.

Files are parsed with `ast` and never imported or run. `python_index` indexes the whole
folder first, so names are followed across functions and files: an address kept in a
settings module, a client class that holds a base address, or a helper function that sends
whatever its callers pass in. Missing something is reported as not seen, never as absent.

- Outside services: `requests`, `httpx`, `urllib` and session or client calls. The reader
  works out the address from literals, constants (also imported ones), class attributes,
  `os.getenv` defaults, a client's `base_url`, and, when the address is an argument, from
  each caller in turn, up to four calls up. The flow is placed where the address and the data
  meet. Local and internal hosts are skipped. A call whose address cannot be worked out is
  listed, with the reason, so a person can say where it goes. What is sent is guessed from
  payload keys, followed back to where the payload was built, or else from the parameters of
  the function that starts the chain.
- Decisions: an `if` that compares a score-like value with a threshold, directly or through a
  helper function that returns the comparison, and, in that branch, sets a status to a
  rejection or calls something named reject or decline. If the branch also calls something
  that sounds like a person's step (review, approve, queue, escalate), the human step is left
  unknown instead of absent.
- Deletion jobs: a function that calls delete, purge or truncate on a known table, or runs a
  DELETE statement on one, with the retention period when a `timedelta(days=N)` is used.
"""

from __future__ import annotations

import ast
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

from evidex.discover._ids import slug, tokens
from evidex.discover.readers import (
    DecisionFinding,
    DeletionFinding,
    Findings,
    FlowFinding,
    finish_files,
    problem,
    walk,
)
from evidex.discover.readers.python_index import NEED, Frame, FuncInfo, Project, dotted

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


_dotted = dotted


def _outside_host(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    local = ("localhost", "0.0.0.0")  # nosec B104 - compares an address read from code, binds nothing
    if host in local or "." not in host or host.endswith(INTERNAL_SUFFIXES):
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


def _score_side(test: ast.AST, project: Project | None = None, frame: Frame | None = None) -> str | None:
    if project is not None and frame is not None:
        call = test.operand if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) else test
        if isinstance(call, ast.Call):
            helper = project.callee(call, frame)
            if helper is not None:
                for node in ast.walk(helper.node):
                    if isinstance(node, ast.Return) and node.value is not None:
                        score = _score_side(node.value)
                        if score:
                            return f"{helper.name}(): {score}"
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


def _decisions(
    path: Path,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    project: Project | None = None,
    frame: Frame | None = None,
) -> list[DecisionFinding]:
    out = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.If):
            continue
        score = _score_side(node.test, project, frame)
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
            if (
                kw.arg == "days"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, int)
                and not isinstance(kw.value.value, bool)
            ):
                return kw.value.value
            if (
                kw.arg == "weeks"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, int)
                and not isinstance(kw.value.value, bool)
            ):
                return 7 * kw.value.value
        if (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, int)
            and not isinstance(node.args[0].value, bool)
        ):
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


HTTP_FACTORIES = {"Session", "Client", "AsyncClient", "ClientSession", "PoolManager", "session"}


def _payload(call: ast.Call) -> list[ast.AST]:
    nodes = [kw.value for kw in call.keywords if kw.arg in PAYLOAD_KWARGS]
    method = _dotted(call.func)[-1].lower()
    if not nodes and method in ("post", "put", "patch") and len(call.args) >= 2:
        nodes.append(call.args[1])
    return nodes


def _value_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return str(node.slice.value)
    return None


def _fields(project: Project, node: ast.AST, frame: Frame, depth: int = 0) -> list[str]:
    """Names of what a payload holds, followed back to where it was built."""
    if depth > 6:
        return []
    if isinstance(node, ast.Dict):
        out = [k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        for v in node.values:
            if isinstance(v, (ast.Dict, ast.Call)):
                out += _fields(project, v, frame, depth + 1)
            elif (name := _value_name(v)) is not None:
                out.append(name)
        return out
    if isinstance(node, (ast.Name, ast.Attribute)):
        target, where = project.node_of(node, frame)
        if target is not node:
            return _fields(project, target, where, depth + 1)
        name = _value_name(node)
        return [name] if name else []
    if isinstance(node, ast.Call):
        chain = _dotted(node.func)
        if chain[-1:] == ["dict"]:
            return [k.arg for k in node.keywords if k.arg] + [
                f for a in node.args for f in _fields(project, a, frame, depth + 1)
            ]
        if chain[-1:] in (["open"], ["read"]):
            return []
        return [f for a in node.args for f in _fields(project, a, frame, depth + 1)]
    if isinstance(node, (ast.List, ast.Tuple)):
        return [f for e in node.elts for f in _fields(project, e, frame, depth + 1)]
    return []


def _in_chain(target: Frame, frame: Frame) -> bool:
    f: Frame | None = frame
    while f is not None:
        if f is target:
            return True
        f = f.parent
    return False


def _client(project: Project, recv: ast.AST | None, frame: Frame) -> tuple[bool, object]:
    """Whether the receiver is built by an HTTP library, and its base_url text if it has one."""
    if recv is None:
        return False, None
    found = project.node_of(recv, frame)
    if found is None:
        return False, None
    node, where = found
    if not isinstance(node, ast.Call):
        return False, None
    chain = _dotted(node.func)
    http = bool(chain) and (chain[0] in HTTP_MODULES or chain[-1] in HTTP_FACTORIES)
    for kw in node.keywords:
        if kw.arg == "base_url":
            text = (
                project.text(kw.value, where) if _in_chain(where, frame) else project.settle(kw.value, where)
            )
            return http, text
    return http, None


def _locator(frame: Frame, call: ast.Call) -> str:
    """Where the address and the data meet: the outermost call that the reader followed."""
    if frame.parent is None:
        return f"{frame.module.path}:{call.lineno}"
    f = frame
    while f.parent is not None and f.parent.parent is not None:
        f = f.parent
    if f.parent is None or f.call is None:  # cannot happen: the loop stops one frame below the top
        return f"{frame.module.path}:{call.lineno}"
    return f"{f.parent.module.path}:{f.call.lineno}"


def _trace(
    project: Project, fn: FuncInfo, call: ast.Call, found: Findings, flows: dict[str, FlowFinding]
) -> None:
    url_node = _url_arg(call)
    recv = call.func.value if isinstance(call.func, ast.Attribute) else None
    strong = _dotted(call.func)[:1] and _dotted(call.func)[0] in HTTP_MODULES

    def resolve(frame: Frame):
        project.reason = ""
        url = project.text(url_node, frame) if url_node is not None else None
        if url is NEED:
            return NEED
        if not (isinstance(url, str) and "://" in url):
            http, base = _client(project, recv, frame)
            if base is NEED:
                return NEED
            if isinstance(base, str) and "://" in base:
                return base.rstrip("/") + "/" + (url or "").lstrip("/") if isinstance(url, str) else base
            if url is None and not project.reason:
                project.reason = "built in a way the reader does not follow"
            if http and isinstance(url, str) and url.startswith("/"):
                project.reason = "a path on a client whose base address is not in the code"
                return None
        return url

    for frame, url in project.chains(Frame(fn.module, fn), resolve):
        where = _locator(frame, call)
        if isinstance(url, str) and "://" in url:
            host = _outside_host(url)
            if not host:
                continue  # local or internal
            fields = [f for node in _payload(call) for f in _fields(project, node, frame)]
            top = frame.top().func
            if not fields and top is not None:
                fields = list(top.params)
            fid = _flow_id(host)
            flow = flows.setdefault(fid, FlowFinding(fid, host, where))
            for f in fields:
                if f not in flow.fields:
                    flow.fields.append(f)
            continue
        if isinstance(url, str) and not url.startswith("/"):
            continue  # a key or a name, not an address: probably not an HTTP call
        http, _ = _client(project, recv, frame)
        if strong or http:
            note = f"{where}: address {project.reason or 'built in a way the reader does not follow'}"
            if note not in found.unresolved:
                found.unresolved.append(note)


def read_python(root: str | Path, tables: set[str] = frozenset()) -> Findings:
    """Read every .py file under root. `tables` are the table names discovery already knows."""
    found = Findings(readers_run=["code-python"])
    root = Path(root)
    tables = {t.lower() for t in tables}
    files = []
    errors: list[str] = []
    paths = [p for p in walk(root, (".py",), errors) if not _is_test_file(p)]
    bad: list[tuple[Path, Exception]] = []
    for path in paths:
        found.files_read += 1
        try:
            files.append((path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))))
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError) as exc:
            found.unreadable.append(f"{path}: {problem(exc) if isinstance(exc, OSError) else exc}")
            bad.append((path, exc))
    project = Project(files, root)
    flows: dict[str, FlowFinding] = {}
    for module in project.modules.values():
        for fn in project.functions(module):
            frame = Frame(module, fn)
            for node in ast.walk(fn.node):
                # a call to the project's own helper is followed inside the helper instead
                if isinstance(node, ast.Call) and _http_call(node) and project.callee(node, frame) is None:
                    _trace(project, fn, node, found, flows)
            found.decisions += _decisions(module.path, fn.node, project, frame)
            job = _deletion(module.path, fn.node, tables, module.consts) if tables else None
            if job:
                found.deletions.append(job)
    found.flows = list(flows.values())
    return finish_files(found, "code-python", paths, bad, errors)
