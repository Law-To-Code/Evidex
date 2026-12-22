"""Keep the tool offline while it reads a system and checks the rules.

Evidex collects nothing: no telemetry, no usage statistics, no crash reports, no update checks.
To make that hold even for libraries it loads (such as the optional Presidio, which can try
to download a list of web domains), `no_network()` blocks every network connection this
Python process tries to open while discovery and evaluation run. A blocked attempt raises
`NetworkBlocked` with a plain message.

OPA, which runs the rules, is a separate program. It runs with the built-in functions that
can reach the network or read environment variables switched off (see evidex.eval), so a rule
pack cannot send data anywhere either.

The commands that use the network on their own are `evidex get-opa` (downloads OPA from GitHub)
and `evidex plan sync-github --apply` (talks to the GitHub API, or an HTTPS proxy from the
environment, via `only_to()`).

The live readers (`evidex discover --postgres` and `--site`) need to reach the one database or
website you name. `only_to()` opens the block for those host and port pairs alone, inside
`no_network()`, for as long as the reader runs: a lookup or connection to any other address is
still refused.

This guard patches Python's `socket` TCP connection and `getaddrinfo` calls. It does not intercept
C extensions that open sockets directly (such as PostgreSQL's `libpq`), UDP `sendto`, or separate
subprocesses (OPA uses `--capabilities` instead). For hard isolation against C libraries, run in an
isolated network namespace or container.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

# The real functions, saved when this module is first imported, before anything replaces them.
_REAL = (
    socket.socket.connect,
    socket.socket.connect_ex,
    socket.create_connection,
    socket.getaddrinfo,
)
_LOCK = threading.RLock()
_GLOBAL_GUARDS: list[tuple[int, Any]] = []
_THREAD_GUARDS: dict[int, list[Any]] = {}


class NetworkBlocked(OSError):
    """Something tried to open a network connection while Evidex was working offline."""


def _refuse(*args: Any, **kwargs: Any) -> Any:
    raise NetworkBlocked(
        "Evidex works offline and blocked a network connection. Nothing was sent. "
        "If an optional add-on (such as Presidio) needs a file from the internet, "
        "install that file yourself first."
    )


def _active_policy() -> Any | None:
    tid = threading.get_ident()
    with _LOCK:
        own = _THREAD_GUARDS.get(tid)
        if own:
            return own[-1]
        if _GLOBAL_GUARDS:
            return _GLOBAL_GUARDS[-1][1]
        return None


def _dispatch_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
    policy = _active_policy()
    if policy is None:
        return _REAL[3](host, port, *args, **kwargs)
    return policy.getaddrinfo(host, port, *args, **kwargs)


def _dispatch_connect(self: socket.socket, address: Any) -> Any:
    policy = _active_policy()
    if policy is None:
        return _REAL[0](self, address)
    return policy.connect(self, address)


def _dispatch_connect_ex(self: socket.socket, address: Any) -> Any:
    policy = _active_policy()
    if policy is None:
        return _REAL[1](self, address)
    return policy.connect_ex(self, address)


def _dispatch_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
    policy = _active_policy()
    if policy is None:
        return _REAL[2](address, *args, **kwargs)
    return policy.create_connection(address, *args, **kwargs)


class _DenyAll:
    def getaddrinfo(self, host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        _refuse()

    def connect(self, sock: socket.socket, address: Any) -> Any:
        _refuse()

    def connect_ex(self, sock: socket.socket, address: Any) -> Any:
        _refuse()

    def create_connection(self, address: Any, *args: Any, **kwargs: Any) -> Any:
        _refuse()


class _OnlyTo:
    def __init__(self, targets: Iterable[tuple[str, int]]) -> None:
        self.names = {(_norm(h), int(p)) for h, p in targets}
        self.addrs: set[tuple[str, int]] = set(self.names)

    def _allowed(self, address: Any) -> bool:
        if not isinstance(address, tuple) or len(address) < 2:
            return False
        try:
            return (_norm(str(address[0])), int(address[1])) in self.addrs
        except (TypeError, ValueError):
            return False

    def getaddrinfo(self, host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        if host is None or port is None or (_norm(str(host)), _port(port)) not in self.names:
            _refuse()
        found = _REAL[3](host, port, *args, **kwargs)
        with _LOCK:
            for *_, sockaddr in found:
                if isinstance(sockaddr, tuple) and len(sockaddr) >= 2:
                    self.addrs.add((_norm(str(sockaddr[0])), int(sockaddr[1])))
        return found

    def connect(self, sock: socket.socket, address: Any) -> Any:
        if not self._allowed(address):
            _refuse()
        return _REAL[0](sock, address)

    def connect_ex(self, sock: socket.socket, address: Any) -> Any:
        if not self._allowed(address):
            _refuse()
        return _REAL[1](sock, address)

    def create_connection(self, address: Any, *args: Any, **kwargs: Any) -> Any:
        if not self._allowed(address):
            _refuse()
        return _REAL[2](address, *args, **kwargs)


_DENY_ALL = _DenyAll()


@contextmanager
def _push_policy(policy: Any) -> Iterator[None]:
    tid = threading.get_ident()
    with _LOCK:
        if not _GLOBAL_GUARDS:
            socket.socket.connect = _dispatch_connect  # type: ignore[method-assign]
            socket.socket.connect_ex = _dispatch_connect_ex  # type: ignore[method-assign]
            socket.create_connection = _dispatch_create_connection  # type: ignore[assignment]
            socket.getaddrinfo = _dispatch_getaddrinfo  # type: ignore[assignment]
        _GLOBAL_GUARDS.append((tid, policy))
        _THREAD_GUARDS.setdefault(tid, []).append(policy)
    try:
        yield
    finally:
        with _LOCK:
            stack = _THREAD_GUARDS.get(tid)
            if stack:
                for i in range(len(stack) - 1, -1, -1):
                    if stack[i] is policy:
                        stack.pop(i)
                        break
                if not stack:
                    _THREAD_GUARDS.pop(tid, None)
            for i in range(len(_GLOBAL_GUARDS) - 1, -1, -1):
                if _GLOBAL_GUARDS[i][0] == tid and _GLOBAL_GUARDS[i][1] is policy:
                    _GLOBAL_GUARDS.pop(i)
                    break
            if not _GLOBAL_GUARDS:
                (
                    socket.socket.connect,
                    socket.socket.connect_ex,
                    socket.create_connection,
                    socket.getaddrinfo,
                ) = _REAL


@contextmanager
def no_network() -> Iterator[None]:
    """Block new network connections and name lookups in this process while the block runs."""
    with _push_policy(_DENY_ALL):
        yield


def _norm(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


@contextmanager
def only_to(targets: Iterable[tuple[str, int]]) -> Iterator[None]:
    """Inside `no_network()`, allow lookups and connections to these (host, port) pairs only.

    A name is allowed only with its own port, and an address only if it came from looking up an
    allowed name (or was given as an address). Everything else still raises `NetworkBlocked`.
    The block in force before this context (if any) comes back when it ends.
    """
    with _push_policy(_OnlyTo(targets)):
        yield


def _port(port: Any) -> int:
    try:
        return int(port)
    except (TypeError, ValueError):
        try:
            return socket.getservbyname(str(port), "tcp")
        except OSError:
            return _refuse()
