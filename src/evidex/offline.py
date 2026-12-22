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


class NetworkBlocked(OSError):
    """Something tried to open a network connection while Evidex was working offline."""


def _refuse(*args: Any, **kwargs: Any) -> Any:
    raise NetworkBlocked(
        "Evidex works offline and blocked a network connection. Nothing was sent. "
        "If an optional add-on (such as Presidio) needs a file from the internet, "
        "install that file yourself first."
    )


@contextmanager
def no_network() -> Iterator[None]:
    """Block new network connections and name lookups in this process while the block runs."""
    with _LOCK:
        saved = (
            socket.socket.connect,
            socket.socket.connect_ex,
            socket.create_connection,
            socket.getaddrinfo,
        )
        socket.socket.connect = _refuse  # type: ignore[method-assign]
        socket.socket.connect_ex = _refuse  # type: ignore[method-assign]
        socket.create_connection = _refuse  # type: ignore[assignment]
        socket.getaddrinfo = _refuse  # type: ignore[assignment]
    try:
        yield
    finally:
        with _LOCK:
            (
                socket.socket.connect,
                socket.socket.connect_ex,
                socket.create_connection,
                socket.getaddrinfo,
            ) = saved


def _norm(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


@contextmanager
def only_to(targets: Iterable[tuple[str, int]]) -> Iterator[None]:
    """Inside `no_network()`, allow lookups and connections to these (host, port) pairs only.

    A name is allowed only with its own port, and an address only if it came from looking up an
    allowed name (or was given as an address). Everything else still raises `NetworkBlocked`.
    The block in force before this context (if any) comes back when it ends.
    """
    real_connect, real_connect_ex, real_create, real_getaddrinfo = _REAL
    names = {(_norm(h), int(p)) for h, p in targets}
    addrs: set[tuple[str, int]] = set(names)

    def allowed(address: Any) -> bool:
        if not isinstance(address, tuple) or len(address) < 2:
            return False
        try:
            return (_norm(str(address[0])), int(address[1])) in addrs
        except (TypeError, ValueError):
            return False

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        if host is None or port is None or (_norm(str(host)), _port(port)) not in names:
            _refuse()
        found = real_getaddrinfo(host, port, *args, **kwargs)
        for *_, sockaddr in found:
            if isinstance(sockaddr, tuple) and len(sockaddr) >= 2:
                addrs.add((_norm(str(sockaddr[0])), int(sockaddr[1])))
        return found

    def connect(self: socket.socket, address: Any) -> Any:
        if not allowed(address):
            _refuse()
        return real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> Any:
        if not allowed(address):
            _refuse()
        return real_connect_ex(self, address)

    def create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not allowed(address):
            _refuse()
        return real_create(address, *args, **kwargs)

    with _LOCK:
        saved = (
            socket.socket.connect,
            socket.socket.connect_ex,
            socket.create_connection,
            socket.getaddrinfo,
        )
        socket.socket.connect = connect  # type: ignore[method-assign]
        socket.socket.connect_ex = connect_ex  # type: ignore[method-assign]
        socket.create_connection = create_connection  # type: ignore[assignment]
        socket.getaddrinfo = getaddrinfo  # type: ignore[assignment]
    try:
        yield
    finally:
        with _LOCK:
            (
                socket.socket.connect,
                socket.socket.connect_ex,
                socket.create_connection,
                socket.getaddrinfo,
            ) = saved


def _port(port: Any) -> int:
    try:
        return int(port)
    except (TypeError, ValueError):
        return socket.getservbyname(str(port), "tcp")
