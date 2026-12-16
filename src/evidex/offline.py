"""Keep the tool offline while it reads a system and checks the rules.

Evidex collects nothing: no telemetry, no usage statistics, no crash reports, no update checks.
To make that hold even for libraries it loads (such as the optional Presidio, which can try
to download a list of web domains), `no_network()` blocks every network connection this
Python process tries to open while discovery and evaluation run. A blocked attempt raises
`NetworkBlocked` with a plain message.

OPA, which runs the rules, is a separate program. It runs with the built-in functions that
can reach the network or read environment variables switched off (see evidex.eval), so a rule
pack cannot send data anywhere either.

The one command that uses the network is `evidex get-opa`, which you run yourself to download
OPA from GitHub. It sends nothing about you or your system.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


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
        (
            socket.socket.connect,
            socket.socket.connect_ex,
            socket.create_connection,
            socket.getaddrinfo,
        ) = saved
