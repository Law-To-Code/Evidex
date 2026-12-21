# Native Rust design for `src/evidex/offline.py`

Status: proposal for owner decision (wave 0 blocker).

## Why `offline.py` cannot be bridged

`src/evidex/offline.py` exports `NetworkBlocked(OSError)`, `no_network()`, and `only_to(targets)`. The two functions are context managers, and both monkey-patch Python's `socket.socket.connect`, `socket.socket.connect_ex`, `socket.create_connection`, and `socket.getaddrinfo` in-process. `rust-anything` refuses to bridge `OSError` subclasses and context managers, and a pure-Rust binary has no Python `socket` module to monkey-patch.

## What the native Rust replacement must keep

1. **Default-offline guarantee**: Discovery and evaluation never open a network socket or perform DNS lookups unless an explicit live reader (`--postgres`, `--site`) or `evidex get-opa` is running.
2. **Explicit allowlist (`only_to`)**: A live reader may resolve and connect only to its declared `(host, port)` pairs (normalized by trimming whitespace, stripping `[` and `]` and trailing `.`, and lowercasing). Resolved IP addresses are allowed only for the port that was looked up.
3. **Plain error contract**: Any blocked lookup or connection returns a `NetworkBlocked` error with the same user-facing message:
   `Evidex works offline and blocked a network connection. Nothing was sent. If an optional add-on (such as Presidio) needs a file from the internet, install that file yourself first.`
4. **OPA isolation unchanged**: OPA continues to run as a separate process with network and environment built-ins disabled (see `evidex.eval`).

## Recommended design: capability-passed `NetPolicy`

Instead of global monkey-patching, pass an explicit `NetPolicy` capability into every Rust component that can touch the network:

- `NetPolicy::Offline`: denies all DNS resolution and TCP connections with `NetworkBlocked`.
- `NetPolicy::OnlyTo(Allowlist)`: holds normalized `(host, port)` pairs. It provides `resolve(host, port)` (checks the allowlist, calls `std::net::ToSocketAddrs`, records resolved `(ip, port)` pairs) and `connect(addr)` (verifies `(ip, port)` is in the allowed set before calling `TcpStream::connect`).
- `NetPolicy::Unrestricted`: used only by `evidex get-opa`.

HTTP clients (`--site`, GitHub issue sync) and database drivers (`--postgres`) must take `&NetPolicy` (or a custom connector built from `&NetPolicy`) rather than constructing default clients directly. Offline-only crates (`canon-rs`, `renames-rs`, `records-rs`, `inventory-rs`, rule evaluation) do not depend on any networking crate at all, which enforces the offline invariant at compile time.

## Optional OS-level defense in depth (post-lift)

After `app lift`, when no Python runtime remains, Linux builds can optionally apply a `seccomp` or `landlock` policy in offline mode to block `socket`/`connect` syscalls even when called from C/FFI dependencies. That is a follow-up hardening step and is not required to pass wave 0.

## Open owner decision

Approve capability-passed `NetPolicy` (with compile-time separation of offline crates) as the native replacement for `src/evidex/offline.py`, and keep `src/evidex/offline.py` in Python until the live readers (`--postgres`, `--site`) and `get-opa` are ported.
