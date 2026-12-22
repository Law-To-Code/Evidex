# Native Rust design for `src/evidex/offline.py`

Status: proposal for owner decision (wave 0 blocker).

## Why `offline.py` cannot be bridged

`src/evidex/offline.py` exports `NetworkBlocked(OSError)`, `no_network()`, and `only_to(targets)`. The two functions are context managers, and both monkey-patch Python's `socket.socket.connect`, `socket.socket.connect_ex`, `socket.create_connection`, and `socket.getaddrinfo` in-process. `rust-anything` refuses to bridge `OSError` subclasses and context managers, and a pure-Rust binary has no Python `socket` module to monkey-patch.

## What the native Rust replacement must keep

1. **Default-offline guarantee**: Discovery and evaluation never open a network socket or perform DNS lookups unless an explicit live reader (`--postgres`, `--site`), `evidex plan sync-github --apply`, or `evidex get-opa` is running.
2. **Explicit allowlist (`only_to`)**: A live reader (or GitHub issue sync) may resolve and connect only to its declared `(host, port)` pairs (normalized by trimming whitespace, stripping `[` and `]` and trailing `.`, and lowercasing). Resolved IP addresses must be bound to the specific target and port that produced them—not stored in a shared mutable set that would let target A's shared CDN IP satisfy target B.
3. **Plain error contract**: Any blocked lookup or connection returns a `NetworkBlocked` error with the same user-facing message:
   `Evidex works offline and blocked a network connection. Nothing was sent. If an optional add-on (such as Presidio) needs a file from the internet, install that file yourself first.`
4. **OPA isolation unchanged**: OPA continues to run as a separate process with network and environment built-ins disabled (see `evidex.eval`).

## Recommended design: capability-passed `NetPolicy`

Instead of global monkey-patching, pass an explicit `NetPolicy` capability into every Rust component that can touch the network:

- `NetPolicy::Offline`: denies all DNS resolution, TCP, UDP, and Unix socket connections with `NetworkBlocked`.
- `NetPolicy::OnlyTo(Allowlist)`: holds normalized `(host, port)` pairs. `resolve(host, port)` verifies the allowlist, handles IDNA/punycode normalization, rejects IPv4-mapped IPv6 (`::ffff:...`) and unexpected zone IDs unless explicitly allowed, calls `std::net::ToSocketAddrs`, and returns a target-bound capability/token holding the resolved `SocketAddr`s so `connect()` pins both the resolved IP and TLS SNI to that target (preventing DNS rebinding and shared-CDN cross-target confusion).
- `NetPolicy::Unrestricted`: used only by `evidex get-opa`.

HTTP clients (`--site`, `github_issues.py`) and database drivers (`--postgres`) must take `&NetPolicy` (or a custom connector built from `&NetPolicy`) rather than constructing default clients directly:

- `--postgres` must also specify how local **Unix domain sockets** are allowed or restricted.
- `--site` must re-validate every **HTTP redirect** hop against `NetPolicy` (or refuse off-allowlist redirects).
- `github_issues.py` supports an HTTPS proxy from the environment (`urllib.request.getproxies().get("https")`, i.e., `HTTPS_PROXY` / `https_proxy` or OS HTTPS proxy settings — not `HTTP_PROXY` or `ALL_PROXY`); any Rust port must decide whether to allow the resolved proxy host explicitly in `NetPolicy::OnlyTo` or disable env proxies.
- **No false compile-time claim:** Rust's `std::net` (`TcpStream`, `UdpSocket`, `ToSocketAddrs`) requires no Cargo dependency. Enforcing that offline crates stay offline requires static policy checks (e.g., Clippy `disallowed_types` / `disallowed_methods` and crate audits), not merely omitting networking crates from `Cargo.toml`.

## Optional OS-level defense in depth (post-lift)

After `app lift`, when no Python runtime remains, Linux builds can optionally apply Landlock or seccomp in **offline-only** mode to block sockets even from C/FFI dependencies. Note the platform limits: Landlock TCP network rules (`LANDLOCK_ACCESS_NET_CONNECT_TCP`) require **Linux 6.7+ (ABI v4)**, and `seccomp-bpf` alone cannot dereference pointer arguments to enforce per-destination `only_to` IP/port allowlists without a user-notification broker. Treat OS isolation as optional follow-up hardening, not a wave 0 blocker.

## Open owner decision

Approve capability-passed `NetPolicy` (with target-bound resolved `SocketAddr` tokens, explicit Unix/UDP/proxy/redirect handling, and Clippy `disallowed_types` enforcement on offline crates) as the native replacement for `src/evidex/offline.py`, and keep `src/evidex/offline.py` in Python until the live readers (`--postgres`, `--site`), `github_issues.py`, and `get-opa` are ported.
