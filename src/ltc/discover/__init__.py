"""Discovery collectors, one per artifact type (planned, step 3).

Planned collectors: database schema reader with Presidio on sampled rows,
Semgrep taint rules for code, IaC parsers, mitmproxy for test-run traffic,
headless browser capture of the UI, and document upload. A collector can
raise a fact but never clear one: finding nothing never proves nothing is there.
"""
