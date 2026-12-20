"""Python files stay small enough for a GitHub connector's file read to return them whole.

GitHub-based coding connectors cut file contents off around 30 KB and their write tools
replace the complete file, so a larger file cannot be read and changed without losing
the part that was cut off. Keeping every Python file at most 25,000 bytes leaves room
under that limit.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 25_000


def test_python_files_fit_a_github_connector_read():
    too_big = []
    for folder in ("src", "tests"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            size = path.stat().st_size
            if size > MAX_BYTES:
                too_big.append(f"{path.relative_to(ROOT)} ({size} bytes)")
    assert not too_big, (
        f"split these Python files so each is at most {MAX_BYTES:,} bytes "
        "(GitHub file reads truncate near 30 KB): " + ", ".join(too_big)
    )
