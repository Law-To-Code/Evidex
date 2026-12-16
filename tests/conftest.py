from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture
def root() -> Path:
    return ROOT


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def opa() -> str:
    """The OPA binary. Tests that need it skip without it, unless EVIDEX_REQUIRE_OPA is set (as in CI)."""
    import os

    from evidex.eval import OpaMissing, find_opa

    try:
        return find_opa()
    except OpaMissing:
        if os.environ.get("EVIDEX_REQUIRE_OPA"):
            raise
        pytest.skip("opa not found; set EVIDEX_OPA or put opa on PATH")
