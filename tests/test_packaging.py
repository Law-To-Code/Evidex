"""The built package carries the rule packs and HireFlow, so a plain `pip install` works."""

from __future__ import annotations

import importlib.util
import re
import subprocess  # nosec B404 - runs pip to build the wheel, never a shell
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _listed_packages() -> list[str]:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    block = re.search(r"^packages = \[(.*?)\]", text, re.S | re.M).group(1)
    return re.findall(r'"([^"]+)"', block)


def test_the_package_list_names_every_package_under_src():
    found = sorted(
        ".".join(p.relative_to(ROOT / "src").parent.parts)
        for p in (ROOT / "src").rglob("__init__.py")
        if "__pycache__" not in p.parts
    )
    listed = _listed_packages()
    assert sorted(p for p in listed if not p.startswith("evidex.data.")) == found
    assert {"evidex.data.packs", "evidex.data.hireflow"} <= set(listed)


def _setuptools_new_enough() -> bool:
    if importlib.util.find_spec("setuptools") is None:
        return False
    import setuptools

    return int(setuptools.__version__.split(".")[0]) >= 77


@pytest.fixture(scope="module")
def wheel(tmp_path_factory) -> Path:
    if not _setuptools_new_enough():
        pytest.skip("building the wheel needs setuptools 77 or newer (in the dev extras)")
    out = tmp_path_factory.mktemp("wheel")
    # --no-build-isolation: build with the setuptools already installed, so no download.
    subprocess.run(  # nosec B603 - fixed arguments
        [sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps", "--no-build-isolation"]
        + ["-q", "-w", str(out)],
        check=True,
    )
    return next(out.glob("evidex-*.whl"))


def test_the_wheel_carries_every_shipped_pack_and_hireflow(wheel):
    names = set(zipfile.ZipFile(wheel).namelist())
    for pack in (ROOT / "packs").iterdir():
        if pack.suffix in (".yaml", ".rego"):
            assert f"evidex/data/packs/{pack.name}" in names, pack.name
    for f in (ROOT / "benchmark" / "hireflow").rglob("*"):
        if f.is_file() and "__pycache__" not in f.parts:
            rel = f.relative_to(ROOT / "benchmark" / "hireflow").as_posix()
            assert f"evidex/data/hireflow/{rel}" in names, rel
    assert not any("__pycache__" in n or n.endswith(".pyc") for n in names)


def test_the_wheel_copies_match_the_repository(wheel):
    z = zipfile.ZipFile(wheel)
    for name in ("eu-gdpr.yaml", "eu-gdpr.rego"):
        assert z.read(f"evidex/data/packs/{name}") == (ROOT / "packs" / name).read_bytes()


def test_an_installed_wheel_finds_its_own_pack_and_hireflow(wheel, tmp_path):
    # Unpack the wheel and import evidex from there, away from the repository.
    target = tmp_path / "site"
    zipfile.ZipFile(wheel).extractall(target)
    code = (
        "import evidex, evidex.setup as s; "
        "print(evidex.__file__); print(s.repo_root()); print(s.default_pack()); print(s.hireflow_dir())"
    )
    out = subprocess.run(  # nosec B603 - fixed arguments
        [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(target)!r}); {code}"],
        check=True,
        capture_output=True,
        text=True,
        cwd=tmp_path,
    ).stdout.splitlines()
    assert out[0].startswith(str(target))
    assert out[1] == "None"
    assert out[2] == str(target / "evidex" / "data" / "packs" / "eu-gdpr.yaml")
    assert out[3] == str(target / "evidex" / "data" / "hireflow")
