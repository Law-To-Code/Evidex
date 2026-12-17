"""The citation file, security policy and release workflow stay in line with the project."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _project() -> dict:
    # tomllib is not in Python 3.10, so read the three plain string fields directly.
    text = (ROOT / "pyproject.toml").read_text().split("[project]", 1)[1].split("\n[", 1)[0]
    return {k: re.search(rf'^{k} = "([^"]+)"', text, re.M).group(1) for k in ("name", "version", "license")}


def test_citation_matches_the_package():
    cff = yaml.safe_load((ROOT / "CITATION.cff").read_text())
    project = _project()
    assert cff["cff-version"] == "1.2.0"
    assert cff["version"] == project["version"]
    assert cff["license"] == project["license"]
    assert cff["title"].lower() == project["name"]
    assert cff["authors"] and all("name" in a or "family-names" in a for a in cff["authors"])
    for key in ("message", "type", "repository-code"):
        assert cff[key]


def test_security_policy_says_how_to_report_privately():
    text = (ROOT / "SECURITY.md").read_text()
    assert "Report a vulnerability" in text
    assert "public issue" in text


def test_release_workflow_publishes_only_from_a_tag_and_only_when_switched_on():
    wf = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = wf["jobs"]
    assert wf["permissions"] == {"contents": "read"}
    # Building can be tried by hand; making a release or uploading to PyPI needs a tag.
    assert "startsWith(github.ref, 'refs/tags/v')" in jobs["github-release"]["if"]
    assert "startsWith(github.ref, 'refs/tags/v')" in jobs["pypi"]["if"]
    assert "vars.PUBLISH_TO_PYPI == 'true'" in jobs["pypi"]["if"]
    assert jobs["pypi"]["environment"]["name"] == "pypi"
    # Only the jobs that need them get write or signing permissions.
    assert jobs["pypi"]["permissions"] == {"id-token": "write"}
    assert jobs["github-release"]["permissions"] == {"contents": "write"}
    # The GitHub release is a draft, for a person to publish.
    assert "--draft" in str(jobs["github-release"]["steps"])
