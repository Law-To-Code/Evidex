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


def test_release_build_runs_in_ci_on_every_push_and_publishes_nothing():
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    rel = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    dry = ci["jobs"]["release-dry-run"]
    # The dry run gets no write or signing rights, so it cannot publish anything.
    assert "permissions" not in dry and ci["permissions"] == {"contents": "read"}
    steps = str(dry["steps"])
    assert ".github/scripts/build-release.sh" in steps
    for word in ("sigstore", "attest", "gh release", "pypi"):
        assert word not in steps.lower()
    # The release builds with the very same script, so its build code has run before any tag.
    assert ".github/scripts/build-release.sh" in str(rel["jobs"]["build"]["steps"])


def test_release_script_stops_on_the_first_error():
    script = (ROOT / ".github/scripts/build-release.sh").read_text()
    assert "set -euo pipefail" in script
    commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    assert "evidex doctor" in script and "sha256sum -c" in script
    for word in ("sigstore", "twine", "upload", "gh release"):
        assert word not in commands.lower()


def test_trust_papers_exist_and_link_from_the_index():
    index = (ROOT / "docs" / "index.md").read_text()
    for name in ("threat-model.md", "continuity.md", "rule-ids.md"):
        assert (ROOT / "docs" / name).is_file(), name
        assert f"({name})" in index, name
