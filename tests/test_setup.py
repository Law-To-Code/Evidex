"""Getting started: `evidex get-opa`, `evidex doctor` and `evidex demo`."""

import hashlib
import json
import os

import pytest

from evidex.cli import main
from evidex.setup import (
    OPA_ASSETS,
    OPA_SHA256,
    OPA_URL,
    OPA_VERSION,
    SetupError,
    default_pack,
    doctor_checks,
    download_opa,
    opa_asset,
)


def test_opa_asset_names_match_github():
    assert opa_asset("Linux", "x86_64") == "opa_linux_amd64_static"
    assert opa_asset("Linux", "aarch64") == "opa_linux_arm64_static"
    assert opa_asset("Darwin", "arm64") == "opa_darwin_arm64_static"
    assert opa_asset("Darwin", "x86_64") == "opa_darwin_amd64"
    assert opa_asset("Windows", "AMD64") == "opa_windows_amd64.exe"
    with pytest.raises(SetupError, match="Install OPA 1.x yourself"):
        opa_asset("Plan9", "mips")


def fake_github(binary: bytes, checksum: str | None = None):
    url = OPA_URL.format(version=OPA_VERSION, asset="opa_linux_amd64_static")
    files = {
        url: binary,
        url
        + ".sha256": f"{checksum or hashlib.sha256(binary).hexdigest()}  opa_linux_amd64_static\n".encode(),
    }
    return lambda u: files[u]


def test_download_checks_the_checksum_and_saves_a_program(tmp_path):
    dest = tmp_path / "bin" / "opa"
    got = download_opa(dest, asset="opa_linux_amd64_static", fetch=fake_github(b"opa program"), pinned={})
    assert got == dest and dest.read_bytes() == b"opa program"
    assert os.access(dest, os.X_OK)


def test_download_with_wrong_checksum_saves_nothing(tmp_path):
    dest = tmp_path / "bin" / "opa"
    with pytest.raises(SetupError, match="does not match the checksum"):
        download_opa(dest, asset="opa_linux_amd64_static", fetch=fake_github(b"changed", "0" * 64), pinned={})
    assert not dest.exists()


def test_download_must_match_the_recorded_checksum_too(tmp_path):
    # A file swapped on the release page, with a checksum file to match, is still refused.
    dest = tmp_path / "bin" / "opa"
    with pytest.raises(SetupError, match="does not match the checksum"):
        download_opa(dest, asset="opa_linux_amd64_static", fetch=fake_github(b"swapped"))
    assert not dest.exists()


def test_every_download_has_a_recorded_checksum():
    assert set(OPA_SHA256) == set(OPA_ASSETS.values())


def test_download_error_says_what_to_do(tmp_path):
    def offline(url):
        raise OSError("no network")

    with pytest.raises(SetupError, match="Check your internet connection"):
        download_opa(tmp_path / "opa", asset="opa_linux_amd64_static", fetch=offline)


def without_opa(monkeypatch, tmp_path):
    monkeypatch.delenv("EVIDEX_OPA", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("EVIDEX_HOME", str(tmp_path / "home"))


def test_doctor_names_the_fix_when_opa_is_missing(monkeypatch, tmp_path, capsys):
    without_opa(monkeypatch, tmp_path)
    checks = {c["name"]: c for c in doctor_checks()}
    assert checks["OPA (runs the rules)"]["ok"] is False
    assert checks["GDPR rule pack"]["ok"] is True
    assert main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "[ missing] OPA" in out and "evidex get-opa" in out


def test_doctor_passes_with_opa(opa, capsys):
    assert main(["doctor", "--opa", opa]) == 0
    assert "All set" in capsys.readouterr().out


def test_evaluate_uses_the_gdpr_pack_by_default(opa, root, tmp_path):
    assert default_pack() == root / "packs" / "eu-gdpr.yaml"


def test_demo_runs_every_step(opa, tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out), "--opa", opa]) == 0
    printed = capsys.readouterr().out
    assert "Step 1 of 3" in printed and "Step 3 of 3" in printed and "report.html" in printed
    for name in ("draft-inventory.yaml", "questions.yaml", "answers.yaml", "inventory.yaml", "report.json"):
        assert (out / name).is_file(), name
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    results = {f["rule_id"]: f["result"] for f in report["findings"]}
    assert results["eu-gdpr/A13"] == "failed" and results["eu-gdpr/A32"] == "failed"
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "Is it known what the privacy notice says? Yes." in page
    assert "items present" not in page


def test_demo_without_opa_says_how_to_get_it(monkeypatch, tmp_path, capsys):
    without_opa(monkeypatch, tmp_path)
    assert main(["demo", "--out", str(tmp_path / "demo")]) == 1
    assert "evidex get-opa" in capsys.readouterr().err


def test_doctor_reports_the_signing_add_on(monkeypatch, capsys):
    import importlib.util

    real = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util, "find_spec", lambda name, *a: None if name == "cryptography" else real(name, *a)
    )
    sign = {c["name"]: c for c in doctor_checks()}["Signing (cryptography)"]
    assert sign["ok"] is None and sign["detail"] == "not installed"
    assert "pip install -e .[sign]" in sign["fix"] and "evidex keygen" in sign["fix"]
    main(["doctor"])
    assert "[optional] Signing (cryptography): not installed" in capsys.readouterr().out


def test_doctor_shows_signing_when_installed():
    pytest.importorskip("cryptography")
    sign = {c["name"]: c for c in doctor_checks()}["Signing (cryptography)"]
    assert sign["ok"] is True and sign["detail"] == "installed"


def _hireflow_discover(root, tmp_path, *extra):
    h = root / "benchmark" / "hireflow"
    return [
        "discover", "--name", "HireFlow", "--ddl", str(h / "app/db/schema.sql"), "--code", str(h / "app"),
        "--iac", str(h / "infra"), "--ui", str(h / "app/templates"),
        "-o", str(tmp_path / "inv.yaml"), "--questions", str(tmp_path / "q.yaml"), *extra,
    ]  # fmt: skip


def test_discover_suggests_store_when_sql_and_terraform_show_two_databases(root, tmp_path, capsys):
    assert main(_hireflow_discover(root, tmp_path)) == 0
    out = capsys.readouterr().out
    assert "called schema here" in out and "Terraform sets up hireflow_db" in out
    assert "--store hireflow_db" in out


def test_discover_says_nothing_about_store_once_they_are_one(root, tmp_path, capsys):
    assert main(_hireflow_discover(root, tmp_path, "--store", "hireflow_db")) == 0
    assert "--store" not in capsys.readouterr().out


def test_unmatched_databases_needs_both_kinds():
    from evidex.discover.run import unmatched_databases

    def store(id_, source, type_="relational_database"):
        return {"id": id_, "type": type_, "provenance": {"source": source}}

    bucket = store("bucket", "iac", "object_store")
    assert unmatched_databases({"stores": [store("main", "schema"), bucket]}) == ([], [])
    assert unmatched_databases({"stores": [store("db", "iac")]}) == ([], [])
    both = [store("schema", "schema"), store("db", "iac")]
    assert unmatched_databases({"stores": both}) == (["schema"], ["db"])


def test_the_quickstart_steps_by_hand_match_the_demo(opa, root, tmp_path, monkeypatch, capsys):
    """The commands in 'Run the same steps yourself' give the demo's results."""
    import re
    import shlex

    demo = tmp_path / "demo"
    assert main(["demo", "--out", str(demo), "--opa", opa]) == 0
    assert "Run the same steps yourself" in capsys.readouterr().out

    text = (root / "docs" / "quickstart.md").read_text(encoding="utf-8")
    section = text.split("## Run the same steps yourself", 1)[1]
    block = re.search(r"```sh\n(.*?)```", section, re.S).group(1).replace("\\\n", " ")
    commands = [shlex.split(line) for line in block.splitlines() if line.startswith("evidex ")]
    assert [c[1] for c in commands] == ["discover", "discover", "evaluate"]

    run = tmp_path / "my-run"
    run.mkdir()
    monkeypatch.chdir(root)

    def fix(arg):
        answers = str(demo / "answers.yaml")
        return arg.replace("my-run/", f"{run}/").replace("evidex-demo/answers.yaml", answers)

    for cmd in commands:
        args = [fix(a) for a in cmd[1:]] + (["--opa", opa] if cmd[1] == "evaluate" else [])
        assert main(args) == 0, cmd
    assert "no open questions" in capsys.readouterr().out

    def results(path):
        report = json.loads(path.read_text(encoding="utf-8"))
        return [(f["rule_id"], f["result"], f["gap"]) for f in report["findings"]]

    assert results(run / "report.json") == results(demo / "report.json")
