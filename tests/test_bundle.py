"""Evidence bundle: hashes, who confirmed each fact, an optional signature, and `evidex verify`."""

import json
from pathlib import Path

import pytest

from evidex.bundle import BundleError, confirmations, make_bundle, make_keys, verify_bundle
from evidex.cli import main

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packs" / "eu-gdpr.yaml"


@pytest.fixture(scope="module")
def run(tmp_path_factory, opa):
    """A real HireFlow run: inventory with answers, then a report."""
    tmp = tmp_path_factory.mktemp("run")
    assert main(["demo", "--out", str(tmp / "demo")]) == 0
    return tmp / "demo"


def _make(run, out, **kw):
    return make_bundle(
        out,
        report=run / "report.json",
        inventory=run / "inventory.yaml",
        answers=[run / "answers.yaml"],
        packs=[PACK],
        made_on="2026-12-16",
        **kw,
    )


def test_bundle_lists_every_file_with_a_hash(run, tmp_path):
    m = _make(run, tmp_path / "b")
    names = {f["name"] for f in m["files"]}
    assert names == {
        "report/report.json",
        "inventory/inventory.yaml",
        "answers/answers.yaml",
        "pack/eu-gdpr.yaml",
        "rules/eu-gdpr.rego",
    }
    assert all(f["sha256"].startswith("sha256:") for f in m["files"])
    assert m["report"]["summary_by_law"]["eu-gdpr"]["failed"] >= 1
    assert "not legal advice" in m["note"]


def test_bundle_records_who_confirmed_each_fact_and_when(run, tmp_path):
    m = _make(run, tmp_path / "b")
    assert m["confirmations"]
    row = m["confirmations"][0]
    assert row["confirmed_by"] == "HireFlow DPO (made up)"
    assert row["confirmed_on"] == "2026-12-14"
    assert row["answer_file"] == "answers.yaml"
    assert isinstance(m["facts_not_confirmed"], int)


def test_confirmations_count_open_facts():
    inv = {
        "a": {"locator": "x.py:1", "confirmed_by": None},
        "b": [{"locator": "ans.yaml#q", "confirmed_by": "Dana (2026-01-02)"}],
        "c": {"confirmed_by": "someone without a date"},
    }
    rows, open_ = confirmations(inv, {"ans.yaml": {"answered_by": "Dana", "answered_on": "2026-01-02"}})
    assert open_ == 1
    assert rows[0] == {
        "fact": "/b/0",
        "confirmed_by": "Dana",
        "confirmed_on": "2026-01-02",
        "locator": "ans.yaml#q",
        "answer_file": "ans.yaml",
    }
    assert rows[1]["confirmed_on"] is None and rows[1]["answer_file"] is None


def test_unchanged_bundle_verifies(run, tmp_path):
    _make(run, tmp_path / "b")
    v = verify_bundle(tmp_path / "b")
    assert v.ok, v.problems
    assert not v.signed
    assert any("not signed" in n for n in v.notes)


@pytest.mark.parametrize(
    "tamper, problem",
    [
        (lambda b: (b / "report" / "report.json").write_text("{}"), "changed"),
        (lambda b: (b / "answers" / "answers.yaml").unlink(), "missing"),
        (lambda b: (b / "report" / "extra.json").write_text("{}"), "added"),
    ],
)
def test_tampering_is_caught(run, tmp_path, tamper, problem):
    b = tmp_path / "b"
    _make(run, b)
    tamper(b)
    v = verify_bundle(b)
    assert not v.ok
    assert any(problem in p for p in v.problems)


def test_report_must_come_from_the_inventory(run, tmp_path):
    other = tmp_path / "other.yaml"
    other.write_text((run / "inventory.yaml").read_text() + "\n# changed\nsystem_name: Other\n")
    with pytest.raises(BundleError, match="not written from this inventory"):
        make_bundle(tmp_path / "b", report=run / "report.json", inventory=other, packs=[PACK])


def test_out_folder_must_be_new(run, tmp_path):
    b = tmp_path / "b"
    b.mkdir()
    (b / "x").write_text("x")
    with pytest.raises(BundleError, match="not empty"):
        _make(run, b)


def test_manifest_cannot_point_outside_the_bundle(run, tmp_path):
    b = tmp_path / "b"
    _make(run, b)
    m = json.loads((b / "manifest.json").read_text())
    m["files"][0]["name"] = "../../etc/passwd"
    (b / "manifest.json").write_text(json.dumps(m))
    v = verify_bundle(b)
    assert not v.ok
    assert any("not a file this bundle may list" in p for p in v.problems)


def test_signed_bundle(run, tmp_path):
    pytest.importorskip("cryptography")
    key, pub, fingerprint = make_keys(tmp_path / "k")
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    b = tmp_path / "b"
    m = _make(run, b, key=key)
    assert m["signature"] == {"algorithm": "ed25519", "public_key": fingerprint}
    v = verify_bundle(b, pub)
    assert v.ok and v.signature_checked, v.problems

    # Without a trusted key the signature is not checked, and the tool says so.
    v = verify_bundle(b)
    assert v.ok and not v.signature_checked
    assert any("not checked" in n for n in v.notes)


def test_signature_catches_an_edited_manifest(run, tmp_path):
    pytest.importorskip("cryptography")
    key, pub, _ = make_keys(tmp_path / "k")
    b = tmp_path / "b"
    _make(run, b, key=key)
    m = json.loads((b / "manifest.json").read_text())
    m["confirmations"][0]["confirmed_by"] = "Someone else"
    (b / "manifest.json").write_text(json.dumps(m))
    v = verify_bundle(b, pub)
    assert not v.ok
    assert "the signature does not match the manifest" in v.problems


def test_signature_from_another_key_is_refused(run, tmp_path):
    pytest.importorskip("cryptography")
    key, _, _ = make_keys(tmp_path / "k")
    _, other_pub, _ = make_keys(tmp_path / "other")
    b = tmp_path / "b"
    _make(run, b, key=key)
    v = verify_bundle(b, other_pub)
    assert not v.ok
    assert "signed with a different key from the one you trust" in v.problems


def test_unsigned_bundle_fails_when_a_signature_is_expected(run, tmp_path):
    pytest.importorskip("cryptography")
    _, pub, _ = make_keys(tmp_path / "k")
    b = tmp_path / "b"
    _make(run, b)
    v = verify_bundle(b, pub)
    assert not v.ok


def test_keygen_will_not_overwrite(tmp_path):
    pytest.importorskip("cryptography")
    make_keys(tmp_path / "k")
    with pytest.raises(BundleError, match="already exists"):
        make_keys(tmp_path / "k")


def test_commands(run, tmp_path, capsys):
    pytest.importorskip("cryptography")
    k = tmp_path / "k"
    assert main(["keygen", "-o", str(k)]) == 0
    b = tmp_path / "b"
    args = ["bundle", "--report", str(run / "report.json"), "--inventory", str(run / "inventory.yaml")]
    args += ["--answers", str(run / "answers.yaml"), "--key", str(k), "-o", str(b)]
    assert main(args) == 0
    assert main(["verify", str(b), "--public-key", f"{k}.pub"]) == 0
    assert "signature checked" in capsys.readouterr().out
    (b / "report" / "report.json").write_text("{}")
    assert main(["verify", str(b), "--public-key", f"{k}.pub"]) == 1
    assert "does NOT match" in capsys.readouterr().out
