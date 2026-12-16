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


# --- Review fixes (2026-12-16). These run without OPA: the report is the sample fixture, tied to
# an inventory made by the readers, so the bundle checks run on every machine.


@pytest.fixture()
def offline(tmp_path):
    import yaml

    from evidex.discover.run import discover
    from evidex.eval import inventory_hash

    inv, _ = discover("Demo", ddl=[str(ROOT / "tests" / "fixtures" / "discover" / "hr_schema.sql")])
    inv_path = tmp_path / "src" / "inventory.yaml"
    inv_path.parent.mkdir()
    inv_path.write_text(yaml.safe_dump(inv, sort_keys=False), encoding="utf-8")
    report = json.loads((ROOT / "tests" / "fixtures" / "reports" / "hireflow-sample.json").read_text())
    report["run"]["inventory_hash"] = inventory_hash(json.loads(json.dumps(inv, default=str)))
    rep_path = tmp_path / "src" / "report.json"
    rep_path.write_text(json.dumps(report), encoding="utf-8")
    answers = tmp_path / "src" / "answers.yaml"
    answers.write_text("answered_by: Dana\nanswered_on: 2026-12-14\n", encoding="utf-8")
    return {"report": rep_path, "inventory": inv_path, "answers": answers}


def _offline(o, out, **kw):
    kw.setdefault("answers", [o["answers"]])
    return make_bundle(
        out, report=o["report"], inventory=o["inventory"], packs=[PACK], made_on="2026-12-16", **kw
    )


def test_offline_bundle_verifies(offline, tmp_path):
    _offline(offline, tmp_path / "b")
    v = verify_bundle(tmp_path / "b")
    assert v.ok, v.problems


@pytest.mark.parametrize(
    "manifest",
    [
        "[]",
        '{"format": "evidex-bundle/1", "files": [{"role": "report"}]}',
        '{"format": "evidex-bundle/1", "files": "x", "report": {"inventory_hash": "h"}}',
        '{"format": "evidex-bundle/1", "files": [], "report": {}}',
    ],
)
def test_a_malformed_manifest_is_a_problem_not_a_crash(tmp_path, manifest):
    (tmp_path / "manifest.json").write_text(manifest)
    v = verify_bundle(tmp_path)
    assert not v.ok and v.problems


def test_a_manifest_that_lists_no_files_does_not_verify(tmp_path):
    """Before the review, a bundle with an empty file list verified as unchanged."""
    (tmp_path / "manifest.json").write_text(
        json.dumps({"format": "evidex-bundle/1", "files": [], "report": {"inventory_hash": "sha256:x"}})
    )
    v = verify_bundle(tmp_path)
    assert not v.ok
    assert any("report file(s)" in p for p in v.problems)
    assert any("inventory file(s)" in p for p in v.problems)


def test_a_file_named_like_the_manifest_in_a_subfolder_is_caught(offline, tmp_path):
    b = tmp_path / "b"
    _offline(offline, b)
    (b / "report" / "manifest.json").write_text("{}")
    v = verify_bundle(b)
    assert not v.ok
    assert any("report/manifest.json: added" in p for p in v.problems)


def test_links_are_caught(offline, tmp_path):
    b = tmp_path / "b"
    _offline(offline, b)
    real = b / "answers" / "answers.yaml"
    outside = tmp_path / "outside.yaml"
    outside.write_bytes(real.read_bytes())
    real.unlink()
    real.symlink_to(outside)
    (b / "pack" / "extra").symlink_to(tmp_path)
    v = verify_bundle(b)
    assert not v.ok
    assert any("answers/answers.yaml" in p for p in v.problems)
    assert any("pack/extra: a link added" in p for p in v.problems)


def test_names_with_dot_dot_are_refused(offline, tmp_path):
    b = tmp_path / "b"
    _offline(offline, b)
    m = json.loads((b / "manifest.json").read_text())
    m["files"][0]["name"] = "report/../inventory/inventory.yaml"
    (b / "manifest.json").write_text(json.dumps(m))
    assert not verify_bundle(b).ok


def test_a_failed_bundle_leaves_nothing_behind(offline, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("answered_by: [unclosed\n")
    b = tmp_path / "out" / "b"
    with pytest.raises(Exception, match="expected|flow"):
        _offline(offline, b, answers=[bad])
    assert not b.exists()
    assert list((tmp_path / "out").iterdir()) == []


def test_a_broken_answer_file_is_refused_without_a_crash(offline, tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("answered_by: [unclosed\n")
    args = ["bundle", "--report", str(offline["report"]), "--inventory", str(offline["inventory"])]
    assert main([*args, "--pack", str(PACK), "--answers", str(bad), "-o", str(tmp_path / "b")]) == 1
    assert "bundle:" in capsys.readouterr().err
    assert not (tmp_path / "b").exists()


def test_a_bad_report_is_refused_without_a_crash(offline, tmp_path):
    bad = tmp_path / "r.json"
    bad.write_text('{"run": {}}')
    args = ["bundle", "--report", str(bad), "--inventory", str(offline["inventory"]), "--pack", str(PACK)]
    assert main([*args, "-o", str(tmp_path / "b")]) == 1
    assert not (tmp_path / "b").exists()


def test_verify_command_on_a_broken_manifest(tmp_path, capsys):
    (tmp_path / "manifest.json").write_text("[]")
    assert main(["verify", str(tmp_path)]) == 1
    assert "does NOT match" in capsys.readouterr().out


def test_facts_without_a_confirmed_by_field_count_as_open():
    inv = {
        "stores": [
            {"id": "s1", "provenance": {"source": "schema", "locator": "a.sql:1", "collector": "sql-ddl"}},
            {
                "id": "s2",
                "provenance": {
                    "source": "iac",
                    "locator": "main.tf:3",
                    "collector": "iac",
                    "confirmed_by": None,
                },
                "confirmed": {
                    "source": "user_answer",
                    "locator": "answers.yaml#s2",
                    "collector": "questionnaire",
                    "confirmed_by": "Dana (2026-01-02)",
                },
            },
        ]
    }
    rows, open_ = confirmations(inv, {})
    assert open_ == 1  # s1; s2's own provenance is replaced by the person's confirmation
    assert [r["fact"] for r in rows] == ["/stores/1/confirmed"]


def test_a_signature_file_without_its_manifest_block_is_refused(offline, tmp_path):
    pytest.importorskip("cryptography")
    key, pub, _ = make_keys(tmp_path / "k")
    b = tmp_path / "b"
    _offline(offline, b, key=key)
    (b / "manifest.sig").unlink()
    assert not verify_bundle(b, pub).ok


def test_a_passphrase_protected_key(offline, tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("EVIDEX_KEY_PASSPHRASE", "correct horse")
    key, pub, _ = make_keys(tmp_path / "k", passphrase=True)
    assert b"ENCRYPTED" in key.read_bytes()
    b = tmp_path / "b"
    _offline(offline, b, key=key)
    assert verify_bundle(b, pub).signature_checked

    monkeypatch.setenv("EVIDEX_KEY_PASSPHRASE", "wrong")
    with pytest.raises(BundleError, match="wrong passphrase"):
        _offline(offline, tmp_path / "b2", key=key)
    monkeypatch.delenv("EVIDEX_KEY_PASSPHRASE")
    with pytest.raises(BundleError, match="passphrase"):
        _offline(offline, tmp_path / "b3", key=key)


def test_a_key_file_that_is_not_a_key(tmp_path, offline):
    pytest.importorskip("cryptography")
    junk = tmp_path / "junk"
    junk.write_text("not a key")
    with pytest.raises(BundleError, match="not a PEM private key"):
        _offline(offline, tmp_path / "b", key=junk)
    key, _, _ = make_keys(tmp_path / "k")
    _offline(offline, tmp_path / "b", key=key)
    with pytest.raises(BundleError, match="not a PEM public key"):
        verify_bundle(tmp_path / "b", junk)


def test_keygen_will_not_overwrite_a_public_key_either(tmp_path):
    pytest.importorskip("cryptography")
    (tmp_path / "k.pub").write_text("keep me")
    with pytest.raises(BundleError, match="already exists"):
        make_keys(tmp_path / "k")
    assert not (tmp_path / "k").exists()
    assert (tmp_path / "k.pub").read_text() == "keep me"
