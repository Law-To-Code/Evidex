"""Lexproof integration: export records, bundle them, verify them, and doctor."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

from evidex.cli import main  # noqa: E402
from evidex.lexproof_check import format_verdict_line, verify_lexproof_dir  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packs" / "eu-gdpr.yaml"
SPEC = Path("/root/lexproof/spec/v0.1")
QUOTE_13_1 = (
    "Where personal data relating to a data subject are collected from the data subject, the "
    "controller shall, at the time when personal data are obtained, provide the data subject "
    "with all of the following information:"
)
QUOTE_13_1_A = (
    "the identity and the contact details of the controller and, where applicable, of the "
    "controller's representative;"
)
SOURCE_TEXT = f"Preamble text.\n{QUOTE_13_1}\n(a) {QUOTE_13_1_A}\n"


def _source(tmp_path: Path, text: str = SOURCE_TEXT, name: str = "source.txt") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _export(tmp_path: Path, source: Path | None = None, name: str = "lp") -> tuple[int, Path]:
    source = source or _source(tmp_path)
    out = tmp_path / name
    rc = main(
        [
            "lexproof",
            "export",
            "--pack",
            str(PACK),
            "--source-file",
            str(source),
            "--out",
            str(out),
        ]
    )
    return rc, out


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _lexproof_bin() -> str | None:
    env = os.environ.get("LEXPROOF_BIN")
    if env and _safe_is_file(Path(env)):
        return env
    bundled = Path("/root/lexproof/target/debug/lexproof")
    if _safe_is_file(bundled):
        return str(bundled)
    return shutil.which("lexproof")


def _stub(tmp_path: Path, status: str, exit_code: int, release_id: str = "abc123") -> Path:
    checks = []
    if status == "invalid":
        checks = [{"name": "reviews", "status": "fail", "messages": ["rule x has no valid approval"]}]
    elif status == "verified_with_warnings":
        checks = [{"name": "currency", "status": "warn", "messages": ["stale"]}]
    verdict = {"status": status, "release_id": release_id, "checks": checks}
    script = tmp_path / f"stub-{status}.sh"
    script.write_text(
        "#!/bin/sh\nprintf '%s' '" + json.dumps(verdict) + "'\nexit " + str(exit_code) + "\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_export_writes_records_and_digest(tmp_path, capsys):
    rc, out = _export(tmp_path)
    assert rc == 0
    captured = capsys.readouterr()
    assert "eu-gdpr/A5-1-e: quote not found" in captured.out
    assert "2 citation(s) written" in captured.out

    citations = json.loads((out / "citations.json").read_text(encoding="utf-8"))
    release = json.loads((out / "release.json").read_text(encoding="utf-8"))
    reviews = json.loads((out / "reviews.json").read_text(encoding="utf-8"))
    keys = json.loads((out / "keys.json").read_text(encoding="utf-8"))

    assert [c["id"] for c in citations] == ["eu-gdpr/a13/13-1", "eu-gdpr/a13/13-1-a"]
    for c in citations:
        assert c["lexproof_version"] == "0.1" and c["kind"] == "citation"
        assert c["instrument"] == {
            "jurisdiction": "EU",
            "title": "Regulation (EU) 2016/679 (General Data Protection Regulation)",
            "official_id": "CELEX:32016R0679",
            "language": "en",
        }
        assert c["quote"]["sha256"] == hashlib.sha256(c["quote"]["text"].encode()).hexdigest()
        assert c["source"]["url"].startswith("https://eur-lex.europa.eu/")
        assert c["source"]["extraction"] == {
            "method": "plain_text",
            "tool": "evidex lexproof export",
        }
        assert c["match"]["normalisation"] == "lp-norm-v1"
        assert c["match"]["type"] == "exact" and c["match"]["occurrences"] == 1
        assert c["checked"] == {"by": "tool", "at": c["checked"]["at"], "tool": "evidex lexproof export"}
        assert "http_status" not in c["source"]
    assert citations[0]["provision"] == {"article": "13", "paragraph": "1"}
    assert citations[1]["provision"] == {"article": "13", "paragraph": "1", "point": "a"}

    digest = hashlib.sha256(
        json.dumps(citations, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    assert release["digests"] == {"citations_sha256": digest}
    assert "reviews_sha256" not in release["digests"] and "signature" not in release
    assert release["pack"] == "eu-gdpr" and release["version"] == "0.1.0"
    assert release["rules"] == [
        "eu-gdpr/A13",
        "eu-gdpr/A22",
        "eu-gdpr/A32",
        "eu-gdpr/A44-46",
        "eu-gdpr/A5-1-e",
    ]
    assert release["law"] == {
        "id": "eu-gdpr",
        "jurisdiction": "EU",
        "title": "Regulation (EU) 2016/679 (GDPR)",
        "status": "in_force",
        "adopted_on": "2016-04-27",
        "applies_from": "2018-05-25",
        "checked_on": "2026-12-18",
        "checked_by": "computer",
    }
    assert release["compatibility"] == {"lexproof": "0.1", "evidex_pack_schema": "1"}
    assert reviews == [] and keys == []


def test_export_normalised_and_html_extraction(tmp_path, capsys):
    spaced = QUOTE_13_1.replace(" ", "  ")
    escaped_a = QUOTE_13_1_A.replace(chr(39), "&#39;")
    html = f"<html><body><h1>GDPR</h1><p>{spaced}</p><p>({escaped_a})</p></body></html>"
    source = tmp_path / "source.html"
    source.write_text(html, encoding="utf-8")
    out = tmp_path / "lp-html"
    rc = main(
        [
            "lexproof",
            "export",
            "--pack",
            str(PACK),
            "--source-file",
            str(source),
            "--extract",
            "html",
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    citations = json.loads((out / "citations.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in citations}
    assert set(by_id) == {"eu-gdpr/a13/13-1", "eu-gdpr/a13/13-1-a"}
    assert by_id["eu-gdpr/a13/13-1"]["match"]["type"] == "normalised"
    assert by_id["eu-gdpr/a13/13-1-a"]["match"]["type"] == "exact"
    assert all(c["source"]["extraction"]["method"] == "html_text" for c in citations)


def test_export_online_records_http_status_without_real_socket(tmp_path, monkeypatch):
    import evidex.lexproof as lp

    seen = {}

    def fake_fetch(url, timeout=30.0):
        seen["url"] = url
        seen["timeout"] = timeout
        return 200, "text/plain; charset=utf-8", SOURCE_TEXT.encode()

    monkeypatch.setattr(lp, "fetch_source", fake_fetch)
    out = tmp_path / "lp-online"
    rc = main(["lexproof", "export", "--pack", str(PACK), "--online", "--out", str(out)])
    assert rc == 0
    assert seen["url"].startswith("https://eur-lex.europa.eu/")
    citations = json.loads((out / "citations.json").read_text(encoding="utf-8"))
    assert citations and all(c["source"]["http_status"] == 200 for c in citations)
    assert all(c["source"]["url"] == seen["url"] for c in citations)


def test_export_needs_a_source_and_refuses_when_nothing_matches(tmp_path, capsys):
    out = tmp_path / "lp-none"
    assert main(["lexproof", "export", "--pack", str(PACK), "--out", str(out)]) == 1
    assert "source" in capsys.readouterr().err.lower()

    empty = _source(tmp_path, "nothing about data protection here\n", "empty.txt")
    assert (
        main(["lexproof", "export", "--pack", str(PACK), "--source-file", str(empty), "--out", str(out)]) == 1
    )
    assert "no quote" in capsys.readouterr().err.lower()
    assert not out.exists()

    src = _source(tmp_path)
    assert (
        main(
            [
                "lexproof",
                "export",
                "--pack",
                str(PACK),
                "--source-file",
                str(src),
                "--online",
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert "not both" in capsys.readouterr().err.lower()


def test_export_satisfies_lexproof_schemas_and_verifier(tmp_path):
    rc, out = _export(tmp_path)
    assert rc == 0
    citations = json.loads((out / "citations.json").read_text(encoding="utf-8"))
    release = json.loads((out / "release.json").read_text(encoding="utf-8"))
    if _safe_is_dir(SPEC):
        jsonschema = pytest.importorskip("jsonschema")
        citation_schema = json.loads((SPEC / "citation.schema.json").read_text(encoding="utf-8"))
        release_schema = json.loads((SPEC / "release.schema.json").read_text(encoding="utf-8"))
        for record in citations:
            jsonschema.validate(record, citation_schema)
        jsonschema.validate(release, release_schema)

    binary = _lexproof_bin()
    if binary is None:
        pytest.skip("lexproof binary not available for the verifier check")
    proc = subprocess.run(
        [binary, "pack", "verify", str(out), "--json"], capture_output=True, text=True, check=False
    )
    verdict = json.loads(proc.stdout)
    checks = {c["name"]: c["status"] for c in verdict["checks"]}
    assert verdict["status"] == "invalid"  # unsigned and unreviewed, as expected
    assert checks["schema"] == "pass"
    assert checks["digests"] == "pass"
    assert checks["citations"] == "pass"
    assert checks["release_signature"] == "fail"
    assert checks["reviews"] == "fail"


def test_lexproof_check_reports_verified_invalid_and_skipped(tmp_path, monkeypatch):
    _, out = _export(tmp_path)
    good = _stub(tmp_path, "verified", 0, "deadbeef")
    info = verify_lexproof_dir(out, binary=str(good))
    assert info["status"] == "verified" and info["detail"] == ""
    assert "verified" in format_verdict_line(info)
    assert info["release_id"] == "deadbeef"

    bad = _stub(tmp_path, "invalid", 1, "deadbeef")
    info = verify_lexproof_dir(out, binary=str(bad))
    assert info["status"] == "invalid"
    assert "does NOT verify" not in info["detail"]  # detail lists failed checks
    assert "INVALID" in format_verdict_line(info)
    assert "reviews" in info["detail"]

    warning = _stub(tmp_path, "verified_with_warnings", 3)
    info = verify_lexproof_dir(out, binary=str(warning))
    assert info["status"] == "verified_with_warnings"
    assert "verified with warnings" in format_verdict_line(info)

    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.delenv("LEXPROOF_BIN", raising=False)
    monkeypatch.setenv("PATH", str(empty))
    info = verify_lexproof_dir(out)
    assert info["status"] == "skipped"
    assert "not found" in info["detail"]
    assert "skipped" in format_verdict_line(info)


def _offline_inputs(tmp_path: Path):
    from evidex.discover.run import discover
    from evidex.eval import inventory_hash

    inv, _ = discover("Demo", ddl=[str(ROOT / "tests" / "fixtures" / "discover" / "hr_schema.sql")])
    src = tmp_path / "src"
    src.mkdir()
    inv_path = src / "inventory.yaml"
    inv_path.write_text(yaml.safe_dump(inv, sort_keys=False), encoding="utf-8")
    report = json.loads((ROOT / "tests" / "fixtures" / "reports" / "hireflow-sample.json").read_text())
    report["run"]["inventory_hash"] = inventory_hash(json.loads(json.dumps(inv, default=str)))
    rep_path = src / "report.json"
    rep_path.write_text(json.dumps(report), encoding="utf-8")
    return rep_path, inv_path


def test_bundle_carries_lexproof_and_verify_reports_it(tmp_path, monkeypatch, capsys):
    from evidex.bundle import make_bundle, verify_bundle
    from evidex.lexproof import release_id as compute_release_id

    _, lp = _export(tmp_path, name="lp")
    release = json.loads((lp / "release.json").read_text(encoding="utf-8"))
    rid = compute_release_id(release)
    rep_path, inv_path = _offline_inputs(tmp_path)
    bundle = tmp_path / "bundle"
    manifest = make_bundle(
        bundle,
        report=rep_path,
        inventory=inv_path,
        packs=[PACK],
        made_on="2026-12-16",
        lexproof=lp,
    )
    assert manifest["lexproof"] == {"dir": "lexproof", "release_id": rid}
    names = {f["name"] for f in manifest["files"] if f.get("role") == "lexproof"}
    assert names == {
        "lexproof/release.json",
        "lexproof/citations.json",
        "lexproof/reviews.json",
        "lexproof/keys.json",
    }

    good = _stub(tmp_path, "verified", 0, rid)
    monkeypatch.setenv("LEXPROOF_BIN", str(good))
    v = verify_bundle(bundle)
    assert v.ok, v.problems
    assert v.lexproof and v.lexproof["status"] == "verified"
    assert any("lexproof: verified" in n for n in v.notes)
    assert main(["verify", str(bundle)]) == 0
    assert f"lexproof: verified; release {rid}" in capsys.readouterr().out

    bad = _stub(tmp_path, "invalid", 1, rid)
    monkeypatch.setenv("LEXPROOF_BIN", str(bad))
    v = verify_bundle(bundle)
    assert not v.ok and any("lexproof: the release does NOT verify" in p for p in v.problems)
    assert main(["verify", str(bundle)]) == 1
    out = capsys.readouterr().out
    assert "lexproof: INVALID" in out

    monkeypatch.delenv("LEXPROOF_BIN", raising=False)
    empty = tmp_path / "empty-path"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    v = verify_bundle(bundle)
    assert v.ok and v.lexproof and v.lexproof["status"] == "skipped"
    assert any("lexproof: skipped" in n for n in v.notes)


def test_bundle_finds_lexproof_beside_report_and_rejects_tamper(tmp_path):
    from evidex.bundle import make_bundle, verify_bundle

    _, lp = _export(tmp_path, name="lp-auto")
    rep_path, inv_path = _offline_inputs(tmp_path)
    shutil.copytree(lp, rep_path.parent / "lexproof-eu-gdpr")
    bundle = tmp_path / "bundle-auto"
    manifest = make_bundle(bundle, report=rep_path, inventory=inv_path, packs=[PACK], made_on="2026-12-16")
    assert manifest.get("lexproof", {}).get("release_id")
    assert (bundle / "lexproof" / "release.json").is_file()

    (bundle / "lexproof" / "citations.json").write_text("[]", encoding="utf-8")
    v = verify_bundle(bundle)
    assert not v.ok
    assert any("lexproof/citations.json: changed" in p for p in v.problems)


def test_doctor_prints_lexproof_line_or_says_none(tmp_path, monkeypatch, capsys):
    from evidex.setup import _lexproof_check

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("EVIDEX_LEXPROOF_DIR", raising=False)
    check = _lexproof_check()
    assert check["detail"] == "no Lexproof records"

    _, lp = _export(tmp_path, name="lp-doc")
    (lp / "reviews.json").write_text(
        json.dumps(
            [
                {
                    "decision": "approved",
                    "reviewer": {"name": "A. Reviewer"},
                }
            ]
        ),
        encoding="utf-8",
    )
    good = _stub(tmp_path, "verified", 0, "doc-release")
    monkeypatch.setenv("EVIDEX_LEXPROOF_DIR", str(lp))
    monkeypatch.setenv("LEXPROOF_BIN", str(good))
    check = _lexproof_check()
    assert check["ok"] is True
    assert check["detail"].startswith(f"{lp}: release doc-release; verdict verified; signers: A. Reviewer")

    assert main(["doctor"]) in (0, 1)  # OPA may be missing; the Lexproof line is what we check
    assert "Lexproof records" in capsys.readouterr().out
