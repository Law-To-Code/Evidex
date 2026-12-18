"""`evidex run`: the whole check in one command, as a schedule or a CI job runs it."""

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from evidex.run import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_PERSON,
    EXIT_WORSE,
    RunError,
    latest_run,
    load_settings,
    run,
)

ROOT = Path(__file__).resolve().parent.parent
HIREFLOW = ROOT / "benchmark" / "hireflow"
EXAMPLE = ROOT / "examples" / "hireflow-run"
T0 = dt.datetime(2026, 12, 17, 9, 0, tzinfo=dt.timezone.utc)


def _project(tmp_path: Path, **settings) -> Path:
    """A copy of HireFlow and its saved answers, with run settings beside them."""
    shutil.copytree(HIREFLOW, tmp_path / "system")
    shutil.copy(EXAMPLE / "answers.yaml", tmp_path / "answers.yaml")
    doc = {
        "evidex_run": 1,
        "system": {"name": "HireFlow", "version": "2.3.0"},
        "root": "system",
        "sources": {
            "ddl": ["app/db/schema.sql"],
            "store": "hireflow_db",
            "code": ["app"],
            "iac": ["infra"],
            "ui": ["app/templates"],
        },
        "answers": ["answers.yaml"],
        "date": "2026-12-14",
        "output": "runs",
        "fail_on": "new-failures",
        "questions": "any",
    }
    doc.update(settings)
    path = tmp_path / "evidex.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _quiet(_: str) -> None:
    pass


def _run(path, minutes=0, **kw):
    kw.setdefault("say", _quiet)
    return run(path, now=T0 + dt.timedelta(minutes=minutes), **kw)


def _add_tracker(tmp_path: Path) -> None:
    (tmp_path / "system" / "app" / "integrations" / "tracker.py").write_text(
        "import requests\n\n"
        "TRACK = 'https://api.tracker.example/v1/events'\n\n\n"
        "def track(email: str) -> None:\n"
        "    requests.post(TRACK, json={'email': email}, timeout=10)\n",
        encoding="utf-8",
    )


# ------------------------------------------------------------------ settings


def test_example_settings_load():
    cfg = load_settings(EXAMPLE / "evidex.yaml")
    assert cfg.name == "HireFlow"
    assert cfg.root == HIREFLOW.resolve()
    assert cfg.key_env == "EVIDEX_SIGNING_KEY" and cfg.sign_required is False
    assert cfg.output == (ROOT / "evidex-runs").resolve()


@pytest.mark.parametrize(
    "change, words",
    [
        ({"sources": {"postgres": ["host=db user=app password=hunter2"]}}, "holds a password"),
        ({"sources": {"postgres": ["postgresql://app:hunter2@db/app"]}}, "holds a password"),
        ({"signing": {"passphrase": "hunter2"}}, "must not hold passwords"),
        ({"signing": {"key_env": "KEY", "private_key": "x"}}, "must not hold passwords"),
        ({"system": {"name": "x", "version": "-----BEGIN PRIVATE KEY-----"}}, "private key"),
        ({"sources": {"sites": ["https://bob:pw@example.com/"]}}, "user name or password"),
        ({"sources": {"postgres_env": ["not a name"]}}, "not an environment variable"),
        ({"sources": {"code": ["app"], "bogus": 1}}, "unknown setting"),
        ({"fail_on": "sometimes"}, "fail_on"),
        ({"questions": "some"}, "questions"),
        ({"sources": {}}, "at least one source"),
        ({"evidex_run": 2}, "format 1"),
        ({"signing": {"key_env": "A", "key_file": "k.pem"}}, "not both"),
        ({"imports": ["a.yaml", "b.yaml"]}, "one imported findings file"),
        ({"retention": ["a.yaml"]}, "one retention schedule file"),
        ({"duties": 3}, "one periodic duties file"),
    ],
)
def test_settings_refused(tmp_path, change, words):
    path = _project(tmp_path, **change)
    with pytest.raises(RunError, match=words) as exc:
        load_settings(path)
    assert "hunter2" not in str(exc.value) and "pw@" not in str(exc.value)


def test_imports_setting_is_one_file(tmp_path):
    cfg = load_settings(_project(tmp_path, imports="imports.yaml"))
    assert cfg.imports == tmp_path / "imports.yaml" or cfg.imports.name == "imports.yaml"
    assert load_settings(_project(tmp_path / "r", retention="r.yaml")).retention.name == "r.yaml"


def test_env_variable_names_are_fine(tmp_path):
    path = _project(
        tmp_path,
        sources={"code": ["app"], "postgres_env": ["EVIDEX_DB"]},
        signing={"key_env": "EVIDEX_SIGNING_KEY"},
    )
    cfg = load_settings(path)
    assert cfg.sources["postgres_env"] == ["EVIDEX_DB"]
    assert cfg.live == ["PostgreSQL from $EVIDEX_DB"]


# ------------------------------------------------------------------ whole runs


def test_first_and_second_run(tmp_path, opa):
    path = _project(tmp_path)
    first = _run(path)
    # HireFlow has planted failures and nothing to compare with: every failed rule is new.
    assert first.status == EXIT_WORSE
    s = first.summary
    assert s["open_questions"] == [] and s["needs_person"] is False
    assert s["worse_because"].startswith("4 rule(s) failed")
    for name in (
        "settings.yaml",
        "inventory.yaml",
        "questions.yaml",
        "report.json",
        "report.html",
        "report.sarif",
        "summary.md",
        "run-summary.json",
        "bundle/manifest.json",
    ):
        assert (first.folder / name).is_file(), name
    assert not (first.folder / "answers-needed.yaml").exists()
    # Locations are relative to the system's root, so SARIF lines up with the repository.
    sarif = json.loads((first.folder / "report.sarif").read_text())
    uris = [
        loc["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
        for loc in r.get("locations", [])
    ]
    assert uris and all(not u.startswith("/") for u in uris)

    second = _run(path, minutes=5)
    assert second.status == EXIT_OK
    assert second.summary["baseline"] == str(first.folder / "report.json")
    assert (second.folder / "diff.md").is_file()
    assert latest_run(tmp_path / "runs") == second.folder / "report.json"


def test_new_finding_is_not_confirmed_by_old_answers(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    assert _run(path).status == EXIT_OK
    _add_tracker(tmp_path)
    result = _run(path, minutes=5)
    assert result.status == EXIT_PERSON
    assert "confirm_findings" in result.summary["open_questions"]
    assert "confirm_findings" in result.summary["new_open_questions"]
    needed = (result.folder / "answers-needed.yaml").read_text()
    assert "api.tracker.example" in needed
    # Unfilled, the template counts for nothing: its answers are comments.
    doc = yaml.safe_load(needed)
    assert doc["answered_by"] == "" and doc["answers"] is None
    assert "Answer none" not in needed
    inv = yaml.safe_load((result.folder / "inventory.yaml").read_text())
    tracker = [f for f in inv["flows"] if "tracker" in f["id"]]
    assert tracker and all(not f["provenance"].get("confirmed_by") for f in tracker)
    assert "flow.tracker.example (new)" in (result.folder / "summary.md").read_text()


def test_questions_new_only_counts_new_ones(tmp_path, opa):
    path = _project(tmp_path, fail_on="never", questions="new")
    _add_tracker(tmp_path)
    assert _run(path).status == EXIT_PERSON  # nothing to compare: every open question is new
    again = _run(path, minutes=5)
    assert again.summary["open_questions"] and again.summary["new_open_questions"] == []
    assert again.status == EXIT_OK


def test_changed_finding_reopens_its_question(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    job = tmp_path / "system" / "app" / "jobs" / "cleanup.py"
    job.write_text(job.read_text().replace("days=183", "days=400"))
    result = _run(path)
    assert result.status == EXIT_PERSON
    assert "confirm_findings" in result.summary["open_questions"]
    notes = result.summary["answers_not_used"]
    assert any("after 183 days" in n and "no longer finds exactly this" in n for n in notes)


def test_short_form_is_not_used(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    answers = yaml.safe_load((tmp_path / "answers.yaml").read_text())
    answers["answers"]["confirm_findings"] = "none"
    (tmp_path / "answers.yaml").write_text(yaml.safe_dump(answers, sort_keys=False))
    result = _run(path)
    assert result.status == EXIT_PERSON
    assert "confirm_findings" in result.summary["open_questions"]
    assert any("confirm_findings" in n for n in result.summary["answers_not_used"])


def test_bad_answer_is_skipped_not_fatal(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    answers = yaml.safe_load((tmp_path / "answers.yaml").read_text())
    answers["answers"]["org.role"] = {"nonsense": True}
    (tmp_path / "answers.yaml").write_text(yaml.safe_dump(answers, sort_keys=False))
    result = _run(path)
    assert result.status == EXIT_PERSON
    assert "org.role" in result.summary["open_questions"]
    assert any("org.role: not used" in n for n in result.summary["answers_not_used"])


def test_unfilled_answers_file_is_refused(tmp_path, opa):
    path = _project(tmp_path)
    answers = yaml.safe_load((tmp_path / "answers.yaml").read_text())
    answers["answered_by"] = ""
    (tmp_path / "answers.yaml").write_text(yaml.safe_dump(answers, sort_keys=False))
    with pytest.raises(RunError, match="no answered_by"):
        _run(path)
    assert not (tmp_path / "runs").exists()


def test_signed_run_verifies(tmp_path, opa, monkeypatch):
    pytest.importorskip("cryptography")
    from evidex.bundle import verify_bundle

    subprocess.run(
        [sys.executable, "-m", "evidex", "keygen", "--out", str(tmp_path / "key")],
        check=True,
        capture_output=True,
    )
    pem = (tmp_path / "key").read_text()
    monkeypatch.setenv("EVIDEX_TEST_KEY", pem)
    path = _project(tmp_path, fail_on="never", signing={"key_env": "EVIDEX_TEST_KEY"})
    result = _run(path)
    assert result.status == EXIT_OK
    assert result.summary["bundle"]["signed"] is True
    verify_bundle(result.folder / "bundle")
    for f in result.folder.rglob("*"):
        if f.is_file():
            assert "PRIVATE KEY" not in f.read_text(errors="ignore"), f


def test_required_key_missing_stops_before_anything(tmp_path, opa, monkeypatch):
    monkeypatch.delenv("EVIDEX_TEST_KEY", raising=False)
    path = _project(tmp_path, signing={"key_env": "EVIDEX_TEST_KEY"})
    with pytest.raises(RunError, match=r"no key in \$EVIDEX_TEST_KEY"):
        _run(path)
    assert not (tmp_path / "runs").exists()
    # --no-sign runs anyway, unsigned.
    assert _run(path, no_sign=True).summary["bundle"]["signed"] is False


def test_optional_key_missing_runs_unsigned(tmp_path, opa, monkeypatch):
    monkeypatch.delenv("EVIDEX_TEST_KEY", raising=False)
    path = _project(tmp_path, fail_on="never", signing={"key_env": "EVIDEX_TEST_KEY", "required": False})
    assert _run(path).summary["bundle"]["signed"] is False


def test_files_only_skips_live_sources(tmp_path, opa, monkeypatch):
    monkeypatch.delenv("EVIDEX_DB", raising=False)
    path = _project(
        tmp_path,
        fail_on="never",
        sources={
            "ddl": ["app/db/schema.sql"],
            "store": "hireflow_db",
            "code": ["app"],
            "iac": ["infra"],
            "ui": ["app/templates"],
            "postgres_env": ["EVIDEX_DB"],
            "sites": ["https://hireflow.example/"],
        },
    )
    # Without --files-only the run needs the database secret, and says so before it starts.
    with pytest.raises(RunError, match="EVIDEX_DB is not set"):
        _run(path)
    result = _run(path, files_only=True)
    assert result.summary["live_sources_skipped"] == [
        "PostgreSQL from $EVIDEX_DB",
        "website https://hireflow.example/",
    ]
    inv = yaml.safe_load((result.folder / "inventory.yaml").read_text())
    assert "--files-only" in inv["coverage"]["not_seen"][0]
    assert "Live sources not read" in (result.folder / "summary.md").read_text()


def test_files_only_with_only_live_sources_is_refused(tmp_path, opa):
    path = _project(tmp_path, sources={"sites": ["https://hireflow.example/"]})
    with pytest.raises(RunError, match="nothing to read"):
        _run(path, files_only=True)


def test_run_dir_must_be_new_or_empty(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "old.txt").write_text("x")
    with pytest.raises(RunError, match="not empty"):
        _run(path, run_dir=tmp_path / "out")
    result = _run(path, run_dir=tmp_path / "fresh")
    assert result.folder == tmp_path / "fresh" and (tmp_path / "fresh" / "report.json").is_file()


def test_rule_that_newly_fails_stops_the_run(tmp_path, opa):
    path = _project(tmp_path)
    answers_file = tmp_path / "answers.yaml"
    answers = yaml.safe_load(answers_file.read_text())
    flow = answers["answers"]["flow.cvparse.example"]
    # First the CV transfer to India is covered by standard contractual clauses...
    flow["mechanism"] = "standard contractual clauses"
    answers_file.write_text(yaml.safe_dump(answers, sort_keys=False))
    first = _run(path)
    assert first.summary["summary_by_law"]["eu-gdpr"]["failed"] == 3
    # ...then the clauses are gone: that rule newly fails.
    flow["mechanism"] = None
    answers_file.write_text(yaml.safe_dump(answers, sort_keys=False))
    result = _run(path, minutes=5)
    assert result.summary["diff"]["counts"]["new_failure"] >= 1
    assert result.status == EXIT_WORSE
    assert "newly fail" in result.summary["worse_because"]
    assert "Result:" not in (result.folder / "summary.md").read_text()


@pytest.mark.parametrize(
    "fail_on, first",
    [("never", EXIT_OK), ("failures", EXIT_WORSE), ("worse", EXIT_WORSE), ("any-change", EXIT_WORSE)],
)
def test_fail_on_modes_without_a_baseline(tmp_path, opa, fail_on, first):
    assert _run(_project(tmp_path, fail_on=fail_on)).status == first


def test_explicit_baseline_folder(tmp_path, opa):
    path = _project(tmp_path, fail_on="any-change")
    first = _run(path)
    second = _run(path, minutes=5, baseline=first.folder)
    assert second.status == EXIT_OK and second.summary["diff"]["counts"]


def test_unreadable_baseline_is_noted(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    result = _run(path, baseline=bad)
    assert result.summary["baseline"] is None
    assert "could not be read" in result.summary["baseline_note"]


def test_cli_exit_status(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    done = subprocess.run(
        [sys.executable, "-m", "evidex", "run", "--config", str(path)],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert done.returncode == EXIT_OK, done.stderr + done.stdout
    assert "Result: done, nothing needs a person. Exit status 0." in done.stdout
    bad = subprocess.run(
        [sys.executable, "-m", "evidex", "run", "--config", str(tmp_path / "missing.yaml")],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    assert bad.returncode == EXIT_ERROR
    assert "did not finish" in bad.stderr + bad.stdout


def _fill_in(template: str) -> str:
    """Do what the template asks a person to do: name yourself and uncomment each answer."""
    out, qid, answer = [], None, False
    for line in template.splitlines():
        if line.startswith("  # --- "):
            qid, answer = line[8:], False
        elif qid and line.startswith(f"  # {qid}:"):
            answer = True
        if answer and line.startswith("  # "):
            line = "  " + line[4:]
        out.append(line)
    text = "\n".join(out)
    return text.replace('answered_by: ""', "answered_by: Test DPO").replace(
        'answered_on: ""', "answered_on: '2026-12-17'"
    )


def test_filled_in_answers_settle_the_run(tmp_path, opa):
    path = _project(tmp_path, fail_on="never")
    _add_tracker(tmp_path)
    first = _run(path)
    assert first.status == EXIT_PERSON
    filled = _fill_in((first.folder / "answers-needed.yaml").read_text())
    (tmp_path / "answers-2.yaml").write_text(filled)
    doc = yaml.safe_load(filled)
    assert set(doc["answers"]) == set(first.summary["open_questions"])
    settings = yaml.safe_load(path.read_text())
    settings["answers"].append("answers-2.yaml")
    path.write_text(yaml.safe_dump(settings, sort_keys=False))
    second = _run(path, minutes=5)
    assert second.summary["open_questions"] == [], second.summary["answers_not_used"]
    assert second.status == EXIT_OK


def test_github_actions_template():
    wf = yaml.safe_load((ROOT / "examples" / "github-actions" / "evidex.yml").read_text())
    triggers = wf[True]  # YAML reads the key `on` as true
    assert {"schedule", "push", "pull_request", "workflow_dispatch"} <= set(triggers)
    assert wf["permissions"] == {"contents": "read", "actions": "read", "security-events": "write"}
    steps = {s["name"]: s for s in wf["jobs"]["evidex"]["steps"] if "name" in s}
    run_step = steps["Run Evidex"]
    # Secrets never reach a pull request, which reads only the files.
    for name, value in run_step["env"].items():
        if "secrets." in value:
            assert value.startswith("${{ github.event_name != 'pull_request' && secrets."), name
    assert "--files-only --no-sign" in run_step["run"]
    assert steps["Keep the run folder"]["if"].startswith("always()")
    assert steps["Show the findings in code scanning"]["continue-on-error"] is True


# ------------------------------------------------------------------ the listed form itself


def _draft(monkeypatch):
    from evidex.discover.run import discover

    monkeypatch.chdir(HIREFLOW)
    return discover("HireFlow", ddl=["app/db/schema.sql"], code=["app"], iac=["infra"], store="hireflow_db")


def _answers(**answers):
    return {"answered_by": "Test DPO", "answered_on": "2026-12-17", "answers": answers}


def test_listed_reject_removes_only_that_finding(monkeypatch):
    from evidex.scope import apply_answers, finding_statements, findings_to_confirm

    inv, _ = _draft(monkeypatch)
    statements = finding_statements(inv)
    job = next(s for s in statements if s.startswith("job:cleanup.run"))
    flow = next(s for s in statements if s.startswith("flow:mailservice"))
    out = apply_answers(inv, _answers(confirm_findings={"confirm": [flow], "reject": [job]}), "a.yaml")
    left = [line.split(": ")[0] for line in findings_to_confirm(out)]
    assert "job:cleanup.run" not in left and "flow:mailservice.example" not in left
    assert set(left) == {statements[s] for s in statements} - {"job:cleanup.run", "flow:mailservice.example"}


def test_listed_conflict_is_skipped_in_a_run(monkeypatch):
    from evidex.scope import AnswerError, apply_answers, apply_answers_carefully, finding_statements

    inv, _ = _draft(monkeypatch)
    item = next(iter(finding_statements(inv)))
    doc = _answers(confirm_findings={"confirm": [item], "reject": [item]}, **{"org.role": "controller"})
    with pytest.raises(AnswerError, match="confirmed and rejected at once"):
        apply_answers(inv, doc, "a.yaml")
    notes: list[str] = []
    out = apply_answers_carefully(inv, doc, "a.yaml", notes)
    assert out["organisation"]["role"] == "controller"
    assert len(notes) == 1 and "confirm_findings: not used" in notes[0]


def test_statements_leave_out_line_numbers(monkeypatch):
    from evidex.scope import finding_statements, guess_statements

    inv, _ = _draft(monkeypatch)
    for s in [*finding_statements(inv), *guess_statements(inv)]:
        assert not __import__("re").search(r"\.(py|sql|html|tf):\d", s), s
