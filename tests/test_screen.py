"""The offline screen: one page that shows the report and turns answers into an answers file."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404 - runs node on our own script in a test
from pathlib import Path

import pytest
import yaml
from _reports import sample_report, write

from evidex.cli import build_parser, main
from evidex.screen import _SCRIPT, ScreenError, load_questions, render_screen

ROOT = Path(__file__).resolve().parent.parent

# The number of commands with `screen: none` in docs/screen-parity.yaml. It may only go down:
# lower it when a command gets a screen. Never raise it to make room for a new command.
NO_CEILING = 32

QUESTIONS = [
    {
        "id": "retention",
        "question": "How long do you keep each kind of data?",
        "needed_for": ["eu-gdpr/A5-1-e"],
        "note": "Say how it is deleted.",
        "example_answer": {"cv_document": {"period": "6 months", "deleted_by": "nightly job"}},
    },
    {"id": "org.role", "question": "Are you a controller or a processor?", "example_answer": "controller"},
    {"id": "x<y>", "question": "<b>bold</b> & co", "example_answer": None},
]


def _commands(parser: argparse.ArgumentParser, prefix: str = "") -> list[str]:
    out = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                full = f"{prefix} {name}".strip()
                out.extend(_commands(sub, full) or [full])
    return out


def test_every_command_is_in_the_parity_file_and_the_gap_only_shrinks():
    doc = yaml.safe_load((ROOT / "docs" / "screen-parity.yaml").read_text())
    listed = doc["commands"]
    commands = set(_commands(build_parser()))
    assert commands - set(listed) == set(), "add these commands to docs/screen-parity.yaml"
    assert set(listed) - commands == set(), "these commands in docs/screen-parity.yaml do not exist"
    for name, entry in listed.items():
        assert entry["screen"] in ("full", "partly", "none"), name
        assert entry.get("note"), name
    no = sum(1 for e in listed.values() if e["screen"] == "none")
    assert no <= NO_CEILING, f"{no} commands have no screen; the most allowed is {NO_CEILING}"


def test_the_page_shows_the_report_and_the_questions():
    page = render_screen(sample_report(), QUESTIONS)
    assert "Data protection evidence report" in page
    assert "How long do you keep each kind of data?" in page
    assert 'data-qid="retention"' in page
    assert "Open questions (3)" in page
    assert "6 months" in page
    # An example shows as a hint only; every answer box starts empty, so it is never sent as an answer.
    assert re.findall(r"<textarea[^>]*data-qid[^>]*>([^<]*)</textarea>", page) == ["", "", ""]


def test_everything_from_the_files_is_escaped():
    page = render_screen(None, QUESTIONS)
    assert "<b>bold</b>" not in page and "&lt;b&gt;bold&lt;/b&gt; &amp; co" in page
    assert 'data-qid="x&lt;y&gt;"' in page


def test_only_its_own_script_may_run_and_nothing_is_loaded():
    page = render_screen(sample_report(), QUESTIONS)
    digest = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in page
    assert "default-src 'none'" in page
    assert page.count("<script") == 1
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", page)
    assert "fetch(" not in _SCRIPT and "XMLHttpRequest" not in _SCRIPT
    # The policy blocks inline handlers such as onsubmit=, so the page must not rely on any.
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", page)


def test_nothing_to_show_is_refused():
    with pytest.raises(ScreenError):
        render_screen(None, None)


def test_questions_file_is_checked(tmp_path):
    bad = tmp_path / "q.yaml"
    bad.write_text("questions: [{question: no id}]\n")
    with pytest.raises(ScreenError):
        load_questions(bad)
    good = tmp_path / "good.yaml"
    good.write_text(yaml.safe_dump({"note": "n", "questions": QUESTIONS}))
    assert [q["id"] for q in load_questions(good)] == ["retention", "org.role", "x<y>"]


def test_the_command_writes_the_page(tmp_path, capsys):
    report = write(sample_report(), tmp_path / "report.json")
    q = tmp_path / "questions.yaml"
    q.write_text(yaml.safe_dump({"note": "n", "questions": QUESTIONS}))
    out = tmp_path / "screen.html"
    assert main(["screen", "--report", str(report), "--questions", str(q), "-o", str(out)]) == 0
    assert "Open questions" in out.read_text()
    assert main(["screen", "-o", str(out)]) == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="node not found")
def test_the_answers_file_the_page_makes_is_the_yaml_discover_reads():
    pairs = [
        ["retention", "cv_document: {period: 6 months, deleted_by: nightly job}\n"],
        ["org.role", "controller"],
        ["org.offers_to", '["VN", "KH"]'],
        ["recipients", "- {id: parser, to: CV SaaS, destination_country: US}\n- {id: mail, to: Mailer}"],
        ["empty", "   \n"],
        ['quote"id', "Nguyễn Văn A — ឈ្មោះ"],
    ]
    js = (
        "var document = {getElementById: function () { return null; }};\n"
        + _SCRIPT
        + f"\nprocess.stdout.write(evidexAnswers({json.dumps('Dana Lee, DPO')}, '2026-12-18', "
        + json.dumps(pairs)
        + ").text);"
    )
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout  # nosec B603 B607
    doc = yaml.safe_load(out)
    assert doc["answered_by"] == "Dana Lee, DPO" and doc["answered_on"] == "2026-12-18"
    assert doc["answers"] == {
        "retention": {"cv_document": {"period": "6 months", "deleted_by": "nightly job"}},
        "org.role": "controller",
        "org.offers_to": ["VN", "KH"],
        "recipients": [
            {"id": "parser", "to": "CV SaaS", "destination_country": "US"},
            {"id": "mail", "to": "Mailer"},
        ],
        'quote"id': "Nguyễn Văn A — ឈ្មោះ",
    }
