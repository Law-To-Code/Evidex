"""The text files an `evidex run` writes for a person: the answers template and summary page."""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from evidex._files import dump_yaml


def answers_template(name: str, inv: dict[str, Any], open_qs: list, started: dt.datetime) -> str:
    """The open questions as an answers file a person fills in. Every answer is commented out
    and answered_by is empty, so the file counts for nothing until a person has filled it in."""
    from evidex.scope import finding_statements, guess_statements

    lines = [
        f"# Answers a person at the company still needs to give for {name}, from the run of",
        f"# {started.date().isoformat()}. Nothing in this file counts until a person fills it in:",
        "# 1. Write your name and role in answered_by and today's date in answered_on.",
        "# 2. For each question you can answer, remove the # at the start of its answer lines and",
        "#    write the real answer. The example only shows the shape. Leave out what you cannot",
        "#    answer yet: it stays open and the next run asks again.",
        "# 3. Save the file next to your other answers and add it under answers: in the run settings.",
        'answered_by: ""',
        'answered_on: ""',
        "answers:",
    ]
    for q in open_qs:
        lines.append("")
        lines.append(f"  # --- {q.id}")
        listed = q.id in ("confirm_findings", "confirm_categories")
        # The usual note ("answer none if all are right") does not apply: a run uses only the list.
        for para in (q.text, None if listed else q.note):
            if para:
                lines += ["  # " + x for x in textwrap.wrap(para, 94)]
        if listed:
            statements = finding_statements(inv) if q.id == "confirm_findings" else guess_statements(inv)
            lines.append("  # Each item below is confirmed by you as written. Move any item that is wrong")
            lines.append("  # from confirm to reject. Items not listed stay open. A run ignores `none` here.")
            example = {q.id: {"confirm": list(statements), "reject": []}}
        else:
            example = {q.id: q.example}
        dumped = dump_yaml(example, sort_keys=False, allow_unicode=True, width=90)
        lines += ["  # " + x for x in dumped.rstrip("\n").split("\n")]
    return "\n".join(lines) + "\n"


def summary_markdown(summary: dict[str, Any], open_qs: list, diff: dict[str, Any] | None) -> str:
    """A short page for a CI job summary or a pull request: what happened and what needs a person."""
    from evidex.report.diff import headline, md_escape

    e = md_escape
    sys_ = summary["system"]
    lines = [
        f"## Evidex run: {e(sys_['name'])}" + (f" {e(sys_['version'])}" if sys_.get("version") else ""),
        "",
        f"**{e(summary['status_text'].capitalize())}** (exit {summary['status']}). "
        f"Run started {e(summary['started_at'])}; law checked as on {e(summary['law_date'])}.",
        "",
        "| Law | Failed | Need review | Passed | Do not apply |",
        "|---|---|---|---|---|",
    ]
    for law, c in summary["summary_by_law"].items():
        lines.append(
            f"| {e(law)} | {c['failed']} | {c['needs_review']} | {c['passed']} | {c['not_applicable']} |"
        )
    lines.append("")
    if summary["worse"]:
        lines.append(f"- **Worse:** {e(summary['worse_because'])}.")
    if diff is not None:
        lines.append(f"- **Compared with the last run:** {e(headline(diff))} The details are in diff.md.")
    elif summary["baseline_note"]:
        lines.append(f"- **Compared with the last run:** {e(summary['baseline_note'])}.")
    b = summary["bundle"]
    lines.append(
        f"- **Evidence bundle:** {b['files']} files hashed, "
        + (f"signed with key {e(b['public_key'])}." if b["signed"] else "not signed.")
    )
    if summary["live_sources_skipped"]:
        lines.append(
            f"- **Live sources not read in this run:** {e('; '.join(summary['live_sources_skipped']))}."
        )
    if open_qs:
        new = set(summary["new_open_questions"])
        lines += [
            "",
            f"### {len(open_qs)} question(s) a person needs to answer",
            "",
            "Rules that rest on these go to review until a person answers them. Fill in "
            "answers-needed.yaml from this run and add it to the run settings.",
            "",
        ]
        for q in open_qs:
            mark = " (new)" if diff is not None and q.id in new else ""
            lines.append(f"- {e(q.id)}{mark}: {e(q.text)}")
    if summary.get("acceptance_notes"):
        lines += ["", "### Accepted risks to look at", ""]
        lines += [f"- {e(n)}" for n in summary["acceptance_notes"]]
    if summary["answers_not_used"]:
        lines += ["", "### Saved answers not used", ""]
        lines += [f"- {e(n)}" for n in summary["answers_not_used"]]
    lines += [
        "",
        "Evidence for a person to review, not legal advice. Read report.html for the findings and "
        "what this run could not see.",
    ]
    return "\n".join(lines) + "\n"


def _write_yaml(path: Path, doc: object, header: str = "") -> None:
    path.write_text(header + dump_yaml(doc, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")


def _show(path: Path) -> str:
    """A path as short as it can be shown: relative to where the command runs, when inside it."""
    try:
        return str(Path(path).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


@contextlib.contextmanager
def _cwd(path: Path) -> Iterator[None]:
    """Read the sources from `root`, so file names in the reports are relative to it and the
    same on every computer."""
    before = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(before)
