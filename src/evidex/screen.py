"""One offline page for people who do not use a terminal: read the report, answer the questions.

`evidex screen` writes a single HTML file. It holds the report (as the HTML report shows it) and
a form with one box per open question from `evidex discover`. The form builds the answers file
in the browser and saves it; nothing is sent anywhere. The person gives that file to
`evidex discover --answers`, which checks every answer as it does for a file written by hand.

The page loads nothing from the internet. Its one script is pinned by a hash in the page's
Content-Security-Policy, so no other script can run even if a value slipped past escaping. All
text from the report and the questions is escaped, and the script reads it from the page, never
from code.

Which commands have a screen is listed in docs/screen-parity.yaml; a test fails when a command
is missing from that list.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape
from pathlib import Path
from typing import Any

from evidex._files import dump_yaml, load_document
from evidex.report.html import _CSS as REPORT_CSS
from evidex.report.html import render_html


class ScreenError(ValueError):
    pass


def load_questions(path: str | Path) -> list[dict[str, Any]]:
    doc = load_document(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("questions"), list):
        raise ScreenError(f"{path}: not a questions file from `evidex discover --questions`")
    out = []
    for n, q in enumerate(doc["questions"]):
        if (
            not isinstance(q, dict)
            or not isinstance(q.get("id"), str)
            or not isinstance(q.get("question"), str)
        ):
            raise ScreenError(f"{path}: questions[{n}] needs an id and a question")
        out.append(q)
    return out


# The script only reads the form and builds YAML text. JSON is valid YAML, so each answer is
# written as the person typed it, indented under its id, and every name and date as a JSON string.
_SCRIPT = r"""
function evidexAnswers(by, on, pairs) {
  function q(s) { return JSON.stringify(String(s)); }
  var lines = ["answered_by: " + q(by), "answered_on: " + q(on), "answers:"];
  var count = 0;
  pairs.forEach(function (p) {
    var text = String(p[1]).replace(/\s+$/, "");
    if (!text.trim()) return;
    count++;
    lines.push("  " + q(p[0]) + ":");
    text.split(/\r?\n/).forEach(function (l) { lines.push("    " + l); });
  });
  if (!count) lines[2] = "answers: {}";
  return {text: lines.join("\n") + "\n", count: count};
}
(function () {
  var form = document.getElementById("answers");
  if (!form) return;
  // Pressing Enter must never send the form and reload the page, which would lose the answers.
  form.addEventListener("submit", function (ev) { ev.preventDefault(); });
  document.getElementById("make").addEventListener("click", function () {
    var by = document.getElementById("answered_by").value.trim();
    var on = document.getElementById("answered_on").value.trim();
    var msg = document.getElementById("message");
    if (!by || !/^\d{4}-\d{2}-\d{2}$/.test(on)) {
      msg.textContent = "Fill in your name and role, and the date as YYYY-MM-DD, first.";
      return;
    }
    var boxes = form.querySelectorAll("textarea[data-qid]"), pairs = [];
    for (var i = 0; i < boxes.length; i++) pairs.push([boxes[i].getAttribute("data-qid"), boxes[i].value]);
    var r = evidexAnswers(by, on, pairs);
    document.getElementById("result").value = r.text;
    var a = document.getElementById("save");
    a.href = URL.createObjectURL(new Blob([r.text], {type: "text/yaml"}));
    a.hidden = false;
    msg.textContent = r.count + " answer(s) ready. Save the file, then give it to " +
      "evidex discover with --answers.";
  });
})();
"""

_CSS = (
    "textarea{width:100%;font:13px ui-monospace,monospace;box-sizing:border-box}"
    ".q{border:1px solid #ddd;border-radius:8px;padding:12px 16px;margin:12px 0}"
    "nav a{margin-right:16px}label{display:block;margin:8px 0 4px}"
)


def _example(value: Any) -> str:
    if value is None:
        return ""
    return dump_yaml(value, default_flow_style=None, allow_unicode=True, sort_keys=False).strip()


def _form(questions: list[dict[str, Any]]) -> list[str]:
    e = escape
    parts = [
        '<h2 id="questions">Questions only a person at the company can answer</h2>',
        '<p class="muted">Each box is empty and shows an example answer in grey. Type the true answer '
        "the same way as the example, or leave the box empty to leave the question open. "
        "An example is never taken as an answer. "
        "Nothing you type leaves this computer. "
        "The answers file is checked when you give it to <code>evidex discover --answers</code>.</p>",
        '<form id="answers">',
        '<label for="answered_by">Your name and role</label><input id="answered_by" size="40">',
        '<label for="answered_on">Today\'s date (YYYY-MM-DD)</label><input id="answered_on" size="12">',
    ]
    for q in questions:
        qid = str(q["id"])
        parts.append(f'<div class="q"><h3>{e(q["question"])}</h3>')
        parts.append(f'<p class="muted">Question <code>{e(qid)}</code>')
        if q.get("needed_for"):
            parts.append(" · needed for " + e(", ".join(str(x) for x in q["needed_for"])))
        parts.append("</p>")
        if q.get("note"):
            parts.append(f"<p>{e(str(q['note']))}</p>")
        if q.get("about"):
            parts.append("<ul>" + "".join(f"<li><code>{e(str(a))}</code></li>" for a in q["about"]) + "</ul>")
        example = _example(q.get("example_answer"))
        rows = min(12, max(2, example.count("\n") + 2))
        parts.append(
            f'<label for="a-{e(qid)}">Answer</label>'
            f'<textarea id="a-{e(qid)}" data-qid="{e(qid)}" rows="{rows}" '
            f'placeholder="{e(example)}"></textarea></div>'
        )
    parts.append(
        '<p><button id="make" type="button">Make the answers file</button> '
        '<a id="save" download="answers.yaml" hidden>Save answers.yaml</a></p>'
        '<p id="message" role="status"></p>'
        '<label for="result">The answers file (you can also copy it from here)</label>'
        '<textarea id="result" rows="10" readonly></textarea></form>'
    )
    return parts


def load_review_pack(path: str | Path) -> dict[str, Any]:
    doc = load_document(path)
    if not isinstance(doc, dict) or doc.get("evidex_review_pack") != 1:
        raise ScreenError(f"{path}: not a review pack from `evidex review-pack`")
    return doc


def _review_pack_section(pack: dict[str, Any]) -> list[str]:
    e = escape
    sys_info = pack.get("system") if isinstance(pack.get("system"), dict) else {}
    cov = pack.get("coverage") if isinstance(pack.get("coverage"), dict) else {}
    modes = pack.get("failure_modes") if isinstance(pack.get("failure_modes"), list) else []
    prompts = pack.get("prompts") if isinstance(pack.get("prompts"), dict) else {}
    read_failures = cov.get("read_failures") if isinstance(cov.get("read_failures"), list) else []
    parts = [
        '<section id="review-pack">',
        "<h2>Offline review pack</h2>",
        f'<p class="muted">{e(str(pack.get("notice") or ""))}</p>',
        f"<p>System: <strong>{e(str(sys_info.get('name') or 'unknown'))}</strong> · "
        f"{len(pack.get('checks') or [])} check(s) · {len(modes)} failure mode(s) · "
        f"{len(read_failures)} read failure(s)</p>",
    ]
    if modes:
        parts.append("<h3>Failure modes</h3><ul>")
        for m in modes:
            if isinstance(m, dict):
                parts.append(
                    f"<li><code>{e(str(m.get('id') or ''))}</code> "
                    f"({e(str(m.get('check_id') or ''))}): {e(str(m.get('title') or ''))}</li>"
                )
        parts.append("</ul>")
    if prompts:
        parts.append("<h3>Stage prompts</h3><dl>")
        for name, text in prompts.items():
            parts.append(f"<dt><code>{e(str(name))}</code></dt><dd>{e(str(text))}</dd>")
        parts.append("</dl>")
    parts.append("</section>")
    return parts


def render_screen(
    report: dict[str, Any] | None,
    questions: list[dict[str, Any]] | None,
    review_pack: dict[str, Any] | None = None,
) -> str:
    if report is None and questions is None and review_pack is None:
        raise ScreenError("nothing to show: give a report, questions, a review pack or more than one")
    body = ""
    if report is not None:
        page = render_html(report)
        body = page.split("<body>", 1)[1].rsplit("</body>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    csp = (
        f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; "
        "img-src blob:; base-uri 'none'; form-action 'none'"
    )
    nav = ['<nav class="muted">']
    if report is not None:
        nav.append('<a href="#report">The report</a>')
    if questions:
        nav.append(f'<a href="#questions">Open questions ({len(questions)})</a>')
    if review_pack is not None:
        nav.append('<a href="#review-pack">Review pack</a>')
    nav.append("</nav>")
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Evidex</title><style>{REPORT_CSS}{_CSS}</style></head><body>",
        *nav,
    ]
    if report is not None:
        parts.append(f'<section id="report">{body}</section>')
    if questions is not None:
        if questions:
            parts.extend(_form(questions))
        else:
            parts.append('<h2 id="questions">No open questions</h2>')
    if review_pack is not None:
        parts.extend(_review_pack_section(review_pack))
    parts.append(f"<script>{_SCRIPT}</script></body></html>")
    return "".join(parts)
