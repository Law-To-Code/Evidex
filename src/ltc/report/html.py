"""HTML view of a report. The JSON report stays the source of truth; this only shows it.

Every value from the report is escaped, because names and locators come from the system
that was scanned and from people's answers.
"""

from __future__ import annotations

from html import escape
from typing import Any

_ORDER = {"failed": 0, "needs_review": 1, "passed": 2, "not_applicable": 3}
_LABEL = {
    "failed": "Failed",
    "needs_review": "Needs review",
    "passed": "Passed",
    "not_applicable": "Not applicable",
}

_CSS = """
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0 auto;max-width:1000px;padding:24px;color:#1d1d1f;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px}h3{font-size:16px;margin:0}
.muted{color:#5f6368}.rules{background:#f5f5f7;border-radius:8px;padding:12px 16px}
.rules li{margin:4px 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #e0e0e0;vertical-align:top}
.card{border:1px solid #e0e0e0;border-radius:8px;padding:14px 16px;margin:12px 0}
.tag{display:inline-block;border-radius:4px;padding:1px 8px;font-size:13px;font-weight:600}
.failed{background:#fde7e9;color:#a50e0e}.needs_review{background:#fef3d6;color:#7a4a00}
.passed{background:#e3f4e8;color:#0d652d}.not_applicable{background:#eceff1;color:#455a64}
.warn{color:#a50e0e;font-size:13px}code{font-size:13px;background:#f5f5f7;padding:1px 4px;border-radius:3px}
dl{margin:8px 0 0}dt{font-weight:600;margin-top:8px}dd{margin:2px 0 0}
@media (prefers-color-scheme:dark){body{background:#1d1d1f;color:#f5f5f7}.rules,code{background:#2c2c2e}
.card,td,th{border-color:#3a3a3c}.muted{color:#a1a1a6}}
"""


def _e(value: Any) -> str:
    return escape("" if value is None else str(value))


def _list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else ""


def render_html(report: dict[str, Any]) -> str:
    run = report["run"]
    system = report.get("system") or {}
    title = f"Compliance evidence report: {system.get('name', 'system')}"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_e(title)}</title><style>{_CSS}</style></head><body>",
        f"<h1>{_e(title)}</h1>",
        f'<p class="muted">Version {_e(system.get("version", "not given"))} · run on {_e(run["date"])} '
        f"· ltc {_e(run['tool_version'])} · inventory <code>{_e(run['inventory_hash'][:19])}…</code></p>",
        '<div class="rules"><strong>How to read this report</strong>',
        _list(report["reading_rules"]),
        "</div>",
        "<h2>Laws checked</h2><table><tr><th>Law</th><th>Text used</th><th>Signed off</th><th>Applies?</th></tr>",
    ]
    scopes = {s["pack"]: s for s in report["scope_decisions"]}
    for p in run["packs"]:
        s = scopes.get(p["id"], {})
        signed = "Yes" if p["sign_off_status"] == "signed_off" else "No, not yet reviewed by a lawyer"
        applies = {"yes": "Yes", "no": "No", "needs_review": "Needs review"}.get(s.get("applies"), "")
        detail = _e(s.get("reason"))
        if s.get("review_question"):
            detail += f"<br><em>{_e(s['review_question'])}</em>"
        parts.append(
            f"<tr><td>{_e(p['id'])}</td><td>{_e(p['version_of_text'])}</td><td>{signed}</td>"
            f"<td><strong>{applies}</strong><br>{detail}</td></tr>"
        )
    parts.append("</table>")

    parts.append(
        "<h2>Summary</h2><table><tr><th>Law</th><th>Failed</th><th>Needs review</th><th>Passed</th><th>Not applicable</th></tr>"
    )
    for law, c in report["summary_by_law"].items():
        parts.append(
            f"<tr><td>{_e(law)}</td><td>{c['failed']}</td><td>{c['needs_review']}</td>"
            f"<td>{c['passed']}</td><td>{c['not_applicable']}</td></tr>"
        )
    parts.append("</table><h2>Findings</h2>")

    for f in sorted(report["findings"], key=lambda f: (_ORDER[f["result"]], f["rule_id"])):
        parts.append('<div class="card">')
        parts.append(
            f'<h3><span class="tag {_e(f["result"])}">{_LABEL[f["result"]]}</span> '
            f"{_e(f['rule_id'])} · Art {_e(f['article'])} · {_e(f['core_obligation'].replace('_', ' '))}</h3>"
        )
        warnings = []
        if not f["pack_signed_off"]:
            warnings.append("The rule pack is not signed off by a lawyer yet.")
        if f["citation_status"] != "official_text":
            warnings.append(
                f"Quoted text status: {f['citation_status'].replace('_', ' ')}, not checked against the official text."
            )
        if warnings:
            parts.append(f'<p class="warn">{_e(" ".join(warnings))}</p>')
        parts.append("<dl>")
        if f.get("gap"):
            parts.append(f"<dt>What is missing</dt><dd>{_e(f['gap'])}</dd>")
        if f.get("not_applicable_reason"):
            parts.append(f"<dt>Why it does not apply</dt><dd>{_e(f['not_applicable_reason'])}</dd>")
        if f.get("review_question"):
            parts.append(f"<dt>Question for a lawyer</dt><dd>{_e(f['review_question'])}</dd>")
        if f.get("review_reasons"):
            parts.append(f"<dt>Why it needs review</dt><dd>{_list(f['review_reasons'])}</dd>")
        if f.get("evidence"):
            rows = "".join(
                f"<li><code>{_e(e['locator'])}</code> {_e(e.get('excerpt'))}"
                + (
                    f' <span class="muted">· confirmed by {_e(e["confirmed_by"])}</span>'
                    if e.get("confirmed_by")
                    else ' <span class="muted">· not confirmed yet</span>'
                )
                + "</li>"
                for e in f["evidence"]
            )
            parts.append(f"<dt>Evidence</dt><dd><ul>{rows}</ul></dd>")
        if f.get("checks"):
            checks = ", ".join(f"{c['id']}: {c['outcome'].replace('_', ' ')}" for c in f["checks"])
            parts.append(f"<dt>Checks</dt><dd>{_e(checks)}</dd>")
        if f.get("coverage_note"):
            parts.append(f"<dt>Limits</dt><dd>{_e(f['coverage_note'])}</dd>")
        parts.append("</dl></div>")

    cov = report["coverage"]
    parts.append("<h2>What this run did not see</h2>")
    parts.append(_list(cov.get("not_seen", [])) or "<p>Nothing recorded.</p>")
    if cov.get("open_questions"):
        parts.append(
            "<p><strong>Questions nobody has answered yet:</strong> "
            + _e(", ".join(cov["open_questions"]))
            + "</p>"
        )
    if cov.get("checks_not_run"):
        parts.append(
            "<p><strong>Checks this version cannot run yet:</strong> "
            + _e(", ".join(cov["checks_not_run"]))
            + "</p>"
        )
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"
