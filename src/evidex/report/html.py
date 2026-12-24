"""HTML view of a report. The JSON report stays the source of truth; this only shows it.

Every value from the report is escaped, because names and locators come from the system
that was scanned and from people's answers.
"""

from __future__ import annotations

from html import escape
from typing import Any

from evidex.core import check_question, describe_check, not_assessed_items, obligation_types
from evidex.packs.regime import fact_lines

_ORDER = {"failed": 0, "needs_review": 1, "passed": 2, "not_applicable": 3}
_LABEL = {
    "failed": "Failed",
    "needs_review": "Needs review",
    "passed": "Passed",
    "not_applicable": "Does not apply",
}
_LAW_NAMES = {"eu-gdpr": "EU General Data Protection Regulation (GDPR)"}

# Short explanations shown at the end of every report.
GLOSSARY = (
    ("Failed", "The tool found confirmed evidence that something the law requires is missing."),
    ("Needs review", "The tool cannot decide alone. A lawyer or privacy officer has to look at it."),
    ("Passed", "The tool found evidence that the control is in place. This is not proof of compliance."),
    ("Does not apply", "The rule is not relevant to this system, for the reason given."),
    ("Evidence", "Where the tool saw something: a file and line, a setting, or a person's answer."),
    (
        "Confirmed",
        "A person at the company said the fact is right. Facts the tool only read in files are leads until someone confirms them.",
    ),
    ("Inventory", "The tool's list of the personal data a system holds, where it goes and why it is used."),
    ("Rule pack", "The rules for one law, written so the tool can run them, with the law's text quoted."),
    ("EEA", "The European Economic Area: the EU countries plus Iceland, Liechtenstein and Norway."),
    (
        "Adequacy decision",
        "A decision by the European Commission that a country outside the EEA protects personal data well enough.",
    ),
    (
        "Standard contractual clauses",
        "Contract terms approved by the European Commission that make it lawful to send data to another country.",
    ),
    (
        "Derogation",
        "An exception in Article 49 GDPR that allows sending data abroad in specific cases, such as with the person's explicit consent.",
    ),
    ("Data subject", "The person the data is about, such as a job applicant."),
    ("Controller", "The company that decides why and how personal data is used."),
    ("Processor", "A company that handles personal data on a controller's instructions."),
    ("DPIA", "Data protection impact assessment: a written check of the risks before high-risk use of data."),
)


_CSS = """
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0 auto;max-width:1000px;padding:24px;color:#1d1d1f;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px}h3{font-size:16px;margin:0}
.muted{color:#5f6368}.plain{border-left:3px solid #1a73e8;padding:4px 12px;margin:8px 0}.rules{background:#f5f5f7;border-radius:8px;padding:12px 16px}
.rules li{margin:4px 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #e0e0e0;vertical-align:top}
.card{border:1px solid #e0e0e0;border-radius:8px;padding:14px 16px;margin:12px 0}
.tag{display:inline-block;border-radius:4px;padding:1px 8px;font-size:13px;font-weight:600}
.failed{background:#fde7e9;color:#a50e0e}.needs_review{background:#fef3d6;color:#7a4a00}
.passed{background:#e3f4e8;color:#0d652d}.not_applicable{background:#eceff1;color:#455a64}
.accepted{background:#e8eaf6;color:#283593}.warn{color:#a50e0e;font-size:13px}.banner{border:2px solid #a50e0e;border-radius:6px;padding:8px 12px;margin:12px 0;color:#a50e0e}code{font-size:13px;background:#f5f5f7;padding:1px 4px;border-radius:3px}
dl{margin:8px 0 0}dt{font-weight:600;margin-top:8px}dd{margin:2px 0 0}
@media (prefers-color-scheme:dark){body{background:#1d1d1f;color:#f5f5f7}.rules,code{background:#2c2c2e}
.card,td,th{border-color:#3a3a3c}.muted{color:#a1a1a6}}
"""


def _e(value: Any) -> str:
    return escape("" if value is None else str(value))


def _list(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else ""


def _law(pack_id: str) -> str:
    return _LAW_NAMES.get(pack_id, pack_id)


def _articles(article: str) -> str:
    return ("Articles " if "," in article else "Article ") + article


def _topic(obligation: str) -> str:
    t = obligation_types().get(obligation)
    return t.name if t and t.name else obligation.replace("_", " ")


def render_html(report: dict[str, Any]) -> str:
    run = report["run"]
    system = report.get("system") or {}
    title = f"Data protection evidence report: {system.get('name', 'system')}"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        # The report runs no scripts and loads nothing from the internet, even if a value
        # in it slipped past escaping.
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_e(title)}</title><style>{_CSS}</style></head><body>",
        f"<h1>{_e(title)}</h1>",
        f'<p class="muted">System version {_e(system.get("version", "not given"))} · checked on {_e(run["date"])} '
        f"· evidex {_e(run['tool_version'])} · inventory fingerprint <code>{_e(run['inventory_hash'][:19])}…</code></p>",
        '<div class="rules"><strong>How to read this report</strong>',
        _list(report["reading_rules"]),
        "</div>",
    ]
    for p in run["packs"]:
        cur = p.get("currency") or {}
        if cur.get("status") in ("out_of_date", "notice"):
            head = (
                "This rule pack may be out of date"
                if cur["status"] == "out_of_date"
                else "Something to check about this rule pack"
            )
            parts.append(
                f'<div class="banner"><strong>{_e(head)}: {_e(_law(p["id"]))}</strong>'
                + _list([w["message"] for w in cur.get("warnings", [])])
                + "</div>"
            )
    parts.append(
        "<h2>Laws checked</h2><table><tr><th>Law</th><th>Version of the law's text</th><th>Rules checked by a lawyer?</th>"
        "<th>Pack up to date?</th><th>Stage of the law</th><th>Does the law apply to this system?</th></tr>"
    )
    scopes = {s["pack"]: s for s in report["scope_decisions"]}
    for p in run["packs"]:
        s = scopes.get(p["id"], {})
        signed = "Yes" if p["sign_off_status"] == "signed_off" else "Not yet"
        applies = {"yes": "Yes", "no": "No", "needs_review": "Needs review"}.get(s.get("applies"), "")
        detail = _e(s.get("reason"))
        if s.get("review_question"):
            detail += f"<br><em>{_e(s['review_question'])}</em>"
        parts.append(
            f"<tr><td>{_e(_law(p['id']))}</td><td>{_e(p['version_of_text'])}</td><td>{signed}</td>"
            f"<td>{_e(_currency_cell(p.get('currency')))}</td>"
            f"<td>{_e((p.get('law_status') or {}).get('plain') or 'Not recorded (older report)')}</td>"
            f"<td><strong>{applies}</strong><br>{detail}</td></tr>"
        )
    parts.append("</table>")

    parts.append(
        "<h2>Results</h2><table><tr><th>Law</th><th>Failed</th><th>Needs review</th><th>Passed</th><th>Does not apply</th></tr>"
    )
    for law, c in report["summary_by_law"].items():
        parts.append(
            f"<tr><td>{_e(_law(law))}</td><td>{_e(c['failed'])}</td><td>{_e(c['needs_review'])}</td>"
            f"<td>{_e(c['passed'])}</td><td>{_e(c['not_applicable'])}</td></tr>"
        )
    parts.append("</table><h2>Findings, one per rule</h2>")

    for f in sorted(report["findings"], key=lambda f: (_ORDER[f["result"]], f["rule_id"])):
        parts.append('<div class="card">')
        parts.append(
            f'<h3><span class="tag {_e(f["result"])}">{_LABEL[f["result"]]}</span> '
            f"{_e(_topic(f['core_obligation']))}</h3>"
            f'<p class="muted">{_e(_law(f["law"]))}, {_e(_articles(f["article"]))} · rule <code>{_e(f["rule_id"])}</code></p>'
        )
        warnings = []
        if not f["pack_signed_off"]:
            warnings.append("A lawyer has not checked this rule yet.")
        if f["citation_status"] != "official_text":
            warnings.append("The quote from the law has not been checked against the official text yet.")
        if f.get("against_draft"):
            warnings.append("This rule is built on a draft law, so nothing can pass yet.")
        if warnings:
            parts.append(f'<p class="warn">{_e(" ".join(warnings))}</p>')
        parts.extend(_accepted_lines(f.get("accepted_risk")))
        for c in f.get("cards") or []:
            parts.extend(_card_lines(c))
        for x in f.get("explanations") or []:
            parts.extend(_explanation_lines(x))
        parts.append("<dl>")
        if f.get("gap"):
            parts.append(f"<dt>What is wrong or missing</dt><dd>{_e(f['gap'])}</dd>")
        if f.get("not_applicable_reason"):
            parts.append(f"<dt>Why it does not apply</dt><dd>{_e(f['not_applicable_reason'])}</dd>")
        if f.get("review_question"):
            parts.append(f"<dt>Question for a lawyer</dt><dd>{_e(f['review_question'])}</dd>")
        if f.get("review_reasons"):
            parts.append(f"<dt>Why a person needs to review it</dt><dd>{_list(f['review_reasons'])}</dd>")
        if f.get("checks"):
            parts.append(
                "<dt>What the tool checked</dt><dd>"
                + _list([describe_check(c["id"], c["outcome"]) for c in f["checks"]])
                + "</dd>"
            )
        if f.get("evidence"):
            rows = "".join(
                f"<li><code>{_e(e['locator'])}</code> {_e(e.get('excerpt'))}"
                + (
                    f' <span class="muted">· confirmed by {_e(e["confirmed_by"])}</span>'
                    if e.get("confirmed_by")
                    else ' <span class="muted">· not confirmed by a person yet</span>'
                )
                + "</li>"
                for e in f["evidence"]
            )
            parts.append(f"<dt>Where the tool found it</dt><dd><ul>{rows}</ul></dd>")
        if f.get("supporting_imports"):
            rows = "".join(
                f"<li>{_e(i['tool'])}: <code>{_e(i['tool_rule'])}</code> {_e(i.get('message'))}"
                + (f" at <code>{_e(i['location'])}</code>" if i.get("location") else "")
                + (f" · failure mode <code>{_e(i['failure_mode'])}</code>" if i.get("failure_mode") else "")
                + (
                    f" · commit <code>{_e(i['introducing_commit'])}</code>"
                    if i.get("introducing_commit")
                    else ""
                )
                + (f" · skeptic note: {_e(i['skeptic_note'])}" if i.get("skeptic_note") else "")
                + f' <span class="muted">· linked by {_e(i["linked_by"])} ({_e(i["role"])}) on '
                f"{_e(i['linked_on'])}"
                + ("" if i["in_last_import"] else "; not in the tool's last scan")
                + "</span></li>"
                for i in f["supporting_imports"]
            )
            parts.append(
                "<dt>Findings from other tools linked to this rule</dt><dd>"
                '<p class="muted">They support the row. They never change its result.</p>'
                f"<ul>{rows}</ul></dd>"
            )
        if f.get("counterparts"):
            parts.append(
                "<dt>The same duty in other laws (crosswalk)</dt><dd>"
                '<p class="muted">A link not reviewed by a lawyer is a lead, not a legal opinion.</p>'
                + _list([c["text"] for c in f["counterparts"]])
                + "</dd>"
            )
        if f.get("coverage_note"):
            parts.append(f"<dt>Limits of this check</dt><dd>{_e(f['coverage_note'])}</dd>")
        if f.get("not_assessed"):
            texts = not_assessed_items()
            parts.append(
                "<dt>What this rule does not decide</dt><dd>"
                + _list([texts.get(i, i.replace("_", " ")) for i in f["not_assessed"]])
                + "</dd>"
            )
        parts.append("</dl></div>")

    if report.get("risk_acceptances"):
        parts.append("<h2>Accepted risks</h2>")
        parts.append(
            '<p class="muted">An accepted risk is a person\'s dated decision to live with a row for now. '
            "It never turns a row into passed, and the counts above do not change because of it.</p>"
            "<table><tr><th>Record</th><th>Rule</th><th>State</th><th>Review by</th><th>Note</th></tr>"
        )
        for a in report["risk_acceptances"]:
            parts.append(
                f"<tr><td><code>{_e(a['record'])}</code></td><td><code>{_e(a['rule_id'])}</code></td>"
                f"<td>{_e(_ACCEPT_LABEL[a['status']])}</td><td>{_e(a.get('review_by'))}</td>"
                f"<td>{_e(a['note'])}</td></tr>"
            )
        parts.append("</table>")

    if report.get("signoffs"):
        parts.append("<h2>Sign-offs</h2>")
        parts.append(
            '<p class="muted">Ordered approvals of a rule pack or an impact assessment. Each step needs its '
            "own role and a different person; a skipped step is not an approval; an approval covers only "
            "the version of the file it was given. Names are as people wrote them; Evidex does not check "
            "who they are.</p>"
        )
        parts.append(
            _list([f"{s['text']} ({s['decided']} of {s['steps']} steps decided)" for s in report["signoffs"]])
        )

    if report.get("periodic_duties"):
        parts.append("<h2>Periodic duties</h2>")
        parts.append(
            '<p class="muted">Acts the company repeats, from its own dated log, against how often a person '
            "said each is due. An act with no person named, or dated after the check, is left out. This "
            "says whether the log shows the act on time; it does not say the act was done well.</p>"
            "<table><tr><th>Duty</th><th>Every</th><th>State</th><th>Last done</th><th>Next due</th>"
            "<th>What it means</th></tr>"
        )
        for d in report["periodic_duties"]:
            parts.append(
                f"<tr><td>{_e(d['title'])}</td><td>{_e(d['every_days'])} days</td>"
                f"<td>{_e(d['state'].replace('_', ' '))}</td><td>{_e(d.get('last_done'))}</td>"
                f"<td>{_e(d.get('next_due'))}</td><td>{_e(d['text'])}</td></tr>"
            )
        parts.append("</table>")

    if report.get("retention_schedule"):
        parts.append("<h2>Retention schedule against the storage</h2>")
        parts.append(
            '<p class="muted">The periods a person confirmed, compared with each store\'s expiry rule and '
            "with any lock or legal hold that refuses deletion. The law sets no fixed period, so this "
            "never changes a result; it adds notes to the storage limitation row.</p>"
            "<table><tr><th>Data</th><th>Store</th><th>Period</th><th>Store deletes after</th>"
            "<th>Lock</th><th>What it means</th></tr>"
        )
        for r in report["retention_schedule"]:
            parts.append(
                f"<tr><td><code>{_e(r['category'])}</code></td><td><code>{_e(r.get('store'))}</code></td>"
                f"<td>{_e(r.get('period_days'))}</td><td>{_e(r.get('ttl_days'))}</td>"
                f"<td>{_e((r.get('lock') or '').replace('_', ' '))}</td><td>{_e(r['text'])}</td></tr>"
            )
        parts.append("</table>")

    for law, regime in (report.get("laws") or {}).items():
        facts = fact_lines(regime)
        if not facts:
            continue
        parts.append(f"<h2>About the law: {_e(_law(law))}</h2>")
        parts.append(
            '<p class="muted">Background facts from the rule pack, in summary. They do not decide any '
            "result above, and each says how its article reference was checked.</p><dl>"
        )
        parts.extend(f"<dt>{_e(label)}</dt><dd>{_e(text)}</dd>" for label, text in facts)
        parts.append("</dl>")

    for site in report.get("web_checks") or []:
        parts.extend(_site_section(site))

    cov = report["coverage"]
    parts.append("<h2>What this run did not look at</h2>")
    parts.append(_list(cov.get("not_seen", [])) or "<p>Nothing recorded.</p>")
    if cov.get("read_failures"):
        parts.append("<h2>What a reader tried to read and could not</h2>")
        parts.append(
            "<p>These lookups went wrong. A rule that would pass on what that reader saw is sent to "
            "review instead, because the pass could rest on what was missed.</p>"
        )
        parts.append(_list([f"{x['reader']}: {x['target']}: {x['problem']}" for x in cov["read_failures"]]))
    if cov.get("scans"):
        parts.append("<h2>How much each reader read</h2>")
        parts.append(
            "<table><tr><th>Reader</th><th>Read</th><th>Held nothing it looks for</th>"
            "<th>Could not read</th></tr>"
        )
        for sc in cov["scans"]:
            src = f" ({sc['source']})" if sc.get("source") else ""
            parts.append(
                f"<tr><td>{_e(sc['reader'] + src)}</td><td>{_e(sc['read'])} {_e(sc['unit'])}</td>"
                f"<td>{_e(sc['held_nothing'])}</td><td>{_e(sc['failed'])}</td></tr>"
            )
        parts.append("</table>")
    if cov.get("blind_spots"):
        parts.append("<h2>What each reader cannot see</h2>")
        parts.append(
            "<p>Each part of the tool that read your files has limits. "
            "Anything below was not looked at, so it is unknown, not absent.</p>"
        )
        for spot in cov["blind_spots"]:
            parts.append(f"<h3>{_e(spot['name'])}</h3>")
            parts.append(_list(spot["cannot_see"]))
    if cov.get("open_questions"):
        parts.append(
            "<p><strong>Questions nobody has answered yet</strong> (their ids in questions.yaml): "
            + _e(", ".join(cov["open_questions"]))
            + "</p>"
        )
    if cov.get("checks_not_run"):
        parts.append("<p><strong>Questions this version of the tool cannot check yet:</strong></p>")
        parts.append(_list([check_question(c) for c in cov["checks_not_run"]]))
    parts.append("<h2>Words used in this report</h2><dl>")
    parts.extend(f"<dt>{_e(term)}</dt><dd>{_e(text)}</dd>" for term, text in GLOSSARY)
    parts.append("</dl></body></html>")
    return "\n".join(parts) + "\n"


_ACCEPT_LABEL = {
    "accepted": "Accepted risk",
    "expired": "Acceptance expired",
    "lapsed": "Acceptance lapsed: facts changed",
    "not_yet_given": "Acceptance dated after this report",
    "not_needed": "Not needed: row no longer open",
    "no_such_rule": "No such row",
    "duplicate": "Second record for this row",
}


def _card_lines(c: dict[str, Any]) -> list[str]:
    """A plain-language card for a rule. A card explains; it never changes the result."""
    lines = [f'<div class="plain" lang="{_e(c["language"])}"><h4>In plain words</h4>']
    if c.get("reviewed_by"):
        lines.append(
            f'<p class="muted">Written by {_e(c["written_by"])}; reviewed by {_e(c["reviewed_by"])} '
            f"on {_e(c['reviewed_on'])}.</p>"
        )
    else:
        lines.append(
            f'<p class="warn">Draft by {_e(c["written_by"])}. A lawyer has not reviewed this card yet, '
            "so read it as a guide, not as legal advice.</p>"
        )
    lines.append(f"<p>{_e(c['plain_english'])}</p><dl>")
    lines.append(f"<dt>Why it matters</dt><dd>{_e(c['why_it_matters'])}</dd>")
    lines.append(f"<dt>What to do</dt><dd>{_list(c['what_to_do'])}</dd>")
    effort = c.get("effort")
    if effort:
        size = str(effort["size"])
        note = f" {_e(effort['note'])}" if effort.get("note") else ""
        lines.append(f"<dt>Effort</dt><dd>{_e(size.capitalize())}.{note}</dd>")
    if c.get("misconceptions"):
        lines.append(f"<dt>Common mistakes</dt><dd>{_list(c['misconceptions'])}</dd>")
    lines.append("</dl></div>")
    return lines


def _explanation_lines(x: dict[str, Any]) -> list[str]:
    """A checked explanation: each sentence with the law's words it cites."""
    lines = [
        f'<div class="plain" lang="{_e(x["language"])}"><h4>Explanation by {_e(x["written_by"])}</h4>',
        '<p class="warn">Evidex checked only that each sentence cites the law\'s words as the rule pack '
        "quotes them. A lawyer has not checked that the sentences read the law fairly.</p><ul>",
    ]
    for c in x["claims"]:
        cites = "; ".join(f"{_e(q['ref'])}: \u201c{_e(q['quote'])}\u201d" for q in c["cites"])
        lines.append(f'<li>{_e(c["text"])} <span class="muted">({cites})</span></li>')
    lines.append("</ul></div>")
    return lines


def _accepted_lines(a: dict | None) -> list[str]:
    if not a:
        return []
    cls = "accepted" if a["status"] == "accepted" else "failed"
    return [
        f'<p><span class="tag {cls}">{_e(_ACCEPT_LABEL[a["status"]])}</span> '
        f"by {_e(a['accepted_by'])} ({_e(a['role'])}) on {_e(a['accepted_on'])}, review by "
        f"{_e(a['review_by'])}. Reason: {_e(a['reason'])} "
        f'<span class="muted">{_e(a["note"])}</span></p>'
    ]


def _currency_cell(cur: dict | None) -> str:
    if not cur:
        return "Not recorded (older report)"
    read = cur.get("newest_source_read_on") or "an unknown date"
    word = {"current": "Yes", "notice": "Yes, with a note", "out_of_date": "May be out of date"}[
        cur["status"]
    ]
    return f"{word} (law text read on {read})"


def _site_section(site: dict) -> list[str]:
    """What a live check of a website saw. Listed for a person to judge; no rule uses it yet."""
    out = [f"<h2>What the site check saw: {_e(site['site'])}</h2>"]
    out.append(
        '<p class="muted">Read on '
        + _e(site.get("read_at", ""))
        + " as a first-time visitor who has not accepted or refused cookies. These are facts for "
        "you to judge; no rule in this report uses them yet.</p><dl>"
    )
    cookies = site.get("cookies_before_consent") or []
    if cookies:
        rows = "".join(
            f'<li>{_e(c["name"])} <span class="muted">({_e(c["domain"])}, kept {_e(c.get("lifetime", "unknown"))}'
            + (", Secure" if c.get("secure") else "")
            + (", HttpOnly" if c.get("http_only") else "")
            + ")</span></li>"
            for c in cookies
        )
        out.append(f"<dt>Cookies set before any choice was made</dt><dd><ul>{rows}</ul></dd>")
    else:
        out.append("<dt>Cookies set before any choice was made</dt><dd>None in the pages read.</dd>")
    if site.get("https"):
        tls = site.get("tls") or {}
        text = (
            f"Certificate trusted, {tls.get('tls_version') or 'TLS version unknown'}, "
            f"expires {tls.get('certificate_expires') or 'unknown'}"
            if tls.get("trusted")
            else f"The certificate could not be checked: {tls.get('problem', 'unknown')}"
        )
        if site.get("http_redirects_to_https") is False:
            text += ". The plain HTTP address does not send visitors to HTTPS"
        out.append(f"<dt>HTTPS</dt><dd>{_e(text)}.</dd>")
    else:
        out.append("<dt>HTTPS</dt><dd>The address checked uses plain HTTP.</dd>")
    headers = site.get("security_headers")
    if headers:
        missing = [k for k, v in headers.items() if not v]
        out.append(
            "<dt>Security headers missing</dt><dd>"
            + (_e(", ".join(missing)) if missing else "None of those checked.")
            + "</dd>"
        )
    hosts = site.get("other_hosts") or []
    if hosts:
        rows = "".join(
            f'<li>{_e(h["host"])} <span class="muted">({_e(", ".join(h.get("kinds", [])))})</span></li>'
            for h in hosts
        )
        out.append(f"<dt>Other sites the pages load content from</dt><dd><ul>{rows}</ul></dd>")
    out.append(f"<dt>Pages read</dt><dd>{int(site.get('pages_read', 0))}</dd></dl>")
    return out
