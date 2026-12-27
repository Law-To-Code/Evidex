#![forbid(unsafe_code)]
//! Pure-Rust HTML view of an Evidex report mirroring `src/evidex/report/html.py`.
//!
//! Uses `core-data-rs` for all obligation names, check questions/descriptions, and `not_assessed`
//! texts (resolving the wave-3 literals blocker documented in `rust/research/wave2-blockers.md`).
//! Every value from the report is HTML-escaped using Python `html.escape(s, quote=True)` rules.

mod regime;

use std::collections::BTreeMap;

use serde_json::Value;

pub use regime::{article_ref, cite, fact_lines};

pub const GLOSSARY: &[(&str, &str)] = &[
    (
        "Failed",
        "The tool found confirmed evidence that something the law requires is missing.",
    ),
    (
        "Needs review",
        "The tool cannot decide alone. A lawyer or privacy officer has to look at it.",
    ),
    (
        "Passed",
        "The tool found evidence that the control is in place. This is not proof of compliance.",
    ),
    (
        "Does not apply",
        "The rule is not relevant to this system, for the reason given.",
    ),
    (
        "Evidence",
        "Where the tool saw something: a file and line, a setting, or a person's answer.",
    ),
    (
        "Confirmed",
        "A person at the company said the fact is right. Facts the tool only read in files are leads until someone confirms them.",
    ),
    (
        "Inventory",
        "The tool's list of the personal data a system holds, where it goes and why it is used.",
    ),
    (
        "Rule pack",
        "The rules for one law, written so the tool can run them, with the law's text quoted.",
    ),
    (
        "EEA",
        "The European Economic Area: the EU countries plus Iceland, Liechtenstein and Norway.",
    ),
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
    (
        "Data subject",
        "The person the data is about, such as a job applicant.",
    ),
    (
        "Controller",
        "The company that decides why and how personal data is used.",
    ),
    (
        "Processor",
        "A company that handles personal data on a controller's instructions.",
    ),
    (
        "DPIA",
        "Data protection impact assessment: a written check of the risks before high-risk use of data.",
    ),
];

const CSS: &str = "\nbody{font:15px/1.5 system-ui,-apple-system,\"Segoe UI\",sans-serif;margin:0 auto;max-width:1000px;padding:24px;color:#1d1d1f;background:#fff}\nh1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px}h3{font-size:16px;margin:0}\n.muted{color:#5f6368}.plain{border-left:3px solid #1a73e8;padding:4px 12px;margin:8px 0}.rules{background:#f5f5f7;border-radius:8px;padding:12px 16px}\n.rules li{margin:4px 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #e0e0e0;vertical-align:top}\n.card{border:1px solid #e0e0e0;border-radius:8px;padding:14px 16px;margin:12px 0}\n.tag{display:inline-block;border-radius:4px;padding:1px 8px;font-size:13px;font-weight:600}\n.failed{background:#fde7e9;color:#a50e0e}.needs_review{background:#fef3d6;color:#7a4a00}\n.passed{background:#e3f4e8;color:#0d652d}.not_applicable{background:#eceff1;color:#455a64}\n.accepted{background:#e8eaf6;color:#283593}.warn{color:#a50e0e;font-size:13px}.banner{border:2px solid #a50e0e;border-radius:6px;padding:8px 12px;margin:12px 0;color:#a50e0e}code{font-size:13px;background:#f5f5f7;padding:1px 4px;border-radius:3px}\ndl{margin:8px 0 0}dt{font-weight:600;margin-top:8px}dd{margin:2px 0 0}\n@media (prefers-color-scheme:dark){body{background:#1d1d1f;color:#f5f5f7}.rules,code{background:#2c2c2e}\n.card,td,th{border-color:#3a3a3c}.muted{color:#a1a1a6}}\n";

fn order(result: &str) -> i32 {
    match result {
        "failed" => 0,
        "needs_review" => 1,
        "passed" => 2,
        "not_applicable" => 3,
        _ => 99,
    }
}

fn result_label(result: &str) -> Result<&'static str, String> {
    match result {
        "failed" => Ok("Failed"),
        "needs_review" => Ok("Needs review"),
        "passed" => Ok("Passed"),
        "not_applicable" => Ok("Does not apply"),
        other => Err(format!("unknown result {other:?}")),
    }
}

fn accept_label(status: &str) -> Result<&'static str, String> {
    match status {
        "accepted" => Ok("Accepted risk"),
        "expired" => Ok("Acceptance expired"),
        "lapsed" => Ok("Acceptance lapsed: facts changed"),
        "not_yet_given" => Ok("Acceptance dated after this report"),
        "not_needed" => Ok("Not needed: row no longer open"),
        "no_such_rule" => Ok("No such row"),
        "duplicate" => Ok("Second record for this row"),
        other => Err(format!("unknown acceptance status {other:?}")),
    }
}

fn law_name(pack_id: &str) -> &str {
    match pack_id {
        "eu-gdpr" => "EU General Data Protection Regulation (GDPR)",
        other => other,
    }
}

fn articles(article: &str) -> String {
    if article.contains(',') {
        format!("Articles {article}")
    } else {
        format!("Article {article}")
    }
}

fn topic(obligation: &str) -> String {
    if let Some(t) = core_data_rs::obligation_type(obligation)
        && !t.name.is_empty()
    {
        return t.name.to_string();
    }
    obligation.replace('_', " ")
}

fn is_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Mirror Python `html.escape("" if value is None else str(value), quote=True)`.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn esc_val(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(other) => html_escape(&py_str(other)),
    }
}

fn esc_list(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut out = String::from("<ul>");
    for item in items {
        out.push_str("<li>");
        out.push_str(&html_escape(item));
        out.push_str("</li>");
    }
    out.push_str("</ul>");
    out
}

fn esc_val_list(items: &[Value]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut out = String::from("<ul>");
    for item in items {
        out.push_str("<li>");
        out.push_str(&esc_val(Some(item)));
        out.push_str("</li>");
    }
    out.push_str("</ul>");
    out
}

fn is_unicode_cased(ch: char) -> bool {
    ch.is_uppercase()
        || ch.is_lowercase()
        || matches!(ch, '\u{01c5}' | '\u{01c8}' | '\u{01cb}' | '\u{01f2}')
}

fn capitalize_py(s: &str) -> String {
    let mut chars = s.chars().peekable();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(s.len());
    // Python str.capitalize() titlecases the first character (not full uppercase).
    match first {
        'ß' => out.push_str("Ss"),
        'ﬁ' => out.push_str("Fi"),
        'ﬂ' => out.push_str("Fl"),
        '\u{01c9}' => out.push('\u{01c8}'),
        '\u{01c6}' => out.push('\u{01c5}'),
        '\u{01f3}' => out.push('\u{01f2}'),
        '\u{01cc}' => out.push('\u{01cb}'),
        c => {
            for up in c.to_uppercase() {
                out.push(up);
            }
        }
    }
    let mut prev_cased = is_unicode_cased(first);
    while let Some(c) = chars.next() {
        if c == 'Σ' && prev_cased {
            let next_cased = chars.peek().copied().is_some_and(is_unicode_cased);
            out.push(if next_cased { 'σ' } else { 'ς' });
        } else {
            for lo in c.to_lowercase() {
                out.push(lo);
            }
        }
        prev_cased = is_unicode_cased(c);
    }
    out
}

fn req_field<'a>(v: &'a Value, key: &str, ctx: &str) -> Result<&'a Value, String> {
    v.get(key)
        .ok_or_else(|| format!("{ctx}: missing field '{key}'"))
}

fn req_str<'a>(v: &'a Value, key: &str, ctx: &str) -> Result<&'a str, String> {
    req_field(v, key, ctx)?
        .as_str()
        .ok_or_else(|| format!("{ctx}: field '{key}' must be a string"))
}

fn py_int(v: &Value) -> Result<i64, String> {
    match v {
        Value::Bool(b) => Ok(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i)
            } else if let Some(f) = n.as_f64() {
                let t = f.trunc();
                if t.is_finite()
                    && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&t)
                {
                    Ok(t as i64)
                } else {
                    Err("float out of i64 range".to_string())
                }
            } else {
                Err("integer out of range".to_string())
            }
        }
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("invalid integer literal {s:?}")),
        other => Err(format!("cannot convert {other} to int")),
    }
}

fn currency_cell(cur: Option<&Value>) -> Result<String, String> {
    let Some(c) = cur.filter(|v| is_truthy(Some(v))) else {
        return Ok("Not recorded (older report)".to_string());
    };
    let read = c
        .get("newest_source_read_on")
        .filter(|v| is_truthy(Some(v)))
        .map_or_else(|| "an unknown date".to_string(), py_str);
    let status = req_str(c, "status", "currency")?;
    let word = match status {
        "current" => "Yes",
        "notice" => "Yes, with a note",
        "out_of_date" => "May be out of date",
        other => return Err(format!("unknown currency status {other:?}")),
    };
    Ok(format!("{word} (law text read on {read})"))
}

fn accepted_lines(a: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(acc) = a.filter(|v| is_truthy(Some(v))) else {
        return Ok(Vec::new());
    };
    let status = req_str(acc, "status", "accepted_risk")?;
    let cls = if status == "accepted" {
        "accepted"
    } else {
        "failed"
    };
    Ok(vec![format!(
        "<p><span class=\"tag {cls}\">{}</span> by {} ({}) on {}, review by {}. Reason: {} <span class=\"muted\">{}</span></p>",
        html_escape(accept_label(status)?),
        esc_val(acc.get("accepted_by")),
        esc_val(acc.get("role")),
        esc_val(acc.get("accepted_on")),
        esc_val(acc.get("review_by")),
        esc_val(acc.get("reason")),
        esc_val(acc.get("note")),
    )])
}

fn card_lines(c: &Value) -> Result<Vec<String>, String> {
    let mut lines = vec![format!(
        "<div class=\"plain\" lang=\"{}\"><h4>In plain words</h4>",
        esc_val(c.get("language"))
    )];
    if is_truthy(c.get("reviewed_by")) {
        lines.push(format!(
            "<p class=\"muted\">Written by {}; reviewed by {} on {}.</p>",
            esc_val(c.get("written_by")),
            esc_val(c.get("reviewed_by")),
            esc_val(c.get("reviewed_on"))
        ));
    } else {
        lines.push(format!(
            "<p class=\"warn\">Draft by {}. A lawyer has not reviewed this card yet, so read it as a guide, not as legal advice.</p>",
            esc_val(c.get("written_by"))
        ));
    }
    lines.push(format!("<p>{}</p><dl>", esc_val(c.get("plain_english"))));
    lines.push(format!(
        "<dt>Why it matters</dt><dd>{}</dd>",
        esc_val(c.get("why_it_matters"))
    ));
    let wtd = c
        .get("what_to_do")
        .and_then(Value::as_array)
        .ok_or_else(|| "card: missing 'what_to_do'".to_string())?;
    lines.push(format!("<dt>What to do</dt><dd>{}</dd>", esc_val_list(wtd)));
    if let Some(effort) = c.get("effort").filter(|v| is_truthy(Some(v))) {
        let size = py_str(req_field(effort, "size", "effort")?);
        let note = if is_truthy(effort.get("note")) {
            format!(" {}", esc_val(effort.get("note")))
        } else {
            String::new()
        };
        lines.push(format!(
            "<dt>Effort</dt><dd>{}.{note}</dd>",
            html_escape(&capitalize_py(&size))
        ));
    }
    if let Some(misc) = c
        .get("misconceptions")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        lines.push(format!(
            "<dt>Common mistakes</dt><dd>{}</dd>",
            esc_val_list(misc)
        ));
    }
    lines.push("</dl></div>".to_string());
    Ok(lines)
}

fn explanation_lines(x: &Value) -> Result<Vec<String>, String> {
    let mut lines = vec![
        format!(
            "<div class=\"plain\" lang=\"{}\"><h4>Explanation by {}</h4>",
            esc_val(x.get("language")),
            esc_val(x.get("written_by"))
        ),
        "<p class=\"warn\">Evidex checked only that each sentence cites the law's words as the rule pack quotes them. A lawyer has not checked that the sentences read the law fairly.</p><ul>".to_string(),
    ];
    let claims = x
        .get("claims")
        .and_then(Value::as_array)
        .ok_or_else(|| "explanation: missing 'claims'".to_string())?;
    for c in claims {
        let cite_arr = c
            .get("cites")
            .and_then(Value::as_array)
            .ok_or_else(|| "claim: missing 'cites'".to_string())?;
        let cites: Vec<String> = cite_arr
            .iter()
            .map(|q| {
                format!(
                    "{}: \u{201c}{}\u{201d}",
                    esc_val(q.get("ref")),
                    esc_val(q.get("quote"))
                )
            })
            .collect();
        lines.push(format!(
            "<li>{} <span class=\"muted\">({})</span></li>",
            esc_val(c.get("text")),
            cites.join("; ")
        ));
    }
    lines.push("</ul></div>".to_string());
    Ok(lines)
}

fn site_section(site: &Value) -> Result<Vec<String>, String> {
    let mut out = vec![
        format!(
            "<h2>What the site check saw: {}</h2>",
            esc_val(site.get("site"))
        ),
        format!(
            "<p class=\"muted\">Read on {} as a first-time visitor who has not accepted or refused cookies. These are facts for you to judge; no rule in this report uses them yet.</p><dl>",
            esc_val(site.get("read_at"))
        ),
    ];
    if let Some(cookies) = site
        .get("cookies_before_consent")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let mut rows = String::new();
        for c in cookies {
            let lifetime = match c.get("lifetime") {
                None => "unknown".to_string(),
                Some(v) => esc_val(Some(v)),
            };
            rows.push_str(&format!(
                "<li>{} <span class=\"muted\">({}, kept {}{}{}</span></li>",
                esc_val(c.get("name")),
                esc_val(c.get("domain")),
                lifetime,
                if is_truthy(c.get("secure")) {
                    ", Secure"
                } else {
                    ""
                },
                if is_truthy(c.get("http_only")) {
                    ", HttpOnly)"
                } else {
                    ")"
                },
            ));
        }
        out.push(format!(
            "<dt>Cookies set before any choice was made</dt><dd><ul>{rows}</ul></dd>"
        ));
    } else {
        out.push(
            "<dt>Cookies set before any choice was made</dt><dd>None in the pages read.</dd>"
                .to_string(),
        );
    }
    if is_truthy(site.get("https")) {
        let tls = site.get("tls").filter(|v| is_truthy(Some(v)));
        let trusted = tls.is_some_and(|t| is_truthy(t.get("trusted")));
        let mut text = if trusted {
            let t = tls.unwrap();
            let ver = t
                .get("tls_version")
                .filter(|v| is_truthy(Some(v)))
                .map_or_else(|| "TLS version unknown".to_string(), py_str);
            let exp = t
                .get("certificate_expires")
                .filter(|v| is_truthy(Some(v)))
                .map_or_else(|| "unknown".to_string(), py_str);
            format!("Certificate trusted, {ver}, expires {exp}")
        } else {
            let prob = tls
                .and_then(|t| t.get("problem"))
                .map_or_else(|| "unknown".to_string(), py_str);
            format!("The certificate could not be checked: {prob}")
        };
        if site
            .get("http_redirects_to_https")
            .is_some_and(|v| v.as_bool() == Some(false))
        {
            text.push_str(". The plain HTTP address does not send visitors to HTTPS");
        }
        out.push(format!("<dt>HTTPS</dt><dd>{}.</dd>", html_escape(&text)));
    } else {
        out.push("<dt>HTTPS</dt><dd>The address checked uses plain HTTP.</dd>".to_string());
    }
    if let Some(headers) = site.get("security_headers").and_then(Value::as_object)
        && !headers.is_empty()
    {
        let missing: Vec<&str> = headers
            .iter()
            .filter(|(_, v)| !is_truthy(Some(v)))
            .map(|(k, _)| k.as_str())
            .collect();
        let body = if missing.is_empty() {
            "None of those checked.".to_string()
        } else {
            html_escape(&missing.join(", "))
        };
        out.push(format!("<dt>Security headers missing</dt><dd>{body}</dd>"));
    }
    if let Some(hosts) = site
        .get("other_hosts")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let mut rows = String::new();
        for h in hosts {
            let kinds = h
                .get("kinds")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(py_str).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            rows.push_str(&format!(
                "<li>{} <span class=\"muted\">({})</span></li>",
                esc_val(h.get("host")),
                html_escape(&kinds)
            ));
        }
        out.push(format!(
            "<dt>Other sites the pages load content from</dt><dd><ul>{rows}</ul></dd>"
        ));
    }
    let pages_read = match site.get("pages_read") {
        None => 0,
        Some(v) => py_int(v)?,
    };
    out.push(format!("<dt>Pages read</dt><dd>{pages_read}</dd></dl>"));
    Ok(out)
}

/// Render an Evidex JSON report into a self-contained, CSP-locked HTML document.
/// Python report/html.py _CSS, for evidex screen to embed.
pub fn report_css() -> &'static str {
    CSS
}

/// Python html.escape(s, quote=True) used by the screen page.
pub fn escape_html(s: &str) -> String {
    html_escape(s)
}

pub fn render_html(report: &Value) -> Result<String, String> {
    let run = report
        .get("run")
        .ok_or_else(|| "report missing 'run'".to_string())?;
    let system = match report.get("system") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_object() => Some(v),
        Some(_) => return Err("report 'system' must be an object or null".to_string()),
    };
    let sys_name = system
        .and_then(|s| s.get("name"))
        .map_or_else(|| "system".to_string(), py_str);
    let sys_ver_html = match system.and_then(|s| s.get("version")) {
        None => html_escape("not given"),
        Some(v) => esc_val(Some(v)),
    };
    let title = format!("Data protection evidence report: {sys_name}");
    let inv_hash = req_str(run, "inventory_hash", "run")?;
    let inv_short: String = inv_hash.chars().take(19).collect();

    let reading_rules = report
        .get("reading_rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "report missing 'reading_rules'".to_string())?;

    let mut parts = vec![
        "<!DOCTYPE html>".to_string(),
        "<html lang=\"en\"><head><meta charset=\"utf-8\">".to_string(),
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">".to_string(),
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">".to_string(),
        format!("<title>{}</title><style>{CSS}</style></head><body>", html_escape(&title)),
        format!("<h1>{}</h1>", html_escape(&title)),
        format!(
            "<p class=\"muted\">System version {sys_ver_html} · checked on {} · evidex {} · inventory fingerprint <code>{}…</code></p>",
            esc_val(run.get("date")),
            esc_val(run.get("tool_version")),
            html_escape(&inv_short),
        ),
        "<div class=\"rules\"><strong>How to read this report</strong>".to_string(),
        esc_val_list(reading_rules),
        "</div>".to_string(),
    ];

    let packs = run
        .get("packs")
        .and_then(Value::as_array)
        .ok_or_else(|| "run missing 'packs'".to_string())?;
    for p in packs {
        if let Some(cur) = p.get("currency").filter(|v| is_truthy(Some(v)))
            && let Some(status) = cur.get("status").and_then(Value::as_str)
            && matches!(status, "out_of_date" | "notice")
        {
            let head = if status == "out_of_date" {
                "This rule pack may be out of date"
            } else {
                "Something to check about this rule pack"
            };
            let pid = req_str(p, "id", "pack")?;
            let warnings_html = match cur.get("warnings") {
                None => String::new(),
                Some(wv) => {
                    let ws = wv
                        .as_array()
                        .ok_or_else(|| "currency: 'warnings' must be an array".to_string())?;
                    let mut msgs = Vec::with_capacity(ws.len());
                    for w in ws {
                        msgs.push(req_field(w, "message", "currency.warnings")?.clone());
                    }
                    esc_val_list(&msgs)
                }
            };
            parts.push(format!(
                "<div class=\"banner\"><strong>{}: {}</strong>{warnings_html}</div>",
                html_escape(head),
                html_escape(law_name(pid)),
            ));
        }
    }

    parts.push("<h2>Laws checked</h2><table><tr><th>Law</th><th>Version of the law's text</th><th>Rules checked by a lawyer?</th><th>Pack up to date?</th><th>Stage of the law</th><th>Does the law apply to this system?</th></tr>".to_string());
    let scopes_arr = report
        .get("scope_decisions")
        .and_then(Value::as_array)
        .ok_or_else(|| "report missing 'scope_decisions'".to_string())?;
    let mut scopes: BTreeMap<&str, &Value> = BTreeMap::new();
    for s in scopes_arr {
        let pack = req_str(s, "pack", "scope_decision")?;
        scopes.insert(pack, s);
    }
    for p in packs {
        let pid = req_str(p, "id", "pack")?;
        let s = scopes.get(pid).copied();
        let sign_off = req_str(p, "sign_off_status", "pack")?;
        let signed = if sign_off == "signed_off" {
            "Yes"
        } else {
            "Not yet"
        };
        let applies = match s.and_then(|x| x.get("applies")).and_then(Value::as_str) {
            Some("yes") => "Yes",
            Some("no") => "No",
            Some("needs_review") => "Needs review",
            _ => "",
        };
        let mut detail = esc_val(s.and_then(|x| x.get("reason")));
        if let Some(rq) = s
            .and_then(|x| x.get("review_question"))
            .filter(|v| is_truthy(Some(v)))
        {
            detail.push_str(&format!("<br><em>{}</em>", esc_val(Some(rq))));
        }
        let law_status_obj = match p.get("law_status") {
            None | Some(Value::Null) => None,
            Some(v) if v.is_object() => Some(v),
            Some(_) => return Err("pack 'law_status' must be an object or null".to_string()),
        };
        let stage = law_status_obj
            .and_then(|ls| ls.get("plain"))
            .filter(|v| is_truthy(Some(v)))
            .map_or_else(|| "Not recorded (older report)".to_string(), py_str);
        parts.push(format!(
            "<tr><td>{}</td><td>{}</td><td>{signed}</td><td>{}</td><td>{}</td><td><strong>{applies}</strong><br>{detail}</td></tr>",
            html_escape(law_name(pid)),
            esc_val(p.get("version_of_text")),
            html_escape(&currency_cell(p.get("currency"))?),
            html_escape(&stage),
        ));
    }
    parts.push("</table>".to_string());

    parts.push("<h2>Results</h2><table><tr><th>Law</th><th>Failed</th><th>Needs review</th><th>Passed</th><th>Does not apply</th></tr>".to_string());
    let summary = report
        .get("summary_by_law")
        .and_then(Value::as_object)
        .ok_or_else(|| "report missing 'summary_by_law'".to_string())?;
    for (law, c) in summary {
        parts.push(format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(law_name(law)),
            esc_val(Some(req_field(c, "failed", "summary_by_law")?)),
            esc_val(Some(req_field(c, "needs_review", "summary_by_law")?)),
            esc_val(Some(req_field(c, "passed", "summary_by_law")?)),
            esc_val(Some(req_field(c, "not_applicable", "summary_by_law")?)),
        ));
    }
    parts.push("</table><h2>Findings, one per rule</h2>".to_string());

    let findings_arr = report
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| "report missing 'findings'".to_string())?;
    let mut sorted_findings: Vec<&Value> = findings_arr.iter().collect();
    sorted_findings.sort_by(|a, b| {
        let ra = a.get("result").and_then(Value::as_str).unwrap_or("");
        let rb = b.get("result").and_then(Value::as_str).unwrap_or("");
        let ida = a.get("rule_id").and_then(Value::as_str).unwrap_or("");
        let idb = b.get("rule_id").and_then(Value::as_str).unwrap_or("");
        (order(ra), ida).cmp(&(order(rb), idb))
    });

    for f in sorted_findings {
        let res = req_str(f, "result", "finding")?;
        let core_ob = req_str(f, "core_obligation", "finding")?;
        let law = req_str(f, "law", "finding")?;
        let article = req_str(f, "article", "finding")?;
        let rule_id = req_str(f, "rule_id", "finding")?;
        parts.push("<div class=\"card\">".to_string());
        parts.push(format!(
            "<h3><span class=\"tag {}\">{}</span> {}</h3><p class=\"muted\">{}, {} · rule <code>{}</code></p>",
            html_escape(res),
            result_label(res)?,
            html_escape(&topic(core_ob)),
            html_escape(law_name(law)),
            html_escape(&articles(article)),
            html_escape(rule_id),
        ));
        let mut warnings = Vec::new();
        if !is_truthy(Some(req_field(f, "pack_signed_off", "finding")?)) {
            warnings.push("A lawyer has not checked this rule yet.");
        }
        if req_field(f, "citation_status", "finding")?.as_str() != Some("official_text") {
            warnings
                .push("The quote from the law has not been checked against the official text yet.");
        }
        if is_truthy(f.get("against_draft")) {
            warnings.push("This rule is built on a draft law, so nothing can pass yet.");
        }
        if !warnings.is_empty() {
            parts.push(format!(
                "<p class=\"warn\">{}</p>",
                html_escape(&warnings.join(" "))
            ));
        }
        parts.extend(accepted_lines(f.get("accepted_risk"))?);
        if let Some(cv) = f.get("cards").filter(|v| is_truthy(Some(v))) {
            let cards = cv
                .as_array()
                .ok_or_else(|| "finding 'cards' must be an array".to_string())?;
            for c in cards {
                parts.extend(card_lines(c)?);
            }
        }
        if let Some(xv) = f.get("explanations").filter(|v| is_truthy(Some(v))) {
            let exps = xv
                .as_array()
                .ok_or_else(|| "finding 'explanations' must be an array".to_string())?;
            for x in exps {
                parts.extend(explanation_lines(x)?);
            }
        }
        parts.push("<dl>".to_string());
        if is_truthy(f.get("gap")) {
            parts.push(format!(
                "<dt>What is wrong or missing</dt><dd>{}</dd>",
                esc_val(f.get("gap"))
            ));
        }
        if is_truthy(f.get("not_applicable_reason")) {
            parts.push(format!(
                "<dt>Why it does not apply</dt><dd>{}</dd>",
                esc_val(f.get("not_applicable_reason"))
            ));
        }
        if is_truthy(f.get("review_question")) {
            parts.push(format!(
                "<dt>Question for a lawyer</dt><dd>{}</dd>",
                esc_val(f.get("review_question"))
            ));
        }
        if let Some(rr) = f
            .get("review_reasons")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            parts.push(format!(
                "<dt>Why a person needs to review it</dt><dd>{}</dd>",
                esc_val_list(rr)
            ));
        }
        if let Some(checks) = f
            .get("checks")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let descs: Vec<String> = checks
                .iter()
                .map(|c| {
                    let cid = c.get("id").and_then(Value::as_str).unwrap_or("");
                    let outc = c.get("outcome").and_then(Value::as_str).unwrap_or("");
                    core_data_rs::describe_check(cid, outc)
                })
                .collect();
            parts.push(format!(
                "<dt>What the tool checked</dt><dd>{}</dd>",
                esc_list(&descs)
            ));
        }
        if let Some(ev) = f
            .get("evidence")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let mut rows = String::new();
            for e in ev {
                let conf = if is_truthy(e.get("confirmed_by")) {
                    format!(
                        " <span class=\"muted\">· confirmed by {}</span>",
                        esc_val(e.get("confirmed_by"))
                    )
                } else {
                    " <span class=\"muted\">· not confirmed by a person yet</span>".to_string()
                };
                rows.push_str(&format!(
                    "<li><code>{}</code> {}{conf}</li>",
                    esc_val(e.get("locator")),
                    esc_val(e.get("excerpt")),
                ));
            }
            parts.push(format!(
                "<dt>Where the tool found it</dt><dd><ul>{rows}</ul></dd>"
            ));
        }
        if let Some(imps) = f
            .get("supporting_imports")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let mut rows = String::new();
            for i in imps {
                rows.push_str(&format!(
                    "<li>{}: <code>{}</code> {}",
                    esc_val(i.get("tool")),
                    esc_val(i.get("tool_rule")),
                    esc_val(i.get("message"))
                ));
                if is_truthy(i.get("location")) {
                    rows.push_str(&format!(" at <code>{}</code>", esc_val(i.get("location"))));
                }
                if is_truthy(i.get("failure_mode")) {
                    rows.push_str(&format!(
                        " · failure mode <code>{}</code>",
                        esc_val(i.get("failure_mode"))
                    ));
                }
                if is_truthy(i.get("introducing_commit")) {
                    rows.push_str(&format!(
                        " · commit <code>{}</code>",
                        esc_val(i.get("introducing_commit"))
                    ));
                }
                if is_truthy(i.get("skeptic_note")) {
                    rows.push_str(&format!(
                        " · skeptic note: {}",
                        esc_val(i.get("skeptic_note"))
                    ));
                }
                let scan_note =
                    if is_truthy(Some(req_field(i, "in_last_import", "supporting_imports")?)) {
                        ""
                    } else {
                        "; not in the tool's last scan"
                    };
                rows.push_str(&format!(
                    " <span class=\"muted\">· linked by {} ({}) on {}{scan_note}</span></li>",
                    esc_val(i.get("linked_by")),
                    esc_val(i.get("role")),
                    esc_val(i.get("linked_on")),
                ));
            }
            parts.push(format!(
                "<dt>Findings from other tools linked to this rule</dt><dd><p class=\"muted\">They support the row. They never change its result.</p><ul>{rows}</ul></dd>"
            ));
        }
        if let Some(cps) = f
            .get("counterparts")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let mut texts = Vec::with_capacity(cps.len());
            for c in cps {
                texts.push(req_field(c, "text", "counterparts")?.clone());
            }
            parts.push(format!(
                "<dt>The same duty in other laws (crosswalk)</dt><dd><p class=\"muted\">A link not reviewed by a lawyer is a lead, not a legal opinion.</p>{}</dd>",
                esc_val_list(&texts)
            ));
        }
        if is_truthy(f.get("coverage_note")) {
            parts.push(format!(
                "<dt>Limits of this check</dt><dd>{}</dd>",
                esc_val(f.get("coverage_note"))
            ));
        }
        if let Some(na) = f
            .get("not_assessed")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let mut items = Vec::with_capacity(na.len());
            for entry in na {
                let id = entry
                    .as_str()
                    .ok_or_else(|| "not_assessed items must be strings".to_string())?;
                items.push(
                    core_data_rs::not_assessed(id)
                        .map_or_else(|| id.replace('_', " "), |t| t.text.to_string()),
                );
            }
            parts.push(format!(
                "<dt>What this rule does not decide</dt><dd>{}</dd>",
                esc_list(&items)
            ));
        }
        parts.push("</dl></div>".to_string());
    }

    if let Some(accs) = report
        .get("risk_acceptances")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>Accepted risks</h2>".to_string());
        parts.push("<p class=\"muted\">An accepted risk is a person's dated decision to live with a row for now. It never turns a row into passed, and the counts above do not change because of it.</p><table><tr><th>Record</th><th>Rule</th><th>State</th><th>Review by</th><th>Note</th></tr>".to_string());
        for a in accs {
            let status = req_str(a, "status", "risk_acceptances")?;
            parts.push(format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc_val(a.get("record")),
                esc_val(a.get("rule_id")),
                html_escape(accept_label(status)?),
                esc_val(a.get("review_by")),
                esc_val(a.get("note")),
            ));
        }
        parts.push("</table>".to_string());
    }

    if let Some(signoffs) = report
        .get("signoffs")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>Sign-offs</h2>".to_string());
        parts.push("<p class=\"muted\">Ordered approvals of a rule pack or an impact assessment. Each step needs its own role and a different person; a skipped step is not an approval; an approval covers only the version of the file it was given. Names are as people wrote them; Evidex does not check who they are.</p>".to_string());
        let mut items = Vec::with_capacity(signoffs.len());
        for s in signoffs {
            items.push(format!(
                "{} ({} of {} steps decided)",
                py_str(req_field(s, "text", "signoffs")?),
                py_str(req_field(s, "decided", "signoffs")?),
                py_str(req_field(s, "steps", "signoffs")?),
            ));
        }
        parts.push(esc_list(&items));
    }

    if let Some(duties) = report
        .get("periodic_duties")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>Periodic duties</h2>".to_string());
        parts.push("<p class=\"muted\">Acts the company repeats, from its own dated log, against how often a person said each is due. An act with no person named, or dated after the check, is left out. This says whether the log shows the act on time; it does not say the act was done well.</p><table><tr><th>Duty</th><th>Every</th><th>State</th><th>Last done</th><th>Next due</th><th>What it means</th></tr>".to_string());
        for d in duties {
            let state = req_str(d, "state", "periodic_duties")?.replace('_', " ");
            parts.push(format!(
                "<tr><td>{}</td><td>{} days</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc_val(d.get("title")),
                esc_val(d.get("every_days")),
                html_escape(&state),
                esc_val(d.get("last_done")),
                esc_val(d.get("next_due")),
                esc_val(d.get("text")),
            ));
        }
        parts.push("</table>".to_string());
    }

    if let Some(rets) = report
        .get("retention_schedule")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>Retention schedule against the storage</h2>".to_string());
        parts.push("<p class=\"muted\">The periods a person confirmed, compared with each store's expiry rule and with any lock or legal hold that refuses deletion. The law sets no fixed period, so this never changes a result; it adds notes to the storage limitation row.</p><table><tr><th>Data</th><th>Store</th><th>Period</th><th>Store deletes after</th><th>Lock</th><th>What it means</th></tr>".to_string());
        for r in rets {
            let lock = match r.get("lock") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.replace('_', " "),
                Some(_) => {
                    return Err("retention_schedule 'lock' must be a string or null".to_string());
                }
            };
            parts.push(format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc_val(r.get("category")),
                esc_val(r.get("store")),
                esc_val(r.get("period_days")),
                esc_val(r.get("ttl_days")),
                html_escape(&lock),
                esc_val(r.get("text")),
            ));
        }
        parts.push("</table>".to_string());
    }

    if let Some(laws_val) = report.get("laws").filter(|v| is_truthy(Some(v))) {
        let laws = laws_val
            .as_object()
            .ok_or_else(|| "report 'laws' must be an object".to_string())?;
        for (law, reg) in laws {
            let facts = regime::fact_lines(reg)?;
            if facts.is_empty() {
                continue;
            }
            parts.push(format!(
                "<h2>About the law: {}</h2>",
                html_escape(law_name(law))
            ));
            parts.push("<p class=\"muted\">Background facts from the rule pack, in summary. They do not decide any result above, and each says how its article reference was checked.</p><dl>".to_string());
            for (label, text) in facts {
                parts.push(format!(
                    "<dt>{}</dt><dd>{}</dd>",
                    html_escape(&label),
                    html_escape(&text)
                ));
            }
            parts.push("</dl>".to_string());
        }
    }

    if let Some(sites_val) = report.get("web_checks").filter(|v| is_truthy(Some(v))) {
        let sites = sites_val
            .as_array()
            .ok_or_else(|| "report 'web_checks' must be an array".to_string())?;
        for site in sites {
            parts.extend(site_section(site)?);
        }
    }

    let cov = report
        .get("coverage")
        .and_then(Value::as_object)
        .ok_or_else(|| "report 'coverage' must be an object".to_string())?;
    parts.push("<h2>What this run did not look at</h2>".to_string());
    let not_seen = cov
        .get("not_seen")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty());
    parts.push(not_seen.map_or_else(
        || "<p>Nothing recorded.</p>".to_string(),
        |a| esc_val_list(a),
    ));

    if let Some(rf) = cov
        .get("read_failures")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>What a reader tried to read and could not</h2>".to_string());
        parts.push("<p>These lookups went wrong. A rule that would pass on what that reader saw is sent to review instead, because the pass could rest on what was missed.</p>".to_string());
        let mut items = Vec::with_capacity(rf.len());
        for x in rf {
            items.push(format!(
                "{}: {}: {}",
                py_str(req_field(x, "reader", "read_failures")?),
                py_str(req_field(x, "target", "read_failures")?),
                py_str(req_field(x, "problem", "read_failures")?),
            ));
        }
        parts.push(esc_list(&items));
    }
    if let Some(scans) = cov
        .get("scans")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>How much each reader read</h2>".to_string());
        parts.push("<table><tr><th>Reader</th><th>Read</th><th>Held nothing it looks for</th><th>Could not read</th></tr>".to_string());
        for sc in scans {
            let src = sc
                .get("source")
                .filter(|v| is_truthy(Some(v)))
                .map_or_else(String::new, |v| format!(" ({})", py_str(v)));
            let reader_label = format!("{}{src}", py_str(req_field(sc, "reader", "scans")?));
            parts.push(format!(
                "<tr><td>{}</td><td>{} {}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&reader_label),
                esc_val(sc.get("read")),
                esc_val(sc.get("unit")),
                esc_val(sc.get("held_nothing")),
                esc_val(sc.get("failed")),
            ));
        }
        parts.push("</table>".to_string());
    }
    if let Some(spots) = cov
        .get("blind_spots")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push("<h2>What each reader cannot see</h2>".to_string());
        parts.push("<p>Each part of the tool that read your files has limits. Anything below was not looked at, so it is unknown, not absent.</p>".to_string());
        for spot in spots {
            parts.push(format!("<h3>{}</h3>", esc_val(spot.get("name"))));
            let items = req_field(spot, "cannot_see", "blind_spots")?
                .as_array()
                .ok_or_else(|| "blind_spots 'cannot_see' must be an array".to_string())?;
            parts.push(esc_val_list(items));
        }
    }
    if let Some(oqs) = cov
        .get("open_questions")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let joined = oqs.iter().map(py_str).collect::<Vec<_>>().join(", ");
        parts.push(format!(
            "<p><strong>Questions nobody has answered yet</strong> (their ids in questions.yaml): {}</p>",
            html_escape(&joined)
        ));
    }
    if let Some(cnr) = cov
        .get("checks_not_run")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        parts.push(
            "<p><strong>Questions this version of the tool cannot check yet:</strong></p>"
                .to_string(),
        );
        let mut items = Vec::with_capacity(cnr.len());
        for entry in cnr {
            let cid = entry
                .as_str()
                .ok_or_else(|| "checks_not_run items must be strings".to_string())?;
            items.push(core_data_rs::check_question(cid).to_string());
        }
        parts.push(esc_list(&items));
    }

    parts.push("<h2>Words used in this report</h2><dl>".to_string());
    for &(term, text) in GLOSSARY {
        parts.push(format!(
            "<dt>{}</dt><dd>{}</dd>",
            html_escape(term),
            html_escape(text)
        ));
    }
    parts.push("</dl></body></html>".to_string());
    Ok(format!("{}\n", parts.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn escapes_html_and_sets_csp_header() {
        let report = json!({
            "reading_rules": ["Rule 1"],
            "run": {
                "date": "2026-12-25",
                "tool_version": "0.1.0.dev0",
                "inventory_hash": "sha256:0123456789abcdef0123",
                "packs": [{"id": "eu-gdpr", "version_of_text": "2016", "sign_off_status": "not_signed_off"}]
            },
            "system": {"name": "<script>alert('x')</script>", "version": "1.0"},
            "scope_decisions": [{"pack": "eu-gdpr", "applies": "yes", "reason": "EU"}],
            "findings": [{
                "rule_id": "eu-gdpr/A32",
                "law": "eu-gdpr",
                "article": "32",
                "core_obligation": "security",
                "citation_status": "official_text",
                "pack_signed_off": true,
                "result": "failed",
                "gap": "Missing <b>control</b>",
                "checks": [{"id": "dsr.deletion_reaches_all_stores", "outcome": "missing"}],
                "evidence": [{"locator": "a.py:1", "excerpt": "x & y", "confirmed_by": "DPO"}],
                "not_assessed": ["proportionality"]
            }],
            "coverage": {"not_seen": [], "blind_spots": []},
            "summary_by_law": {"eu-gdpr": {"failed": 1, "needs_review": 0, "passed": 0, "not_applicable": 0}}
        });
        let html = render_html(&report).unwrap();
        assert!(html.contains("Content-Security-Policy"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"));
        assert!(html.contains("Missing &lt;b&gt;control&lt;/b&gt;"));
        assert!(html.contains("x &amp; y"));
        assert!(html.contains(core_data_rs::check_question(
            "dsr.deletion_reaches_all_stores"
        )));
    }

    #[test]
    fn renders_null_as_empty_string_and_coerces_pages_read() {
        let report = json!({
            "reading_rules": [null],
            "run": {
                "date": "2026-12-25",
                "tool_version": "0.1.0.dev0",
                "inventory_hash": "sha256:0123456789abcdef0123",
                "packs": [{
                    "id": "eu-gdpr",
                    "version_of_text": "2016",
                    "sign_off_status": "not_signed_off",
                    "currency": {"status": "notice", "warnings": [{"message": null}]}
                }]
            },
            "system": {"name": "App", "version": null},
            "scope_decisions": [{"pack": "eu-gdpr", "applies": "yes", "reason": "EU"}],
            "findings": [{
                "rule_id": "eu-gdpr/A32",
                "law": "eu-gdpr",
                "article": "32",
                "core_obligation": "security",
                "citation_status": "official_text",
                "pack_signed_off": false,
                "result": "passed",
                "evidence": [{"locator": "a.py:1"}],
                "counterparts": [{"text": null}]
            }],
            "web_checks": [{
                "site": "https://example.com",
                "cookies_before_consent": [{"name": "sid", "domain": "example.com", "lifetime": null}],
                "pages_read": "5"
            }],
            "coverage": {"not_seen": [], "blind_spots": []},
            "summary_by_law": {"eu-gdpr": {"failed": 0, "needs_review": 0, "passed": 1, "not_applicable": 0}}
        });
        let html = render_html(&report).unwrap();
        assert!(html.contains("System version  · checked on"));
        assert!(html.contains("<ul><li></li></ul>"));
        assert!(html.contains("kept )"));
        assert!(html.contains("<dt>Pages read</dt><dd>5</dd>"));
        assert!(!html.contains("None"));
        assert_eq!(py_int(&json!(3.7)).unwrap(), 3);
        assert_eq!(py_int(&json!(true)).unwrap(), 1);
    }

    #[test]
    fn capitalize_matches_python_unicode_rules() {
        assert_eq!(capitalize_py("small"), "Small");
        assert_eq!(capitalize_py("ßfoo"), "Ssfoo");
        assert_eq!(capitalize_py("ﬁle"), "File");
        assert_eq!(capitalize_py("\u{01c9}et"), "\u{01c8}et");
        assert_eq!(capitalize_py("\u{01c6}a"), "\u{01c5}a");
        assert_eq!(capitalize_py("\u{01f3}x"), "\u{01f2}x");
        assert_eq!(capitalize_py("ΑΣ"), "Ας");
    }

    #[test]
    fn renders_regime_article_ref_and_fact_lines() {
        let regime = json!({
            "jurisdiction": "EU & EEA",
            "subject_rights": [
                {"right": "erasure", "citation": {"article": "17", "clause": "1(a)\n", "verified": "official_text"}},
                {"right": "access", "citation": {"article": "15", "verified": "official_text"}}
            ],
            "breach_notification": {
                "to_regulator": {
                    "summary": "72 hours",
                    "citation": {"article": "33", "clause": "1", "verified": "unverified"}
                }
            }
        });
        let facts = fact_lines(&regime).unwrap();
        assert_eq!(
            facts[0],
            ("Where it applies".to_string(), "EU & EEA".to_string())
        );
        assert_eq!(
            facts[1],
            (
                "People's rights".to_string(),
                "erasure (Art 17(1)(a)), access (Art 15); checked against the official text"
                    .to_string()
            )
        );
        assert_eq!(
            facts[2],
            (
                "Breach notice to the regulator".to_string(),
                "72 hours (Art 33(1), not yet checked by a lawyer)".to_string()
            )
        );
        // Non-decimal Unicode digits are not matched by Python \d; non-string clause errors.
        assert_eq!(
            article_ref(&json!({"article": "17", "clause": "½(a)"})).unwrap(),
            "Art 17(½(a))"
        );
        assert_eq!(
            article_ref(&json!({"article": "17", "clause": "Ⅳ(a)"})).unwrap(),
            "Art 17(Ⅳ(a))"
        );
        assert!(article_ref(&json!({"article": "33", "clause": 1})).is_err());
    }

    #[test]
    fn rejects_invalid_required_shapes() {
        let bad_cov = json!({
            "reading_rules": ["r"],
            "run": {"date": "2026-12-25", "tool_version": "0.1", "inventory_hash": "sha256:0", "packs": []},
            "scope_decisions": [],
            "findings": [],
            "coverage": null,
            "summary_by_law": {}
        });
        assert!(render_html(&bad_cov).is_err());
    }
}
