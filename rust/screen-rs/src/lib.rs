#![forbid(unsafe_code)]
//! Pure-Rust offline screen page mirroring src/evidex/screen.py.

use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use yaml_rs::py::{is_truthy, py_path, py_str, py_strip};
use yaml_rs::{DumpOptions, dump_yaml, load_document};

const SCRIPT: &str = r##"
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
"##;

const EXTRA_CSS: &str = "textarea{width:100%;font:13px ui-monospace,monospace;box-sizing:border-box}.q{border:1px solid #ddd;border-radius:8px;padding:12px 16px;margin:12px 0}nav a{margin-right:16px}label{display:block;margin:8px 0 4px}";

#[derive(Debug)]
pub enum ScreenError {
    Message(String),
    Fallback,
}

impl ScreenError {
    fn msg(text: impl Into<String>) -> Self {
        ScreenError::Message(text.into())
    }
}

fn path_display(path: &str) -> String {
    py_path(std::path::Path::new(path))
        .to_string_lossy()
        .into_owned()
}

pub fn load_questions(path: &str) -> Result<Vec<Value>, ScreenError> {
    let doc = match load_document(std::path::Path::new(path)) {
        Ok(doc) => doc,
        Err(_) => return Err(ScreenError::Fallback),
    };
    let Some(obj) = doc.as_object() else {
        return Err(ScreenError::msg(format!(
            "{}: not a questions file from \x60evidex discover --questions\x60",
            path_display(path)
        )));
    };
    let Some(list) = obj.get("questions").and_then(Value::as_array) else {
        return Err(ScreenError::msg(format!(
            "{}: not a questions file from \x60evidex discover --questions\x60",
            path_display(path)
        )));
    };
    for (n, q) in list.iter().enumerate() {
        let ok = q.as_object().is_some_and(|qo| {
            qo.get("id").is_some_and(Value::is_string)
                && qo.get("question").is_some_and(Value::is_string)
        });
        if !ok {
            return Err(ScreenError::msg(format!(
                "{}: questions[{n}] needs an id and a question",
                path_display(path)
            )));
        }
    }
    Ok(list.clone())
}

pub fn load_review_pack(path: &str) -> Result<Value, ScreenError> {
    let doc = match load_document(std::path::Path::new(path)) {
        Ok(doc) => doc,
        Err(_) => return Err(ScreenError::Fallback),
    };
    if !doc.as_object().is_some_and(|o| {
        o.get("evidex_review_pack").is_some_and(|v| {
            v.as_i64() == Some(1)
                || v.as_u64() == Some(1)
                || v == &Value::Bool(true)
                || v.as_f64() == Some(1.0)
        })
    }) {
        return Err(ScreenError::msg(format!(
            "{}: not a review pack from \x60evidex review-pack\x60",
            path_display(path)
        )));
    }
    Ok(doc)
}

fn example(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(v) => {
            let opts = DumpOptions {
                sort_keys: false,
                allow_unicode: true,
                width: 80,
                default_flow_style: None,
            };
            py_strip(&dump_yaml(v, opts)).to_string()
        }
    }
}

fn esc(value: Option<&Value>) -> String {
    let text = match value {
        None | Some(Value::Null) => String::new(),
        Some(v) => py_str(v),
    };
    html_rs::escape_html(&text)
}

fn form(questions: &[Value]) -> Vec<String> {
    let e = html_rs::escape_html;
    let mut parts = vec![
        r##"<h2 id="questions">Questions only a person at the company can answer</h2>"##.to_string(),
        r##"<p class="muted">Each box is empty and shows an example answer in grey. Type the true answer the same way as the example, or leave the box empty to leave the question open. An example is never taken as an answer. Nothing you type leaves this computer. The answers file is checked when you give it to <code>evidex discover --answers</code>.</p>"##.to_string(),
        r##"<form id="answers">"##.to_string(),
        r##"<label for="answered_by">Your name and role</label><input id="answered_by" size="40">"##.to_string(),
        r##"<label for="answered_on">Today's date (YYYY-MM-DD)</label><input id="answered_on" size="12">"##.to_string(),
    ];
    for q in questions {
        let qid = py_str(q.get("id").unwrap_or(&Value::Null));
        let question = q.get("question").unwrap_or(&Value::Null);
        parts.push(format!(
            r##"<div class="q"><h3>{}</h3>"##,
            esc(Some(question))
        ));
        parts.push(format!(
            r##"<p class="muted">Question <code>{}</code>"##,
            e(&qid)
        ));
        if let Some(needed) = q.get("needed_for")
            && is_truthy(needed)
        {
            let joined: Vec<String> = needed
                .as_array()
                .map(|a| a.iter().map(py_str).collect())
                .unwrap_or_default();
            parts.push(format!(" · needed for {}", e(&joined.join(", "))));
        }
        parts.push("</p>".to_string());
        if let Some(note) = q.get("note")
            && is_truthy(note)
        {
            parts.push(format!("<p>{}</p>", esc(Some(note))));
        }
        if let Some(about) = q.get("about")
            && is_truthy(about)
        {
            let mut s = String::from("<ul>");
            if let Some(items) = about.as_array() {
                for a in items {
                    s.push_str(&format!("<li><code>{}</code></li>", e(&py_str(a))));
                }
            }
            s.push_str("</ul>");
            parts.push(s);
        }
        let ex = example(q.get("example_answer"));
        let rows = ex.matches('\n').count() + 2;
        let rows = rows.clamp(2, 12);
        parts.push(format!(
            r##"<label for="a-{}">Answer</label><textarea id="a-{}" data-qid="{}" rows="{}" placeholder="{}"></textarea></div>"##,
            e(&qid),
            e(&qid),
            e(&qid),
            rows,
            e(&ex)
        ));
    }
    parts.push(
        r##"<p><button id="make" type="button">Make the answers file</button> <a id="save" download="answers.yaml" hidden>Save answers.yaml</a></p><p id="message" role="status"></p><label for="result">The answers file (you can also copy it from here)</label><textarea id="result" rows="10" readonly></textarea></form>"##.to_string(),
    );
    parts
}

fn list_len_or_zero(value: Option<&Value>) -> usize {
    match value {
        Some(v) if is_truthy(v) => match v {
            Value::Array(a) => a.len(),
            Value::Object(m) => m.len(),
            Value::String(s) => s.chars().count(),
            _ => 0,
        },
        _ => 0,
    }
}

fn review_pack_section(pack: &Value) -> Vec<String> {
    let e = html_rs::escape_html;
    let sys_info = pack
        .get("system")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let cov = pack
        .get("coverage")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let modes = pack
        .get("failure_modes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let prompts = pack
        .get("prompts")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let read_failures = cov
        .get("read_failures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let notice = pack
        .get("notice")
        .filter(|v| is_truthy(v))
        .map(py_str)
        .unwrap_or_default();
    let name = sys_info
        .get("name")
        .filter(|v| is_truthy(v))
        .map(py_str)
        .unwrap_or_else(|| "unknown".to_string());
    let mut parts = vec![
        r##"<section id="review-pack">"##.to_string(),
        "<h2>Offline review pack</h2>".to_string(),
        format!(r##"<p class="muted">{}</p>"##, e(&notice)),
        format!(
            "<p>System: <strong>{}</strong> · {} check(s) · {} failure mode(s) · {} read failure(s)</p>",
            e(&name),
            list_len_or_zero(pack.get("checks")),
            modes.len(),
            read_failures.len()
        ),
    ];
    if !modes.is_empty() {
        parts.push("<h3>Failure modes</h3><ul>".to_string());
        for m in &modes {
            if let Some(mo) = m.as_object() {
                let id = mo
                    .get("id")
                    .filter(|v| is_truthy(v))
                    .map(py_str)
                    .unwrap_or_default();
                let check_id = mo
                    .get("check_id")
                    .filter(|v| is_truthy(v))
                    .map(py_str)
                    .unwrap_or_default();
                let title = mo
                    .get("title")
                    .filter(|v| is_truthy(v))
                    .map(py_str)
                    .unwrap_or_default();
                parts.push(format!(
                    "<li><code>{}</code> ({}): {}</li>",
                    e(&id),
                    e(&check_id),
                    e(&title)
                ));
            }
        }
        parts.push("</ul>".to_string());
    }
    if !prompts.is_empty() {
        parts.push("<h3>Stage prompts</h3><dl>".to_string());
        for (name, text) in &prompts {
            parts.push(format!(
                "<dt><code>{}</code></dt><dd>{}</dd>",
                e(name),
                esc(Some(text))
            ));
        }
        parts.push("</dl>".to_string());
    }
    parts.push("</section>".to_string());
    parts
}

fn imports_section(imports: &Value) -> Vec<String> {
    let e = html_rs::escape_html;
    let clean = |s: &str| e(&record_files_rs::imports::strip_control_chars(s));
    let items = imports
        .get("items")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut parts = vec![
        r##"<section id="imports"><h2>Imported findings (untrusted self-reported metadata)</h2>"##
            .to_string(),
        r##"<p class="muted">All imported entries and recheck fields (<code>proposer_id</code>, <code>skeptic_id</code>, <code>recheck_status</code>) are untrusted self-reported metadata from external SARIF files. Evidex cannot verify whether two passes used distinct models or humans, and imported findings never change rule verdicts.</p>"##
            .to_string(),
    ];
    if items.is_empty() {
        parts.push(r##"<p class="muted">No imported findings.</p></section>"##.to_string());
        return parts;
    }
    let mut disputed = 0usize;
    let mut unverified = 0usize;
    let mut same_id = 0usize;
    for item in items {
        let Some(obj) = item.as_object() else {
            unverified += 1;
            continue;
        };
        let recheck = obj.get("recheck_status").and_then(Value::as_str);
        match recheck {
            Some("disputed") => disputed += 1,
            Some("reproduced") => {}
            _ => unverified += 1,
        }
        let pid = obj.get("proposer_id").and_then(Value::as_str).unwrap_or("");
        let sid = obj.get("skeptic_id").and_then(Value::as_str).unwrap_or("");
        if record_files_rs::imports::is_same_actor_id(pid, sid) {
            same_id += 1;
        }
    }
    parts.push(format!(
        r##"<p><strong>{} imported item(s)</strong>: {disputed} disputed, {unverified} unverified/not rechecked, {same_id} with identical proposer and skeptic ID.</p>"##,
        items.len()
    ));
    parts.push("<table><thead><tr><th>ID</th><th>Recheck</th><th>Proposer / Skeptic</th><th>Tool / Location</th><th>Message</th></tr></thead><tbody>".to_string());
    for item in items {
        let Some(obj) = item.as_object() else {
            parts.push("<tr><td><span class=\"muted\">invalid entry</span></td><td><strong>UNVERIFIED</strong></td><td>not provided</td><td>—</td><td><span class=\"muted\">expected object</span></td></tr>".to_string());
            continue;
        };
        let id = clean(&py_str(obj.get("id").unwrap_or(&Value::Null)));
        let status = clean(&py_str(obj.get("status").unwrap_or(&Value::Null)));
        let badge = match obj.get("recheck_status") {
            None | Some(Value::Null) => {
                r#"<strong>UNVERIFIED</strong> <span class="muted">(not provided)</span>"#
                    .to_string()
            }
            Some(Value::String(s)) => match s.as_str() {
                "disputed" => "<strong>DISPUTED</strong>".to_string(),
                "unverified" => "<strong>UNVERIFIED</strong>".to_string(),
                "reproduced" => "reproduced (self-reported)".to_string(),
                other => format!(
                    r#"<strong>UNVERIFIED</strong> <span class="muted">(unrecognized: <bdi>{}</bdi>)</span>"#,
                    clean(other)
                ),
            },
            Some(_) => r#"<strong>UNVERIFIED</strong> <span class="muted">(non-text value)</span>"#
                .to_string(),
        };
        fn format_actor<'a>(
            v: Option<&'a Value>,
            clean: &dyn Fn(&str) -> String,
        ) -> (String, Option<&'a str>) {
            match v {
                None | Some(Value::Null) => ("—".to_string(), None),
                Some(Value::String(s)) => {
                    let t = s.trim();
                    if t.is_empty() {
                        ("—".to_string(), None)
                    } else {
                        (format!("<bdi>{}</bdi>", clean(t)), Some(s.as_str()))
                    }
                }
                Some(_) => ("(non-text value)".to_string(), None),
            }
        }
        let (pid_html, pid_raw) = format_actor(obj.get("proposer_id"), &clean);
        let (sid_html, sid_raw) = format_actor(obj.get("skeptic_id"), &clean);
        let actors = if pid_html == "—" && sid_html == "—" {
            "not provided".to_string()
        } else {
            let same_warn = match (pid_raw, sid_raw) {
                (Some(p), Some(s)) => record_files_rs::imports::is_same_actor_id(p, s),
                _ => false,
            };
            let extra = if same_warn {
                " <strong>(same ID!)</strong>"
            } else {
                ""
            };
            format!("proposer: {pid_html}<br>skeptic: {sid_html}{extra}")
        };
        let tool = clean(&py_str(obj.get("tool").unwrap_or(&Value::Null)));
        let loc = clean(&py_str(obj.get("location").unwrap_or(&Value::Null)));
        let msg = clean(&py_str(obj.get("message").unwrap_or(&Value::Null)));
        parts.push(format!(
            "<tr><td><bdi>{id}</bdi><br><span class=\"muted\"><bdi>{status}</bdi></span></td><td>{badge}</td><td>{actors}</td><td><bdi>{tool}</bdi><br><span class=\"muted\"><bdi>{loc}</bdi></span></td><td><bdi>{msg}</bdi></td></tr>"
        ));
    }
    parts.push("</tbody></table></section>".to_string());
    parts
}

pub fn render_screen(
    report: Option<&Value>,
    questions: Option<&Vec<Value>>,
    review_pack: Option<&Value>,
) -> Result<String, ScreenError> {
    render_screen_with_imports(report, questions, review_pack, None)
}

pub fn render_screen_with_imports(
    report: Option<&Value>,
    questions: Option<&Vec<Value>>,
    review_pack: Option<&Value>,
    imports: Option<&Value>,
) -> Result<String, ScreenError> {
    if report.is_none() && questions.is_none() && review_pack.is_none() && imports.is_none() {
        return Err(ScreenError::msg(
            "nothing to show: give a report, questions, a review pack, imports or more than one",
        ));
    }
    let body = match report {
        Some(report) => {
            let page = match html_rs::render_html(report) {
                Ok(page) => page,
                Err(msg) => return Err(ScreenError::msg(msg)),
            };
            let after = page.split_once("<body>").map(|(_, b)| b).unwrap_or(&page);
            after
                .rsplit_once("</body>")
                .map(|(b, _)| b.to_string())
                .unwrap_or_else(|| after.to_string())
        }
        None => String::new(),
    };
    let digest =
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(SCRIPT.as_bytes()));
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; img-src blob:; base-uri 'none'; form-action 'none'"
    );
    let mut nav = vec![r##"<nav class="muted">"##.to_string()];
    if report.is_some() {
        nav.push(r##"<a href="#report">The report</a>"##.to_string());
    }
    if questions.is_some_and(|q| !q.is_empty()) {
        nav.push(format!(
            r##"<a href="#questions">Open questions ({})</a>"##,
            questions.map_or(0, Vec::len)
        ));
    }
    if review_pack.is_some() {
        nav.push(r##"<a href="#review-pack">Review pack</a>"##.to_string());
    }
    if imports.is_some() {
        nav.push(r##"<a href="#imports">Imported findings</a>"##.to_string());
    }
    nav.push("</nav>".to_string());
    let mut parts = vec![
        "<!DOCTYPE html>".to_string(),
        r##"<html lang="en"><head><meta charset="utf-8">"##.to_string(),
        format!(r##"<meta http-equiv="Content-Security-Policy" content="{csp}">"##),
        r##"<meta name="viewport" content="width=device-width, initial-scale=1">"##.to_string(),
        format!(
            "<title>Evidex</title><style>{}{}</style></head><body>",
            html_rs::report_css(),
            EXTRA_CSS
        ),
    ];
    parts.extend(nav);
    if report.is_some() {
        parts.push(format!(r##"<section id="report">{body}</section>"##));
    }
    if let Some(qs) = questions {
        if qs.is_empty() {
            parts.push(r##"<h2 id="questions">No open questions</h2>"##.to_string());
        } else {
            parts.extend(form(qs));
        }
    }
    if let Some(pack) = review_pack {
        parts.extend(review_pack_section(pack));
    }
    if let Some(imp) = imports {
        parts.extend(imports_section(imp));
    }
    parts.push(format!("<script>{SCRIPT}</script></body></html>"));
    Ok(parts.join(""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_questions_with_csp_and_escaped_text() {
        let qs =
            vec![json!({"id": "q1", "question": "Where <is> it?", "example_answer": ["a", "b"]})];
        let page = render_screen(None, Some(&qs), None).unwrap();
        assert!(page.starts_with("<!DOCTYPE html>"));
        assert!(page.contains("Content-Security-Policy"));
        assert!(page.contains("script-src 'sha256-"));
        assert!(page.contains("Where &lt;is&gt; it?"));
        assert!(page.contains("Open questions (1)"));
        assert!(render_screen(None, None, None).is_err());
    }

    #[test]
    fn render_review_pack_only_and_empty_questions() {
        let pack = json!({"evidex_review_pack":1,"notice":"N","system":{"name":"S"},"checks":[1,2],"failure_modes":[],"prompts":{}, "coverage":{}});
        let page = render_screen(None, None, Some(&pack)).unwrap();
        assert!(page.contains("Offline review pack"));
        assert!(page.contains("2 check(s)"));
        let empty: Vec<Value> = Vec::new();
        let page = render_screen(None, Some(&empty), Some(&pack)).unwrap();
        assert!(page.contains("No open questions"));
        assert!(!page.contains("Open questions ("));
    }

    #[test]
    fn renders_imports_section_with_recheck_badges_and_escaping() {
        let empty = json!({"evidex_imports": 1, "items": []});
        let empty_page = render_screen_with_imports(None, None, None, Some(&empty)).unwrap();
        assert!(empty_page.contains("No imported findings."));
        assert!(empty_page.contains("untrusted self-reported metadata"));

        let imports = json!({
            "evidex_imports": 1,
            "items": [
                {
                    "id": "imp-1",
                    "status": "candidate",
                    "tool": "agent<script>",
                    "location": "src/a.py:1",
                    "message": "Check <b>this</b>",
                    "proposer_id": "Alice",
                    "skeptic_id": "alice",
                    "recheck_status": "disputed"
                },
                {
                    "id": "imp-2",
                    "status": "linked",
                    "tool": "tool2",
                    "location": "src/b.py:2",
                    "message": "Unverified item",
                    "proposer_id": "p1",
                    "skeptic_id": "s1",
                    "recheck_status": "unverified"
                },
                {
                    "id": "imp-3",
                    "status": "candidate",
                    "tool": "tool3",
                    "location": "src/c.py:3",
                    "message": "Reproduced item",
                    "recheck_status": "reproduced"
                },
                {
                    "id": "imp-4",
                    "status": "candidate",
                    "tool": "tool4",
                    "location": "src/d.py:4",
                    "message": "No recheck"
                }
            ]
        });
        let page = render_screen_with_imports(None, None, None, Some(&imports)).unwrap();
        assert!(page.contains(r##"<a href="#imports">Imported findings</a>"##));
        assert!(page.contains(
            "1 disputed, 2 unverified/not rechecked, 1 with identical proposer and skeptic ID."
        ));
        assert!(page.contains("<strong>DISPUTED</strong>"));
        assert!(page.contains("<strong>UNVERIFIED</strong>"));
        assert!(page.contains("reproduced (self-reported)"));
        assert!(page.contains("(same ID!)"));
        assert!(!page.contains("<script>agent"));
        assert!(page.contains("agent&lt;script&gt;"));
        assert!(page.contains("Check &lt;b&gt;this&lt;/b&gt;"));
    }

    #[test]
    fn imports_section_catches_homoglyphs_bidi_and_non_string_values() {
        let imports = json!({
            "evidex_imports": 1,
            "items": [
                "not-an-object",
                {
                    "id": "imp-h",
                    "status": "candidate",
                    "tool": "t",
                    "location": "src/safe.py\u{202e}:1",
                    "message": "safe\u{202e}gnp.exe",
                    "proposer_id": "\u{ff21}lice",
                    "skeptic_id": "\u{0430}l\u{0456}\u{0441}\u{0435}",
                    "recheck_status": "confirmed"
                },
                {
                    "id": "imp-n",
                    "status": "candidate",
                    "tool": "t",
                    "location": "a.py:1",
                    "message": "m",
                    "proposer_id": 123,
                    "skeptic_id": "bob",
                    "recheck_status": true
                }
            ]
        });
        let page = render_screen_with_imports(None, None, None, Some(&imports)).unwrap();
        assert!(page.contains("invalid entry"));
        assert!(page.contains("1 with identical proposer and skeptic ID."));
        assert!(page.contains("3 unverified/not rechecked"));
        assert!(page.contains("(same ID!)"));
        assert!(!page.contains('\u{202e}'));
        assert!(page.contains("<bdi>"));
        assert!(page.contains("unrecognized: <bdi>confirmed</bdi>"));
        assert!(page.contains("(non-text value)"));
    }
}
