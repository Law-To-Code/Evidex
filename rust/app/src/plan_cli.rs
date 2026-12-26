//! Native handler for `evidex plan` (update, list, set, export, sync-github).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use record_files_rs::date::{Date, parse_date_iso, today};
use record_files_rs::github_issues::{self, MAX_RESPONSE_BYTES};
use record_files_rs::plan;
use record_files_rs::records::Error;
use serde_json::Value;
use yaml_rs::py::json_quote;

use crate::report_check::is_valid_report;

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn write_all(w: &mut impl Write, text: &str) -> bool {
    match w.write_all(text.as_bytes()) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Option<Vec<String>> {
    args.iter()
        .map(|a| a.clone().into_string().ok())
        .collect::<Option<Vec<_>>>()
}

fn take_long(tokens: &[String], i: &mut usize, flag: &str) -> Option<Option<String>> {
    let tok = tokens.get(*i)?;
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Some(Some(rest.to_string()));
    }
    if tok == flag {
        let next = tokens.get(*i + 1)?;
        if next.starts_with('-') {
            return None;
        }
        *i += 1;
        return Some(Some(next.clone()));
    }
    Some(None)
}

fn set_once(slot: &mut Option<String>, value: String) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

#[derive(Debug)]
enum PlanCmd {
    Update {
        report: String,
        plan: String,
    },
    List {
        plan: String,
        date: Option<String>,
    },
    Set {
        item: String,
        plan: String,
        owner: Option<String>,
        reviewer: Option<String>,
        due: Option<String>,
    },
    Export {
        plan: String,
        format: String,
        date: Option<String>,
        out: Option<String>,
    },
    SyncGithub {
        plan: String,
        repo: String,
        label: String,
        token_env: String,
        date: Option<String>,
        apply: bool,
    },
}

fn parse_plan_args(args: &[String]) -> Option<PlanCmd> {
    let sub = args.first()?;
    if sub.starts_with('-') {
        return None;
    }
    let rest = &args[1..];
    match sub.as_str() {
        "update" => {
            let mut report: Option<String> = None;
            let mut plan_arg = "fix-plan.yaml".to_string();
            let mut plan_seen = false;
            let mut i = 0usize;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--report" || tok.starts_with("--report=") {
                    let v = take_long(rest, &mut i, "--report")??;
                    set_once(&mut report, v)?;
                } else if tok == "--plan" || tok.starts_with("--plan=") {
                    if plan_seen {
                        return None;
                    }
                    plan_arg = take_long(rest, &mut i, "--plan")??;
                    plan_seen = true;
                } else {
                    return None;
                }
                i += 1;
            }
            Some(PlanCmd::Update {
                report: report?,
                plan: plan_arg,
            })
        }
        "list" => {
            let mut plan_arg = "fix-plan.yaml".to_string();
            let mut plan_seen = false;
            let mut date: Option<String> = None;
            let mut date_seen = false;
            let mut i = 0usize;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--plan" || tok.starts_with("--plan=") {
                    if plan_seen {
                        return None;
                    }
                    plan_arg = take_long(rest, &mut i, "--plan")??;
                    plan_seen = true;
                } else if tok == "--date" || tok.starts_with("--date=") {
                    if date_seen {
                        return None;
                    }
                    date = Some(take_long(rest, &mut i, "--date")??);
                    date_seen = true;
                } else {
                    return None;
                }
                i += 1;
            }
            Some(PlanCmd::List {
                plan: plan_arg,
                date,
            })
        }
        "set" => {
            let mut item: Option<String> = None;
            let mut plan_arg = "fix-plan.yaml".to_string();
            let mut plan_seen = false;
            let mut owner: Option<String> = None;
            let mut reviewer: Option<String> = None;
            let mut due: Option<String> = None;
            let mut set_seen = [false; 3];
            let mut i = 0usize;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--plan" || tok.starts_with("--plan=") {
                    if plan_seen {
                        return None;
                    }
                    plan_arg = take_long(rest, &mut i, "--plan")??;
                    plan_seen = true;
                } else if tok == "--owner" || tok.starts_with("--owner=") {
                    if set_seen[0] {
                        return None;
                    }
                    owner = Some(take_long(rest, &mut i, "--owner")??);
                    set_seen[0] = true;
                } else if tok == "--reviewer" || tok.starts_with("--reviewer=") {
                    if set_seen[1] {
                        return None;
                    }
                    reviewer = Some(take_long(rest, &mut i, "--reviewer")??);
                    set_seen[1] = true;
                } else if tok == "--due" || tok.starts_with("--due=") {
                    if set_seen[2] {
                        return None;
                    }
                    due = Some(take_long(rest, &mut i, "--due")??);
                    set_seen[2] = true;
                } else if tok.starts_with('-') {
                    return None;
                } else if item.is_none() {
                    item = Some(tok.clone());
                } else {
                    return None;
                }
                i += 1;
            }
            Some(PlanCmd::Set {
                item: item?,
                plan: plan_arg,
                owner,
                reviewer,
                due,
            })
        }
        "export" => {
            let mut plan_arg = "fix-plan.yaml".to_string();
            let mut plan_seen = false;
            let mut format = "csv".to_string();
            let mut format_seen = false;
            let mut date: Option<String> = None;
            let mut date_seen = false;
            let mut out: Option<String> = None;
            let mut out_seen = false;
            let mut i = 0usize;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--plan" || tok.starts_with("--plan=") {
                    if plan_seen {
                        return None;
                    }
                    plan_arg = take_long(rest, &mut i, "--plan")??;
                    plan_seen = true;
                } else if tok == "--format" || tok.starts_with("--format=") {
                    if format_seen {
                        return None;
                    }
                    let v = take_long(rest, &mut i, "--format")??;
                    if !matches!(v.as_str(), "csv" | "github") {
                        return None;
                    }
                    format = v;
                    format_seen = true;
                } else if tok == "--date" || tok.starts_with("--date=") {
                    if date_seen {
                        return None;
                    }
                    date = Some(take_long(rest, &mut i, "--date")??);
                    date_seen = true;
                } else if tok == "-o" || tok == "--out" {
                    if out_seen {
                        return None;
                    }
                    let flag = if tok == "-o" { "-o" } else { "--out" };
                    out = Some(take_long(rest, &mut i, flag)??);
                    out_seen = true;
                } else if tok.starts_with("--out=") {
                    if out_seen {
                        return None;
                    }
                    out = Some(take_long(rest, &mut i, "--out")??);
                    out_seen = true;
                } else {
                    return None;
                }
                i += 1;
            }
            Some(PlanCmd::Export {
                plan: plan_arg,
                format,
                date,
                out,
            })
        }
        "sync-github" => {
            let mut plan_arg = "fix-plan.yaml".to_string();
            let mut plan_seen = false;
            let mut repo: Option<String> = None;
            let mut label = "evidex-plan".to_string();
            let mut label_seen = false;
            let mut token_env = "GITHUB_TOKEN".to_string();
            let mut token_seen = false;
            let mut date: Option<String> = None;
            let mut date_seen = false;
            let mut apply = false;
            let mut apply_seen = false;
            let mut i = 0usize;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--plan" || tok.starts_with("--plan=") {
                    if plan_seen {
                        return None;
                    }
                    plan_arg = take_long(rest, &mut i, "--plan")??;
                    plan_seen = true;
                } else if tok == "--repo" || tok.starts_with("--repo=") {
                    let v = take_long(rest, &mut i, "--repo")??;
                    set_once(&mut repo, v)?;
                } else if tok == "--label" || tok.starts_with("--label=") {
                    if label_seen {
                        return None;
                    }
                    label = take_long(rest, &mut i, "--label")??;
                    label_seen = true;
                } else if tok == "--token-env" || tok.starts_with("--token-env=") {
                    if token_seen {
                        return None;
                    }
                    token_env = take_long(rest, &mut i, "--token-env")??;
                    token_seen = true;
                } else if tok == "--date" || tok.starts_with("--date=") {
                    if date_seen {
                        return None;
                    }
                    date = Some(take_long(rest, &mut i, "--date")??);
                    date_seen = true;
                } else if tok == "--apply" {
                    if apply_seen {
                        return None;
                    }
                    apply = true;
                    apply_seen = true;
                } else {
                    return None;
                }
                i += 1;
            }
            Some(PlanCmd::SyncGithub {
                plan: plan_arg,
                repo: repo?,
                label,
                token_env,
                date,
                apply,
            })
        }
        _ => None,
    }
}

fn record_exit(err: Error, errw: &mut impl Write) -> Option<ExitCode> {
    match err {
        Error::Record(msg) => {
            let _ = write_line(errw, &format!("plan: {msg}"));
            Some(ExitCode::from(1))
        }
        Error::Fallback => {
            let _ = write_line(errw, "plan: could not complete operation");
            Some(ExitCode::from(1))
        }
    }
}

fn cli_date(value: Option<&str>) -> Result<Date, ()> {
    match value {
        None => Ok(today()),
        Some("") => Ok(today()),
        Some(text) => parse_date_iso(text).ok_or(()),
    }
}

fn path_exists(path: &Path) -> bool {
    path.exists()
}

/// Python's `json.dumps(value)` (default separators and ensure_ascii=True).
fn py_json_default(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(true) => "true".to_string(),
        Value::Bool(false) => "false".to_string(),
        Value::Number(n) => {
            if n.is_f64() {
                match n.as_f64() {
                    Some(f) if f.is_nan() => "NaN".to_string(),
                    Some(f) if f.is_infinite() => {
                        if f < 0.0 {
                            "-Infinity".to_string()
                        } else {
                            "Infinity".to_string()
                        }
                    }
                    Some(f) => yaml_rs::py::py_float(f),
                    None => n.to_string(),
                }
            } else {
                n.to_string()
            }
        }
        Value::String(s) => json_quote(s, true),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_json_default).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}: {}", json_quote(k, true), py_json_default(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn py_json_scalar(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".to_string()),
        Value::Bool(true) => Some("true".to_string()),
        Value::Bool(false) => Some("false".to_string()),
        Value::Number(n) => Some(if n.is_f64() {
            match n.as_f64() {
                Some(f) if f.is_nan() => "NaN".to_string(),
                Some(f) if f.is_infinite() => {
                    if f < 0.0 {
                        "-Infinity".to_string()
                    } else {
                        "Infinity".to_string()
                    }
                }
                Some(f) => yaml_rs::py::py_float(f),
                None => n.to_string(),
            }
        } else {
            n.to_string()
        }),
        Value::String(s) => Some(json_quote(s, false)),
        _ => None,
    }
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn py_json_pretty_into(value: &Value, level: usize, out: &mut String) {
    if let Some(scalar) = py_json_scalar(value) {
        out.push_str(&scalar);
        return;
    }
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                push_indent(out, level + 1);
                py_json_pretty_into(item, level + 1, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, level);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let len = map.len();
            for (idx, (key, val)) in map.iter().enumerate() {
                push_indent(out, level + 1);
                out.push_str(&json_quote(key, false));
                out.push_str(": ");
                py_json_pretty_into(val, level + 1, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, level);
            out.push('}');
        }
        _ => out.push_str("null"),
    }
}

fn py_json_pretty(value: &Value) -> String {
    let mut out = String::new();
    py_json_pretty_into(value, 0, &mut out);
    out
}

fn url_path(url: &str) -> &str {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    match rest.find('/') {
        Some(idx) => rest[idx..].split(['?', '#']).next().unwrap_or(""),
        None => "",
    }
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(after) = hostport.strip_prefix('[') {
        &after[..after.find(']')?]
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    Some(host.to_ascii_lowercase())
}

#[allow(deprecated)]
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    fn new() -> Result<Self, Error> {
        install_ring_provider();
        let proxy_text = github_issues::https_proxy_env()
            .filter(|_| !github_issues::proxy_bypass("api.github.com"));
        let proxy = match proxy_text {
            Some(text) => Some(
                ureq::Proxy::new(&text)
                    .map_err(|e| Error::Record(format!("invalid HTTPS proxy URL: {e}")))?,
            ),
            None => None,
        };
        let config = ureq::Agent::config_builder()
            .http_status_as_error(true)
            .https_only(true)
            .max_redirects(0)
            .proxy(proxy)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Ok(Self {
            agent: ureq::Agent::new_with_config(config),
        })
    }

    fn call(
        &mut self,
        method: &str,
        url: &str,
        token: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, Error> {
        if !url.starts_with("https://") {
            return Err(Error::Record(
                "the GitHub API address must start with https://".into(),
            ));
        }
        let path = url_path(url).to_string();
        let allowed: Vec<String> = github_issues::allowed_hosts(github_issues::API)
            .into_iter()
            .map(|(h, _)| h)
            .collect();
        let host = url_host(url).unwrap_or_default();
        if !allowed.iter().any(|h| h == &host) {
            return Err(Error::Record(format!(
                "{method} {path}: could not reach GitHub (NetworkBlocked)"
            )));
        }
        let data = body.map(py_json_default);
        let header_for = |req: ureq::RequestBuilder<ureq::typestate::WithBody>| {
            req.header("Accept", "application/vnd.github+json")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "evidex-plan-sync")
                .header("Content-Type", "application/json")
        };
        let header_plain = |req: ureq::RequestBuilder<ureq::typestate::WithoutBody>| {
            req.header("Accept", "application/vnd.github+json")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "evidex-plan-sync")
        };
        let response = match method {
            "GET" => match header_plain(self.agent.get(url)).call() {
                Ok(r) => r,
                Err(e) => return Err(map_ureq_error(e, method, &path)),
            },
            "POST" => match header_for(self.agent.post(url)).send(data.as_deref().unwrap_or("")) {
                Ok(r) => r,
                Err(e) => return Err(map_ureq_error(e, method, &path)),
            },
            "PATCH" => {
                match header_for(self.agent.patch(url)).send(data.as_deref().unwrap_or("")) {
                    Ok(r) => r,
                    Err(e) => return Err(map_ureq_error(e, method, &path)),
                }
            }
            _ => {
                return Err(Error::Record(format!(
                    "{method} {path}: could not reach GitHub (URLError)"
                )));
            }
        };
        let mut response = response;
        let raw = match response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_vec()
        {
            Ok(bytes) => {
                if bytes.len() > MAX_RESPONSE_BYTES {
                    return Err(Error::Record(format!(
                        "{method} {path}: GitHub response exceeded {MAX_RESPONSE_BYTES} bytes"
                    )));
                }
                bytes
            }
            Err(ureq::Error::BodyExceedsLimit(_)) => {
                return Err(Error::Record(format!(
                    "{method} {path}: GitHub response exceeded {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            Err(e) => return Err(map_ureq_error(e, method, &path)),
        };
        if raw.is_empty() {
            return Ok(None);
        }
        match serde_json::from_slice::<Value>(&raw) {
            Ok(v) => Ok(Some(v)),
            Err(e) => Err(Error::Record(format!(
                "{method} {path}: invalid JSON from GitHub: {e}"
            ))),
        }
    }
}

fn map_ureq_error(err: ureq::Error, method: &str, path: &str) -> Error {
    match err {
        ureq::Error::StatusCode(code) => {
            Error::Record(format!("{method} {path}: GitHub answered {code}"))
        }
        ureq::Error::BodyExceedsLimit(_) => Error::Record(format!(
            "{method} {path}: GitHub response exceeded {MAX_RESPONSE_BYTES} bytes"
        )),
        ureq::Error::Timeout(_) => Error::Record(format!(
            "{method} {path}: could not reach GitHub (TimeoutError)"
        )),
        ureq::Error::Io(io) if io.kind() == io::ErrorKind::TimedOut => Error::Record(format!(
            "{method} {path}: could not reach GitHub (TimeoutError)"
        )),
        _ => Error::Record(format!(
            "{method} {path}: could not reach GitHub (URLError)"
        )),
    }
}

fn run_inner(
    cmd: PlanCmd,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<ExitCode, Option<ExitCode>> {
    match cmd {
        PlanCmd::Update {
            report,
            plan: plan_arg,
        } => {
            let report_path = yaml_rs::py::py_path(Path::new(&report));
            let mut report_doc = yaml_rs::load_document(&report_path).map_err(|_| None)?;
            if !is_valid_report(&report_doc) {
                return Err(None);
            }
            let plan_path = yaml_rs::py::py_path(Path::new(&plan_arg));
            let plan_display = plan_path.to_string_lossy().into_owned();
            let mut plan_doc = if path_exists(&plan_path) {
                plan::load_plan(&plan_path).map_err(|e| record_exit(e, err))?
            } else {
                let system = report_doc
                    .get("system")
                    .and_then(Value::as_object)
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                plan::new_plan(system)
            };
            let (changes, aliases) = plan::update_plan_with_aliases(&mut plan_doc, &mut report_doc)
                .map_err(|e| record_exit(e, err))?;
            plan::save_plan_with_aliases(&plan_doc, &plan_path, &aliases)
                .map_err(|e| record_exit(e, err))?;
            for change in &changes {
                if !write_line(out, change) {
                    return Ok(ExitCode::FAILURE);
                }
            }
            let report_date_text = report_doc
                .get("run")
                .and_then(|r| r.get("date"))
                .and_then(Value::as_str)
                .ok_or(None)?;
            let report_date = parse_date_iso(report_date_text).ok_or(None)?;
            let summary = plan::summary(&plan_doc, report_date).map_err(|e| record_exit(e, err))?;
            let count =
                |key: &str| -> i64 { summary.get(key).and_then(Value::as_i64).unwrap_or(0) };
            let line = format!(
                "{plan_display}: {} open, {} closed, {} overdue; {} open item(s) without an owner, {} without a reviewer",
                count("open"),
                count("closed"),
                count("overdue"),
                count("no_owner"),
                count("no_reviewer")
            );
            if !write_line(out, &line) {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanCmd::List {
            plan: plan_arg,
            date,
        } => {
            let plan_doc =
                plan::load_plan(Path::new(&plan_arg)).map_err(|e| record_exit(e, err))?;
            let on = cli_date(date.as_deref()).map_err(|_| None)?;
            let items = plan_doc
                .get("items")
                .and_then(Value::as_array)
                .ok_or(None)?;
            let mut order: Vec<(usize, &Value)> = items.iter().enumerate().collect();
            let mut sort_failed = false;
            order.sort_by(|(_, a), (_, b)| {
                let na = usize::from(!plan::is_open(a));
                let nb = usize::from(!plan::is_open(b));
                let da = a
                    .get("due")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("9999");
                let db = b
                    .get("due")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("9999");
                let ra = a.get("rule").and_then(Value::as_str);
                let rb = b.get("rule").and_then(Value::as_str);
                match (ra, rb) {
                    (Some(ra), Some(rb)) => na.cmp(&nb).then(da.cmp(db)).then(ra.cmp(rb)),
                    _ => {
                        sort_failed = true;
                        std::cmp::Ordering::Equal
                    }
                }
            });
            if sort_failed {
                return Err(None);
            }
            for (_, item) in order {
                let id = yaml_rs::py::py_str(item.get("id").unwrap_or(&Value::Null));
                let state = item.get("state").and_then(Value::as_str).ok_or(None)?;
                let rule = item.get("rule").and_then(Value::as_str).ok_or(None)?;
                let owner = match item.get("owner") {
                    Some(v) if yaml_rs::py::is_truthy(v) => yaml_rs::py::py_str(v),
                    _ => "-".to_string(),
                };
                let reviewer = match item.get("reviewer") {
                    Some(v) if yaml_rs::py::is_truthy(v) => yaml_rs::py::py_str(v),
                    _ => "-".to_string(),
                };
                let due = match item.get("due") {
                    Some(v) if yaml_rs::py::is_truthy(v) => yaml_rs::py::py_str(v),
                    _ => "-".to_string(),
                };
                let late = if plan::overdue(item, on).map_err(|e| record_exit(e, err))? {
                    " OVERDUE"
                } else {
                    ""
                };
                let line = format!(
                    "{id}  {state:<8} {rule:<18} owner {owner}, reviewer {reviewer}, due {due}{late}"
                );
                if !write_line(out, &line) {
                    return Ok(ExitCode::FAILURE);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanCmd::Set {
            item,
            plan: plan_arg,
            owner,
            reviewer,
            due,
        } => {
            let mut plan_doc =
                plan::load_plan(Path::new(&plan_arg)).map_err(|e| record_exit(e, err))?;
            let on = today().isoformat();
            let updated = plan::set_fields(
                &mut plan_doc,
                &item,
                &on,
                owner.as_deref(),
                reviewer.as_deref(),
                due.as_deref(),
            )
            .map_err(|e| record_exit(e, err))?;
            plan::save_plan(&plan_doc, Path::new(&plan_arg)).map_err(|e| record_exit(e, err))?;
            let id = yaml_rs::py::py_str(updated.get("id").unwrap_or(&Value::Null));
            let owner_text = yaml_rs::py::py_str(updated.get("owner").unwrap_or(&Value::Null));
            let reviewer_text =
                yaml_rs::py::py_str(updated.get("reviewer").unwrap_or(&Value::Null));
            let due_text = yaml_rs::py::py_str(updated.get("due").unwrap_or(&Value::Null));
            let line = format!(
                "{plan_arg}: {id} owner {owner_text}, reviewer {reviewer_text}, due {due_text}"
            );
            if !write_line(out, &line) {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanCmd::Export {
            plan: plan_arg,
            format,
            date,
            out: out_path,
        } => {
            let plan_doc =
                plan::load_plan(Path::new(&plan_arg)).map_err(|e| record_exit(e, err))?;
            let on = cli_date(date.as_deref()).map_err(|_| None)?;
            let output_text = if format == "csv" {
                plan::to_csv(&plan_doc, on).map_err(|e| record_exit(e, err))?
            } else {
                let payloads = plan::issue_payloads(&plan_doc, on, "evidex-plan")
                    .map_err(|e| record_exit(e, err))?;
                format!("{}\n", py_json_pretty(&Value::Array(payloads)))
            };
            if let Some(out_display) = out_path {
                let path = yaml_rs::py::py_path(Path::new(&out_display));
                if fs::write(&path, output_text.as_bytes()).is_err() {
                    return Err(None);
                }
                let items = plan_doc
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or(None)?;
                let line = format!("{out_display}: {} item(s) written", items.len());
                if !write_line(out, &line) {
                    return Ok(ExitCode::FAILURE);
                }
            } else if !write_all(out, &output_text) {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
        PlanCmd::SyncGithub {
            plan: plan_arg,
            repo,
            label,
            token_env,
            date,
            apply,
        } => {
            let plan_doc =
                plan::load_plan(Path::new(&plan_arg)).map_err(|e| record_exit(e, err))?;
            let on = cli_date(date.as_deref()).map_err(|_| None)?;
            let repo = github_issues::check_repo(&repo).map_err(|e| record_exit(e, err))?;
            let payloads =
                plan::issue_payloads(&plan_doc, on, &label).map_err(|e| record_exit(e, err))?;
            let token = match std::env::var_os(&token_env) {
                None => String::new(),
                Some(v) => v.into_string().map_err(|_| None)?,
            };
            if !apply {
                let line = format!(
                    "Would keep {} issue(s) in {repo} with the label {label}. Nothing was sent. Add --apply to create and update them (it needs a token in ${token_env} with permission to write issues).",
                    payloads.len()
                );
                if !write_line(out, &line) {
                    return Ok(ExitCode::FAILURE);
                }
                for p in &payloads {
                    let id = yaml_rs::py::py_str(p.get("id").unwrap_or(&Value::Null));
                    let state = yaml_rs::py::py_str(p.get("state").unwrap_or(&Value::Null));
                    let title = yaml_rs::py::py_str(p.get("title").unwrap_or(&Value::Null));
                    if !write_line(out, &format!("  {id}: {state}: {title}")) {
                        return Ok(ExitCode::FAILURE);
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            if token.is_empty() {
                let _ = write_line(
                    err,
                    &format!(
                        "plan: sync-github: ${token_env} is empty; set it to a token that can write issues"
                    ),
                );
                return Ok(ExitCode::from(1));
            }
            let mut transport = UreqTransport::new().map_err(|e| record_exit(e, err))?;
            let mut call = |method: &str,
                            url: &str,
                            tok: &str,
                            body: Option<&Value>|
             -> Result<Option<Value>, Error> {
                transport.call(method, url, tok, body)
            };
            let existing = github_issues::existing_issues(
                &repo,
                &token,
                &label,
                &mut call,
                github_issues::API,
            )
            .map_err(|e| record_exit(e, err))?;
            let actions = github_issues::plan_actions(&payloads, &existing)
                .map_err(|e| record_exit(e, err))?;
            let done =
                github_issues::apply_actions(actions, &repo, &token, &mut call, github_issues::API)
                    .map_err(|e| record_exit(e, err))?;
            for a in &done {
                let action = yaml_rs::py::py_str(a.get("action").unwrap_or(&Value::Null));
                let number = yaml_rs::py::py_str(a.get("number").unwrap_or(&Value::Null));
                let id = yaml_rs::py::py_str(a.get("id").unwrap_or(&Value::Null));
                if !write_line(out, &format!("  {action}: #{number} {id}")) {
                    return Ok(ExitCode::FAILURE);
                }
            }
            let line = format!(
                "{repo}: {} issue(s) changed, {} already up to date or not needed",
                done.len(),
                payloads.len().saturating_sub(done.len())
            );
            if !write_line(out, &line) {
                return Ok(ExitCode::FAILURE);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn run_plan(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let cmd = parse_plan_args(&tokens)?;
    match run_inner(cmd, out, err) {
        Ok(code) => Some(code),
        Err(opt) => opt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_plan_subcommands() {
        assert!(matches!(
            parse_plan_args(&s(&["update", "--report", "r.json", "--plan=p.yaml"])),
            Some(PlanCmd::Update { .. })
        ));
        assert!(matches!(
            parse_plan_args(&s(&["list", "--date", "2026-12-18"])),
            Some(PlanCmd::List { .. })
        ));
        assert!(matches!(
            parse_plan_args(&s(&[
                "set",
                "eu-gdpr/A22",
                "--owner",
                "Sam",
                "--reviewer=Dana",
                "--plan",
                "p.yaml"
            ])),
            Some(PlanCmd::Set { .. })
        ));
        assert!(matches!(
            parse_plan_args(&s(&["export", "--format", "github", "-o", "i.json"])),
            Some(PlanCmd::Export { .. })
        ));
        assert!(matches!(
            parse_plan_args(&s(&[
                "sync-github",
                "--repo",
                "o/r",
                "--label",
                "a b",
                "--token-env",
                "TOK",
                "--apply"
            ])),
            Some(PlanCmd::SyncGithub { apply: true, .. })
        ));
    }

    #[test]
    fn rejects_ambiguous_or_incomplete_plan_args() {
        for args in [
            &[][..],
            &["--help"][..],
            &["update"][..],
            &["update", "--report", "r", "--report", "r2"][..],
            &["update", "--report", "r", "--bogus"][..],
            &["list", "extra"][..],
            &["set", "--owner", "Sam"][..],
            &["set", "a", "b"][..],
            &["export", "--format", "xml"][..],
            &["export", "-o", "a", "--out", "b"][..],
            &["sync-github", "--repo", "../etc"][..],
            &["sync-github", "--repo", "o/r", "--apply", "--apply"][..],
            &["plan", "--plan", "x"][..],
        ] {
            if args == ["--help"] {
                assert!(parse_plan_args(&s(args)).is_none());
            } else {
                // sync-github repo name validity is checked later, parsing itself accepts it
                let parsed = parse_plan_args(&s(args));
                if args.last() == Some(&"../etc") {
                    assert!(parsed.is_some());
                } else {
                    assert!(parsed.is_none(), "{args:?}");
                }
            }
        }
    }

    #[test]
    fn formats_json_like_python() {
        let value = serde_json::json!({
            "a": "café\n",
            "b": [1, true, null],
            "c": [],
            "d": {}
        });
        assert_eq!(
            py_json_pretty(&value),
            "{\n  \"a\": \"café\\n\",\n  \"b\": [\n    1,\n    true,\n    null\n  ],\n  \"c\": [],\n  \"d\": {}\n}"
        );
        assert_eq!(
            py_json_default(&serde_json::json!({"x": "café", "y": ["a", null]})),
            "{\"x\": \"caf\\u00e9\", \"y\": [\"a\", null]}"
        );
    }
}
