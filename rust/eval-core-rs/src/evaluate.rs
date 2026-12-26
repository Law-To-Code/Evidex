//! Evaluator: runs a pack's Rego rules via OPA and combines decisions with checks,
//! mirroring `src/evidex/eval/__init__.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use core_data_rs::{
    COUNTRIES, NOTICE_ITEMS, READER_BLIND_SPOTS, check_question, country_label, describe_check,
};
use history_rs::sha256_of;
use record_files_rs::date::{Date, parse_date_iso};
use serde_json::{Map, Value, json};
use validation_rs::bundle::inventory_hash_matches;

use crate::facts::{NOT_RUN, UNCLEAR, build_facts, run_checks};
use crate::packs::{
    is_draft, is_signed_off, law_status, other_versions, pack_currency, regime_summary, rego_path,
};
use crate::report_ids::add_ids;
use crate::{EVIDEX_VERSION, READING_RULES};

/// OPA built-in functions a rule pack may not use.
pub const BLOCKED_BUILTINS: &[&str] = &["http.send", "net.lookup_ip_addr", "opa.runtime"];

#[derive(Debug, Clone)]
pub enum EvalError {
    OpaMissing(String),
    Evaluation(String),
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OpaMissing(m) | Self::Evaluation(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for EvalError {}

fn is_exe_file(path: &Path) -> bool {
    path.is_file()
}

fn opa_on_path() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let cwd = env::current_dir()
        .ok()
        .and_then(|d| fs::canonicalize(d).ok());
    let dirs: Vec<PathBuf> = env::split_paths(&path_var).collect();
    let on_path_canon: BTreeSet<PathBuf> = dirs
        .iter()
        .filter(|d| !d.as_os_str().is_empty())
        .filter_map(|d| fs::canonicalize(d).ok())
        .collect();
    let names: &[&str] = if cfg!(windows) {
        &["opa.exe", "opa"]
    } else {
        &["opa"]
    };
    for dir in &dirs {
        for name in names {
            let candidate = dir.join(name);
            if !is_exe_file(&candidate) {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if !matches!(
                    candidate
                        .metadata()
                        .map(|m| m.permissions().mode() & 0o111 != 0),
                    Ok(true)
                ) {
                    continue;
                }
            }
            let folder = fs::canonicalize(&candidate)
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf));
            if let (Some(c), Some(f)) = (&cwd, &folder)
                && f == c
                && !on_path_canon.contains(f)
            {
                continue;
            }
            return Some(candidate);
        }
    }
    None
}

pub fn find_opa(explicit: Option<&str>) -> Result<PathBuf, EvalError> {
    let explicit = explicit.filter(|s| !s.is_empty());
    let saved = crate::setup::opa_install_path();
    let env_opa = env::var_os("EVIDEX_OPA")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let path_opa = opa_on_path();
    let candidates: [Option<PathBuf>; 4] =
        [explicit.map(PathBuf::from), env_opa, path_opa, Some(saved)];
    for c in candidates.into_iter().flatten() {
        if c.is_file() {
            return Ok(c);
        }
    }
    if let Some(exp) = explicit {
        return Err(EvalError::OpaMissing(format!(
            "There is no OPA program at {exp}. Check the path you gave with --opa."
        )));
    }
    Err(EvalError::OpaMissing(
        "OPA (Open Policy Agent), the program that runs the rules, was not found. Run `evidex get-opa` to download it. Or install OPA 1.x yourself and put it on PATH, pass --opa PATH, or set EVIDEX_OPA.".to_string(),
    ))
}

const OPA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn run_command_with_timeout(
    mut cmd: Command,
    stdin_data: Option<&[u8]>,
    timeout: std::time::Duration,
    context: &str,
) -> Result<std::process::Output, EvalError> {
    use std::io::Read as _;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| EvalError::Evaluation(format!("{context}: {e}")))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(data)
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(EvalError::Evaluation(format!(
            "{context}: failed writing input: {e}"
        )));
    }
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(EvalError::Evaluation(format!(
                        "{context}: timed out after {} seconds",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(EvalError::Evaluation(format!("{context}: {e}"))),
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

pub fn opa_version(binary: &Path) -> Option<String> {
    let mut cmd = Command::new(binary);
    cmd.arg("version");
    let out =
        run_command_with_timeout(cmd, None, std::time::Duration::from_secs(10), "OPA version")
            .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("Version:") {
            let ver = rest.split_whitespace().next()?;
            return Some(ver.to_string());
        }
    }
    None
}

struct TempCapabilities {
    path: PathBuf,
}

impl Drop for TempCapabilities {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_temp_file_exclusive(
    dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<(PathBuf, fs::File), EvalError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    for _ in 0..32 {
        let mut rand_bytes = [0u8; 8];
        getrandom::getrandom(&mut rand_bytes)
            .map_err(|e| EvalError::Evaluation(format!("random temp name: {e}")))?;
        let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = dir.join(format!("{prefix}{hex}{suffix}"));
        match opts.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(EvalError::Evaluation(format!("create temp file: {e}"))),
        }
    }
    Err(EvalError::Evaluation(
        "could not create unique temporary capabilities file".to_string(),
    ))
}

fn write_capabilities(opa: &Path) -> Result<TempCapabilities, EvalError> {
    let mut cmd = Command::new(opa);
    cmd.args(["capabilities", "--current"]);
    let out = run_command_with_timeout(
        cmd,
        None,
        OPA_TIMEOUT,
        "OPA could not list its capabilities",
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(EvalError::Evaluation(format!(
            "OPA could not list its capabilities: {}",
            stderr.trim()
        )));
    }
    let mut caps: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| EvalError::Evaluation(format!("OPA capabilities JSON invalid: {e}")))?;
    if let Some(builtins) = caps.get_mut("builtins").and_then(Value::as_array_mut) {
        builtins.retain(|b| {
            b.get("name")
                .and_then(Value::as_str)
                .is_none_or(|n| !BLOCKED_BUILTINS.contains(&n))
        });
    }
    let body = serde_json::to_vec(&caps)
        .map_err(|e| EvalError::Evaluation(format!("OPA capabilities serialize: {e}")))?;
    let (path, mut file) =
        create_temp_file_exclusive(&env::temp_dir(), "evidex-opa-capabilities-", ".json")?;
    if let Err(e) = file.write_all(&body) {
        let _ = fs::remove_file(&path);
        return Err(EvalError::Evaluation(format!(
            "write OPA capabilities: {e}"
        )));
    }
    Ok(TempCapabilities { path })
}

pub fn run_rego(rego: &Path, package: &str, data: &Value, opa: &Path) -> Result<Value, EvalError> {
    let caps = write_capabilities(opa)?;
    let query = format!("data.{package}.result");
    let rego_abs = fs::canonicalize(rego).unwrap_or_else(|_| rego.to_path_buf());
    let mut cmd = Command::new(opa);
    cmd.args([
        "eval",
        "--format",
        "json",
        "--stdin-input",
        "--capabilities",
    ])
    .arg(&caps.path)
    .arg("--data")
    .arg(&rego_abs)
    .arg(&query);
    let input = serde_json::to_vec(data)
        .map_err(|e| EvalError::Evaluation(format!("serialize OPA input: {e}")))?;
    let context = format!("OPA failed on {}", rego.display());
    let output = run_command_with_timeout(cmd, Some(&input), OPA_TIMEOUT, &context)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(EvalError::Evaluation(format!(
            "OPA failed on {}: {msg}",
            rego.display()
        )));
    }
    let parsed: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| EvalError::Evaluation(format!("{} gave invalid JSON: {e}", rego.display())))?;
    parsed
        .get("result")
        .and_then(|r| r.get(0))
        .and_then(|r| r.get("expressions"))
        .and_then(|e| e.get(0))
        .and_then(|e| e.get("value"))
        .cloned()
        .ok_or_else(|| {
            EvalError::Evaluation(format!("{} gave no value for {query}", rego.display()))
        })
}

pub fn package_name(pack_id: &str) -> String {
    format!("evidex.packs.{}", pack_id.replace('-', "_"))
}

pub fn inventory_hash(inv: &Value) -> String {
    sha256_of(inv)
}

pub fn inventory_hash_matches_any(inv: &Value, recorded: &str) -> bool {
    inventory_hash_matches(inv, recorded)
}

fn in_force(pack: &Value, on: Date) -> bool {
    let meta = pack.get("pack");
    let start = meta
        .and_then(|m| m.get("effective_from"))
        .filter(|v| !v.is_null())
        .and_then(|v| parse_date_iso(&yaml_rs::py::py_str(v)));
    let end = meta
        .and_then(|m| m.get("effective_to"))
        .filter(|v| !v.is_null())
        .and_then(|v| parse_date_iso(&yaml_rs::py::py_str(v)));
    start.is_none_or(|s| s <= on) && end.is_none_or(|e| on <= e)
}

pub fn display_names(inv: &Value) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    for &(code, _) in COUNTRIES {
        names.insert(code.to_string(), country_label(code));
    }
    for item in NOTICE_ITEMS {
        names.insert(item.id.to_string(), item.text.to_string());
    }
    if let Some(cats) = inv.get("data_categories").and_then(Value::as_array) {
        for c in cats {
            if let Some(id) = c.get("id").and_then(Value::as_str) {
                names
                    .entry(id.to_string())
                    .or_insert_with(|| id.replace('_', " "));
            }
        }
    }
    names
}

const UNKNOWN_READER_NOTE: &str = "This reader has no published list of what it cannot see, so treat anything it did not report as unknown, not as absent.";

pub fn blind_spots_for(collectors: &[String]) -> Vec<Value> {
    if collectors.is_empty() {
        return vec![json!({
            "reader": "none",
            "name": "No reader ran",
            "cannot_see": [
                "anything in the system's files: no reader looked at code, schemas, databases or infrastructure, so every fact comes from the inventory as it was written by hand"
            ]
        })];
    }
    let ran: BTreeSet<&str> = collectors.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for reader in ran {
        if let Some(b) = READER_BLIND_SPOTS.iter().find(|b| b.reader == reader) {
            out.push(json!({
                "reader": b.reader,
                "name": b.name,
                "cannot_see": b.cannot_see,
            }));
        } else {
            out.push(json!({
                "reader": reader,
                "name": reader,
                "cannot_see": [UNKNOWN_READER_NOTE],
            }));
        }
    }
    out
}

pub fn checks_a_failure_touches(reader: &str) -> BTreeSet<String> {
    let patterns: &[&str] = READER_BLIND_SPOTS
        .iter()
        .find(|b| b.reader == reader)
        .map_or(&["*"], |b| b.if_it_fails);
    let mut out = BTreeSet::new();
    for &pat in patterns {
        if pat == "*" {
            for c in core_data_rs::CHECKS {
                out.insert(c.id.to_string());
            }
        } else if pat.ends_with('.') {
            for c in core_data_rs::CHECKS {
                if c.id.starts_with(pat) {
                    out.insert(c.id.to_string());
                }
            }
        } else if core_data_rs::CHECKS.iter().any(|c| c.id == pat) {
            out.insert(pat.to_string());
        }
    }
    out
}

pub fn shaky_checks(inv: &Value) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(failures) = inv
        .get("coverage")
        .and_then(|c| c.get("read_failures"))
        .and_then(Value::as_array)
    {
        for f in failures {
            let Some(reader) = f.get("reader").and_then(Value::as_str) else {
                continue;
            };
            for check_id in checks_a_failure_touches(reader) {
                out.entry(check_id).or_default().insert(reader.to_string());
            }
        }
    }
    out.into_iter()
        .map(|(k, s)| (k, s.into_iter().collect()))
        .collect()
}

fn base_finding(rule: &Value, law: &str, signed: bool) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "rule_id".into(),
        rule.get("id").cloned().unwrap_or(Value::Null),
    );
    m.insert("law".into(), Value::String(law.to_string()));
    m.insert(
        "article".into(),
        rule.get("citation")
            .and_then(|c| c.get("article"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    m.insert(
        "core_obligation".into(),
        rule.get("core_obligation").cloned().unwrap_or(Value::Null),
    );
    m.insert(
        "citation_status".into(),
        rule.get("citation")
            .and_then(|c| c.get("verified"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    m.insert("pack_signed_off".into(), Value::Bool(signed));
    m
}

fn build_evidence(
    check_ids: &[String],
    checks: &BTreeMap<String, Value>,
    about: Option<&BTreeSet<String>>,
) -> Vec<Value> {
    let mut seen: BTreeMap<(String, Option<String>), usize> = BTreeMap::new();
    let mut out: Vec<Value> = Vec::new();
    for cid in check_ids {
        let Some(chk) = checks.get(cid) else {
            continue;
        };
        let outcome = chk.get("outcome").and_then(Value::as_str).unwrap_or("");
        let Some(evs) = chk.get("evidence").and_then(Value::as_array) else {
            continue;
        };
        for e in evs {
            let fact_id = e.get("fact_id").and_then(Value::as_str).map(str::to_string);
            if let Some(about_set) = about
                && !fact_id.as_deref().is_some_and(|f| about_set.contains(f))
            {
                continue;
            }
            let note = e
                .get("note")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let mut line = describe_check(cid, outcome);
            if let Some(n) = note {
                if let Some(stripped) = line.strip_suffix('.') {
                    line = format!("{stripped} ({n}).");
                } else {
                    line = format!("{line} ({n}).");
                }
            }
            let locator = e
                .get("locator")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let key = (locator, fact_id);
            if let Some(&idx) = seen.get(&key) {
                if let Some(ex) = out[idx].get("excerpt").and_then(Value::as_str)
                    && !ex.contains(&line)
                {
                    let combined = format!("{ex} {line}");
                    out[idx]
                        .as_object_mut()
                        .unwrap()
                        .insert("excerpt".into(), Value::String(combined));
                }
                continue;
            }
            let mut entry = Map::new();
            if let Some(obj) = e.as_object() {
                for (k, v) in obj {
                    if k != "note" && !v.is_null() {
                        entry.insert(k.clone(), v.clone());
                    }
                }
            }
            entry.insert("excerpt".into(), Value::String(line));
            seen.insert(key, out.len());
            out.push(Value::Object(entry));
        }
    }
    if about.is_some() && out.is_empty() {
        return build_evidence(check_ids, checks, None);
    }
    out
}

fn to_review(mut finding: Map<String, Value>, rule: &Value, reason: String) -> Map<String, Value> {
    let rq = rule
        .get("evaluate")
        .and_then(|e| e.get("review_question"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("What does a lawyer conclude on these facts?");
    finding.insert("result".into(), Value::String("needs_review".into()));
    finding.insert("gap".into(), Value::Null);
    finding.insert("review_question".into(), Value::String(rq.to_string()));
    finding.insert("review_reasons".into(), json!([reason]));
    finding
}

fn combine_inner(
    rule: &Value,
    decision: &Value,
    checks: &BTreeMap<String, Value>,
    law: &str,
    signed: bool,
) -> Map<String, Value> {
    let eval_obj = rule.get("evaluate").and_then(Value::as_object);
    let mut base = base_finding(rule, law, signed);
    let rule_checks: Vec<String> = rule
        .get("checks")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let outcome_of = |cid: &str| -> &str {
        checks
            .get(cid)
            .and_then(|c| c.get("outcome"))
            .and_then(Value::as_str)
            .unwrap_or(NOT_RUN)
    };
    let not_run: Vec<&String> = rule_checks
        .iter()
        .filter(|c| outcome_of(c) == NOT_RUN)
        .collect();
    let unclear: Vec<&String> = rule_checks
        .iter()
        .filter(|c| outcome_of(c) == UNCLEAR)
        .collect();
    base.insert(
        "checks".into(),
        Value::Array(
            rule_checks
                .iter()
                .map(|c| json!({ "id": c, "outcome": outcome_of(c) }))
                .collect(),
        ),
    );
    let cov_note = if !not_run.is_empty() {
        let qs: Vec<&str> = not_run.iter().map(|c| check_question(c)).collect();
        Value::String(format!("This version cannot check yet: {}", qs.join(" ")))
    } else {
        Value::Null
    };
    base.insert("coverage_note".into(), cov_note);

    let applies = decision
        .get("applies")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !applies {
        base.insert("result".into(), Value::String("not_applicable".into()));
        base.insert("evidence".into(), json!([]));
        base.insert(
            "not_applicable_reason".into(),
            decision
                .get("not_applicable_reason")
                .cloned()
                .unwrap_or(Value::Null),
        );
        return base;
    }

    let gaps: Vec<String> = decision
        .get("gaps")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut review: Vec<String> = decision
        .get("review")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let failed_on: Vec<String> = decision
        .get("failed_on")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !failed_on.is_empty() {
        let unconfirmed: Vec<&String> = failed_on
            .iter()
            .filter(|c| {
                !checks
                    .get(c.as_str())
                    .and_then(|v| v.get("confirmed"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .collect();
        if unconfirmed.is_empty() {
            let about: Option<BTreeSet<String>> = decision
                .get("about")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                });
            let gap_text = if !gaps.is_empty() {
                gaps.join(" ")
            } else {
                eval_obj
                    .and_then(|e| e.get("gap"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("The rule's failure condition holds.")
                    .to_string()
            };
            base.insert("result".into(), Value::String("failed".into()));
            base.insert(
                "evidence".into(),
                Value::Array(build_evidence(&failed_on, checks, about.as_ref())),
            );
            base.insert("gap".into(), Value::String(gap_text));
            base.insert("review_question".into(), Value::Null);
            base.insert("review_reasons".into(), json!(review));
            return base;
        }
        let qs: Vec<&str> = unconfirmed.iter().map(|c| check_question(c)).collect();
        review.insert(
            0,
            format!(
                "This would be a failure, but it rests on findings nobody has confirmed yet: {}",
                qs.join(" ")
            ),
        );
    }

    let passed_on: Vec<String> = decision
        .get("passed_on")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let has_passed_if = eval_obj.is_some_and(|e| e.contains_key("passed_if"));
    if has_passed_if
        && !passed_on.is_empty()
        && review.is_empty()
        && unclear.is_empty()
        && not_run.is_empty()
    {
        base.insert("result".into(), Value::String("passed".into()));
        base.insert(
            "evidence".into(),
            Value::Array(build_evidence(&passed_on, checks, None)),
        );
        base.insert("gap".into(), Value::Null);
        base.insert("review_question".into(), Value::Null);
        return base;
    }

    if review.is_empty() {
        let mut open_checks: Vec<&String> = Vec::with_capacity(unclear.len() + not_run.len());
        open_checks.extend(unclear);
        open_checks.extend(not_run);
        if !open_checks.is_empty() {
            let qs: Vec<&str> = open_checks.iter().map(|c| check_question(c)).collect();
            review.push(format!(
                "The tool could not answer these questions: {}",
                qs.join(" ")
            ));
        }
    }
    let gap_val = if !gaps.is_empty() {
        Value::String(gaps.join(" "))
    } else {
        Value::Null
    };
    let rq = eval_obj
        .and_then(|e| e.get("review_question"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("What does a lawyer conclude on these facts?");
    base.insert("result".into(), Value::String("needs_review".into()));
    base.insert(
        "evidence".into(),
        Value::Array(build_evidence(&rule_checks, checks, None)),
    );
    base.insert("gap".into(), gap_val);
    base.insert("review_question".into(), Value::String(rq.to_string()));
    base.insert("review_reasons".into(), json!(review));
    base
}

pub fn combine(
    rule: &Value,
    decision: &Value,
    checks: &BTreeMap<String, Value>,
    law: &str,
    signed: bool,
    shaky: &BTreeMap<String, Vec<String>>,
    draft: bool,
) -> Value {
    let mut finding = combine_inner(rule, decision, checks, law, signed);
    if let Some(cards) = rule.get("cards")
        && yaml_rs::py::is_truthy(cards)
    {
        finding.insert("cards".into(), cards.clone());
    }
    if finding.get("result").and_then(Value::as_str) == Some("not_applicable") {
        return Value::Object(finding);
    }
    let not_assessed: Vec<Value> = rule
        .get("does_not_assess")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    finding.insert("not_assessed".into(), Value::Array(not_assessed));

    let mut readers: BTreeSet<String> = BTreeSet::new();
    if let Some(rchecks) = rule.get("checks").and_then(Value::as_array) {
        for c in rchecks {
            if let Some(cid) = c.as_str()
                && let Some(rs) = shaky.get(cid)
            {
                for r in rs {
                    readers.insert(r.clone());
                }
            }
        }
    }
    if finding.get("result").and_then(Value::as_str) == Some("passed") && !readers.is_empty() {
        let list: Vec<String> = readers.into_iter().collect();
        finding = to_review(
            finding,
            rule,
            format!(
                "This would pass, but a reader could not read part of the system ({}), so the pass could rest on what it missed. The read failures are listed in the report.",
                list.join(", ")
            ),
        );
    }
    if draft {
        match finding.get("result").and_then(Value::as_str) {
            Some("passed") => {
                finding = to_review(finding, rule, crate::packs::DRAFT_REASON.to_string());
            }
            Some("failed") => {
                let g = finding
                    .get("gap")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                finding.insert(
                    "gap".into(),
                    Value::String(format!("Against the draft text: {g}")),
                );
            }
            _ => {
                let mut reasons: Vec<Value> = finding
                    .get("review_reasons")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                reasons.push(Value::String(crate::packs::DRAFT_REASON.to_string()));
                finding.insert("review_reasons".into(), Value::Array(reasons));
            }
        }
        finding.insert("against_draft".into(), Value::Bool(true));
    }
    Value::Object(finding)
}

pub fn evaluate_pack(
    inv: &Value,
    pack: &Value,
    pack_path: &Path,
    opa: &Path,
) -> Result<(Value, Vec<Value>, BTreeSet<String>), EvalError> {
    let pack_id = pack
        .get("pack")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let rego = rego_path(pack, pack_path)
        .map_err(EvalError::Evaluation)?
        .filter(|p| p.is_file())
        .ok_or_else(|| {
            EvalError::Evaluation(format!("pack {pack_id} has no Rego file (pack.rego)"))
        })?;
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(cls_map) = pack.get("category_classes").and_then(Value::as_object) {
        for (k, v) in cls_map {
            let list = v
                .get("categories")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            classes.insert(k.clone(), list);
        }
    }
    let facts = build_facts(inv);
    let checks = run_checks(&facts, &classes);
    let mut rules_param = Map::new();
    let rules = pack
        .get("rules")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for r in rules {
        if let Some(rid) = r.get("id").and_then(Value::as_str) {
            let params = r
                .get("parameters")
                .filter(|v| yaml_rs::py::is_truthy(v))
                .cloned()
                .unwrap_or_else(|| json!({}));
            rules_param.insert(rid.to_string(), json!({ "parameters": params }));
        }
    }
    let rego_input = json!({
        "facts": facts,
        "checks": checks,
        "rules": Value::Object(rules_param),
        "classes": classes,
        "names": display_names(inv),
    });
    let out = run_rego(&rego, &package_name(pack_id), &rego_input, opa)?;
    let decisions = out.get("rules").and_then(Value::as_object);
    let mut scope_map = Map::new();
    scope_map.insert("pack".into(), Value::String(pack_id.to_string()));
    if let Some(sc) = out.get("scope").and_then(Value::as_object) {
        for (k, v) in sc {
            scope_map.insert(k.clone(), v.clone());
        }
    }
    let scope_applies = scope_map
        .get("applies")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let scope_reason = scope_map
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let signed = is_signed_off(pack);
    let shaky = shaky_checks(inv);
    let draft = is_draft(pack);
    let mut findings = Vec::with_capacity(rules.len());
    let mut not_run = BTreeSet::new();

    for rule in rules {
        let rid = rule.get("id").and_then(Value::as_str).unwrap_or("");
        let decision = decisions.and_then(|d| d.get(rid)).ok_or_else(|| {
            EvalError::Evaluation(format!(
                "{} gives no decision for rule {rid}",
                rego.display()
            ))
        })?;
        let mut finding = combine(rule, decision, &checks, pack_id, signed, &shaky, draft);
        if scope_applies == "no" {
            let mut b = base_finding(rule, pack_id, signed);
            b.insert("result".into(), Value::String("not_applicable".into()));
            b.insert("evidence".into(), json!([]));
            b.insert(
                "not_applicable_reason".into(),
                Value::String(format!("The law does not apply: {scope_reason}")),
            );
            finding = Value::Object(b);
        } else if scope_applies == "needs_review" {
            let note = "Whether this law applies at all is still open; see the scope decision.";
            let existing = finding
                .get("coverage_note")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let combined = match existing {
                Some(ex) => format!("{note} {ex}"),
                None => note.to_string(),
            };
            finding
                .as_object_mut()
                .unwrap()
                .insert("coverage_note".into(), Value::String(combined));
        }
        if let Some(rc) = rule.get("checks").and_then(Value::as_array) {
            for c in rc {
                if let Some(cid) = c.as_str()
                    && checks
                        .get(cid)
                        .and_then(|v| v.get("outcome"))
                        .and_then(Value::as_str)
                        == Some(NOT_RUN)
                {
                    not_run.insert(cid.to_string());
                }
            }
        }
        findings.push(finding);
    }

    Ok((Value::Object(scope_map), findings, not_run))
}

pub fn evaluate(
    inv: &Value,
    packs: &[(Value, PathBuf)],
    on: Option<Date>,
    opa: Option<&str>,
    max_source_age: Option<i64>,
) -> Result<Value, EvalError> {
    let run_date = on.unwrap_or_else(record_files_rs::date::today);
    let binary = find_opa(opa)?;
    let mut scopes = Vec::new();
    let mut findings = Vec::new();
    let mut not_run = BTreeSet::new();
    for (pack, path) in packs {
        let pid = pack
            .get("pack")
            .and_then(|p| p.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !in_force(pack, run_date) {
            return Err(EvalError::Evaluation(format!(
                "pack {pid} is not in force on {}",
                run_date.isoformat()
            )));
        }
        let (scope, mut rows, missed) = evaluate_pack(inv, pack, path, &binary)?;
        scopes.push(scope);
        for row in &mut rows {
            add_ids(row);
        }
        findings.extend(rows);
        not_run.extend(missed);
    }

    let mut summary: Map<String, Value> = Map::new();
    for f in &findings {
        let law = f.get("law").and_then(Value::as_str).unwrap_or("");
        let res = f.get("result").and_then(Value::as_str).unwrap_or("");
        let entry = summary.entry(law.to_string()).or_insert_with(|| {
            json!({
                "passed": 0,
                "failed": 0,
                "needs_review": 0,
                "not_applicable": 0,
            })
        });
        if let Some(obj) = entry.as_object_mut() {
            let cur = obj.get(res).and_then(Value::as_u64).unwrap_or(0);
            obj.insert(res.to_string(), json!(cur + 1));
        }
    }

    let packs_meta: Vec<Value> = packs
        .iter()
        .map(|(p, path)| {
            let meta = p.get("pack");
            let id = meta
                .and_then(|m| m.get("id"))
                .cloned()
                .unwrap_or(Value::Null);
            let vot = meta
                .and_then(|m| m.get("version_of_text"))
                .cloned()
                .unwrap_or(Value::Null);
            let sign_off = if is_signed_off(p) {
                "signed_off"
            } else {
                "not_signed_off"
            };
            let others = other_versions(path);
            let currency = pack_currency(p, run_date, max_source_age, &others);
            let status = law_status(p, run_date);
            json!({
                "id": id,
                "version_of_text": vot,
                "sign_off_status": sign_off,
                "currency": currency,
                "law_status": status,
            })
        })
        .collect();

    let mut system = Map::new();
    if let Some(sys) = inv.get("system").and_then(Value::as_object) {
        for (k, v) in sys {
            system.insert(k.clone(), Value::String(yaml_rs::py::py_str(v)));
        }
    }

    let cov = inv.get("coverage");
    let collectors: Vec<String> = cov
        .and_then(|c| c.get("collectors_run"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut report = Map::new();
    report.insert("reading_rules".into(), json!(READING_RULES));
    report.insert(
        "run".into(),
        json!({
            "tool_version": EVIDEX_VERSION,
            "packs": packs_meta,
            "inventory_hash": inventory_hash(inv),
            "date": run_date.isoformat(),
        }),
    );
    report.insert("system".into(), Value::Object(system));
    report.insert("scope_decisions".into(), Value::Array(scopes));
    report.insert("findings".into(), Value::Array(findings));
    report.insert(
        "coverage".into(),
        json!({
            "not_seen": cov.and_then(|c| c.get("not_seen")).cloned().unwrap_or_else(|| json!([])),
            "open_questions": cov.and_then(|c| c.get("open_questions")).cloned().unwrap_or_else(|| json!([])),
            "checks_not_run": not_run.into_iter().collect::<Vec<_>>(),
            "blind_spots": blind_spots_for(&collectors),
            "scans": cov.and_then(|c| c.get("scans")).cloned().unwrap_or_else(|| json!([])),
            "read_failures": cov.and_then(|c| c.get("read_failures")).cloned().unwrap_or_else(|| json!([])),
        }),
    );
    report.insert("summary_by_law".into(), Value::Object(summary));

    if let Some(wc) = inv.get("web_checks")
        && yaml_rs::py::is_truthy(wc)
    {
        report.insert("web_checks".into(), wc.clone());
    }
    let mut laws = Map::new();
    for (p, _) in packs {
        if let Some(reg) = regime_summary(p)
            && let Some(pid) = p
                .get("pack")
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
        {
            laws.insert(pid.to_string(), reg);
        }
    }
    if !laws.is_empty() {
        report.insert("laws".into(), Value::Object(laws));
    }
    let mut renames = Vec::new();
    for (p, _) in packs {
        let pid = p
            .get("pack")
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(list) = p.get("renamed_rules").and_then(Value::as_array) {
            for r in list {
                let mut entry = Map::new();
                entry.insert("law".into(), Value::String(pid.to_string()));
                entry.insert("from".into(), r.get("from").cloned().unwrap_or(Value::Null));
                entry.insert("to".into(), r.get("to").cloned().unwrap_or(Value::Null));
                entry.insert(
                    "date".into(),
                    Value::String(r.get("date").map(yaml_rs::py::py_str).unwrap_or_default()),
                );
                if let Some(reason) = r.get("reason")
                    && yaml_rs::py::is_truthy(reason)
                {
                    entry.insert("reason".into(), reason.clone());
                }
                renames.push(Value::Object(entry));
            }
        }
    }
    if !renames.is_empty() {
        report.insert("renamed_rules".into(), Value::Array(renames));
    }

    let out = Value::Object(report);
    if !validation_rs::report::is_valid_report(&out) {
        return Err(EvalError::Evaluation(
            "generated report does not match the report schema".to_string(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaky_checks_expands_wildcard_prefix_and_unknown() {
        let all_checks: BTreeSet<String> = core_data_rs::CHECKS
            .iter()
            .map(|c| c.id.to_string())
            .collect();
        let unknown = checks_a_failure_touches("nonexistent_reader_xyz");
        assert_eq!(unknown, all_checks);
        let mut saw_nonempty = false;
        for b in READER_BLIND_SPOTS {
            let got = checks_a_failure_touches(b.reader);
            assert!(
                !got.is_empty(),
                "reader {} should touch at least one check",
                b.reader
            );
            saw_nonempty = true;
        }
        assert!(saw_nonempty);
    }
}
