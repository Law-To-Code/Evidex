//! Automated pipeline settings, comparison, reporting, and orchestration,
//! mirroring `src/evidex/run*.py`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use discover_rs::questions::{Question, finding_statements, guess_statements, questions_document};
use record_files_rs::acceptances::{
    acceptance_warnings, apply_acceptances, is_accepted, load_acceptances,
};
use record_files_rs::date::{Date, parse_date_iso};
use record_files_rs::duties::{apply_duties, load_duties};
use record_files_rs::imports::{apply_imports, load_imports};
use record_files_rs::retention::{apply_schedule, load_schedule, summary_lines};
use serde_json::{Map, Value, json};
use yaml_rs::{DumpOptions, dump_yaml, load_document, load_yaml};

use crate::bundle::{BundleRequest, load_signing_key, make_bundle, public_hex};
use crate::evaluate::{EvalError, evaluate, find_opa};
use crate::packs::load_pack;
use crate::setup::default_pack;
use crate::{EVIDEX_VERSION, format_json_pretty};

pub const FORMAT: i64 = 1;
pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_PERSON: u8 = 2;
pub const EXIT_WORSE: u8 = 3;

pub const FAIL_ON: &[&str] = &["new-failures", "worse", "any-change", "failures", "never"];
pub const QUESTIONS: &[&str] = &["any", "new"];
pub const SOURCE_LISTS: &[&str] = &[
    "ddl",
    "sqlite",
    "models",
    "code",
    "iac",
    "ui",
    "postgres",
    "postgres_env",
    "sites",
];
pub const SOURCE_KEYS: &[&str] = &[
    "ddl",
    "sqlite",
    "models",
    "code",
    "iac",
    "ui",
    "postgres",
    "postgres_env",
    "sites",
    "store",
    "sample",
    "detector",
    "spacy_model",
    "site_delay",
    "site_pages",
    "site_ca",
];
pub const TOP_KEYS: &[&str] = &[
    "evidex_run",
    "system",
    "root",
    "sources",
    "answers",
    "packs",
    "date",
    "output",
    "baseline",
    "fail_on",
    "questions",
    "signing",
    "acceptances",
    "imports",
    "retention",
    "duties",
];
pub const SIGNING_KEYS: &[&str] = &["key_env", "key_file", "required"];
pub const ACCEPTANCE_STATES: &[&str] = &[
    "accepted",
    "expired",
    "lapsed",
    "not_yet_given",
    "not_needed",
    "no_such_rule",
    "duplicate",
];
pub const NEEDS_A_PERSON: &[&str] = &["expired", "lapsed", "not_yet_given", "duplicate"];

pub fn status_text(status: u8) -> &'static str {
    match status {
        EXIT_OK => "done, nothing needs a person",
        EXIT_PERSON => "a person needs to answer or confirm something",
        EXIT_WORSE => "stopped by fail_on",
        _ => "failed",
    }
}

#[derive(Debug, Clone)]
pub struct RunSources {
    pub ddl: Vec<String>,
    pub sqlite: Vec<String>,
    pub models: Vec<String>,
    pub code: Vec<String>,
    pub iac: Vec<String>,
    pub ui: Vec<String>,
    pub postgres: Vec<String>,
    pub postgres_env: Vec<String>,
    pub sites: Vec<String>,
    pub store: Option<String>,
    pub sample: i64,
    pub detector: String,
    pub spacy_model: Option<String>,
    pub site_delay: f64,
    pub site_pages: i64,
    pub site_ca: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RunSettings {
    pub path: PathBuf,
    pub text: String,
    pub name: String,
    pub version: Option<String>,
    pub root: PathBuf,
    pub sources: RunSources,
    pub answers: Vec<PathBuf>,
    pub acceptances: Vec<PathBuf>,
    pub imports: Option<PathBuf>,
    pub packs: Vec<PathBuf>,
    pub date: Option<Date>,
    pub output: PathBuf,
    pub baseline: Option<PathBuf>,
    pub fail_on: String,
    pub questions: String,
    pub key_env: Option<String>,
    pub key_file: Option<PathBuf>,
    pub sign_required: bool,
    pub retention: Option<PathBuf>,
    pub duties: Option<PathBuf>,
}

impl RunSettings {
    pub fn live(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.sources.postgres {
            out.push(format!("PostgreSQL {c}"));
        }
        for n in &self.sources.postgres_env {
            out.push(format!("PostgreSQL from ${n}"));
        }
        for u in &self.sources.sites {
            out.push(format!("website {u}"));
        }
        out
    }

    pub fn has_file_sources(&self) -> bool {
        !self.sources.ddl.is_empty()
            || !self.sources.sqlite.is_empty()
            || !self.sources.models.is_empty()
            || !self.sources.code.is_empty()
            || !self.sources.iac.is_empty()
            || !self.sources.ui.is_empty()
    }
}

fn is_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn looks_secret_key(k: &str) -> bool {
    let low = k.to_lowercase();
    if low.ends_with("pass")
        || low.ends_with("password")
        || low.ends_with("passwd")
        || low.ends_with("passphrase")
    {
        return true;
    }
    low.contains("secret")
        || low.contains("token")
        || low.contains("private")
        || low.contains("credential")
        || low.contains("api_key")
        || low.contains("apikey")
}

fn password_in_conn(conn: &str) -> bool {
    let low = conn.to_lowercase();
    for key in ["password", "sslpassword"] {
        let mut from = 0;
        while let Some(rel) = low[from..].find(key) {
            let at = from + rel;
            let before_ok = at == 0 || low.as_bytes()[at - 1].is_ascii_whitespace();
            let after = low[at + key.len()..].trim_start();
            if before_ok && after.starts_with('=') {
                return true;
            }
            from = at + key.len();
        }
    }
    if let Some((_, rest)) = conn.split_once("://") {
        let auth = rest.split('/').next().unwrap_or(rest);
        if let Some((userinfo, _)) = auth.split_once('@')
            && userinfo.contains(':')
            && !userinfo.chars().any(char::is_whitespace)
        {
            return true;
        }
    }
    false
}

fn no_secrets(node: &Value, where_: &str, path: &str) -> Result<(), String> {
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                let here = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let empty = match v {
                    Value::Null => true,
                    Value::String(s) => s.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    _ => false,
                };
                if looks_secret_key(k) && !empty {
                    return Err(format!(
                        "{where_}: {here}: the run settings must not hold passwords or keys. Put the secret in an environment variable (a CI secret) and name the variable instead"
                    ));
                }
                no_secrets(v, where_, &here)?;
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                no_secrets(v, where_, &format!("{path}[{i}]"))?;
            }
        }
        Value::String(s) if s.contains("PRIVATE KEY-----") => {
            return Err(format!(
                "{where_}: {path}: holds a private key. Put it in a CI secret and use signing.key_env"
            ));
        }
        _ => {}
    }
    Ok(())
}

fn check_known(obj: &Map<String, Value>, keys: &[&str], where_: &str) -> Result<(), String> {
    let mut unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !keys.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(format!(
            "{where_}: unknown setting(s) {}; use {}",
            unknown.join(", "),
            keys.join(", ")
        ));
    }
    Ok(())
}

fn parse_strings(val: Option<&Value>, where_: &str) -> Result<Vec<String>, String> {
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Err(format!("{where_}: give a list of text values"))
            } else {
                Ok(vec![t.to_string()])
            }
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for x in items {
                let Some(s) = x.as_str() else {
                    return Err(format!("{where_}: give a list of text values"));
                };
                let t = s.trim();
                if t.is_empty() {
                    return Err(format!("{where_}: give a list of text values"));
                }
                out.push(t.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("{where_}: give a list of text values")),
    }
}

fn parse_int(
    val: Option<&Value>,
    default: i64,
    where_: &str,
    low: i64,
    high: i64,
) -> Result<i64, String> {
    let Some(v) = val else {
        return Ok(default);
    };
    if v.is_boolean() {
        return Err(format!(
            "{where_}: give a whole number from {low} to {high}"
        ));
    }
    let Some(n) = v.as_i64() else {
        return Err(format!(
            "{where_}: give a whole number from {low} to {high}"
        ));
    };
    if n < low || n > high {
        return Err(format!(
            "{where_}: give a whole number from {low} to {high}"
        ));
    }
    Ok(n)
}

fn resolve_path(base: &Path, raw: &str) -> PathBuf {
    let joined = base.join(raw);
    fs::canonicalize(&joined).unwrap_or(joined)
}

pub fn load_settings(path: &Path) -> Result<RunSettings, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("{}: cannot read the run settings ({e})", path.display()))?;
    if meta.len() > 20_000_000 {
        return Err(format!(
            "{}: file is larger than 20,000,000 bytes",
            path.display()
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("{}: cannot read the run settings ({e})", path.display()))?;
    let doc = load_yaml(&text).map_err(|e| format!("{}: not valid YAML ({e})", path.display()))?;
    let Some(obj) = doc.as_object() else {
        return Err(format!(
            "{}: the run settings must be a mapping; see docs/automatic-runs.md",
            path.display()
        ));
    };
    let where_ = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("settings.yaml");
    no_secrets(&doc, where_, "")?;
    check_known(obj, TOP_KEYS, where_)?;
    if let Some(ver) = obj.get("evidex_run") {
        let is_one = match ver {
            Value::Number(n) => n.as_i64() == Some(FORMAT) || n.as_f64() == Some(FORMAT as f64),
            _ => false,
        };
        if !is_one {
            return Err(format!(
                "{where_}: evidex_run: this version of Evidex reads settings format {FORMAT}"
            ));
        }
    }
    let abs_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let base = abs_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let Some(sys) = obj.get("system").and_then(Value::as_object) else {
        return Err(format!(
            "{where_}: system: give the system's name, e.g. system: {{name: HireFlow}}"
        ));
    };
    let sys_name = sys
        .get("name")
        .filter(|v| yaml_rs::py::is_truthy(v))
        .map(yaml_rs::py::py_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if sys_name.is_empty() {
        return Err(format!(
            "{where_}: system: give the system's name, e.g. system: {{name: HireFlow}}"
        ));
    }
    check_known(sys, &["name", "version"], &format!("{where_}: system"))?;
    let version = sys
        .get("version")
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str);

    let Some(raw) = obj.get("sources").and_then(Value::as_object) else {
        return Err(format!(
            "{where_}: sources: list at least one source, e.g. sources: {{code: [app]}}"
        ));
    };
    check_known(raw, SOURCE_KEYS, &format!("{where_}: sources"))?;
    let ddl = parse_strings(raw.get("ddl"), &format!("{where_}: sources.ddl"))?;
    let sqlite = parse_strings(raw.get("sqlite"), &format!("{where_}: sources.sqlite"))?;
    let models = parse_strings(raw.get("models"), &format!("{where_}: sources.models"))?;
    let code = parse_strings(raw.get("code"), &format!("{where_}: sources.code"))?;
    let iac = parse_strings(raw.get("iac"), &format!("{where_}: sources.iac"))?;
    let ui = parse_strings(raw.get("ui"), &format!("{where_}: sources.ui"))?;
    let postgres = parse_strings(raw.get("postgres"), &format!("{where_}: sources.postgres"))?;
    let postgres_env = parse_strings(
        raw.get("postgres_env"),
        &format!("{where_}: sources.postgres_env"),
    )?;
    let sites = parse_strings(raw.get("sites"), &format!("{where_}: sources.sites"))?;
    if ddl.is_empty()
        && sqlite.is_empty()
        && models.is_empty()
        && code.is_empty()
        && iac.is_empty()
        && ui.is_empty()
        && postgres.is_empty()
        && postgres_env.is_empty()
        && sites.is_empty()
    {
        return Err(format!(
            "{where_}: sources: list at least one source (ddl, code, iac, ui, postgres, sites...)"
        ));
    }
    for conn in &postgres {
        if password_in_conn(conn) {
            return Err(format!(
                "{where_}: sources.postgres: a connection string holds a password. Keep it out of the settings: use PGPASSWORD, or postgres_env with the name of a secret variable"
            ));
        }
    }
    for name in &postgres_env {
        if !is_env_name(name) {
            return Err(format!(
                "{where_}: sources.postgres_env: {} is not an environment variable name",
                yaml_rs::py::py_repr_str(name)
            ));
        }
    }
    for url in &sites {
        let after = url.split_once("//").map_or(url.as_str(), |(_, r)| r);
        let host = after.split('/').next().unwrap_or(after);
        if host.contains('@') {
            return Err(format!(
                "{where_}: sources.sites: an address holds a user name or password; remove it"
            ));
        }
    }
    let store = raw
        .get("store")
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str);
    let sample = parse_int(
        raw.get("sample"),
        0,
        &format!("{where_}: sources.sample"),
        0,
        10_000,
    )?;
    let detector = match raw.get("detector") {
        None => "patterns".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(format!(
                "{where_}: sources.detector: use patterns or presidio"
            ));
        }
    };
    if detector != "patterns" && detector != "presidio" {
        return Err(format!(
            "{where_}: sources.detector: use patterns or presidio"
        ));
    }
    let spacy_model = raw
        .get("spacy_model")
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str);
    let site_delay = match raw.get("site_delay") {
        None => 1.0,
        Some(Value::Bool(_)) => {
            return Err(format!(
                "{where_}: sources.site_delay: give a number of seconds from 0.2 to 60"
            ));
        }
        Some(v) => v
            .as_f64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
            .filter(|d| (0.2..=60.0).contains(d))
            .ok_or_else(|| {
                format!("{where_}: sources.site_delay: give a number of seconds from 0.2 to 60")
            })?,
    };
    let site_pages = parse_int(
        raw.get("site_pages"),
        20,
        &format!("{where_}: sources.site_pages"),
        1,
        200,
    )?;
    let root_raw = obj
        .get("root")
        .filter(|v| yaml_rs::py::is_truthy(v))
        .map(yaml_rs::py::py_str)
        .unwrap_or_else(|| ".".to_string());
    let root = resolve_path(&base, &root_raw);
    if !root.is_dir() {
        return Err(format!(
            "{where_}: root: {} is not a folder",
            root.display()
        ));
    }
    let site_ca = raw
        .get("site_ca")
        .filter(|v| yaml_rs::py::is_truthy(v))
        .map(|v| {
            resolve_path(&root, &yaml_rs::py::py_str(v))
                .display()
                .to_string()
        });

    let answers: Vec<PathBuf> = parse_strings(obj.get("answers"), &format!("{where_}: answers"))?
        .into_iter()
        .map(|p| base.join(p))
        .collect();
    let acceptances: Vec<PathBuf> =
        parse_strings(obj.get("acceptances"), &format!("{where_}: acceptances"))?
            .into_iter()
            .map(|p| base.join(p))
            .collect();
    let opt_file = |key: &str, desc: &str| -> Result<Option<PathBuf>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(base.join(s.trim()))),
            Some(_) => Err(format!("{where_}: {key}: give the path of one {desc}")),
        }
    };
    let imports = opt_file("imports", "imported findings file")?;
    let retention = opt_file("retention", "retention schedule file")?;
    let duties = opt_file("duties", "periodic duties file")?;
    let packs: Vec<PathBuf> = parse_strings(obj.get("packs"), &format!("{where_}: packs"))?
        .into_iter()
        .map(|p| base.join(p))
        .collect();
    let date = match obj.get("date") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = yaml_rs::py::py_str(v);
            Some(parse_date_iso(&s).ok_or_else(|| {
                format!("{where_}: date: use YYYY-MM-DD, or leave it out to check today's law")
            })?)
        }
    };
    let fail_on = obj
        .get("fail_on")
        .map(yaml_rs::py::py_str)
        .unwrap_or_else(|| "new-failures".to_string());
    if !FAIL_ON.contains(&fail_on.as_str()) {
        return Err(format!(
            "{where_}: fail_on: use one of {}",
            FAIL_ON.join(", ")
        ));
    }
    let questions = obj
        .get("questions")
        .map(yaml_rs::py::py_str)
        .unwrap_or_else(|| "any".to_string());
    if !QUESTIONS.contains(&questions.as_str()) {
        return Err(format!(
            "{where_}: questions: use any (every open question needs a person) or new"
        ));
    }

    let (key_env, key_file, sign_required) = match obj.get("signing") {
        None | Some(Value::Null) => (None, None, false),
        Some(Value::Object(s)) => {
            check_known(s, SIGNING_KEYS, &format!("{where_}: signing"))?;
            let ke = s
                .get("key_env")
                .filter(|v| !v.is_null())
                .map(yaml_rs::py::py_str);
            if let Some(ref k) = ke
                && !is_env_name(k)
            {
                return Err(format!(
                    "{where_}: signing.key_env: {} is not an environment variable name",
                    yaml_rs::py::py_repr_str(k)
                ));
            }
            let kf = s
                .get("key_file")
                .filter(|v| yaml_rs::py::is_truthy(v))
                .map(|v| base.join(yaml_rs::py::py_str(v)));
            if ke.is_some() && kf.is_some() {
                return Err(format!(
                    "{where_}: signing: give key_env or key_file, not both"
                ));
            }
            let req = match s.get("required") {
                None => ke.is_some() || kf.is_some(),
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(format!("{where_}: signing.required: use true or false"));
                }
            };
            (ke, kf, req)
        }
        Some(_) => {
            return Err(format!("{where_}: signing: give key_env or key_file"));
        }
    };

    let output_raw = obj
        .get("output")
        .filter(|v| yaml_rs::py::is_truthy(v))
        .map(yaml_rs::py::py_str)
        .unwrap_or_else(|| "evidex-runs".to_string());
    let output = resolve_path(&base, &output_raw);
    let baseline = obj
        .get("baseline")
        .filter(|v| yaml_rs::py::is_truthy(v))
        .map(|v| resolve_path(&base, &yaml_rs::py::py_str(v)));

    Ok(RunSettings {
        path: path.to_path_buf(),
        text,
        name: sys_name,
        version,
        root,
        sources: RunSources {
            ddl,
            sqlite,
            models,
            code,
            iac,
            ui,
            postgres,
            postgres_env,
            sites,
            store,
            sample,
            detector,
            spacy_model,
            site_delay,
            site_pages,
            site_ca,
        },
        answers,
        acceptances,
        imports,
        packs,
        date,
        output,
        baseline,
        fail_on,
        questions,
        key_env,
        key_file,
        sign_required,
        retention,
        duties,
    })
}

pub fn latest_run(output: &Path, exclude: Option<&Path>) -> Option<PathBuf> {
    if !output.is_dir() {
        return None;
    }
    let excl = exclude.and_then(|p| fs::canonicalize(p).ok());
    let mut best: Option<(String, PathBuf)> = None;
    for entry in fs::read_dir(output).ok()?.flatten() {
        let folder = entry.path();
        if !folder.is_dir() {
            continue;
        }
        if excl.is_some() && fs::canonicalize(&folder).ok() == excl {
            continue;
        }
        let summary_path = folder.join("run-summary.json");
        let report_path = folder.join("report.json");
        if !summary_path.is_file() || !report_path.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&summary_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let started = val
            .get("started_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if best.as_ref().is_none_or(|(s, _)| started > *s) {
            best = Some((started, report_path));
        }
    }
    best.map(|(_, p)| p)
}

fn show_path(path: &Path) -> String {
    if let Ok(cwd) = env::current_dir()
        && let Ok(abs) = fs::canonicalize(path)
        && let Ok(rel) = abs.strip_prefix(&cwd)
    {
        return rel.display().to_string();
    }
    path.display().to_string()
}

fn count_word(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn wrap_line(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.len() + 1 + word.len() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(cur);
            cur = word.to_string();
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

pub fn answers_template(
    name: &str,
    inv: &Value,
    open_qs: &[Question],
    started_date: &str,
) -> String {
    let mut lines = vec![
        format!("# Answers a person at the company still needs to give for {name}, from the run of"),
        format!("# {started_date}. Nothing in this file counts until a person fills it in:"),
        "# 1. Write your name and role in answered_by and today's date in answered_on.".to_string(),
        "# 2. For each question you can answer, remove the # at the start of its answer lines and".to_string(),
        "#    write the real answer. The example only shows the shape. Leave out what you cannot".to_string(),
        "#    answer yet: it stays open and the next run asks again.".to_string(),
        "# 3. Save the file next to your other answers and add it under answers: in the run settings.".to_string(),
        "answered_by: \"\"".to_string(),
        "answered_on: \"\"".to_string(),
        "answers:".to_string(),
    ];
    let opts = DumpOptions {
        allow_unicode: true,
        sort_keys: false,
        width: 90,
        ..DumpOptions::default()
    };
    for q in open_qs {
        lines.push(String::new());
        lines.push(format!("  # --- {}", q.id));
        let listed = q.id == "confirm_findings" || q.id == "confirm_categories";
        for wrapped in wrap_line(&q.text, 94) {
            lines.push(format!("  # {wrapped}"));
        }
        if !listed && !q.note.is_empty() {
            for wrapped in wrap_line(&q.note, 94) {
                lines.push(format!("  # {wrapped}"));
            }
        }
        let example = if listed {
            let stmts: Vec<Value> = if q.id == "confirm_findings" {
                finding_statements(inv)
            } else {
                guess_statements(inv)
            }
            .into_iter()
            .map(|(s, _)| Value::String(s))
            .collect();
            lines.push(
                "  # Each item below is confirmed by you as written. Move any item that is wrong"
                    .to_string(),
            );
            lines.push("  # from confirm to reject. Items not listed stay open. A run ignores `none` here.".to_string());
            json!({ &q.id: { "confirm": stmts, "reject": [] } })
        } else {
            json!({ &q.id: q.example })
        };
        let dumped = dump_yaml(&example, opts);
        for line in dumped.trim_end_matches('\n').split('\n') {
            lines.push(format!("  # {line}"));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

pub fn summary_markdown(summary: &Value, open_qs: &[Question], diff: Option<&Value>) -> String {
    let e = diff_rs::md_escape;
    let sys_name = summary
        .get("system")
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let sys_ver = summary
        .get("system")
        .and_then(|s| s.get("version"))
        .and_then(Value::as_str);
    let mut header = format!("## Evidex run: {}", e(sys_name));
    if let Some(v) = sys_ver
        && !v.is_empty()
    {
        header.push(' ');
        header.push_str(&e(v));
    }
    let st_raw = summary
        .get("status_text")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut st_cap = String::new();
    let mut chars = st_raw.chars();
    if let Some(first) = chars.next() {
        for c in first.to_uppercase() {
            st_cap.push(c);
        }
        st_cap.push_str(chars.as_str());
    }
    let status = summary.get("status").and_then(Value::as_u64).unwrap_or(0);
    let started_at = summary
        .get("started_at")
        .and_then(Value::as_str)
        .unwrap_or("");
    let law_date = summary
        .get("law_date")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut lines = vec![
        header,
        String::new(),
        format!(
            "**{}** (exit {status}). Run started {}; law checked as on {}.",
            e(&st_cap),
            e(started_at),
            e(law_date)
        ),
        String::new(),
        "| Law | Failed | Need review | Passed | Do not apply |".to_string(),
        "|---|---|---|---|---|".to_string(),
    ];
    if let Some(sbl) = summary.get("summary_by_law").and_then(Value::as_object) {
        for (law, c) in sbl {
            lines.push(format!(
                "| {} | {} | {} | {} | {} |",
                e(law),
                c.get("failed").and_then(Value::as_u64).unwrap_or(0),
                c.get("needs_review").and_then(Value::as_u64).unwrap_or(0),
                c.get("passed").and_then(Value::as_u64).unwrap_or(0),
                c.get("not_applicable").and_then(Value::as_u64).unwrap_or(0),
            ));
        }
    }
    lines.push(String::new());
    if summary.get("worse").and_then(Value::as_bool) == Some(true) {
        let why = summary
            .get("worse_because")
            .and_then(Value::as_str)
            .unwrap_or("");
        lines.push(format!("- **Worse:** {}.", e(why)));
    }
    if let Some(d) = diff {
        lines.push(format!(
            "- **Compared with the last run:** {} The details are in diff.md.",
            e(&diff_rs::headline(d))
        ));
    } else if let Some(bn) = summary.get("baseline_note").and_then(Value::as_str)
        && !bn.is_empty()
    {
        lines.push(format!("- **Compared with the last run:** {}.", e(bn)));
    }
    let b = summary.get("bundle");
    let files = b
        .and_then(|x| x.get("files"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let signed = b
        .and_then(|x| x.get("signed"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pk = b
        .and_then(|x| x.get("public_key"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let sig_part = if signed {
        format!("signed with key {}.", e(pk))
    } else {
        "not signed.".to_string()
    };
    lines.push(format!(
        "- **Evidence bundle:** {files} files hashed, {sig_part}"
    ));
    if let Some(sk) = summary
        .get("live_sources_skipped")
        .and_then(Value::as_array)
        && !sk.is_empty()
    {
        let joined: Vec<&str> = sk.iter().filter_map(Value::as_str).collect();
        lines.push(format!(
            "- **Live sources not read in this run:** {}.",
            e(&joined.join("; "))
        ));
    }
    if !open_qs.is_empty() {
        let new_set: BTreeSet<&str> = summary
            .get("new_open_questions")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(String::new());
        lines.push(format!(
            "### {} question(s) a person needs to answer",
            open_qs.len()
        ));
        lines.push(String::new());
        lines.push("Rules that rest on these go to review until a person answers them. Fill in answers-needed.yaml from this run and add it to the run settings.".to_string());
        lines.push(String::new());
        for q in open_qs {
            let mark = if diff.is_some() && new_set.contains(q.id.as_str()) {
                " (new)"
            } else {
                ""
            };
            lines.push(format!("- {}{mark}: {}", e(&q.id), e(&q.text)));
        }
    }
    if let Some(ans) = summary.get("acceptance_notes").and_then(Value::as_array)
        && !ans.is_empty()
    {
        lines.push(String::new());
        lines.push("### Accepted risks to look at".to_string());
        lines.push(String::new());
        for n in ans {
            lines.push(format!("- {}", e(n.as_str().unwrap_or(""))));
        }
    }
    if let Some(anu) = summary.get("answers_not_used").and_then(Value::as_array)
        && !anu.is_empty()
    {
        lines.push(String::new());
        lines.push("### Saved answers not used".to_string());
        lines.push(String::new());
        for n in anu {
            lines.push(format!("- {}", e(n.as_str().unwrap_or(""))));
        }
    }
    lines.push(String::new());
    lines.push("Evidence for a person to review, not legal advice. Read report.html for the findings and what this run could not see.".to_string());
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn check_answers_file(path: &Path) -> Result<(), String> {
    let doc =
        load_document(path).map_err(|e| format!("answers: cannot read {}: {e}", path.display()))?;
    let Some(obj) = doc.as_object() else {
        return Err(format!(
            "answers: {} must be a mapping with answered_by, answered_on and answers",
            path.display()
        ));
    };
    for key in ["answered_by", "answered_on"] {
        let s = obj
            .get(key)
            .filter(|v| !v.is_null())
            .map(yaml_rs::py::py_str)
            .unwrap_or_default();
        if s.trim().is_empty() {
            return Err(format!(
                "answers: {} has no {key}. A person fills it in when they answer; until then leave the file out of answers: in the run settings",
                path.display()
            ));
        }
    }
    Ok(())
}

fn load_signer(
    cfg: &RunSettings,
) -> Result<(Option<ed25519_dalek::SigningKey>, Option<String>), String> {
    let (data, label) = if let Some(ref env_name) = cfg.key_env {
        (
            env::var(env_name).unwrap_or_default(),
            format!("${env_name}"),
        )
    } else if let Some(ref key_file) = cfg.key_file {
        match fs::read_to_string(key_file) {
            Ok(s) => (s, key_file.display().to_string()),
            Err(_) => {
                if cfg.sign_required {
                    return Err(format!(
                        "signing.key_file: cannot read {}",
                        key_file.display()
                    ));
                }
                (String::new(), key_file.display().to_string())
            }
        }
    } else {
        return Ok((None, None));
    };
    if data.trim().is_empty() {
        if cfg.sign_required {
            return Err(format!(
                "signing: no key in {label}. Set it (a CI secret holding the private key from `evidex keygen`), set signing.required: false, or run with --no-sign"
            ));
        }
        return Ok((None, None));
    }
    let sk = load_signing_key(data.as_bytes(), &label).map_err(|e| format!("signing: {e}"))?;
    Ok((Some(sk), Some(label)))
}

fn make_folder(
    cfg: &RunSettings,
    run_dir: Option<&Path>,
    stamp: &str,
) -> Result<(PathBuf, bool), String> {
    if let Some(dir) = run_dir {
        if dir.exists()
            && (!dir.is_dir()
                || fs::read_dir(dir)
                    .map(|mut d| d.next().is_some())
                    .unwrap_or(true))
        {
            return Err(format!(
                "--run-dir: {} is not empty; give a new folder",
                dir.display()
            ));
        }
        let existed = dir.exists();
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        return Ok((dir.to_path_buf(), !existed));
    }
    fs::create_dir_all(&cfg.output).map_err(|e| e.to_string())?;
    for n in 1..100 {
        let name = if n == 1 {
            stamp.to_string()
        } else {
            format!("{stamp}-{n}")
        };
        let folder = cfg.output.join(name);
        match fs::create_dir(&folder) {
            Ok(()) => return Ok((folder, true)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!(
        "output: could not make a new run folder in {}",
        cfg.output.display()
    ))
}

fn compare_with_baseline(
    base_path: Option<&Path>,
    report: &Value,
    folder: &Path,
) -> (Option<Value>, Option<String>, Vec<String>) {
    let Some(bp) = base_path else {
        return (
            None,
            Some("no earlier run to compare with: every failed rule counts as new".to_string()),
            Vec::new(),
        );
    };
    let report_path = if bp.is_dir() {
        bp.join("report.json")
    } else {
        bp.to_path_buf()
    };
    let old = match load_document(&report_path) {
        Ok(v) if validation_rs::report::is_valid_report(&v) => v,
        Ok(_) => {
            return (
                None,
                Some(format!(
                    "the earlier report {} could not be read (invalid report schema), so nothing was compared: every failed rule counts as new",
                    report_path.display()
                )),
                Vec::new(),
            );
        }
        Err(e) => {
            return (
                None,
                Some(format!(
                    "the earlier report {} could not be read ({e}), so nothing was compared: every failed rule counts as new",
                    report_path.display()
                )),
                Vec::new(),
            );
        }
    };
    let diff = match diff_rs::diff_reports(&old, report) {
        Ok(d) => d,
        Err(e) => {
            return (
                None,
                Some(format!(
                    "the earlier report {} could not be read ({e}), so nothing was compared: every failed rule counts as new",
                    report_path.display()
                )),
                Vec::new(),
            );
        }
    };
    if let Err(e) = fs::write(folder.join("diff.md"), diff_rs::to_markdown(&diff)) {
        return (
            None,
            Some(format!("could not write diff.md: {e}")),
            Vec::new(),
        );
    }
    if let Err(e) = fs::write(folder.join("diff.json"), format_json_pretty(&diff)) {
        return (
            None,
            Some(format!("could not write diff.json: {e}")),
            Vec::new(),
        );
    }
    let base_open: Vec<String> = old
        .get("coverage")
        .and_then(|c| c.get("open_questions"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    (Some(diff), None, base_open)
}

fn worse_check(fail_on: &str, diff: Option<&Value>, report: &Value) -> (bool, Option<String>) {
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let accepted: BTreeSet<String> = findings
        .iter()
        .filter(|f| is_accepted(f))
        .filter_map(|f| f.get("rule_id").and_then(Value::as_str).map(str::to_string))
        .collect();
    let mut failed = 0usize;
    let mut needs_review = 0usize;
    for f in findings {
        let rid = f.get("rule_id").and_then(Value::as_str).unwrap_or("");
        if accepted.contains(rid) {
            continue;
        }
        match f.get("result").and_then(Value::as_str) {
            Some("failed") => failed += 1,
            Some("needs_review") => needs_review += 1,
            _ => {}
        }
    }
    if fail_on == "never" {
        return (false, None);
    }
    if fail_on == "failures" {
        return if failed > 0 {
            (true, Some(format!("{failed} rule(s) failed")))
        } else {
            (false, None)
        };
    }
    let Some(raw_diff) = diff else {
        let (n, what) = match fail_on {
            "new-failures" => (failed, "rule(s) failed"),
            "worse" => (failed + needs_review, "rule(s) failed or need review"),
            _ => (findings.len(), "rule result(s)"),
        };
        return if n > 0 {
            (
                true,
                Some(format!("{n} {what}, with no earlier run to compare")),
            )
        } else {
            (false, None)
        };
    };
    let adjusted_diff = if !accepted.is_empty() && (fail_on == "new-failures" || fail_on == "worse")
    {
        let mut d = raw_diff.clone();
        if let Some(obj) = d.as_object_mut() {
            let kept: Vec<Value> = obj
                .get("findings")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|c| {
                            c.get("rule_id")
                                .and_then(Value::as_str)
                                .is_none_or(|rid| !accepted.contains(rid))
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let new_f = kept
                .iter()
                .filter(|c| c.get("change").and_then(Value::as_str) == Some("new_failure"))
                .count();
            let worse_c = kept
                .iter()
                .filter(|c| c.get("direction").and_then(Value::as_str) == Some("worse"))
                .count();
            obj.insert("findings".into(), Value::Array(kept));
            if let Some(counts) = obj.get_mut("counts").and_then(Value::as_object_mut) {
                counts.insert("new_failure".into(), json!(new_f));
            }
            obj.insert("worse".into(), json!(worse_c));
        }
        d
    } else {
        raw_diff.clone()
    };
    if diff_rs::should_fail(&adjusted_diff, Some(fail_on)).unwrap_or(false) {
        let msg = match fail_on {
            "new-failures" => {
                let nf = adjusted_diff
                    .get("counts")
                    .and_then(|c| c.get("new_failure"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                format!("{nf} rule(s) newly fail compared with the last run")
            }
            "worse" => {
                let w = adjusted_diff
                    .get("worse")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                format!("{w} rule(s) got worse compared with the last run")
            }
            _ => "something changed compared with the last run".to_string(),
        };
        return (true, Some(msg));
    }
    (false, None)
}

pub struct RunOutput {
    pub status: u8,
    pub folder: PathBuf,
    pub summary: Value,
}

pub struct RunOptions<'a> {
    pub settings_path: &'a Path,
    pub run_dir: Option<&'a Path>,
    pub baseline: Option<&'a Path>,
    pub files_only: bool,
    pub no_sign: bool,
    pub opa: Option<&'a str>,
}

fn utc_now_parts() -> (String, String, String) {
    let now = time::OffsetDateTime::now_utc();
    let iso = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let stamp = format!(
        "{:04}-{:02}-{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let date = format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    (iso, stamp, date)
}

pub fn execute_run<D, S>(
    opts: &RunOptions<'_>,
    mut discover_fn: D,
    mut say: S,
) -> Result<RunOutput, String>
where
    D: FnMut(
        &RunSettings,
        bool,
        &[String],
        &mut Vec<String>,
    ) -> Result<(Value, Vec<Question>, Vec<Value>), String>,
    S: FnMut(&str),
{
    let cfg = load_settings(opts.settings_path)?;
    let (started_iso, stamp, started_date) = utc_now_parts();
    let (signer, signer_from) = if opts.no_sign {
        (None, None)
    } else {
        load_signer(&cfg)?
    };
    let binary = find_opa(opts.opa)
        .map_err(|e: EvalError| format!("OPA, the program that runs the rules, is missing: {e}"))?;
    let pack_paths: Vec<PathBuf> = if !cfg.packs.is_empty() {
        let missing: Vec<String> = cfg
            .packs
            .iter()
            .filter(|p| !p.is_file())
            .map(|p| p.display().to_string())
            .collect();
        if !missing.is_empty() {
            return Err(format!("packs: not found: {}", missing.join(", ")));
        }
        cfg.packs.clone()
    } else {
        let Some(p) = default_pack() else {
            return Err("packs: none given, and no rule pack came with this install".to_string());
        };
        vec![p]
    };
    for a in &cfg.answers {
        check_answers_file(a)?;
    }
    let accepted = if cfg.acceptances.is_empty() {
        Vec::new()
    } else {
        load_acceptances(&cfg.acceptances).map_err(|e| format!("acceptances: {e}"))?
    };
    let imported = match &cfg.imports {
        Some(p) => Some(load_imports(p).map_err(|e| format!("imports: {e}"))?),
        None => None,
    };
    let schedule = match &cfg.retention {
        Some(p) => Some(load_schedule(p).map_err(|e| format!("retention: {e}"))?),
        None => None,
    };
    let duty_log = match &cfg.duties {
        Some(p) => Some(load_duties(p).map_err(|e| format!("duties: {e}"))?),
        None => None,
    };
    if opts.files_only && !cfg.has_file_sources() {
        return Err(
            "--files-only: the settings name only live sources, so there is nothing to read"
                .to_string(),
        );
    }
    let mut env_conns = Vec::new();
    if !opts.files_only {
        for name in &cfg.sources.postgres_env {
            let val = env::var(name).unwrap_or_default();
            if val.is_empty() {
                return Err(format!(
                    "sources.postgres_env: the environment variable {name} is not set"
                ));
            }
            env_conns.push(val);
        }
    }
    let mut base_path = opts
        .baseline
        .map(Path::to_path_buf)
        .or_else(|| cfg.baseline.clone());
    let (folder, made) = make_folder(&cfg, opts.run_dir, &stamp)?;
    if base_path.is_none() {
        base_path = latest_run(&cfg.output, Some(&folder));
    }

    let inner = (|| -> Result<RunOutput, String> {
        say(&format!(
            "evidex run: {}, settings {}, writing to {}",
            cfg.name,
            cfg.path.display(),
            show_path(&folder)
        ));
        fs::write(folder.join("settings.yaml"), &cfg.text).map_err(|e| e.to_string())?;

        let mut notes = Vec::new();
        let live_skipped = if opts.files_only {
            cfg.live()
        } else {
            Vec::new()
        };
        let (mut inv, open_qs, records) =
            discover_fn(&cfg, opts.files_only, &env_conns, &mut notes)?;
        if !live_skipped.is_empty()
            && let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut)
        {
            let ns = cov
                .entry("not_seen".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = ns.as_array_mut() {
                arr.insert(
                    0,
                    Value::String(format!(
                        "live sources in the run settings, not read in this run (--files-only): {}",
                        live_skipped.join("; ")
                    )),
                );
            }
        }
        if let Err(inv_errs) = record_files_rs::inventory::validate_inventory_value(&inv) {
            return Err(format!("inventory: {}", inv_errs[0]));
        }
        let yopts = DumpOptions {
            allow_unicode: true,
            sort_keys: false,
            width: 100,
            ..DumpOptions::default()
        };
        let inv_yaml = dump_yaml(&inv, yopts);
        fs::write(
            folder.join("inventory.yaml"),
            format!("# Inventory written by evidex run.\n{inv_yaml}"),
        )
        .map_err(|e| e.to_string())?;
        let qs_yaml = dump_yaml(&questions_document(&open_qs), yopts);
        fs::write(folder.join("questions.yaml"), qs_yaml).map_err(|e| e.to_string())?;
        if !open_qs.is_empty() {
            fs::write(
                folder.join("answers-needed.yaml"),
                answers_template(&cfg.name, &inv, &open_qs, &started_date),
            )
            .map_err(|e| e.to_string())?;
        }
        let mut live_files = Vec::new();
        if !records.is_empty() {
            let lrec = discover_rs::live::live_record(&cfg.name, records.clone(), EVIDEX_VERSION);
            let lr_path = folder.join("live-record.json");
            fs::write(&lr_path, format_json_pretty(&lrec)).map_err(|e| e.to_string())?;
            live_files.push(lr_path);
        }
        let cats_n = inv
            .get("data_categories")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let stores_n = inv
            .get("stores")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let mut read_msg = format!(
            "  read: {} of personal data in {}",
            count_word(cats_n, "kind"),
            count_word(stores_n, "data store")
        );
        if !records.is_empty() {
            read_msg.push_str(&format!("; {} live source(s)", records.len()));
        }
        if !live_skipped.is_empty() {
            read_msg.push_str(&format!("; live sources skipped: {}", live_skipped.len()));
        }
        say(&read_msg);

        let mut loaded_packs = Vec::with_capacity(pack_paths.len());
        for p in &pack_paths {
            loaded_packs.push((load_pack(p)?, p.clone()));
        }
        let mut report = evaluate(&inv, &loaded_packs, cfg.date, binary.to_str(), None)
            .map_err(|e| e.to_string())?;
        if !accepted.is_empty() {
            apply_acceptances(&mut report, &accepted).map_err(|e| e.to_string())?;
        }
        if let Some(ref imp) = imported {
            apply_imports(&mut report, imp).map_err(|e| e.to_string())?;
        }
        if let Some(ref sched) = schedule {
            apply_schedule(&mut report, sched, &inv).map_err(|e| e.to_string())?;
            if let Some(rs) = report.get("retention_schedule").and_then(Value::as_array) {
                for line in summary_lines(rs) {
                    say(&format!("  {line}"));
                }
            }
        }
        if let Some(ref dl) = duty_log {
            apply_duties(&mut report, dl, cfg.date).map_err(|e| e.to_string())?;
            if let Some(pds) = report.get("periodic_duties").and_then(Value::as_array) {
                for d in pds {
                    if d.get("state").and_then(Value::as_str) != Some("on_time") {
                        say(&format!(
                            "  duty: {}",
                            d.get("text").and_then(Value::as_str).unwrap_or("")
                        ));
                    }
                }
            }
        }
        if (!accepted.is_empty() || imported.is_some() || schedule.is_some() || duty_log.is_some())
            && !validation_rs::report::is_valid_report(&report)
        {
            return Err("report after overlays does not match the report schema".to_string());
        }
        let acc_notes = acceptance_warnings(&report, record_files_rs::acceptances::SOON_DAYS)
            .map_err(|e| e.to_string())?;
        fs::write(folder.join("report.json"), format_json_pretty(&report))
            .map_err(|e| e.to_string())?;
        let html = html_rs::render_html(&report)?;
        fs::write(folder.join("report.html"), html).map_err(|e| e.to_string())?;
        let sarif = sarif_rs::to_sarif(&report, Some(&cfg.root), EVIDEX_VERSION)?;
        fs::write(folder.join("report.sarif"), format_json_pretty(&sarif))
            .map_err(|e| e.to_string())?;
        if let Some(sbl) = report.get("summary_by_law").and_then(Value::as_object) {
            for (law, c) in sbl {
                say(&format!(
                    "  {law}: {} rule(s) failed, {} need a person to review, {} passed, {} do not apply",
                    c.get("failed").and_then(Value::as_u64).unwrap_or(0),
                    c.get("needs_review").and_then(Value::as_u64).unwrap_or(0),
                    c.get("passed").and_then(Value::as_u64).unwrap_or(0),
                    c.get("not_applicable").and_then(Value::as_u64).unwrap_or(0),
                ));
            }
        }

        let mut records_list: Vec<(String, PathBuf)> = cfg
            .acceptances
            .iter()
            .map(|p| ("acceptances".to_string(), p.clone()))
            .collect();
        if let Some(ref p) = cfg.imports {
            records_list.push(("imports".to_string(), p.clone()));
        }
        if let Some(ref p) = cfg.retention {
            records_list.push(("retention".to_string(), p.clone()));
        }
        if let Some(ref p) = cfg.duties {
            records_list.push(("duties".to_string(), p.clone()));
        }
        let bundle_dir = folder.join("bundle");
        let report_path = folder.join("report.json");
        let inv_path = folder.join("inventory.yaml");
        let manifest = make_bundle(&BundleRequest {
            out_dir: &bundle_dir,
            report: &report_path,
            inventory: &inv_path,
            packs: &pack_paths,
            answers: &cfg.answers,
            key: None,
            signer: signer.as_ref(),
            made_on: Some(&started_date),
            live_records: &live_files,
            records: &records_list,
            bundle_seq: None,
            include_pack_currency_digest: false,
            lexproof: None,
        })?;
        let key_id = signer.as_ref().map(|sk| public_hex(&sk.verifying_key()));
        let bundle_files_n = manifest
            .get("files")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        say(&format!(
            "  bundle: {} hashed, {}",
            count_word(bundle_files_n, "file"),
            match (&key_id, &signer_from) {
                (Some(kid), Some(from)) => format!("signed with {kid} (from {from})"),
                _ => "not signed".to_string(),
            }
        ));

        let (diff, base_note, base_open) =
            compare_with_baseline(base_path.as_deref(), &report, &folder);
        if let Some(ref d) = diff
            && let Some(ref bp) = base_path
        {
            say(&format!(
                "  compared with {}: {}",
                show_path(bp),
                diff_rs::headline(d)
            ));
        } else if let Some(ref bn) = base_note {
            say(&format!("  {bn}"));
        }

        let open_ids: Vec<String> = open_qs.iter().map(|q| q.id.clone()).collect();
        let base_open_set: BTreeSet<&str> = base_open.iter().map(String::as_str).collect();
        let new_ids: Vec<String> = if diff.is_some() {
            open_ids
                .iter()
                .filter(|id| !base_open_set.contains(id.as_str()))
                .cloned()
                .collect()
        } else {
            open_ids.clone()
        };
        let stale_n = report
            .get("risk_acceptances")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|x| {
                        x.get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| NEEDS_A_PERSON.contains(&s))
                    })
                    .count()
            })
            .unwrap_or(0);
        let needs_person = if cfg.questions == "any" {
            !open_ids.is_empty()
        } else {
            !new_ids.is_empty()
        } || stale_n > 0;
        let (worse, why_worse) = worse_check(&cfg.fail_on, diff.as_ref(), &report);
        let status = if worse {
            EXIT_WORSE
        } else if needs_person {
            EXIT_PERSON
        } else {
            EXIT_OK
        };

        let (finished_iso, _, _) = utc_now_parts();
        let mut acc_counts = Map::new();
        for &st in ACCEPTANCE_STATES {
            let n = report
                .get("risk_acceptances")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|x| x.get("status").and_then(Value::as_str) == Some(st))
                        .count()
                })
                .unwrap_or(0);
            acc_counts.insert(st.to_string(), json!(n));
        }
        let live_read: Vec<Value> = records
            .iter()
            .filter_map(|r| r.get("target").cloned())
            .collect();
        let summary = json!({
            "format": "evidex-run/1",
            "tool_version": EVIDEX_VERSION,
            "system": { "name": cfg.name, "version": cfg.version },
            "started_at": started_iso,
            "finished_at": finished_iso,
            "law_date": report.get("run").and_then(|r| r.get("date")).cloned().unwrap_or(Value::Null),
            "status": status,
            "status_text": status_text(status),
            "needs_person": needs_person,
            "worse": worse,
            "worse_because": why_worse,
            "fail_on": cfg.fail_on,
            "questions_rule": cfg.questions,
            "summary_by_law": report.get("summary_by_law").cloned().unwrap_or_else(|| json!({})),
            "open_questions": open_ids,
            "new_open_questions": new_ids,
            "answers_not_used": notes,
            "accepted_risks": Value::Object(acc_counts),
            "acceptance_notes": acc_notes,
            "live_sources_read": live_read,
            "live_sources_skipped": live_skipped,
            "bundle": {
                "files": bundle_files_n,
                "signed": key_id.is_some(),
                "public_key": key_id,
            },
            "baseline": diff.as_ref().and_then(|_| base_path.as_ref().map(|p| p.display().to_string())),
            "baseline_note": base_note,
            "diff": diff.as_ref().map(|d| json!({
                "counts": d.get("counts").cloned().unwrap_or(Value::Null),
                "worse": d.get("worse").cloned().unwrap_or(Value::Null),
            })),
        });
        fs::write(
            folder.join("summary.md"),
            summary_markdown(&summary, &open_qs, diff.as_ref()),
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            folder.join("run-summary.json"),
            format_json_pretty(&summary),
        )
        .map_err(|e| e.to_string())?;
        for n in &notes {
            say(&format!("  answer not used: {n}"));
        }
        for n in &acc_notes {
            say(&format!("  {n}"));
        }
        if !open_ids.is_empty() {
            let newer = if diff.is_some() {
                format!(", {} new since the last run", new_ids.len())
            } else {
                String::new()
            };
            say(&format!(
                "  {} need a person{newer}: see {}",
                count_word(open_ids.len(), "question"),
                show_path(&folder.join("answers-needed.yaml"))
            ));
        }
        if worse && let Some(ref why) = why_worse {
            say(&format!("  worse: {why}"));
        }
        let mut result_text = if worse {
            format!(
                "{} (fail_on: {})",
                why_worse.as_deref().unwrap_or(""),
                cfg.fail_on
            )
        } else {
            status_text(status).to_string()
        };
        if worse && needs_person {
            result_text.push_str("; a person also needs to answer or confirm something");
        }
        if stale_n > 0 && open_ids.is_empty() {
            result_text.push_str(&format!(
                " ({} need a person: expired, lapsed, dated after the run or listed twice)",
                count_word(stale_n, "accepted risk")
            ));
        }
        say(&format!(
            "Result: {result_text}. Exit status {status}. Summary: {}",
            show_path(&folder.join("summary.md"))
        ));
        Ok(RunOutput {
            status,
            folder: folder.clone(),
            summary,
        })
    })();

    if inner.is_err() && made {
        let _ = fs::remove_dir_all(&folder);
    }
    inner
}
