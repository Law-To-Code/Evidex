//! Sign-off flows mirroring src/evidex/signoff.py.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use caseless::default_case_fold_str;
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;
use yaml_rs::DumpOptions;
use yaml_rs::dump_yaml;
use yaml_rs::py::py_space;

use crate::date::{Date, parse_date_iso};
use crate::records::{
    Error, Result, date, fallback, items, known, read_record_file, record_error, text, write_yaml,
};

pub const FMT_KEY: &str = "evidex_signoff";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[
    FMT_KEY,
    "subject",
    "started_by",
    "started_on",
    "steps",
    "decisions",
    "notes",
];
pub const SUBJECT_KEYS: &[&str] = &["kind", "title", "file", "sha256"];
pub const STEP_KEYS: &[&str] = &["id", "role", "note"];
pub const DECISION_KEYS: &[&str] = &["step", "by", "role", "decision", "date", "note"];
pub const KINDS: &[&str] = &["rule_pack", "impact_assessment", "other"];
pub const DECISIONS: &[&str] = &["approved", "rejected", "skipped"];
pub const HEADER: &str = "# Sign-off record. Add decisions with \x60evidex signoff decide\x60.\n";
pub const STATES: &[&str] = &[
    "approved",
    "rejected",
    "not_approved",
    "in_progress",
    "subject_changed",
    "subject_missing",
];

fn file_hash_io(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256State::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hash.hex()))
}

pub fn file_hash(path: &Path) -> Result<String> {
    match file_hash_io(path) {
        Ok(hash) => Ok(hash),
        Err(_) => fallback(),
    }
}

fn os_error_message(err: &std::io::Error, path: Option<&Path>) -> String {
    let code = err.raw_os_error().unwrap_or(1);
    let text = err.to_string();
    let text = text.split(" (os error").next().unwrap_or(&text);
    match path {
        Some(path) => format!(
            "[Errno {code}] {text}: {}",
            yaml_rs::py::py_repr_str(&path.to_string_lossy())
        ),
        None => format!("[Errno {code}] {text}"),
    }
}

struct Sha256State(sha2::Sha256);

impl Sha256State {
    fn new() -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new())
    }
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        self.0.update(data);
    }
    fn hex(self) -> String {
        use sha2::Digest;
        let digest = self.0.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

fn person(name: &str) -> String {
    let normalized: String = name.nfc().collect();
    let words: Vec<&str> = normalized
        .split(py_space)
        .filter(|w| !w.is_empty())
        .collect();
    default_case_fold_str(&words.join(" "))
}

fn string_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn subject_sides(so: &Value) -> Result<(String, String, String, String, String)> {
    let subject = so
        .get("subject")
        .and_then(Value::as_object)
        .ok_or(Error::Fallback)?;
    Ok((
        string_field(so, "path").ok_or(Error::Fallback)?.to_string(),
        subject
            .get("kind")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string(),
        subject
            .get("title")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string(),
        subject
            .get("file")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string(),
        subject
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string(),
    ))
}

/// Validate and load a signoff record, returning the same dictionary shape as load_signoff().
pub fn load_signoff(path: &Path) -> Result<Value> {
    let path = crate::records::normalize_path(path);
    let path = path.as_path();
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_)?;
    let subj = doc
        .get("subject")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            Error::record(format!(
                "{where_}: subject: give kind, title, file and sha256"
            ))
        })?;
    known(subj, SUBJECT_KEYS, &format!("{where_}: subject"))?;
    let kind = text(subj, "kind", &format!("{where_}: subject"), true)?.unwrap();
    if !KINDS.contains(&kind.as_str()) {
        return record_error(format!(
            "{where_}: subject: kind: use one of {}",
            KINDS.join(", ")
        ));
    }
    let sha = text(subj, "sha256", &format!("{where_}: subject"), true)?.unwrap();
    let sha_ok = sha.starts_with("sha256:")
        && sha.len() == 71
        && sha.as_bytes()[7..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
    if !sha_ok {
        return record_error(format!(
            "{where_}: subject: sha256: give 'sha256:' and 64 hex digits"
        ));
    }
    let started_by = text(&doc, "started_by", &where_, true)?.unwrap();
    let started_on = date(&doc, "started_on", &where_, true)?.unwrap();

    let mut steps: Vec<Value> = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    for (i, s) in items(&doc, "steps", &where_)?.iter().enumerate() {
        let at = format!("{where_}: steps[{i}]");
        known(s, STEP_KEYS, &at)?;
        let sid = text(s, "id", &at, true)?.unwrap();
        if !ids.insert(sid.clone()) {
            return record_error(format!("{at}: step {sid} is listed twice"));
        }
        let role = text(s, "role", &at, true)?.unwrap();
        let mut step = Map::new();
        step.insert("id".into(), Value::String(sid));
        step.insert("role".into(), Value::String(role));
        steps.push(Value::Object(step));
    }
    if steps.len() < 2 {
        return record_error(format!(
            "{where_}: steps: give at least two steps, so two different people approve"
        ));
    }

    let order: Vec<String> = steps
        .iter()
        .map(|s| s["id"].as_str().unwrap_or_default().to_string())
        .collect();
    let mut decisions: Vec<Value> = Vec::new();
    let mut people: HashMap<String, String> = HashMap::new();
    people.insert(person(&started_by), "started the flow".to_string());
    for (i, d) in items(&doc, "decisions", &where_)?.iter().enumerate() {
        let at = format!("{where_}: decisions[{i}]");
        known(d, DECISION_KEYS, &at)?;
        let sid = text(d, "step", &at, true)?.unwrap();
        if !ids.contains(&sid) {
            return record_error(format!(
                "{at}: step {sid} is not one of the steps ({})",
                order.join(", ")
            ));
        }
        if i >= steps.len() || order[i] != sid {
            let want = if i < order.len() {
                order[i].clone()
            } else {
                "none".to_string()
            };
            return record_error(format!(
                "{at}: step {sid} is decided out of order; the next step is {want}"
            ));
        }
        if let Some(last) = decisions.last()
            && last.get("decision").and_then(Value::as_str) == Some("rejected")
        {
            let last_step = last.get("step").and_then(Value::as_str).unwrap_or("");
            return record_error(format!(
                "{at}: the flow was rejected at step {last_step}; nothing follows"
            ));
        }
        let by = text(d, "by", &at, true)?.unwrap();
        let role = text(d, "role", &at, true)?.unwrap();
        let step = &steps[i];
        let needed_role = step.get("role").and_then(Value::as_str).unwrap_or("");
        if role != needed_role {
            return record_error(format!(
                "{at}: step {sid} needs the role {needed_role}, not {role}"
            ));
        }
        let key = person(&by);
        if let Some(reason) = people.get(&key) {
            return record_error(format!(
                "{at}: {by} already {reason}; each step needs a different person"
            ));
        }
        let decision = text(d, "decision", &at, true)?.unwrap();
        if !DECISIONS.contains(&decision.as_str()) {
            return record_error(format!(
                "{at}: decision: use one of {}",
                DECISIONS.join(", ")
            ));
        }
        let on = date(d, "date", &at, true)?.unwrap();
        let last_date = decisions
            .last()
            .and_then(|x| x.get("date").and_then(Value::as_str))
            .and_then(parse_date_iso);
        if on < started_on || last_date.is_some_and(|last| on < last) {
            return record_error(format!(
                "{at}: date {on} is before the step or flow before it"
            ));
        }
        people.insert(key, format!("decided step {sid}"));
        let note = text(d, "note", &at, false)?;
        let mut entry = Map::new();
        entry.insert("step".into(), Value::String(sid));
        entry.insert("by".into(), Value::String(by));
        entry.insert("role".into(), Value::String(role));
        entry.insert("decision".into(), Value::String(decision));
        entry.insert("date".into(), Value::String(on.isoformat()));
        entry.insert(
            "note".into(),
            note.map(Value::String).unwrap_or(Value::Null),
        );
        decisions.push(Value::Object(entry));
    }

    let mut out = Map::new();
    out.insert("path".into(), Value::String(where_.clone()));
    let mut subject_out = Map::new();
    subject_out.insert("kind".into(), Value::String(kind));
    subject_out.insert(
        "title".into(),
        Value::String(text(subj, "title", &format!("{where_}: subject"), true)?.unwrap()),
    );
    subject_out.insert(
        "file".into(),
        Value::String(text(subj, "file", &format!("{where_}: subject"), true)?.unwrap()),
    );
    subject_out.insert("sha256".into(), Value::String(sha));
    out.insert("subject".into(), Value::Object(subject_out));
    out.insert("started_by".into(), Value::String(started_by));
    out.insert("started_on".into(), Value::String(started_on.isoformat()));
    out.insert("steps".into(), Value::Array(steps));
    out.insert("decisions".into(), Value::Array(decisions));
    Ok(Value::Object(out))
}

/// The flow's state, mirroring status().
pub fn status(so: &Value, subject_path: Option<&Path>) -> Result<Value> {
    let (so_path, kind, title, file, sha) = subject_sides(so)?;
    let path = match subject_path {
        Some(p) => p.to_path_buf(),
        None => {
            let parent = Path::new(&so_path)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            parent.join(&file)
        }
    };
    let now = if path.is_file() {
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(err) => return record_error(os_error_message(&err, Some(&path))),
        };
        let mut hash = Sha256State::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(err) => return record_error(os_error_message(&err, None)),
            };
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        Some(format!("sha256:{}", hash.hex()))
    } else {
        None
    };
    let decisions: Vec<&Value> = so
        .get("decisions")
        .and_then(Value::as_array)
        .map(|v| v.iter().collect())
        .unwrap_or_default();
    let steps: Vec<Value> = so
        .get("steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut done: HashMap<String, &Value> = HashMap::new();
    for d in &decisions {
        if let Some(step) = d.get("step").and_then(Value::as_str) {
            done.insert(step.to_string(), d);
        }
    }
    let rejected = decisions
        .iter()
        .any(|d| d.get("decision").and_then(Value::as_str) == Some("rejected"));
    let skipped = decisions
        .iter()
        .any(|d| d.get("decision").and_then(Value::as_str) == Some("skipped"));
    let state = if rejected {
        "rejected"
    } else if skipped {
        "not_approved"
    } else if done.len() < steps.len() {
        "in_progress"
    } else if now.is_none() {
        "subject_missing"
    } else if now.as_deref() != Some(sha.as_str()) {
        "subject_changed"
    } else {
        "approved"
    };
    let pending: Vec<String> = steps
        .iter()
        .filter_map(|s| s.get("id").and_then(Value::as_str))
        .filter(|id| !done.contains_key(*id))
        .map(str::to_string)
        .collect();
    let said = match state {
        "approved" => {
            let parts: Vec<String> = decisions
                .iter()
                .map(|d| {
                    format!(
                        "{} ({})",
                        d.get("by").and_then(Value::as_str).unwrap_or(""),
                        d.get("role").and_then(Value::as_str).unwrap_or("")
                    )
                })
                .collect();
            format!("approved by {}", parts.join(", "))
        }
        "rejected" => {
            let d = decisions
                .iter()
                .find(|d| d.get("decision").and_then(Value::as_str) == Some("rejected"))
                .ok_or(Error::Fallback)?;
            format!(
                "rejected at step {} by {}",
                d.get("step").and_then(Value::as_str).unwrap_or(""),
                d.get("by").and_then(Value::as_str).unwrap_or("")
            )
        }
        "not_approved" => {
            let skipped_steps: Vec<&str> = decisions
                .iter()
                .filter(|d| d.get("decision").and_then(Value::as_str) == Some("skipped"))
                .filter_map(|d| d.get("step").and_then(Value::as_str))
                .collect();
            format!(
                "not approved: step {} was skipped, and a skipped step is not an approval",
                skipped_steps.join(", ")
            )
        }
        "in_progress" => format!(
            "waiting on step {}",
            pending.first().map(String::as_str).unwrap_or("")
        ),
        "subject_changed" => {
            "the file changed after the flow started, so the approval covers another version"
                .to_string()
        }
        _ => "the file it covers cannot be found".to_string(),
    };
    let people: Vec<Value> = decisions
        .iter()
        .filter(|d| d.get("decision").and_then(Value::as_str) == Some("approved"))
        .filter_map(|d| d.get("by").cloned())
        .collect();
    let mut out = Map::new();
    out.insert("kind".into(), Value::String(kind));
    out.insert("title".into(), Value::String(title.clone()));
    out.insert("subject_sha256".into(), Value::String(sha));
    out.insert("state".into(), Value::String(state.to_string()));
    out.insert("steps".into(), Value::from(steps.len()));
    out.insert("decided".into(), Value::from(done.len()));
    out.insert("people".into(), Value::Array(people));
    out.insert("text".into(), Value::String(format!("{title}: {said}.")));
    Ok(Value::Object(out))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| Error::Fallback)?
            .join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }
    if let Some(parent) = abs.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && let Some(name) = abs.file_name()
    {
        return Ok(canon_parent.join(name));
    }
    Ok(lexical_normalize(&abs))
}

fn relpath(target: &Path, start: &Path) -> String {
    let target = lexical_normalize(target);
    let start = lexical_normalize(start);
    let t: Vec<_> = target.components().collect();
    let s: Vec<_> = start.components().collect();
    let mut common = 0usize;
    while common < t.len() && common < s.len() && t[common] == s[common] {
        common += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in common..s.len() {
        parts.push("..".to_string());
    }
    for comp in &t[common..] {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

pub fn start(
    out: &Path,
    subject: &Path,
    kind: &str,
    title: &str,
    roles: &[String],
    by: &str,
    on: Date,
) -> Result<Value> {
    let out = crate::records::normalize_path(out);
    let out = out.as_path();
    let subject = crate::records::normalize_path(subject);
    let subject = subject.as_path();
    let out_display = out.to_string_lossy().into_owned();
    if out.exists() {
        return record_error(format!(
            "{out_display}: already exists; a flow is started once"
        ));
    }
    if !KINDS.contains(&kind) {
        return record_error(format!("kind: use one of {}", KINDS.join(", ")));
    }
    if roles.len() < 2 {
        return record_error("give at least two roles, so two different people approve");
    }
    let subject_resolved = resolve_path(subject)?;
    let out_resolved = resolve_path(out)?;
    let out_parent = out_resolved.parent().unwrap_or(Path::new("/"));
    let rel = relpath(&subject_resolved, out_parent);
    let sha = match file_hash_io(subject) {
        Ok(sha) => sha,
        Err(_) => return fallback(),
    };
    let mut doc = Map::new();
    doc.insert(FMT_KEY.into(), Value::from(FORMAT));
    let mut subj = Map::new();
    subj.insert("kind".into(), Value::String(kind.to_string()));
    subj.insert("title".into(), Value::String(title.to_string()));
    subj.insert("file".into(), Value::String(rel));
    subj.insert("sha256".into(), Value::String(sha));
    doc.insert("subject".into(), Value::Object(subj));
    doc.insert("started_by".into(), Value::String(by.to_string()));
    doc.insert("started_on".into(), Value::String(on.isoformat()));
    let step_values: Vec<Value> = roles
        .iter()
        .enumerate()
        .map(|(i, role)| {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(format!("step{}", i + 1)));
            m.insert("role".into(), Value::String(role.clone()));
            Value::Object(m)
        })
        .collect();
    doc.insert("steps".into(), Value::Array(step_values));
    doc.insert("decisions".into(), Value::Array(Vec::new()));
    let value = Value::Object(doc);
    if out_display.ends_with(".json") || yaml_rs::c_dumper_or_safe_fallback(&value) {
        return fallback();
    }
    let rendered = dump_yaml(
        &value,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        },
    );
    if yaml_rs::load_yaml(&rendered).is_err() {
        return fallback();
    }
    write_yaml(out, &value, HEADER)?;
    load_signoff(out)
}

fn temp_path(path: &Path, attempt: u32) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "signoff".to_string());
    let parent = path.parent().unwrap_or(Path::new("."));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    parent.join(format!(
        "{name}.{}.{}.{}.tmp",
        std::process::id(),
        nanos,
        attempt
    ))
}

pub fn decide(
    path: &Path,
    step: &str,
    by: &str,
    role: &str,
    decision: &str,
    on: Date,
    note: Option<&str>,
) -> Result<Value> {
    let path_buf = crate::records::normalize_path(path);
    let path = path_buf.as_path();
    load_signoff(path)?;
    let mut raw = read_record_file(path, FMT_KEY, FORMAT)?;
    let needs_list = !matches!(raw.get("decisions"), Some(Value::Array(_)));
    if needs_list {
        raw.insert("decisions".into(), Value::Array(Vec::new()));
    }
    let mut entry = Map::new();
    entry.insert("step".into(), Value::String(step.to_string()));
    entry.insert("by".into(), Value::String(by.to_string()));
    entry.insert("role".into(), Value::String(role.to_string()));
    entry.insert("decision".into(), Value::String(decision.to_string()));
    entry.insert("date".into(), Value::String(on.isoformat()));
    if let Some(n) = note
        && !n.is_empty()
    {
        entry.insert("note".into(), Value::String(n.to_string()));
    }
    if let Some(Value::Array(list)) = raw.get_mut("decisions") {
        list.push(Value::Object(entry));
    }
    let raw_value = Value::Object(raw);
    if yaml_rs::c_dumper_or_safe_fallback(&raw_value) {
        return fallback();
    }
    let text = dump_yaml(
        &raw_value,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        },
    );
    let content = format!("{HEADER}{text}");
    let mode = match fs::metadata(path) {
        Ok(m) => m.permissions(),
        Err(_) => return fallback(),
    };
    let display = path.to_string_lossy().into_owned();
    let mut tmp: Option<PathBuf> = None;
    for attempt in 0..1000u32 {
        let candidate = temp_path(path, attempt);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(mut file) => {
                tmp = Some(candidate);
                if fs::set_permissions(tmp.as_ref().unwrap(), mode.clone()).is_err() {
                    let _ = fs::remove_file(tmp.as_ref().unwrap());
                    return fallback();
                }
                use std::io::Write as _;
                if file.write_all(content.as_bytes()).is_err() || file.sync_all().is_err() {
                    let _ = fs::remove_file(tmp.as_ref().unwrap());
                    return fallback();
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return fallback(),
        }
    }
    let Some(tmp) = tmp else {
        return fallback();
    };
    let tmp_display = tmp.to_string_lossy().into_owned();
    let loaded_tmp = match load_signoff(&tmp) {
        Ok(so) => so,
        Err(Error::Record(msg)) => {
            let _ = fs::remove_file(&tmp);
            let rewritten = msg.replace(&tmp_display, &display);
            return Err(Error::Record(rewritten));
        }
        Err(Error::Fallback) => {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Fallback);
        }
    };
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return fallback();
    }
    Ok(loaded_tmp)
}
