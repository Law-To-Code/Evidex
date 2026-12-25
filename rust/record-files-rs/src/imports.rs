//! Imported SARIF findings mirroring src/evidex/imports.py.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;
use yaml_rs::py::{is_truthy, py_repr_str, py_strip};

use crate::canon::sha256_of;
use crate::date::Date;
use crate::records::{
    Error, Result, date, fallback, items, known, read_record_file, record_error, text,
    value_py_str, write_yaml,
};
use crate::renames::resolve;

pub const FMT_KEY: &str = "evidex_imports";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "items"];
pub const ITEM_KEYS: &[&str] = &[
    "id",
    "tool",
    "tool_rule",
    "message",
    "location",
    "level",
    "status",
    "linked_to",
    "linked_by",
    "role",
    "linked_on",
    "note",
    "first_seen_on",
    "last_seen_on",
    "in_last_import",
    "failure_mode",
    "introducing_commit",
    "skeptic_note",
];
pub const MAX_TEXT: usize = 500;
pub const META_LIMITS: &[(&str, usize)] = &[
    ("failure_mode", 120),
    ("introducing_commit", 64),
    ("skeptic_note", MAX_TEXT),
];
pub const LEVELS: &[&str] = &["error", "warning", "note", "none"];
pub const SHOWN: &[&str] = &[
    "id",
    "tool",
    "tool_rule",
    "message",
    "location",
    "level",
    "linked_by",
    "role",
    "linked_on",
    "note",
    "failure_mode",
    "introducing_commit",
    "skeptic_note",
];

fn is_control(c: char) -> bool {
    let cp = c as u32;
    (0x00..=0x1f).contains(&cp)
        || (0x7f..=0x9f).contains(&cp)
        || (0x200b..=0x200f).contains(&cp)
        || (0x2028..=0x202e).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || cp == 0xfeff
}

fn has_control(text: &str) -> bool {
    text.chars().any(is_control)
}

fn clean_str(raw: &str, limit: usize) -> String {
    let replaced: String = raw
        .chars()
        .map(|c| if is_control(c) { ' ' } else { c })
        .collect();
    let out = py_strip(&replaced);
    let count = out.chars().count();
    if count <= limit {
        out.to_string()
    } else {
        let mut truncated: String = out.chars().take(limit.saturating_sub(1)).collect();
        truncated.push('\u{2026}');
        truncated
    }
}

fn clean_value(value: Option<&Value>, limit: usize) -> String {
    let raw = match value {
        None | Some(Value::Null) => String::new(),
        Some(v) => value_py_str(v),
    };
    clean_str(&raw, limit)
}

fn homoglyphs(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{430}' => 'a',
            '\u{435}' => 'e',
            '\u{456}' => 'i',
            '\u{43e}' => 'o',
            '\u{443}' => 'y',
            '\u{440}' => 'p',
            '\u{441}' => 'c',
            '\u{445}' => 'x',
            '\u{434}' => 'd',
            other => other,
        })
        .collect()
}

fn is_evidex_name(value: Option<&Value>) -> bool {
    let raw = match value {
        None | Some(Value::Null) => String::new(),
        Some(v) => value_py_str(v),
    };
    let norm: String = raw.nfkc().collect();
    let stripped: String = norm.chars().filter(|c| !is_control(*c)).collect();
    let lowered = py_strip(&stripped).to_lowercase();
    homoglyphs(&lowered).starts_with("evidex")
}

fn object(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value.and_then(Value::as_object)
}

fn location_of(res: &Map<String, Value>) -> String {
    let Some(locs) = res.get("locations").and_then(Value::as_array) else {
        return String::new();
    };
    for loc in locs {
        let loc_map = object(Some(loc));
        let phys = loc_map
            .and_then(|m| m.get("physicalLocation"))
            .and_then(Value::as_object);
        let Some(phys) = phys else { continue };
        let uri_val = object(phys.get("artifactLocation")).and_then(|m| m.get("uri"));
        let uri = match uri_val {
            Some(v) if is_truthy(v) => v,
            _ => continue,
        };
        let line = object(phys.get("region")).and_then(|m| m.get("startLine"));
        let with_line = match line {
            Some(Value::Number(n)) => n.is_i64() || n.is_u64(),
            _ => false,
        };
        if with_line {
            let text = format!("{}:{}", value_py_str(uri), value_py_str(line.unwrap()));
            return clean_str(&text, 300);
        }
        return clean_value(Some(uri), 300);
    }
    String::new()
}

fn valid_rule(rule: &str) -> bool {
    let rule = rule.strip_suffix('\n').unwrap_or(rule);
    let b = rule.as_bytes();
    if b.len() < 5 || !b[0].is_ascii_lowercase() || !b[1].is_ascii_lowercase() || b[2] != b'-' {
        return false;
    }
    let Some(slash) = rule.find('/') else {
        return false;
    };
    if slash < 4 {
        return false;
    }
    let prefix = &rule[3..slash];
    if prefix.is_empty()
        || !prefix
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return false;
    }
    let suffix = &rule[slash + 1..];
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn read_sarif(path: &Path) -> Result<(Vec<Value>, Vec<String>)> {
    let path_buf = crate::records::normalize_path(path);
    let path = path_buf.as_path();
    let display = path.to_string_lossy().into_owned();
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            let message = match e.kind() {
                std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
                std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
                std::io::ErrorKind::IsADirectory => "Is a directory".to_string(),
                _ => {
                    let text = e.to_string();
                    text.split(" (os error").next().unwrap_or(&text).to_string()
                }
            };
            return record_error(format!("{display}: cannot be read ({message})"));
        }
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        return fallback();
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return fallback(),
    };
    let Some(doc_obj) = doc.as_object() else {
        return record_error(format!("{display}: not a SARIF file (no runs list)"));
    };
    let Some(runs) = doc_obj.get("runs").and_then(Value::as_array) else {
        return record_error(format!("{display}: not a SARIF file (no runs list)"));
    };
    let mut found: Vec<Value> = Vec::new();
    let mut found_index: HashMap<String, usize> = HashMap::new();
    let mut warnings: Vec<String> = Vec::new();
    for (r, run) in runs.iter().enumerate() {
        let run_map = object(Some(run));
        let driver = run_map
            .and_then(|m| m.get("tool"))
            .and_then(Value::as_object)
            .and_then(|m| m.get("driver"))
            .and_then(Value::as_object);
        let mut tool = clean_value(driver.and_then(|m| m.get("name")), 100);
        if tool.is_empty() {
            tool = "unknown tool".to_string();
        }
        if is_evidex_name(Some(&Value::String(tool.clone()))) {
            return record_error(format!(
                "{display}: run {r} is Evidex's own output; import findings from other tools only, so a report never supports itself"
            ));
        }
        let results = run_map
            .and_then(|m| m.get("results"))
            .and_then(Value::as_array);
        let empty = Vec::new();
        let results = results.unwrap_or(&empty);
        for (i, res) in results.iter().enumerate() {
            let Some(res_obj) = res.as_object() else {
                continue;
            };
            let where_ = format!("run {r} result {i}");
            let props = res_obj.get("properties").and_then(Value::as_object);
            let mut own: Vec<String> = props
                .map(|p| {
                    p.keys()
                        .filter(|k| is_evidex_name(Some(&Value::String((*k).clone()))))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            own.sort();
            if !own.is_empty() {
                warnings.push(format!(
                    "{where_}: left out field(s) that would set Evidex's own data: {}",
                    own.join(", ")
                ));
            }
            let rule_id = match res_obj.get("ruleId") {
                Some(v) if is_truthy(v) => Some(v),
                _ => object(res_obj.get("rule")).and_then(|m| m.get("id")),
            };
            let mut rule = clean_value(rule_id, 200);
            if rule.is_empty() {
                rule = "unknown rule".to_string();
            }
            let message = clean_value(
                object(res_obj.get("message")).and_then(|m| m.get("text")),
                MAX_TEXT,
            );
            let location = location_of(res_obj);
            let level = match res_obj.get("level").and_then(Value::as_str) {
                Some(l) if LEVELS.contains(&l) => l.to_string(),
                _ => "warning".to_string(),
            };
            let mut prints_val: Option<&Value> = None;
            for key in ["partialFingerprints", "fingerprints"] {
                if let Some(v) = res_obj.get(key)
                    && is_truthy(v)
                {
                    prints_val = Some(v);
                    break;
                }
            }
            let key_value: Value = match prints_val.and_then(Value::as_object) {
                Some(p) if !p.is_empty() => {
                    let mut pairs: Vec<(String, String)> = p
                        .iter()
                        .map(|(k, v)| (k.clone(), value_py_str(v)))
                        .collect();
                    pairs.sort();
                    Value::Array(
                        pairs
                            .into_iter()
                            .map(|(k, v)| Value::Array(vec![Value::String(k), Value::String(v)]))
                            .collect(),
                    )
                }
                _ => Value::Array(vec![
                    Value::String(rule.clone()),
                    Value::String(location.clone()),
                    Value::String(message.clone()),
                ]),
            };
            let mut hash_input = Map::new();
            hash_input.insert("tool".into(), Value::String(tool.clone()));
            hash_input.insert("rule".into(), Value::String(rule.clone()));
            hash_input.insert("key".into(), key_value);
            let digest = sha256_of(&Value::Object(hash_input));
            let hex = digest.split_once(':').map(|x| x.1).unwrap_or("");
            let fid = format!("imp-{}", &hex[..hex.len().min(16)]);
            let mut meta: Vec<(String, String)> = Vec::new();
            for (prop, limit) in META_LIMITS {
                let Some(Value::String(val)) = props.and_then(|p| p.get(*prop)) else {
                    continue;
                };
                let cleaned = clean_str(val, *limit);
                if !cleaned.is_empty() {
                    meta.push(((*prop).to_string(), cleaned));
                }
            }
            if let Some(idx) = found_index.get(&fid).copied() {
                if let Some(Value::Object(item)) = found.get_mut(idx) {
                    for (prop, val) in meta {
                        if !item.contains_key(&prop) {
                            item.insert(prop, Value::String(val));
                        }
                    }
                }
                continue;
            }
            let mut item = Map::new();
            item.insert("id".into(), Value::String(fid.clone()));
            item.insert("tool".into(), Value::String(tool.clone()));
            item.insert("tool_rule".into(), Value::String(rule));
            item.insert("message".into(), Value::String(message));
            item.insert("location".into(), Value::String(location));
            item.insert("level".into(), Value::String(level));
            for (prop, val) in meta {
                item.insert(prop, Value::String(val));
            }
            found_index.insert(fid, found.len());
            found.push(Value::Object(item));
        }
    }
    Ok((found, warnings))
}

pub fn new_file() -> Value {
    let mut doc = Map::new();
    doc.insert(FMT_KEY.into(), Value::from(FORMAT));
    doc.insert("items".into(), Value::Array(Vec::new()));
    Value::Object(doc)
}

pub fn load_imports(path: &Path) -> Result<Value> {
    let where_path = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_path)?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Value> = Vec::new();
    for (n, raw) in items(&doc, "items", &where_path)?.iter().enumerate() {
        let where_ = format!("{where_path}: items[{n}]");
        known(raw, ITEM_KEYS, &where_)?;
        let mut item = Map::new();
        for k in ITEM_KEYS {
            item.insert(
                (*k).to_string(),
                raw.get(*k).cloned().unwrap_or(Value::Null),
            );
        }
        let id = text(raw, "id", &where_, true)?.unwrap();
        item.insert("id".into(), Value::String(id.clone()));
        if !id.starts_with("imp-") {
            return record_error(format!(
                "{where_}: id: an imported finding's id starts with imp-"
            ));
        }
        if !seen.insert(id.clone()) {
            return record_error(format!("{where_}: id {id} is listed twice"));
        }
        for (prop, limit) in META_LIMITS {
            let val = match raw.get(*prop) {
                None | Some(Value::Null) => continue,
                Some(v) => v,
            };
            let Some(s) = val.as_str() else {
                return record_error(format!("{where_}: {prop}: must be text"));
            };
            if has_control(s) {
                return record_error(format!(
                    "{where_}: {prop}: control or bidi characters are not allowed"
                ));
            }
            if s.chars().count() > *limit {
                return record_error(format!(
                    "{where_}: {prop}: must be at most {limit} characters"
                ));
            }
            let stripped = py_strip(s);
            item.insert(
                (*prop).to_string(),
                if stripped.is_empty() {
                    Value::Null
                } else {
                    Value::String(stripped.to_string())
                },
            );
        }
        let status = item.get("status").and_then(Value::as_str).unwrap_or("");
        if status != "candidate" && status != "linked" {
            return record_error(format!("{where_}: status: use candidate or linked"));
        }
        if status == "linked" {
            for key in ["linked_to", "linked_by", "role"] {
                text(raw, key, &where_, true)?;
            }
            let linked_on = date(raw, "linked_on", &where_, true)?.unwrap();
            item.insert("linked_on".into(), Value::String(linked_on.isoformat()));
            let linked_to_text = item.get("linked_to").map(value_py_str).unwrap_or_default();
            if !valid_rule(&linked_to_text) {
                return record_error(format!(
                    "{where_}: linked_to: give a rule id, e.g. eu-gdpr/A32"
                ));
            }
        } else {
            let has_link = ["linked_to", "linked_by", "linked_on"]
                .iter()
                .any(|k| raw.get(*k).is_some_and(is_truthy));
            if has_link {
                return record_error(format!(
                    "{where_}: a candidate has no link; use \x60evidex import-findings link\x60"
                ));
            }
        }
        out.push(Value::Object(item));
    }
    let mut result = Map::new();
    result.insert(FMT_KEY.into(), Value::from(FORMAT));
    result.insert("items".into(), Value::Array(out));
    Ok(Value::Object(result))
}

pub fn merge(doc: &mut Value, found: &[Value], on: Date) -> Result<Value> {
    let Some(doc_obj) = doc.as_object_mut() else {
        return fallback();
    };
    if !matches!(doc_obj.get("items"), Some(Value::Array(_))) {
        doc_obj.insert("items".into(), Value::Array(Vec::new()));
    }
    let mut by_id: HashMap<String, usize> = HashMap::new();
    if let Some(Value::Array(items)) = doc_obj.get("items") {
        for (idx, item) in items.iter().enumerate() {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                by_id.insert(id.to_string(), idx);
            }
        }
    }
    let mut tools: HashSet<String> = HashSet::new();
    for f in found {
        if let Some(tool) = f.get("tool").and_then(Value::as_str) {
            tools.insert(tool.to_string());
        } else {
            return fallback();
        }
    }
    let mut ids: HashSet<String> = HashSet::new();
    for f in found {
        if let Some(id) = f.get("id").and_then(Value::as_str) {
            ids.insert(id.to_string());
        } else {
            return fallback();
        }
    }
    let mut new_count = 0i64;
    let mut seen_again = 0i64;
    let mut not_in_scan = 0i64;
    let on_text = on.isoformat();
    for f in found {
        let Some(f_obj) = f.as_object() else {
            return fallback();
        };
        let fid = f_obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        let existing = by_id.get(&fid).copied();
        let idx;
        if let Some(existing_idx) = existing {
            idx = existing_idx;
            let Some(Value::Object(item)) = doc_obj
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .and_then(|a| a.get_mut(idx))
            else {
                return fallback();
            };
            for k in ["message", "location", "level"] {
                let Some(v) = f_obj.get(k) else {
                    return fallback();
                };
                item.insert(k.into(), v.clone());
            }
            for k in ["failure_mode", "introducing_commit", "skeptic_note"] {
                if let Some(v) = f_obj.get(k)
                    && !v.is_null()
                {
                    item.insert(k.into(), v.clone());
                }
            }
            seen_again += 1;
        } else {
            let mut new_item = Map::new();
            for k in ITEM_KEYS {
                new_item.insert((*k).to_string(), Value::Null);
            }
            for (k, v) in f_obj {
                new_item.insert(k.clone(), v.clone());
            }
            new_item.insert("status".into(), Value::String("candidate".into()));
            new_item.insert("first_seen_on".into(), Value::String(on_text.clone()));
            if let Some(items) = doc_obj.get_mut("items").and_then(Value::as_array_mut) {
                idx = items.len();
                items.push(Value::Object(new_item));
                by_id.insert(fid.clone(), idx);
            } else {
                return fallback();
            }
            new_count += 1;
        }
        if let Some(Value::Object(item)) = doc_obj
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .and_then(|a| a.get_mut(idx))
        {
            item.insert("last_seen_on".into(), Value::String(on_text.clone()));
            item.insert("in_last_import".into(), Value::Bool(true));
        }
    }
    if let Some(items) = doc_obj.get_mut("items").and_then(Value::as_array_mut) {
        for item in items.iter_mut() {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let tool = obj.get("tool").and_then(Value::as_str).unwrap_or("");
            let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
            let in_last = obj.get("in_last_import");
            if tools.contains(tool)
                && !ids.contains(id)
                && !matches!(in_last, Some(Value::Bool(false)))
            {
                obj.insert("in_last_import".into(), Value::Bool(false));
                not_in_scan += 1;
            }
        }
    }
    let mut counts = Map::new();
    counts.insert("new".into(), Value::from(new_count));
    counts.insert("seen_again".into(), Value::from(seen_again));
    counts.insert("not_in_this_scan".into(), Value::from(not_in_scan));
    Ok(Value::Object(counts))
}

pub fn link(
    doc: &mut Value,
    fid: &str,
    rule: &str,
    by: &str,
    role: &str,
    on: Date,
    note: Option<&str>,
) -> Result<Value> {
    if !valid_rule(rule) {
        return record_error(format!(
            "--rule: {} is not a rule id; use e.g. eu-gdpr/A32",
            py_repr_str(rule)
        ));
    }
    if py_strip(by).is_empty() || py_strip(role).is_empty() {
        return record_error("a link needs the name and role of the person who makes it");
    }
    let Some(items) = doc.get_mut("items").and_then(Value::as_array_mut) else {
        return fallback();
    };
    let found = items
        .iter_mut()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(fid));
    let Some(item) = found else {
        return record_error(format!("no imported finding has the id {fid}"));
    };
    let Some(obj) = item.as_object_mut() else {
        return fallback();
    };
    obj.insert("status".into(), Value::String("linked".into()));
    obj.insert("linked_to".into(), Value::String(rule.to_string()));
    obj.insert("linked_by".into(), Value::String(py_strip(by).to_string()));
    obj.insert("role".into(), Value::String(py_strip(role).to_string()));
    obj.insert("linked_on".into(), Value::String(on.isoformat()));
    let new_note = match note {
        Some(n) if !py_strip(n).is_empty() => Value::String(py_strip(n).to_string()),
        _ => obj.get("note").cloned().unwrap_or(Value::Null),
    };
    obj.insert("note".into(), new_note);
    Ok(item.clone())
}

pub fn unlink(doc: &mut Value, fid: &str) -> Result<Value> {
    let Some(items) = doc.get_mut("items").and_then(Value::as_array_mut) else {
        return fallback();
    };
    let found = items
        .iter_mut()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(fid));
    let Some(item) = found else {
        return record_error(format!("no imported finding has the id {fid}"));
    };
    if let Some(obj) = item.as_object_mut() {
        obj.insert("status".into(), Value::String("candidate".into()));
        obj.insert("linked_to".into(), Value::Null);
        obj.insert("linked_by".into(), Value::Null);
        obj.insert("role".into(), Value::Null);
        obj.insert("linked_on".into(), Value::Null);
    }
    Ok(item.clone())
}

pub fn save(path: &Path, doc: &Value) -> Result<()> {
    write_yaml(
        path,
        doc,
        "# Findings imported from other tools. Written by \x60evidex import-findings\x60; a person links\n# each one to a rule before it supports that rule. It never changes a result.\n",
    )
}

pub fn apply_imports(report: &mut Value, doc: &Value) -> Result<()> {
    let mut rows: HashMap<String, usize> = HashMap::new();
    if let Some(findings) = report.get("findings").and_then(Value::as_array) {
        for (idx, f) in findings.iter().enumerate() {
            if let Some(rid) = f.get("rule_id").and_then(Value::as_str) {
                rows.insert(rid.to_string(), idx);
            }
        }
    }
    let mut unmatched: Vec<String> = Vec::new();
    let mut renamed: Vec<String> = Vec::new();
    let mut linked_count = 0i64;
    if let Some(items) = doc.get("items").and_then(Value::as_array) {
        for item in items {
            if item.get("status").and_then(Value::as_str) != Some("linked") {
                continue;
            }
            let linked_to = item.get("linked_to").and_then(Value::as_str).unwrap_or("");
            let (rid, entry) = resolve(report, linked_to);
            let item_id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if entry.is_some() {
                renamed.push(item_id.clone());
            }
            let Some(row_idx) = rows.get(&rid).copied() else {
                unmatched.push(item_id);
                continue;
            };
            linked_count += 1;
            let mut entry_out = Map::new();
            if let Some(item_obj) = item.as_object() {
                for k in SHOWN {
                    if let Some(v) = item_obj.get(*k)
                        && !v.is_null()
                    {
                        entry_out.insert((*k).to_string(), v.clone());
                    }
                }
            }
            let in_last = !matches!(item.get("in_last_import"), Some(Value::Bool(false)));
            entry_out.insert("in_last_import".into(), Value::Bool(in_last));
            if let Some(Value::Object(row)) = report
                .get_mut("findings")
                .and_then(Value::as_array_mut)
                .and_then(|a| a.get_mut(row_idx))
            {
                let entry_val = row
                    .entry("supporting_imports")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(list) = entry_val {
                    list.push(Value::Object(entry_out));
                } else {
                    return fallback();
                }
            }
        }
    }
    let candidates = doc
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|i| i.get("status").and_then(Value::as_str) == Some("candidate"))
                .count()
        })
        .unwrap_or(0);
    let mut note = format!(
        "{linked_count} imported finding(s) are linked to a row and shown with it; they never change a result. {candidates} more wait for a person to link them."
    );
    if !unmatched.is_empty() {
        note.push_str(&format!(
            " {} are linked to a rule that is not in this report.",
            unmatched.len()
        ));
    }
    if !renamed.is_empty() {
        note.push_str(&format!(
            " {} are linked to an old rule id that the pack renamed; they are shown with the new rule. Link them again to the new id.",
            renamed.len()
        ));
    }
    let mut result = Map::new();
    result.insert("linked".into(), Value::from(linked_count));
    result.insert("candidates".into(), Value::from(candidates as i64));
    result.insert(
        "linked_to_missing_rule".into(),
        Value::Array(unmatched.into_iter().map(Value::String).collect()),
    );
    result.insert(
        "linked_to_renamed_rule".into(),
        Value::Array(renamed.into_iter().map(Value::String).collect()),
    );
    result.insert("note".into(), Value::String(note));
    if let Some(obj) = report.as_object_mut() {
        obj.insert("imported_findings".into(), Value::Object(result));
    }
    Ok(())
}
