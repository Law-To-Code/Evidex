//! Accepted-risk records mirroring src/evidex/acceptances.py.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};
use yaml_rs::py::{is_truthy, py_space, py_strip};

use crate::canon::sha256_of;
use crate::date::{Date, parse_date_iso, today};
use crate::records::{
    Error, Result, date, fallback, items, known, read_record_file, record_error, text,
    value_py_str, write_yaml,
};
use crate::renames::resolve;

pub const FMT_KEY: &str = "evidex_acceptances";
pub const FORMAT: i64 = 1;
pub const ENTRY_KEYS: &[&str] = &[
    "id",
    "rule",
    "facts_fingerprint",
    "accepted_by",
    "role",
    "reason",
    "accepted_on",
    "review_by",
];
pub const MAX_DAYS: i64 = 365;
pub const SOON_DAYS: i64 = 30;
pub const ACCEPTABLE: &[&str] = &["failed", "needs_review"];

fn str_or_none(entry: &Map<String, Value>, key: &str) -> String {
    match entry.get(key) {
        None | Some(Value::Null) => "None".to_string(),
        Some(v) => value_py_str(v),
    }
}

pub fn record_id(entry: &Map<String, Value>) -> String {
    if let Some(v) = entry.get("id")
        && is_truthy(v)
    {
        return value_py_str(v);
    }
    let mut data = Map::new();
    for key in ["rule", "facts_fingerprint", "accepted_on"] {
        data.insert(key.to_string(), Value::String(str_or_none(entry, key)));
    }
    let digest = sha256_of(&Value::Object(data));
    let hex = digest.split_once(':').map(|x| x.1).unwrap_or("");
    format!("ar-{}", &hex[..hex.len().min(12)])
}

pub fn check_entry(entry: &Map<String, Value>, where_: &str) -> Result<Value> {
    known(entry, ENTRY_KEYS, where_)?;
    let mut out = Map::new();
    out.insert(
        "rule".into(),
        Value::String(text(entry, "rule", where_, true)?.unwrap()),
    );
    out.insert(
        "facts_fingerprint".into(),
        Value::String(text(entry, "facts_fingerprint", where_, true)?.unwrap()),
    );
    out.insert(
        "accepted_by".into(),
        Value::String(text(entry, "accepted_by", where_, true)?.unwrap()),
    );
    out.insert(
        "role".into(),
        Value::String(text(entry, "role", where_, true)?.unwrap()),
    );
    out.insert(
        "reason".into(),
        Value::String(text(entry, "reason", where_, true)?.unwrap()),
    );
    let fingerprint = out["facts_fingerprint"].as_str().unwrap_or("");
    if !fingerprint.starts_with("sha256:") {
        return record_error(format!(
            "{where_}: facts_fingerprint: copy it from the report (it starts with sha256:), or use \x60evidex accept\x60, which copies it for you"
        ));
    }
    let reason = out["reason"].as_str().unwrap_or("");
    if reason.chars().count() < 10 {
        return record_error(format!(
            "{where_}: reason: say why the risk is accepted, in a sentence"
        ));
    }
    let on = date(entry, "accepted_on", where_, true)?.unwrap();
    let by = date(entry, "review_by", where_, true)?.unwrap();
    if by <= on {
        return record_error(format!(
            "{where_}: review_by ({by}) must be after accepted_on ({on})"
        ));
    }
    let days = by.days_since(on);
    if days > MAX_DAYS {
        return record_error(format!(
            "{where_}: review_by is {days} days after accepted_on; an acceptance lasts at most {MAX_DAYS} days, then a person decides again"
        ));
    }
    out.insert("accepted_on".into(), Value::String(on.isoformat()));
    out.insert("review_by".into(), Value::String(by.isoformat()));
    let mut for_id = out.clone();
    if let Some(id) = entry.get("id") {
        for_id.insert("id".into(), id.clone());
    }
    let id = record_id(&for_id);
    out.insert("id".into(), Value::String(id));
    Ok(Value::Object(out))
}

pub fn load_acceptances(paths: &[PathBuf]) -> Result<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut seen_ids: HashMap<String, String> = HashMap::new();
    for path in paths {
        let p = path.to_string_lossy().into_owned();
        let doc = read_record_file(path, FMT_KEY, FORMAT)?;
        known(&doc, &[FMT_KEY, "acceptances"], &p)?;
        for (idx, raw) in items(&doc, "acceptances", &p)?.iter().enumerate() {
            let n = idx + 1;
            let where_ = format!("{p}: acceptances[{n}]");
            let mut entry = check_entry(raw, &where_)?;
            let rule = entry["rule"].as_str().unwrap_or("").to_string();
            let id = entry["id"].as_str().unwrap_or("").to_string();
            if let Some(prev) = seen.get(&rule) {
                return record_error(format!(
                    "{where_}: {rule} already has an acceptance in {prev}; keep one record per rule"
                ));
            }
            if let Some(prev) = seen_ids.get(&id) {
                return record_error(format!(
                    "{where_}: id {id} is already used in {prev}; each acceptance needs a unique id"
                ));
            }
            seen.insert(rule, p.clone());
            seen_ids.insert(id, p.clone());
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("file".into(), Value::String(p.clone()));
            }
            out.push(entry);
        }
    }
    Ok(out)
}

fn strip_line_numbers(locator: &str) -> String {
    let chars: Vec<char> = locator.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == ':' {
            let mut j = i + 1;
            while j < chars.len()
                && get_general_category(chars[j]) == GeneralCategory::DecimalNumber
            {
                j += 1;
            }
            if j > i + 1 && (j == chars.len() || py_space(chars[j])) {
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn fact_key(entry: &Value) -> Result<String> {
    let Some(obj) = entry.as_object() else {
        return fallback();
    };
    if let Some(fact_id) = obj.get("fact_id")
        && is_truthy(fact_id)
    {
        return Ok(format!("fact:{}", value_py_str(fact_id)));
    }
    let locator = match obj.get("locator") {
        Some(v) => value_py_str(v),
        None => String::new(),
    };
    Ok(format!("at:{}", strip_line_numbers(&locator)))
}

pub fn facts_fingerprint(finding: &Value) -> Result<String> {
    let Some(obj) = finding.as_object() else {
        return fallback();
    };
    let rule_id = obj.get("rule_id").cloned().unwrap_or(Value::Null);
    let result = obj.get("result").cloned().unwrap_or(Value::Null);
    let mut facts: HashSet<String> = HashSet::new();
    if let Some(ev) = obj.get("evidence")
        && is_truthy(ev)
    {
        let Some(list) = ev.as_array() else {
            return fallback();
        };
        for e in list {
            facts.insert(fact_key(e)?);
        }
    }
    let mut facts: Vec<String> = facts.into_iter().collect();
    facts.sort();
    let mut checks: Vec<(String, String)> = Vec::new();
    if let Some(c) = obj.get("checks")
        && is_truthy(c)
    {
        let Some(list) = c.as_array() else {
            return fallback();
        };
        for item in list {
            let Some(co) = item.as_object() else {
                return fallback();
            };
            let id = match co.get("id") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => value_py_str(other),
                None => return fallback(),
            };
            let outcome = match co.get("outcome") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => value_py_str(other),
                None => return fallback(),
            };
            checks.push((id, outcome));
        }
    }
    checks.sort();
    let checks_array: Vec<Value> = checks
        .into_iter()
        .map(|(id, outcome)| Value::Array(vec![Value::String(id), Value::String(outcome)]))
        .collect();
    let mut data = Map::new();
    data.insert("rule_id".into(), rule_id);
    data.insert("result".into(), result);
    data.insert(
        "facts".into(),
        Value::Array(facts.into_iter().map(Value::String).collect()),
    );
    data.insert("checks".into(), Value::Array(checks_array));
    Ok(sha256_of(&Value::Object(data)))
}

fn finding_id(finding: &Map<String, Value>) -> Result<String> {
    let mut data = Map::new();
    data.insert(
        "law".into(),
        finding.get("law").cloned().unwrap_or(Value::Null),
    );
    data.insert(
        "rule_id".into(),
        finding.get("rule_id").cloned().unwrap_or(Value::Null),
    );
    let digest = sha256_of(&Value::Object(data));
    let hex = digest.split_once(':').map(|x| x.1).unwrap_or("");
    Ok(format!("f-{}", &hex[..hex.len().min(16)]))
}

pub fn with_ids(report: &mut Value) -> Result<()> {
    let Some(findings) = report.get_mut("findings").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for f in findings.iter_mut() {
        let Some(obj) = f.as_object_mut() else {
            return fallback();
        };
        if !obj.get("finding_id").is_some_and(is_truthy) {
            let id = finding_id(obj)?;
            obj.insert("finding_id".into(), Value::String(id));
        }
        if !obj.get("facts_fingerprint").is_some_and(is_truthy) {
            let fp = facts_fingerprint(&Value::Object(obj.clone()))?;
            obj.insert("facts_fingerprint".into(), Value::String(fp));
        }
    }
    Ok(())
}

pub fn apply_acceptances(report: &mut Value, acceptances: &[Value]) -> Result<()> {
    with_ids(report)?;
    let run_date = report
        .get("run")
        .and_then(|r| r.get("date"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(on) = parse_date_iso(run_date) else {
        return fallback();
    };
    let mut row_indices: HashMap<String, usize> = HashMap::new();
    if let Some(findings) = report.get("findings").and_then(Value::as_array) {
        for (idx, f) in findings.iter().enumerate() {
            if let Some(rid) = f.get("rule_id").and_then(Value::as_str) {
                row_indices.insert(rid.to_string(), idx);
            }
        }
    }
    let mut listed: Vec<Value> = Vec::new();
    let mut covered: HashMap<String, String> = HashMap::new();
    for a in acceptances {
        let Some(a_obj) = a.as_object() else {
            return fallback();
        };
        let a_rule = a_obj
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (rid, renamed) = resolve(report, &a_rule);
        let renamed_flag = renamed.is_some();
        let mut item = Map::new();
        item.insert(
            "record".into(),
            Value::String(
                a_obj
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        item.insert("rule_id".into(), Value::String(a_rule.clone()));
        item.insert(
            "review_by".into(),
            Value::String(
                a_obj
                    .get("review_by")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        if renamed_flag {
            item.insert("renamed_to".into(), Value::String(rid.clone()));
        }
        let f_idx = row_indices.get(&rid).copied();
        if let Some(idx) = f_idx
            && covered.contains_key(&rid)
        {
            let f = &report["findings"][idx];
            item.insert(
                "finding_id".into(),
                f.get("finding_id").cloned().unwrap_or(Value::Null),
            );
            item.insert("status".into(), Value::String("duplicate".into()));
            item.insert(
                "note".into(),
                Value::String(format!(
                    "Record {} already covers this row (the rule was renamed). Keep one record per rule and remove this one.",
                    covered[&rid]
                )),
            );
            listed.push(Value::Object(item));
            continue;
        }
        if f_idx.is_some() {
            covered.insert(
                rid.clone(),
                a_obj
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
        }
        let Some(f_idx) = f_idx else {
            item.insert("finding_id".into(), Value::Null);
            item.insert("status".into(), Value::String("no_such_rule".into()));
            item.insert(
                "note".into(),
                Value::String(
                    "No row in this report has this rule, so the acceptance covers nothing.".into(),
                ),
            );
            listed.push(Value::Object(item));
            continue;
        };
        let f_snapshot = report["findings"][f_idx].clone();
        let f_obj = f_snapshot.as_object().ok_or(Error::Fallback)?;
        item.insert(
            "finding_id".into(),
            f_obj.get("finding_id").cloned().unwrap_or(Value::Null),
        );
        let result = f_obj
            .get("result")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !ACCEPTABLE.contains(&result.as_str()) {
            item.insert("status".into(), Value::String("not_needed".into()));
            item.insert(
                "note".into(),
                Value::String(format!(
                    "The row is {} now, so there is no risk to accept. Remove the record.",
                    result.replace('_', " ")
                )),
            );
            listed.push(Value::Object(item));
            continue;
        }
        let Some(review_by) = a_obj
            .get("review_by")
            .and_then(Value::as_str)
            .and_then(parse_date_iso)
        else {
            return fallback();
        };
        let Some(accepted_on) = a_obj
            .get("accepted_on")
            .and_then(Value::as_str)
            .and_then(parse_date_iso)
        else {
            return fallback();
        };
        let seen = if renamed_flag {
            let mut copy = f_obj.clone();
            copy.insert("rule_id".into(), Value::String(a_rule.clone()));
            facts_fingerprint(&Value::Object(copy))?
        } else {
            f_obj
                .get("facts_fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let recorded_fp = a_obj
            .get("facts_fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("");
        let (status, mut note) = if seen != recorded_fp {
            (
                "lapsed",
                "The facts behind this row changed after the risk was accepted, so the acceptance no longer covers it. A person must look again and accept it anew if it still holds.".to_string(),
            )
        } else if on < accepted_on {
            (
                "not_yet_given",
                format!(
                    "The report's date is before the decision ({}), so the acceptance did not cover the row on that date.",
                    a_obj
                        .get("accepted_on")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ),
            )
        } else if on > review_by {
            (
                "expired",
                format!(
                    "The review date {} has passed. A person must decide again.",
                    a_obj.get("review_by").and_then(Value::as_str).unwrap_or("")
                ),
            )
        } else {
            let left = review_by.days_since(on);
            let mut n = format!(
                "Accepted until {}.",
                a_obj.get("review_by").and_then(Value::as_str).unwrap_or("")
            );
            if left <= SOON_DAYS {
                n.push_str(&format!(" Due for review in {left} day(s)."));
            }
            ("accepted", n)
        };
        if renamed_flag {
            note.push_str(&format!(
                " The record uses the old id {a_rule}; update it to {rid}."
            ));
        }
        let mut risk = Map::new();
        risk.insert("status".into(), Value::String(status.to_string()));
        risk.insert("record".into(), item["record"].clone());
        for key in ["accepted_by", "role", "reason", "accepted_on", "review_by"] {
            if let Some(v) = a_obj.get(key) {
                risk.insert(key.into(), v.clone());
            }
        }
        risk.insert("note".into(), Value::String(note.clone()));
        if let Some(f) = report["findings"][f_idx].as_object_mut() {
            f.insert("accepted_risk".into(), Value::Object(risk));
        }
        item.insert("status".into(), Value::String(status.to_string()));
        item.insert("note".into(), Value::String(note));
        listed.push(Value::Object(item));
    }
    if let Some(obj) = report.as_object_mut() {
        obj.insert("risk_acceptances".into(), Value::Array(listed));
    }
    Ok(())
}

pub fn acceptance_warnings(report: &Value, soon_days: i64) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let run_date = report
        .get("run")
        .and_then(|r| r.get("date"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(on) = parse_date_iso(run_date) else {
        return fallback();
    };
    let Some(list) = report.get("risk_acceptances").and_then(Value::as_array) else {
        return Ok(out);
    };
    for a in list {
        let Some(obj) = a.as_object() else { continue };
        let record = obj.get("record").and_then(Value::as_str).unwrap_or("");
        let rule_id = obj.get("rule_id").and_then(Value::as_str).unwrap_or("");
        if let Some(renamed_to) = obj.get("renamed_to").and_then(Value::as_str) {
            out.push(format!(
                "accepted risk {record}: rule {rule_id} is now {renamed_to}; update the record"
            ));
        }
        let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
        if status != "accepted" {
            let note = obj.get("note").and_then(Value::as_str).unwrap_or("");
            out.push(format!(
                "accepted risk {record} ({rule_id}): {}. {note}",
                status.replace('_', " ")
            ));
        } else if let Some(review_by) = obj
            .get("review_by")
            .and_then(Value::as_str)
            .and_then(parse_date_iso)
            && review_by.days_since(on) <= soon_days
        {
            out.push(format!(
                "accepted risk {record} ({rule_id}): due for review by {}",
                obj.get("review_by").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    Ok(out)
}

pub fn is_accepted(finding: &Value) -> bool {
    finding
        .get("accepted_risk")
        .and_then(Value::as_object)
        .and_then(|m| m.get("status"))
        .and_then(Value::as_str)
        == Some("accepted")
}

pub fn new_acceptance(
    report: &mut Value,
    rule: &str,
    accepted_by: &str,
    role: &str,
    reason: &str,
    review_by: Date,
    accepted_on: Option<Date>,
) -> Result<Value> {
    with_ids(report)?;
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    let Some(f) = findings
        .iter()
        .find(|f| f.get("rule_id").and_then(Value::as_str) == Some(rule))
    else {
        return record_error(format!(
            "the report has no row for {rule}; use a rule id from the report"
        ));
    };
    let result = f.get("result").and_then(Value::as_str).unwrap_or("");
    if !ACCEPTABLE.contains(&result) {
        return record_error(format!(
            "{rule} is {} in this report; only failed or needs-review rows can be accepted",
            result.replace('_', " ")
        ));
    }
    let mut raw = Map::new();
    raw.insert("rule".into(), Value::String(rule.to_string()));
    raw.insert(
        "facts_fingerprint".into(),
        f.get("facts_fingerprint").cloned().unwrap_or(Value::Null),
    );
    raw.insert("accepted_by".into(), Value::String(accepted_by.to_string()));
    raw.insert("role".into(), Value::String(role.to_string()));
    raw.insert("reason".into(), Value::String(reason.to_string()));
    raw.insert(
        "accepted_on".into(),
        Value::String(accepted_on.unwrap_or_else(today).isoformat()),
    );
    raw.insert("review_by".into(), Value::String(review_by.isoformat()));
    let entry = check_entry(&raw, "the new acceptance")?;
    let mut out = Map::new();
    out.insert("id".into(), entry["id"].clone());
    for key in &ENTRY_KEYS[1..] {
        if let Some(v) = entry.get(*key) {
            out.insert((*key).to_string(), v.clone());
        }
    }
    Ok(Value::Object(out))
}

pub fn add_to_file(path: &Path, entry: &Value) -> Result<()> {
    let path_buf = crate::records::normalize_path(path);
    let path = path_buf.as_path();
    let p = path.to_string_lossy().into_owned();
    let mut current: Vec<Value> = if path.exists() {
        let doc = read_record_file(path, FMT_KEY, FORMAT)?;
        known(&doc, &[FMT_KEY, "acceptances"], &p)?;
        items(&doc, "acceptances", &p)?
            .into_iter()
            .map(Value::Object)
            .collect()
    } else {
        Vec::new()
    };
    let rule = entry.get("rule").cloned().unwrap_or(Value::Null);
    if current
        .iter()
        .any(|e| e.get("rule").is_some_and(|r| r == &rule))
    {
        return record_error(format!(
            "{p} already has an acceptance for {}; remove the old record first, so it is clear which decision holds",
            rule.as_str().unwrap_or("")
        ));
    }
    current.push(entry.clone());
    let mut doc = Map::new();
    doc.insert(FMT_KEY.into(), Value::from(FORMAT));
    doc.insert("acceptances".into(), Value::Array(current));
    write_yaml(
        path,
        &Value::Object(doc),
        "# Accepted risks. Each covers one row until its review date or until its facts change.\n",
    )
}

#[allow(dead_code)]
fn _strip(v: &str) -> &str {
    py_strip(v)
}
