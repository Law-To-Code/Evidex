//! Stable IDs for report rows, mirroring `src/evidex/report/ids.py`.

use std::collections::BTreeSet;

use history_rs::sha256_of;
use serde_json::{Value, json};

fn strip_line_number(locator: &str) -> String {
    let bytes = locator.as_bytes();
    let mut out = String::with_capacity(locator.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1
                && (j == bytes.len()
                    || locator[j..].chars().next().is_some_and(char::is_whitespace))
            {
                i = j;
                continue;
            }
        }
        let ch = locator[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn finding_id(finding: &Value) -> String {
    let law = finding.get("law").and_then(Value::as_str).unwrap_or("");
    let rule_id = finding.get("rule_id").and_then(Value::as_str).unwrap_or("");
    let digest = sha256_of(&json!({ "law": law, "rule_id": rule_id }));
    let hex = digest.split_once(':').map_or(digest.as_str(), |(_, h)| h);
    let prefix = hex.get(..16).unwrap_or(hex);
    format!("f-{prefix}")
}

fn fact_key(ev: &Value) -> String {
    if let Some(fid) = ev.get("fact_id").and_then(Value::as_str)
        && !fid.is_empty()
    {
        return format!("fact:{fid}");
    }
    if let Some(v) = ev.get("fact_id")
        && !v.is_null()
        && yaml_rs::py::is_truthy(v)
    {
        return format!("fact:{}", yaml_rs::py::py_str(v));
    }
    let loc = ev
        .get("locator")
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    format!("at:{}", strip_line_number(&loc))
}

pub fn facts_fingerprint(finding: &Value) -> String {
    let rule_id = finding.get("rule_id").and_then(Value::as_str).unwrap_or("");
    let result = finding.get("result").and_then(Value::as_str).unwrap_or("");
    let facts_set: BTreeSet<String> = finding
        .get("evidence")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(fact_key).collect())
        .unwrap_or_default();
    let mut checks_pairs: Vec<(String, String)> = finding
        .get("checks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|c| {
                    (
                        c.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        c.get("outcome")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    checks_pairs.sort();
    let facts_val: Vec<Value> = facts_set.into_iter().map(Value::String).collect();
    let checks_val: Vec<Value> = checks_pairs
        .into_iter()
        .map(|(id, outcome)| json!([id, outcome]))
        .collect();
    sha256_of(&json!({
        "rule_id": rule_id,
        "result": result,
        "facts": facts_val,
        "checks": checks_val,
    }))
}

pub fn add_ids(finding: &mut Value) {
    let fid = finding_id(finding);
    let fp = facts_fingerprint(finding);
    if let Some(obj) = finding.as_object_mut() {
        obj.insert("finding_id".into(), Value::String(fid));
        obj.insert("facts_fingerprint".into(), Value::String(fp));
    }
}

pub fn with_ids(report: &mut Value) {
    if let Some(findings) = report.get_mut("findings").and_then(Value::as_array_mut) {
        for f in findings {
            let need_fid = f
                .get("finding_id")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
            let need_fp = f
                .get("facts_fingerprint")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
            if need_fid {
                let fid = finding_id(f);
                if let Some(obj) = f.as_object_mut() {
                    obj.insert("finding_id".into(), Value::String(fid));
                }
            }
            if need_fp {
                let fp = facts_fingerprint(f);
                if let Some(obj) = f.as_object_mut() {
                    obj.insert("facts_fingerprint".into(), Value::String(fp));
                }
            }
        }
    }
}
