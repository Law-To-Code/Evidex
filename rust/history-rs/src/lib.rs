#![forbid(unsafe_code)]
//! Pure-Rust confirmation history chain verifier and formatter mirroring `src/evidex/history.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const ACTIONS: &[&str] = &["confirmed", "changed", "withdrawn"];

pub const ENTRY_KEYS: &[&str] = &[
    "seq",
    "at",
    "action",
    "fact",
    "value_sha256",
    "confirmed_by",
    "confirmed_on",
    "recorded_by",
    "prev",
    "hash",
];

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, val)| (k, sort_value(val))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

/// Mirror `evidex._canon.canonical_bytes`: sorted keys, compact separators, UTF-8.
pub fn canonical_bytes(data: &Value) -> Vec<u8> {
    let sorted = sort_value(data);
    serde_json::to_vec(&sorted).expect("serde_json::Value serialization cannot fail")
}

/// Mirror `evidex._canon.sha256_of`: `"sha256:"` + lowercase hex SHA-256 of canonical bytes.
pub fn sha256_of(data: &Value) -> String {
    let digest = Sha256::digest(canonical_bytes(data));
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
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

fn has_exact_entry_keys(map: &Map<String, Value>) -> bool {
    map.len() == ENTRY_KEYS.len() && ENTRY_KEYS.iter().all(|k| map.contains_key(*k))
}

/// Read and verify every link in a confirmation history JSONL file.
/// A missing file returns an empty list, matching `evidex.history.read_history`.
pub fn read_history(path: &Path) -> Result<Vec<Value>, String> {
    let display = path.display();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{display}: cannot be read ({e})"))?;
    let mut entries = Vec::new();
    let mut prev = Value::Null;

    for (idx, raw_line) in text.lines().enumerate() {
        let n = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            return Err(format!(
                "{display}: line {n} is empty; an entry was removed or the file was edited"
            ));
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|_| format!("{display}: line {n} is not a JSON entry"))?;
        let Some(obj) = val.as_object() else {
            return Err(format!(
                "{display}: line {n} does not have the keys of a history entry"
            ));
        };
        if !has_exact_entry_keys(obj) {
            return Err(format!(
                "{display}: line {n} does not have the keys of a history entry"
            ));
        }
        let seq_val = &obj["seq"];
        if seq_val.is_boolean() || seq_val.as_u64() != Some(n as u64) {
            return Err(format!(
                "{display}: line {n} has number {}; an entry was removed or moved",
                py_str(seq_val)
            ));
        }
        let action_val = &obj["action"];
        if !action_val.as_str().is_some_and(|a| ACTIONS.contains(&a)) {
            return Err(format!(
                "{display}: line {n}: unknown action {}",
                action_val
            ));
        }
        if obj["prev"] != prev {
            return Err(format!(
                "{display}: line {n} does not follow the entry before it; the chain is broken"
            ));
        }
        let mut body = Map::with_capacity(obj.len() - 1);
        for (k, v) in obj {
            if k != "hash" {
                body.insert(k.clone(), v.clone());
            }
        }
        let expected_hash = sha256_of(&Value::Object(body));
        if obj["hash"].as_str() != Some(expected_hash.as_str()) {
            return Err(format!(
                "{display}: line {n} was changed after it was written"
            ));
        }
        prev = obj["hash"].clone();
        entries.push(val);
    }
    Ok(entries)
}

/// Format the summary line printed by `evidex history verify`.
pub fn format_verify(path_display: &str, entries: &[Value]) -> String {
    let tail = entries
        .last()
        .and_then(|e| e.get("hash"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    let word = if entries.len() == 1 {
        "entry"
    } else {
        "entries"
    };
    format!(
        "{path_display}: {} {word}, chain unbroken; last hash {tail}",
        entries.len()
    )
}

/// Format the lines printed by `evidex history show`.
pub fn format_show(entries: &[Value], fact_filter: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    for e in entries {
        let fact = e.get("fact").map(py_str).unwrap_or_default();
        if let Some(target) = fact_filter
            && fact != target
        {
            continue;
        }
        let seq = e.get("seq").map(py_str).unwrap_or_default();
        let at = e.get("at").map(py_str).unwrap_or_default();
        let action = e.get("action").map(py_str).unwrap_or_default();
        let cb = e.get("confirmed_by");
        let has_cb = match cb {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Bool(b)) => *b,
            _ => true,
        };
        let who = if has_cb {
            let who_str = cb.map(py_str).unwrap_or_default();
            let on_str = e
                .get("confirmed_on")
                .map(py_str)
                .unwrap_or_else(|| "None".to_string());
            format!(" by {who_str} ({on_str})")
        } else {
            String::new()
        };
        lines.push(format!("{seq:>4}  {at}  {action:<9}  {fact}{who}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::env;

    fn make_entry(
        seq: u64,
        at: &str,
        action: &str,
        fact: &str,
        confirmed_by: Value,
        confirmed_on: Value,
        prev: Value,
    ) -> Value {
        let mut body = json!({
            "seq": seq,
            "at": at,
            "action": action,
            "fact": fact,
            "value_sha256": "sha256:abc",
            "confirmed_by": confirmed_by,
            "confirmed_on": confirmed_on,
            "recorded_by": "Sam",
            "prev": prev,
        });
        let h = sha256_of(&body);
        body.as_object_mut()
            .unwrap()
            .insert("hash".to_string(), Value::String(h));
        body
    }

    #[test]
    fn canonical_bytes_sorts_keys_and_preserves_utf8() {
        let v = json!({"b": 1, "a": "café"});
        assert_eq!(
            String::from_utf8(canonical_bytes(&v)).unwrap(),
            r#"{"a":"café","b":1}"#
        );
    }

    #[test]
    fn verifies_valid_chain_and_formats_output() {
        let dir = env::temp_dir().join(format!("evidex-history-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.jsonl");

        let e1 = make_entry(
            1,
            "2026-12-18T09:30:00Z",
            "confirmed",
            "stores/s3/confirmed",
            json!("Dara"),
            json!("2026-03-03"),
            Value::Null,
        );
        let e2 = make_entry(
            2,
            "2026-12-19T09:30:00Z",
            "withdrawn",
            "stores/s3/confirmed",
            Value::Null,
            Value::Null,
            e1["hash"].clone(),
        );
        let content = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e2).unwrap()
        );
        fs::write(&path, content).unwrap();

        let entries = read_history(&path).unwrap();
        assert_eq!(entries.len(), 2);
        let summary = format_verify("history.jsonl", &entries);
        assert!(summary.starts_with("history.jsonl: 2 entries, chain unbroken; last hash sha256:"));

        let shown = format_show(&entries, None);
        assert_eq!(
            shown[0],
            "   1  2026-12-18T09:30:00Z  confirmed  stores/s3/confirmed by Dara (2026-03-03)"
        );
        assert_eq!(
            shown[1],
            "   2  2026-12-19T09:30:00Z  withdrawn  stores/s3/confirmed"
        );
        assert_eq!(format_show(&entries, Some("other")).len(), 0);

        // Tamper with line 2.
        let tampered = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e2)
                .unwrap()
                .replace("withdrawn", "changed")
        );
        fs::write(&path, tampered).unwrap();
        let err = read_history(&path).unwrap_err();
        assert!(err.contains("line 2 was changed after it was written"));

        // Missing file returns empty history.
        let missing = dir.join("missing.jsonl");
        let empty = read_history(&missing).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            format_verify("missing.jsonl", &empty),
            "missing.jsonl: 0 entries, chain unbroken; last hash none"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
