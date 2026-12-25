#![forbid(unsafe_code)]
//! Pure-Rust confirmation history chain verifier, recorder and formatter mirroring src/evidex/history.py.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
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

const RECORD_KEYS: &[&str] = &[
    "confirmed_by",
    "source",
    "locator",
    "collector",
    "confidence",
    "note",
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

/// Mirror evidex._canon.canonical_bytes: sorted keys, compact separators, UTF-8.
pub fn canonical_bytes(data: &Value) -> Vec<u8> {
    let sorted = sort_value(data);
    serde_json::to_vec(&sorted).expect("serde_json::Value serialization cannot fail")
}

/// Mirror evidex._canon.sha256_of: "sha256:" + lowercase hex SHA-256 of canonical bytes.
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

fn py_repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn py_repr(v: &Value) -> String {
    match v {
        Value::String(s) => py_repr_str(s),
        _ => py_str(v),
    }
}

fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Python json.dumps(value, ensure_ascii=False, sort_keys=False): default ", " and ": ".
pub fn json_line(value: &Value) -> String {
    let mut out = String::new();
    write_json_line(value, &mut out);
    out
}

fn write_json_line(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&json_quote(s)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_line(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_quote(k));
                out.push_str(": ");
                write_json_line(v, out);
            }
            out.push('}');
        }
    }
}

fn io_message(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
        std::io::ErrorKind::IsADirectory => "Is a directory".to_string(),
        std::io::ErrorKind::NotADirectory => "Not a directory".to_string(),
        _ => {
            let text = error.to_string();
            text.split(" (os error").next().unwrap_or(&text).to_string()
        }
    }
}

fn py_splitlines(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let is_break = matches!(
            c,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if is_break {
            lines.push(chars[start..i].iter().collect());
            if c == '\r' && i + 1 < chars.len() && chars[i + 1] == '\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    if start < chars.len() {
        lines.push(chars[start..].iter().collect());
    }
    lines
}

fn has_exact_entry_keys(map: &Map<String, Value>) -> bool {
    map.len() == ENTRY_KEYS.len() && ENTRY_KEYS.iter().all(|k| map.contains_key(*k))
}

/// Read and verify every link in a confirmation history JSONL file.
/// A missing file returns an empty list, matching evidex.history.read_history.
pub fn read_history(path: &Path) -> Result<Vec<Value>, String> {
    let display = path.display();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("{display}: cannot be read ({})", io_message(&e)))?;
    let mut entries = Vec::new();
    let mut prev = Value::Null;

    for (idx, line) in py_splitlines(&text).into_iter().enumerate() {
        let n = idx + 1;
        if line.trim().is_empty() {
            return Err(format!(
                "{display}: line {n} is empty; an entry was removed or the file was edited"
            ));
        }
        let val: Value = serde_json::from_str(&line)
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
                py_repr(action_val)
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

/// Format the summary line printed by evidex history verify.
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

/// Format the lines printed by evidex history show.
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
            Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(m)) => !m.is_empty(),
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

#[derive(Clone, Debug, PartialEq)]
pub struct Fact {
    pub value_sha256: Value,
    pub confirmed_by: Value,
    pub confirmed_on: Value,
}

fn is_fact_record_map(obj: &Map<String, Value>) -> bool {
    obj.contains_key("confirmed_by")
        || (obj.contains_key("source")
            && obj.contains_key("locator")
            && obj.contains_key("collector"))
}

fn is_fact_record(value: &Value) -> bool {
    value.as_object().is_some_and(is_fact_record_map)
}

fn is_record_list(value: &Value) -> bool {
    let Some(list) = value.as_array() else {
        return false;
    };
    !list.is_empty() && list.iter().all(is_fact_record)
}

fn plain_node(node: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    for (k, v) in node {
        let drop = (v.is_object() && is_fact_record(v)) || is_record_list(v);
        if !drop {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn step_key(node: &Value, key: usize) -> String {
    if let Some(obj) = node.as_object()
        && let Some(Value::String(id)) = obj.get("id")
    {
        return id.clone();
    }
    key.to_string()
}

fn who_on(raw: &str) -> (String, Value) {
    // ^(.*\S) \((\d{4}-\d{2}-\d{2})\)$
    if raw.contains('\n') {
        return (raw.to_string(), Value::Null);
    }
    if !raw.ends_with(')') {
        return (raw.to_string(), Value::Null);
    }
    if let Some(idx) = raw.rfind(" (") {
        let prefix = &raw[..idx];
        let rest = &raw[idx + 2..];
        if !prefix.is_empty()
            && !prefix
                .chars()
                .last()
                .is_some_and(|c| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
            && rest.len() == 11
            && rest.as_bytes()[4] == b'-'
            && rest.as_bytes()[7] == b'-'
            && rest.as_bytes()[10] == b')'
            && rest.as_bytes()[..4].iter().all(u8::is_ascii_digit)
            && rest.as_bytes()[5..7].iter().all(u8::is_ascii_digit)
            && rest.as_bytes()[8..10].iter().all(u8::is_ascii_digit)
        {
            return (prefix.to_string(), Value::String(rest[..10].to_string()));
        }
    }
    (raw.to_string(), Value::Null)
}

fn add_fact(
    out: &mut BTreeMap<String, Fact>,
    fact: String,
    plain: &Value,
    record: &Map<String, Value>,
) {
    let raw = record.get("confirmed_by").map(py_str).unwrap_or_default();
    let (who, on) = who_on(&raw);
    let mut extra = Map::new();
    for (k, v) in record {
        if !RECORD_KEYS.contains(&k.as_str()) {
            extra.insert(k.clone(), v.clone());
        }
    }
    let mut data = Map::new();
    data.insert("value".into(), plain.clone());
    data.insert("record".into(), Value::Object(extra));
    let fp = sha256_of(&Value::Object(data));
    out.insert(
        fact,
        Fact {
            value_sha256: Value::String(fp),
            confirmed_by: Value::String(who),
            confirmed_on: on,
        },
    );
}

fn collect(node: &Value, path: &str, out: &mut BTreeMap<String, Fact>) {
    match node {
        Value::Object(obj) => {
            let superseded = obj
                .get("confirmed")
                .and_then(Value::as_object)
                .and_then(|m| m.get("confirmed_by"))
                .is_some_and(yaml_truthy);
            for (key, value) in obj {
                if superseded && key == "provenance" {
                    continue;
                }
                let at = format!("{path}/{key}").trim_start_matches('/').to_string();
                if value.is_object() && is_fact_record(value) {
                    let rec = value.as_object().unwrap();
                    if rec.get("confirmed_by").is_some_and(yaml_truthy) {
                        add_fact(out, at, &plain_node(obj), rec);
                    }
                } else if is_record_list(value) {
                    if let Some(list) = value.as_array() {
                        for (i, rec_val) in list.iter().enumerate() {
                            if let Some(rec) = rec_val.as_object()
                                && rec.get("confirmed_by").is_some_and(yaml_truthy)
                            {
                                add_fact(out, format!("{at}/{i}"), &plain_node(obj), rec);
                            }
                        }
                    }
                } else if value.is_object() || value.is_array() {
                    collect(value, &format!("{path}/{key}"), out);
                }
            }
        }
        Value::Array(list) => {
            for (i, value) in list.iter().enumerate() {
                let key = step_key(value, i);
                collect(value, &format!("{path}/{key}"), out);
            }
        }
        _ => {}
    }
}

fn yaml_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// Every confirmed fact in an inventory, keyed by a path that uses ids where there are ids.
pub fn facts(inv: &Value) -> BTreeMap<String, Fact> {
    let mut out = BTreeMap::new();
    collect(inv, "", &mut out);
    out
}

/// What the history says is confirmed now: the last entry for each fact, unless withdrawn.
pub fn state(entries: &[Value]) -> Vec<(String, Fact)> {
    let mut out: Vec<(String, Fact)> = Vec::new();
    for e in entries {
        let Some(obj) = e.as_object() else { continue };
        let Some(fact) = obj.get("fact").and_then(Value::as_str) else {
            continue;
        };
        let action = obj.get("action").and_then(Value::as_str).unwrap_or("");
        if action == "withdrawn" {
            out.retain(|(f, _)| f != fact);
        } else {
            let f = Fact {
                value_sha256: obj.get("value_sha256").cloned().unwrap_or(Value::Null),
                confirmed_by: obj.get("confirmed_by").cloned().unwrap_or(Value::Null),
                confirmed_on: obj.get("confirmed_on").cloned().unwrap_or(Value::Null),
            };
            if let Some((_, slot)) = out.iter_mut().find(|(k, _)| k == fact) {
                *slot = f;
            } else {
                out.push((fact.to_string(), f));
            }
        }
    }
    out
}

/// What would be appended to bring the history up to the inventory: (action, fact, now).
pub fn changes(entries: &[Value], inv: &Value) -> Vec<(String, String, Option<Fact>)> {
    let was = state(entries);
    let now = facts(inv);
    let mut out = Vec::new();
    for (fact, f) in &now {
        match was.iter().find(|(k, _)| k == fact) {
            None => out.push(("confirmed".to_string(), fact.clone(), Some(f.clone()))),
            Some((_, was_fact)) if was_fact != f => {
                out.push(("changed".to_string(), fact.clone(), Some(f.clone())))
            }
            _ => {}
        }
    }
    for (fact, _) in &was {
        if !now.contains_key(fact) {
            out.push(("withdrawn".to_string(), fact.clone(), None));
        }
    }
    out
}

fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let minute = (secs % 3600) / 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

pub fn now_utc_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format_utc(now.as_secs() as i64)
}

/// Append an entry for each confirmation that is new, changed or withdrawn.
pub fn record(
    path: &Path,
    inv: &Value,
    recorded_by: Option<&str>,
    at: Option<&str>,
) -> Result<Vec<Value>, String> {
    let display = path.display();
    let entries = read_history(path)?;
    let stamp = match at {
        Some(a) => a.to_string(),
        None => now_utc_stamp(),
    };
    if let Some(last) = entries.last() {
        let last_at = last.get("at").and_then(Value::as_str).unwrap_or("");
        if stamp.as_str() < last_at {
            return Err(format!(
                "{display}: the time {stamp} is before the last entry ({last_at})"
            ));
        }
    }
    let mut prev = entries
        .last()
        .and_then(|e| e.get("hash"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut new_entries: Vec<Value> = Vec::new();
    for (action, fact, f) in changes(&entries, inv) {
        let mut body = Map::new();
        body.insert(
            "seq".into(),
            Value::from((entries.len() + new_entries.len() + 1) as u64),
        );
        body.insert("at".into(), Value::String(stamp.clone()));
        body.insert("action".into(), Value::String(action));
        body.insert("fact".into(), Value::String(fact));
        body.insert(
            "value_sha256".into(),
            f.as_ref()
                .map(|x| x.value_sha256.clone())
                .unwrap_or(Value::Null),
        );
        body.insert(
            "confirmed_by".into(),
            f.as_ref()
                .map(|x| x.confirmed_by.clone())
                .unwrap_or(Value::Null),
        );
        body.insert(
            "confirmed_on".into(),
            f.as_ref()
                .map(|x| x.confirmed_on.clone())
                .unwrap_or(Value::Null),
        );
        body.insert(
            "recorded_by".into(),
            recorded_by
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        body.insert("prev".into(), prev);
        let hash = sha256_of(&Value::Object(body.clone()));
        body.insert("hash".into(), Value::String(hash.clone()));
        prev = Value::String(hash);
        new_entries.push(Value::Object(body));
    }
    if !new_entries.is_empty() {
        let ends_open = if path.exists() {
            let bytes = fs::read(path)
                .map_err(|e| format!("{display}: cannot be read ({})", io_message(&e)))?;
            !bytes.is_empty() && !bytes.ends_with(b"\n")
        } else {
            false
        };
        let mut buffer = String::new();
        if ends_open {
            buffer.push('\n');
        }
        for e in &new_entries {
            buffer.push_str(&json_line(e));
            buffer.push('\n');
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("{display}: cannot be written ({})", io_message(&e)))?;
        file.write_all(buffer.as_bytes())
            .map_err(|e| format!("{display}: cannot be written ({})", io_message(&e)))?;
    }
    Ok(new_entries)
}

/// Plain lines for each confirmation in the inventory that the history does not hold as it is.
pub fn unrecorded(entries: &[Value], inv: &Value) -> Vec<String> {
    changes(entries, inv)
        .into_iter()
        .map(|(action, fact, _)| {
            let words = match action.as_str() {
                "confirmed" => "is confirmed in the inventory but not in the history",
                "changed" => "differs from the last confirmation in the history",
                _ => "is confirmed in the history but not in the inventory",
            };
            format!("{fact} {words}")
        })
        .collect()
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
        let content = format!("{}\n{}\n", json_line(&e1), json_line(&e2));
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

        let tampered = format!(
            "{}\n{}\n",
            json_line(&e1),
            json_line(&e2).replace("withdrawn", "changed")
        );
        fs::write(&path, tampered).unwrap();
        let err = read_history(&path).unwrap_err();
        assert!(err.contains("line 2 was changed after it was written"));

        let missing = dir.join("missing.jsonl");
        let empty = read_history(&missing).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            format_verify("missing.jsonl", &empty),
            "missing.jsonl: 0 entries, chain unbroken; last hash none"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_confirmed_changed_and_withdrawn_entries() {
        let dir = env::temp_dir().join(format!("evidex-history-rs-rec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("h.jsonl");
        let inv = json!({
            "stores": [{
                "id": "s3",
                "region": "eu",
                "provenance": {"source": "iac", "locator": "s.tf:1", "collector": "c", "confirmed_by": "Dara (2026-03-03)"}
            }],
            "data_categories": [{
                "id": "cv",
                "evidence": [{"fact_id": "f1", "locator": "a:1", "confirmed_by": "Dara (2026-03-03)"}]
            }]
        });
        let new = record(&path, &inv, Some("Sam"), Some("2026-03-03T09:00:00Z")).unwrap();
        assert_eq!(new.len(), 2);
        assert_eq!(new[0]["action"], "confirmed");
        assert_eq!(new[0]["confirmed_by"], "Dara");
        assert_eq!(new[0]["confirmed_on"], "2026-03-03");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("{\"seq\": 1, \"at\": \"2026-03-03T09:00:00Z\""));
        let entries = read_history(&path).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(unrecorded(&entries, &inv).is_empty());
        let mut later = inv.clone();
        later["stores"][0]["region"] = json!("us");
        later["data_categories"][0]["evidence"][0]["confirmed_by"] = json!(null);
        let new = record(&path, &later, None, Some("2026-04-01T09:00:00Z")).unwrap();
        let actions: Vec<&str> = new.iter().map(|e| e["action"].as_str().unwrap()).collect();
        assert_eq!(actions, vec!["changed", "withdrawn"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
