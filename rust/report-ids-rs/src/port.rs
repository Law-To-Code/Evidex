//! The Rust port of `src/evidex/report/ids.py`.
//!
//! All four exports are ported. `finding_id` and `facts_fingerprint` hash Python's canonical
//! JSON bytes (`json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`), so the
//! serializer below follows `_canon.canonical_bytes` for the values a finding can carry.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt::Write as _;

use pycompat::{
    Kind, attr_get, bytes_repr, decoded_bytes, decoded_str, float_value, int_cmp, int_float_cmp,
    int_text, iterate, json_codepoints, json_quote, json_utf16, kind, normalize_int, py_eq,
    py_float, py_str, single_marker, subscript, truthy, type_name,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};

/// Python's `\s` and `str.isspace()`: Unicode White_Space plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// `re.sub(r":\d+(?=$|\s)", "", text)`: `\d` is a Unicode decimal digit (category Nd).
fn strip_line_numbers(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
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

fn json_float(x: f64) -> String {
    if x.is_nan() {
        "NaN".to_string()
    } else if x == f64::INFINITY {
        "Infinity".to_string()
    } else if x == f64::NEG_INFINITY {
        "-Infinity".to_string()
    } else {
        py_float(x)
    }
}

fn number_text(number: &Number) -> String {
    if let Some(i) = number.as_i64() {
        i.to_string()
    } else if let Some(u) = number.as_u64() {
        u.to_string()
    } else if let Some(f) = number.as_f64() {
        json_float(f)
    } else {
        number.to_string()
    }
}

fn array_text(items: &[Value]) -> Result<String, String> {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&canonical_json(item)?);
    }
    out.push(']');
    Ok(out)
}

fn plain_object(map: &Map<String, Value>) -> Result<String, String> {
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::from("{");
    for (i, (key, value)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(key, false));
        out.push(':');
        out.push_str(&canonical_json(value)?);
    }
    out.push('}');
    Ok(out)
}

fn object_text(map: &Map<String, Value>) -> Result<String, String> {
    if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
        return Err("cannot reproduce str() of a Python object instance".to_string());
    }
    if map.len() == 2
        && map.contains_key("$repr")
        && map.contains_key("text")
        && let Some(Value::String(text)) = map.get("text")
    {
        return Ok(json_quote(text, false));
    }
    if let Some((key, inner)) = single_marker(map) {
        return marker_text(key, inner);
    }
    plain_object(map)
}

fn string_inner(inner: &Value) -> Result<&str, String> {
    inner
        .as_str()
        .ok_or_else(|| "expected a string inside the marker".to_string())
}

fn byte_array(inner: &Value) -> Option<Vec<u8>> {
    let items = inner.as_array()?;
    items
        .iter()
        .map(|item| item.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect()
}

fn marker_text(key: &str, inner: &Value) -> Result<String, String> {
    match key {
        "$int" => normalize_int(inner.as_str().unwrap_or_default())
            .ok_or_else(|| "invalid $int value".to_string()),
        "$num" => match inner.as_str() {
            Some("NaN") => Ok("NaN".to_string()),
            Some("Infinity") => Ok("Infinity".to_string()),
            Some("-Infinity") => Ok("-Infinity".to_string()),
            Some("-0") => Ok("-0.0".to_string()),
            Some(other) => Ok(json_float(
                other
                    .parse::<f64>()
                    .map_err(|_| format!("invalid $num value {other}"))?,
            )),
            None => Err("invalid $num value".to_string()),
        },
        "$float" => match inner.as_str() {
            Some(text) => Ok(json_float(
                text.parse::<f64>()
                    .map_err(|_| format!("invalid $float value {text}"))?,
            )),
            None => Err("invalid $float value".to_string()),
        },
        "$date" | "$time" => Ok(json_quote(string_inner(inner)?, false)),
        "$datetime" => Ok(json_quote(string_inner(inner)?, false)),
        "$path" | "$uuid" | "$decimal" => Ok(json_quote(string_inner(inner)?, false)),
        "$bytes" => {
            let bytes = byte_array(inner).ok_or_else(|| "invalid $bytes value".to_string())?;
            Ok(json_quote(&bytes_repr(&bytes), false))
        }
        "$tuple" => {
            let items = inner
                .as_array()
                .ok_or_else(|| "invalid $tuple value".to_string())?;
            array_text(items)
        }
        "$object" => match inner {
            Value::Object(map) => plain_object(map),
            _ => Err("invalid $object value".to_string()),
        },
        "$dict" => dict_text(inner),
        "$set" => {
            let items = inner
                .as_array()
                .ok_or_else(|| "invalid $set value".to_string())?;
            if items.is_empty() {
                Ok(json_quote("set()", false))
            } else {
                Err("cannot reproduce Python set iteration order".to_string())
            }
        }
        "$utf16" => json_utf16(inner, false),
        "$codepoints" => json_codepoints(inner, false),
        "$cycle" => Err("Circular reference detected".to_string()),
        "$repr" => match inner {
            Value::String(text) => Ok(json_quote(text, false)),
            _ => Err("invalid $repr value".to_string()),
        },
        other => Err(format!("unsupported value marker {other}")),
    }
}

/// Python's `json.dumps` of a `$dict` marker (non-string keys).
fn dict_text(inner: &Value) -> Result<String, String> {
    struct Entry {
        key: Value,
        text: String,
        value: Value,
    }
    let pairs = inner
        .as_array()
        .ok_or_else(|| "invalid $dict value".to_string())?;
    let mut entries = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair = pair
            .as_array()
            .filter(|p| p.len() == 2)
            .ok_or_else(|| "invalid $dict value".to_string())?;
        let key = &pair[0];
        let text = match kind(key) {
            Kind::Str => json_quote(&decoded_str(key).unwrap_or_default(), false),
            Kind::Int => json_quote(&int_text(key).unwrap_or_default(), false),
            Kind::Float => json_quote(&json_float(float_value(key).unwrap_or(f64::NAN)), false),
            Kind::Bool => json_quote(
                if matches!(key, Value::Bool(true)) {
                    "true"
                } else {
                    "false"
                },
                false,
            ),
            Kind::None => json_quote("null", false),
            _ => {
                return Err(format!(
                    "TypeError: keys must be str, int, float, bool or None, not {}",
                    type_name(key)
                ));
            }
        };
        entries.push(Entry {
            key: key.clone(),
            text,
            value: pair[1].clone(),
        });
    }
    let mut failure: Option<String> = None;
    entries.sort_by(|a, b| match py_cmp(&a.key, &b.key) {
        Ok(order) => order,
        Err(e) => {
            failure = Some(e);
            Ordering::Equal
        }
    });
    if let Some(e) = failure {
        return Err(e);
    }
    let mut out = String::from("{");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&entry.text);
        out.push(':');
        out.push_str(&canonical_json(&entry.value)?);
    }
    out.push('}');
    Ok(out)
}

fn canonical_json(value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) => Ok(number_text(number)),
        Value::String(text) => Ok(json_quote(text, false)),
        Value::Array(items) => array_text(items),
        Value::Object(map) => object_text(map),
    }
}

fn sha256_of(value: &Value) -> Result<String, String> {
    let bytes = canonical_json(value)?.into_bytes();
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn intish_text(value: &Value) -> Option<String> {
    if kind(value) == Kind::Bool {
        Some(if matches!(value, Value::Bool(true)) {
            "1".to_string()
        } else {
            "0".to_string()
        })
    } else {
        int_text(value)
    }
}

/// Python `<` / `==` ordering over tagged values, for `sorted(...)`.
fn py_cmp(a: &Value, b: &Value) -> Result<Ordering, String> {
    if py_eq(a, b) {
        return Ok(Ordering::Equal);
    }
    let (ka, kb) = (kind(a), kind(b));
    match (ka, kb) {
        (Kind::Bool | Kind::Int | Kind::Float, Kind::Bool | Kind::Int | Kind::Float) => {
            let a_float = ka == Kind::Float;
            let b_float = kb == Kind::Float;
            match (a_float, b_float) {
                (false, false) => Ok(int_cmp(
                    &intish_text(a).unwrap_or_default(),
                    &intish_text(b).unwrap_or_default(),
                )),
                (true, true) => {
                    let (x, y) = (
                        float_value(a).unwrap_or(f64::NAN),
                        float_value(b).unwrap_or(f64::NAN),
                    );
                    Ok(match (x.is_nan(), y.is_nan()) {
                        (true, true) => Ordering::Equal,
                        (true, false) => Ordering::Greater,
                        (false, true) => Ordering::Less,
                        (false, false) => {
                            let nx = if x == 0.0 { 0.0 } else { x };
                            let ny = if y == 0.0 { 0.0 } else { y };
                            nx.total_cmp(&ny)
                        }
                    })
                }
                (false, true) => {
                    let y = float_value(b).unwrap_or(f64::NAN);
                    if y.is_nan() {
                        Ok(Ordering::Less)
                    } else {
                        Ok(int_float_cmp(&intish_text(a).unwrap_or_default(), y))
                    }
                }
                (true, false) => {
                    let x = float_value(a).unwrap_or(f64::NAN);
                    if x.is_nan() {
                        Ok(Ordering::Greater)
                    } else {
                        Ok(int_float_cmp(&intish_text(b).unwrap_or_default(), x).reverse())
                    }
                }
            }
        }
        (Kind::Str, Kind::Str) => Ok(decoded_str(a).cmp(&decoded_str(b))),
        (Kind::Bytes, Kind::Bytes) => Ok(decoded_bytes(a).cmp(&decoded_bytes(b))),
        (Kind::List, Kind::List) | (Kind::Tuple, Kind::Tuple) => {
            let (x, y) = (
                pycompat::sequence(a).unwrap_or_default(),
                pycompat::sequence(b).unwrap_or_default(),
            );
            for (p, q) in x.iter().zip(&y) {
                if !py_eq(p, q) {
                    return py_cmp(p, q);
                }
            }
            Ok(x.len().cmp(&y.len()))
        }
        (Kind::Date, Kind::Date) | (Kind::DateTime, Kind::DateTime) | (Kind::Time, Kind::Time) => {
            Ok(py_str(a).cmp(&py_str(b)))
        }
        _ => Err(format!(
            "TypeError: '<' not supported between instances of '{}' and '{}'",
            type_name(a),
            type_name(b)
        )),
    }
}

fn sort_pairs(pairs: &mut [(Value, Value)]) -> Result<(), String> {
    let mut failure: Option<String> = None;
    pairs.sort_by(|a, b| {
        if failure.is_some() {
            return Ordering::Equal;
        }
        let first = match py_cmp(&a.0, &b.0) {
            Ok(order) => order,
            Err(e) => {
                failure = Some(e);
                return Ordering::Equal;
            }
        };
        if first != Ordering::Equal {
            return first;
        }
        match py_cmp(&a.1, &b.1) {
            Ok(order) => order,
            Err(e) => {
                failure = Some(e);
                Ordering::Equal
            }
        }
    });
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn fact_key(entry: &Value) -> Result<String, String> {
    if let Some(fact_id) = attr_get(entry, "fact_id")?.filter(truthy) {
        return Ok(format!("fact:{}", py_str(&fact_id)));
    }
    let locator = attr_get(entry, "locator")?.unwrap_or(Value::String(String::new()));
    Ok(format!("at:{}", strip_line_numbers(&py_str(&locator))))
}

fn items_or_empty(finding: &Value, key: &str) -> Result<Vec<Value>, String> {
    match attr_get(finding, key)?.filter(truthy) {
        Some(value) => iterate(&value),
        None => Ok(Vec::new()),
    }
}

/// Port of `finding_id` (`src/evidex/report/ids.py:23`).
pub fn finding_id(finding: Value) -> Result<String, String> {
    let data = Value::Object(Map::from_iter([
        ("law".to_string(), subscript(&finding, "law")?),
        ("rule_id".to_string(), subscript(&finding, "rule_id")?),
    ]));
    let digest = sha256_of(&data)?;
    let hex = digest.split_once(':').map(|(_, rest)| rest).unwrap_or("");
    let short: String = hex.chars().take(16).collect();
    Ok(format!("f-{short}"))
}

/// Port of `facts_fingerprint` (`src/evidex/report/ids.py:35`).
pub fn facts_fingerprint(finding: Value) -> Result<String, String> {
    let rule_id = subscript(&finding, "rule_id")?;
    let result = subscript(&finding, "result")?;
    let mut facts: Vec<String> = Vec::new();
    for entry in items_or_empty(&finding, "evidence")? {
        let key = fact_key(&entry)?;
        if !facts.contains(&key) {
            facts.push(key);
        }
    }
    facts.sort();
    let mut checks: Vec<(Value, Value)> = Vec::new();
    for check in items_or_empty(&finding, "checks")? {
        checks.push((subscript(&check, "id")?, subscript(&check, "outcome")?));
    }
    sort_pairs(&mut checks)?;
    let data = Value::Object(Map::from_iter([
        ("rule_id".to_string(), rule_id),
        ("result".to_string(), result),
        (
            "facts".to_string(),
            Value::Array(facts.into_iter().map(Value::String).collect()),
        ),
        (
            "checks".to_string(),
            Value::Array(
                checks
                    .into_iter()
                    .map(|(id, outcome)| Value::Array(vec![id, outcome]))
                    .collect(),
            ),
        ),
    ]));
    sha256_of(&data)
}

fn set_item(value: &mut Value, key: &str, item: Value) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            if map.len() == 1
                && let Some(Value::Array(pairs)) = map.get_mut("$dict")
            {
                let wanted = Value::String(key.to_string());
                for pair in pairs.iter_mut() {
                    if let Value::Array(kv) = pair
                        && kv.len() == 2
                        && py_eq(&kv[0], &wanted)
                    {
                        kv[1] = item;
                        return Ok(());
                    }
                }
                pairs.push(Value::Array(vec![wanted, item]));
                return Ok(());
            }
            if map.len() == 1
                && let Some(Value::Object(inner)) = map.get_mut("$object")
            {
                inner.insert(key.to_string(), item);
                return Ok(());
            }
            map.insert(key.to_string(), item);
            Ok(())
        }
        other => Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(other)
        )),
    }
}

/// Port of `add_ids` (`src/evidex/report/ids.py:46`).
///
/// The original changes `finding` in place: this port takes it by `&mut` and must leave it as the original does. `record` keeps the arguments after each call and the output; `diff` compares both.
pub fn add_ids(finding: &mut Value) -> Result<Value, String> {
    let id = finding_id(finding.clone())?;
    set_item(finding, "finding_id", Value::String(id))?;
    let fingerprint = facts_fingerprint(finding.clone())?;
    set_item(finding, "facts_fingerprint", Value::String(fingerprint))?;
    Ok(finding.clone())
}

fn dict_value_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    let Value::Object(map) = value else {
        return None;
    };
    if map.len() == 1 && map.contains_key("$dict") {
        let pairs = match map.get_mut("$dict") {
            Some(Value::Array(pairs)) => pairs,
            _ => return None,
        };
        let wanted = Value::String(key.to_string());
        for pair in pairs.iter_mut() {
            if let Value::Array(kv) = pair
                && kv.len() == 2
                && py_eq(&kv[0], &wanted)
            {
                return kv.get_mut(1);
            }
        }
        return None;
    }
    if map.len() == 1 && map.contains_key("$object") {
        let inner = match map.get_mut("$object") {
            Some(Value::Object(inner)) => inner,
            _ => return None,
        };
        return inner.get_mut(key);
    }
    map.get_mut(key)
}

fn sequence_mut(value: &mut Value) -> Option<&mut Vec<Value>> {
    match value {
        Value::Array(items) => Some(items),
        Value::Object(map) => {
            if map.len() == 1 && map.contains_key("$tuple") {
                return match map.get_mut("$tuple") {
                    Some(Value::Array(items)) => Some(items),
                    _ => None,
                };
            }
            if map.len() == 1 && map.contains_key("$set") {
                return match map.get_mut("$set") {
                    Some(Value::Array(items)) => Some(items),
                    _ => None,
                };
            }
            None
        }
        _ => None,
    }
}

fn process_finding(finding: &mut Value) -> Result<(), String> {
    if !attr_get(finding, "finding_id")?
        .as_ref()
        .is_some_and(truthy)
    {
        let id = finding_id(finding.clone())?;
        set_item(finding, "finding_id", Value::String(id))?;
    }
    if !attr_get(finding, "facts_fingerprint")?
        .as_ref()
        .is_some_and(truthy)
    {
        let fingerprint = facts_fingerprint(finding.clone())?;
        set_item(finding, "facts_fingerprint", Value::String(fingerprint))?;
    }
    Ok(())
}

/// Port of `with_ids` (`src/evidex/report/ids.py:53`).
pub fn with_ids(report: &mut Value) -> Result<Value, String> {
    let findings = attr_get(report, "findings")?;
    let Some(findings) = findings.filter(truthy) else {
        return Ok(report.clone());
    };
    if matches!(kind(&findings), Kind::List | Kind::Tuple | Kind::Set) {
        let Some(target) = dict_value_mut(report, "findings") else {
            return Ok(report.clone());
        };
        if let Some(items) = sequence_mut(target) {
            for item in items.iter_mut() {
                process_finding(item)?;
            }
        }
    } else if let Ok(items) = iterate(&findings)
        && let Some(first) = items.first()
    {
        let _ = attr_get(first, "finding_id")?;
    } else {
        let _ = iterate(&findings)?;
    }
    Ok(report.clone())
}
