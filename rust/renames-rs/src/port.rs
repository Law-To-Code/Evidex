//! The Rust port of `src/evidex/renames.py`.
//!
//! Renamed rule ids: an old id keeps working, with a warning, and is never reused. Arguments
//! arrive as rust-anything's tagged JSON values, decoded the way the Python driver decodes
//! recorded arguments (`$int`, `$num`, `$tuple`, `$dict`, ...; dates and decimals stay plain
//! dicts because Python only decodes them inside instance snapshots).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use serde_json::{Map, Value};

const MARKERS: &[&str] = &[
    "$bytes",
    "$codepoints",
    "$complex",
    "$cycle",
    "$date",
    "$datetime",
    "$decimal",
    "$dict",
    "$float",
    "$fraction",
    "$int",
    "$num",
    "$numpy",
    "$object",
    "$path",
    "$range",
    "$repr",
    "$set",
    "$time",
    "$timedelta",
    "$tuple",
    "$undefined",
    "$utf16",
    "$uuid",
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    None,
    Bool,
    Int,
    Float,
    Str,
    Bytes,
    List,
    Tuple,
    Dict,
    Set,
    Path,
    Instance,
}

fn single_marker(map: &Map<String, Value>) -> Option<(&str, &Value)> {
    if map.len() != 1 {
        return None;
    }
    let (key, inner) = map.iter().next()?;
    if MARKERS.contains(&key.as_str()) {
        Some((key.as_str(), inner))
    } else {
        None
    }
}

fn kind(value: &Value) -> Kind {
    match value {
        Value::Null => Kind::None,
        Value::Bool(_) => Kind::Bool,
        Value::Number(number) => {
            if number.is_i64() || number.is_u64() {
                Kind::Int
            } else {
                Kind::Float
            }
        }
        Value::String(_) => Kind::Str,
        Value::Array(_) => Kind::List,
        Value::Object(map) => {
            if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
                return match map.get("$object") {
                    Some(Value::String(_)) => Kind::Instance,
                    Some(Value::Object(name))
                        if name.len() == 2
                            && name.contains_key("$module")
                            && name.contains_key("name") =>
                    {
                        Kind::Instance
                    }
                    _ => Kind::Dict,
                };
            }
            match single_marker(map) {
                Some(("$undefined", _)) => Kind::None,
                Some(("$num" | "$float", _)) => Kind::Float,
                Some(("$int", _)) => Kind::Int,
                Some(("$tuple", _)) => Kind::Tuple,
                Some(("$set", _)) => Kind::Set,
                Some(("$dict", _)) => Kind::Dict,
                Some(("$bytes", _)) => Kind::Bytes,
                Some(("$path", _)) => Kind::Path,
                Some(("$object", inner)) if inner.is_object() => Kind::Dict,
                Some(("$utf16" | "$codepoints", _)) => Kind::Str,
                _ => Kind::Dict,
            }
        }
    }
}

fn class_name(value: &Value) -> Option<String> {
    let Value::Object(map) = value else {
        return None;
    };
    match map.get("$object")? {
        Value::String(name) => Some(name.clone()),
        Value::Object(named) => named.get("name")?.as_str().map(str::to_string),
        _ => None,
    }
}

fn type_name(value: &Value) -> String {
    match kind(value) {
        Kind::None => "NoneType".to_string(),
        Kind::Bool => "bool".to_string(),
        Kind::Int => "int".to_string(),
        Kind::Float => "float".to_string(),
        Kind::Str => "str".to_string(),
        Kind::Bytes => "bytes".to_string(),
        Kind::List => "list".to_string(),
        Kind::Tuple => "tuple".to_string(),
        Kind::Dict => "dict".to_string(),
        Kind::Set => "set".to_string(),
        Kind::Path => "PosixPath".to_string(),
        Kind::Instance => class_name(value).unwrap_or_else(|| "object".to_string()),
    }
}

fn decoded_str(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(map) => match single_marker(map)? {
            ("$utf16", inner) => {
                let units: Vec<u16> = inner
                    .as_array()?
                    .iter()
                    .map(|u| u.as_u64().and_then(|u| u16::try_from(u).ok()))
                    .collect::<Option<Vec<u16>>>()?;
                Some(String::from_utf16_lossy(&units))
            }
            ("$codepoints", inner) => Some(
                inner
                    .as_array()?
                    .iter()
                    .filter_map(|c| c.as_u64().and_then(|c| u32::try_from(c).ok()))
                    .filter_map(char::from_u32)
                    .collect(),
            ),
            _ => None,
        },
        _ => None,
    }
}

fn decoded_bytes(value: &Value) -> Option<Vec<u8>> {
    let Value::Object(map) = value else {
        return None;
    };
    let ("$bytes", inner) = single_marker(map)? else {
        return None;
    };
    inner
        .as_array()?
        .iter()
        .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect()
}

fn decoded_path(value: &Value) -> Option<String> {
    let Value::Object(map) = value else {
        return None;
    };
    let ("$path", inner) = single_marker(map)? else {
        return None;
    };
    match inner {
        Value::String(text) => Some(text.clone()),
        other => Some(String::from_utf8_lossy(&decoded_bytes(other)?).into_owned()),
    }
}

fn float_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::Object(map) => {
            let ("$num" | "$float", inner) = single_marker(map)? else {
                return None;
            };
            let text = inner.as_str()?;
            Some(match text {
                "NaN" => f64::NAN,
                "Infinity" => f64::INFINITY,
                "-Infinity" => f64::NEG_INFINITY,
                "-0" => -0.0,
                other => other.parse::<f64>().ok()?,
            })
        }
        _ => None,
    }
}

fn int_value(value: &Value) -> Option<i128> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from)),
        Value::Object(map) => match single_marker(map)? {
            ("$int", Value::String(digits)) => digits.parse::<i128>().ok(),
            _ => None,
        },
        _ => None,
    }
}

fn sequence(value: &Value) -> Option<Vec<Value>> {
    match value {
        Value::Array(items) => Some(items.clone()),
        Value::Object(map) => match single_marker(map)? {
            ("$tuple" | "$set", inner) => inner.as_array().cloned(),
            _ => None,
        },
        _ => None,
    }
}

fn dict_pairs(value: &Value) -> Option<Vec<(Value, Value)>> {
    let Value::Object(map) = value else {
        return None;
    };
    if kind(value) == Kind::Instance {
        return None;
    }
    if let Some((key, inner)) = single_marker(map) {
        if key == "$dict" {
            let mut out = Vec::new();
            for pair in inner.as_array()? {
                let pair = pair.as_array()?;
                if pair.len() != 2 {
                    return None;
                }
                out.push((pair[0].clone(), pair[1].clone()));
            }
            return Some(out);
        }
        if key == "$object"
            && let Some(inner) = inner.as_object()
        {
            return Some(
                inner
                    .iter()
                    .map(|(k, v)| (Value::String(k.clone()), v.clone()))
                    .collect(),
            );
        }
    }
    Some(
        map.iter()
            .map(|(k, v)| (Value::String(k.clone()), v.clone()))
            .collect(),
    )
}

fn dict_get(value: &Value, key: &str) -> Option<Value> {
    let wanted = Value::String(key.to_string());
    let pairs = dict_pairs(value)?;
    for (k, v) in pairs {
        if py_eq(&k, &wanted) {
            return Some(v);
        }
    }
    None
}

/// `value.get(key)` on a Python dict; other decoded types raise AttributeError.
fn attr_get(value: &Value, key: &str) -> Result<Option<Value>, String> {
    if kind(value) == Kind::Dict {
        Ok(dict_get(value, key))
    } else {
        Err(format!(
            "AttributeError: '{}' object has no attribute 'get'",
            type_name(value)
        ))
    }
}

/// `value[key]` for a string key; mirrors Python's KeyError and TypeError texts.
fn subscript(value: &Value, key: &str) -> Result<Value, String> {
    match kind(value) {
        Kind::Dict => dict_get(value, key).ok_or_else(|| format!("KeyError: '{key}'")),
        Kind::Str => Err("TypeError: string indices must be integers, not 'str'".to_string()),
        Kind::List => {
            Err("TypeError: list indices must be integers or slices, not str".to_string())
        }
        Kind::Tuple => {
            Err("TypeError: tuple indices must be integers or slices, not str".to_string())
        }
        Kind::Bytes => {
            Err("TypeError: byte indices must be integers or slices, not str".to_string())
        }
        _ => Err(format!(
            "TypeError: '{}' object is not subscriptable",
            type_name(value)
        )),
    }
}

fn iterate(value: &Value) -> Result<Vec<Value>, String> {
    match kind(value) {
        Kind::List | Kind::Tuple | Kind::Set => Ok(sequence(value).unwrap_or_default()),
        Kind::Dict => Ok(dict_pairs(value)
            .unwrap_or_default()
            .into_iter()
            .map(|(k, _)| k)
            .collect()),
        Kind::Str => Ok(decoded_str(value)
            .unwrap_or_default()
            .chars()
            .map(|c| Value::String(c.to_string()))
            .collect()),
        Kind::Bytes => Ok(decoded_bytes(value)
            .unwrap_or_default()
            .into_iter()
            .map(|b| Value::Number(b.into()))
            .collect()),
        _ => Err(format!(
            "TypeError: '{}' object is not iterable",
            type_name(value)
        )),
    }
}

fn truthy(value: &Value) -> bool {
    match kind(value) {
        Kind::None => false,
        Kind::Bool => matches!(value, Value::Bool(true)),
        Kind::Int => int_value(value).is_some_and(|i| i != 0),
        Kind::Float => float_value(value).is_some_and(|f| f != 0.0),
        Kind::Str => !decoded_str(value).unwrap_or_default().is_empty(),
        Kind::Bytes => !decoded_bytes(value).unwrap_or_default().is_empty(),
        Kind::List | Kind::Tuple | Kind::Set => !sequence(value).unwrap_or_default().is_empty(),
        Kind::Dict => !dict_pairs(value).unwrap_or_default().is_empty(),
        Kind::Path | Kind::Instance => true,
    }
}

fn py_eq(a: &Value, b: &Value) -> bool {
    let (ka, kb) = (kind(a), kind(b));
    match (ka, kb) {
        (Kind::None, Kind::None) => true,
        (Kind::Bool, Kind::Bool) => a == b,
        (Kind::Int | Kind::Float, Kind::Int | Kind::Float) => match (int_value(a), int_value(b)) {
            (Some(x), Some(y)) => x == y,
            _ => float_value(a) == float_value(b),
        },
        (Kind::Str, Kind::Str) => decoded_str(a) == decoded_str(b),
        (Kind::Bytes, Kind::Bytes) => decoded_bytes(a) == decoded_bytes(b),
        (Kind::Path, Kind::Path) => decoded_path(a) == decoded_path(b),
        (Kind::List, Kind::List) | (Kind::Tuple, Kind::Tuple) => {
            let (x, y) = (
                sequence(a).unwrap_or_default(),
                sequence(b).unwrap_or_default(),
            );
            x.len() == y.len() && x.iter().zip(&y).all(|(p, q)| py_eq(p, q))
        }
        (Kind::Set, Kind::Set) => {
            let (x, y) = (
                sequence(a).unwrap_or_default(),
                sequence(b).unwrap_or_default(),
            );
            x.len() == y.len() && x.iter().all(|p| y.iter().any(|q| py_eq(p, q)))
        }
        (Kind::Dict, Kind::Dict) => {
            let (x, y) = (
                dict_pairs(a).unwrap_or_default(),
                dict_pairs(b).unwrap_or_default(),
            );
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.iter().any(|(k2, v2)| py_eq(k, k2) && py_eq(v, v2)))
        }
        (Kind::Instance, Kind::Instance) => a == b,
        _ => false,
    }
}

fn contains(items: &[Value], wanted: &Value) -> bool {
    items.iter().any(|item| py_eq(item, wanted))
}

fn tuple2(first: Value, second: Value) -> Value {
    let mut map = Map::new();
    map.insert("$tuple".to_string(), Value::Array(vec![first, second]));
    Value::Object(map)
}

/// Python's `str(bytes)`: `b'...'`, or `b"..."` when bytes hold `'` and not `"`.
fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from("b");
    out.push(quote);
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\'' if quote == '\'' => out.push_str("\\'"),
            b'"' if quote == '"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(byte as char),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out.push(quote);
    out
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
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python's `repr(float)` for values Python `str()` prints: shortest round-trip digits,
/// scientific outside [1e-4, 1e16).
fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "nan".to_string();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let debug = format!("{x:?}");
    let (negative, body) = match debug.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, debug.as_str()),
    };
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().unwrap_or(0)),
        None => (body, 0),
    };
    let (whole, frac) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    let mut digits: Vec<u8> = whole
        .bytes()
        .chain(frac.bytes())
        .filter(u8::is_ascii_digit)
        .collect();
    let mut decpt = whole.len() as i32 + exponent;
    let leading = digits.iter().take_while(|&&d| d == b'0').count();
    if leading > 0 {
        digits.drain(0..leading);
        decpt -= leading as i32;
    }
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    if digits.is_empty() {
        return if negative { "-0.0" } else { "0.0" }.to_string();
    }
    let digits = String::from_utf8(digits).unwrap_or_default();
    let exp10 = decpt - 1;
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if !(-4..16).contains(&exp10) {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp10 < 0 {
            out.push('-');
        } else {
            out.push('+');
        }
        let magnitude = exp10.unsigned_abs();
        if magnitude < 10 {
            out.push('0');
        }
        let _ = write!(out, "{magnitude}");
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if decpt as usize >= digits.len() {
        out.push_str(&digits);
        for _ in 0..(decpt as usize - digits.len()) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        let at = decpt as usize;
        out.push_str(&digits[..at]);
        out.push('.');
        out.push_str(&digits[at..]);
    }
    out
}

fn py_str(value: &Value) -> String {
    match kind(value) {
        Kind::None => "None".to_string(),
        Kind::Bool => {
            if matches!(value, Value::Bool(true)) {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Kind::Int => int_value(value)
            .map(|i| i.to_string())
            .unwrap_or_else(|| "0".to_string()),
        Kind::Float => py_float(float_value(value).unwrap_or(f64::NAN)),
        Kind::Str => decoded_str(value).unwrap_or_default(),
        Kind::Bytes => bytes_repr(&decoded_bytes(value).unwrap_or_default()),
        Kind::List => {
            let items = sequence(value).unwrap_or_default();
            format!(
                "[{}]",
                items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
            )
        }
        Kind::Tuple => {
            let items = sequence(value).unwrap_or_default();
            let parts: Vec<String> = items.iter().map(py_repr).collect();
            match parts.len() {
                0 => "()".to_string(),
                1 => format!("({},)", parts[0]),
                _ => format!("({})", parts.join(", ")),
            }
        }
        Kind::Set => {
            let items = sequence(value).unwrap_or_default();
            if items.is_empty() {
                "set()".to_string()
            } else {
                format!(
                    "{{{}}}",
                    items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
                )
            }
        }
        Kind::Dict => {
            let pairs = dict_pairs(value).unwrap_or_default();
            let parts: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{}: {}", py_repr(k), py_repr(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        Kind::Path => decoded_path(value).unwrap_or_default(),
        Kind::Instance => format!(
            "<{} object>",
            class_name(value).unwrap_or_else(|| "object".to_string())
        ),
    }
}

fn py_repr(value: &Value) -> String {
    match kind(value) {
        Kind::Str => py_repr_str(&decoded_str(value).unwrap_or_default()),
        _ => py_str(value),
    }
}

/// Port of `pack_renames` (`src/evidex/renames.py:24`).
pub fn pack_renames(pack: Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let Some(renamed) = attr_get(&pack, "renamed_rules")? else {
        return Ok(out);
    };
    if !truthy(&renamed) {
        return Ok(out);
    }
    for entry in iterate(&renamed)? {
        let law = subscript(&subscript(&pack, "pack")?, "id")?;
        let from = subscript(&entry, "from")?;
        let to = subscript(&entry, "to")?;
        let date = subscript(&entry, "date")?;
        let mut row = Map::new();
        row.insert("law".to_string(), law);
        row.insert("from".to_string(), from);
        row.insert("to".to_string(), to);
        row.insert("date".to_string(), Value::String(py_str(&date)));
        if let Some(reason) = attr_get(&entry, "reason")?.filter(truthy) {
            row.insert("reason".to_string(), reason);
        }
        out.push(Value::Object(row));
    }
    Ok(out)
}

/// Port of `rename_errors` (`src/evidex/renames.py:35`).
pub fn rename_errors(pack: Value) -> Result<Vec<String>, String> {
    let pid_value = subscript(&subscript(&pack, "pack")?, "id")?;
    let mut current = Vec::new();
    for rule in iterate(&subscript(&pack, "rules")?)? {
        current.push(subscript(&rule, "id")?);
    }
    let mut errors = Vec::new();
    let mut seen: Vec<Value> = Vec::new();
    if let Some(renamed) = attr_get(&pack, "renamed_rules")?.filter(truthy) {
        for entry in iterate(&renamed)? {
            let old = subscript(&entry, "from")?;
            let new = subscript(&entry, "to")?;
            for (which, rid) in [("from", &old), ("to", &new)] {
                if kind(&pid_value) != Kind::Str {
                    return Err(format!(
                        "TypeError: can only concatenate str (not \"{}\") to str",
                        type_name(&pid_value)
                    ));
                }
                let prefix = format!("{}/", decoded_str(&pid_value).unwrap_or_default());
                if kind(rid) != Kind::Str {
                    return Err(format!(
                        "AttributeError: '{}' object has no attribute 'startswith'",
                        type_name(rid)
                    ));
                }
                let rid_text = decoded_str(rid).unwrap_or_default();
                if !rid_text.starts_with(&prefix) {
                    errors.push(format!(
                        "renamed_rules: {which} {} must start with {prefix}",
                        py_repr(rid)
                    ));
                }
            }
            if contains(&current, &old) {
                errors.push(format!(
                        "renamed_rules: {} is still a rule, so it cannot be renamed; never reuse an old id",
                        py_str(&old)
                    ));
            }
            if !contains(&current, &new) {
                errors.push(format!(
                    "renamed_rules: {} is renamed to {}, which is not a rule in this pack",
                    py_str(&old),
                    py_str(&new)
                ));
            }
            if contains(&seen, &old) {
                errors.push(format!("renamed_rules: {} is renamed twice", py_str(&old)));
            }
            seen.push(old);
        }
    }
    Ok(errors)
}

/// Port of `renames_in` (`src/evidex/renames.py:57`).
pub fn renames_in(report: Value) -> Result<Value, String> {
    let mut entries: Vec<(Value, Value)> = Vec::new();
    if let Some(renamed) = attr_get(&report, "renamed_rules")?.filter(truthy) {
        for entry in iterate(&renamed)? {
            entries.push((subscript(&entry, "from")?, entry));
        }
    }
    if entries.iter().all(|(key, _)| kind(key) == Kind::Str) {
        let mut map = Map::new();
        for (key, value) in entries {
            map.insert(decoded_str(&key).unwrap_or_default(), value);
        }
        Ok(Value::Object(map))
    } else {
        let pairs: Vec<Value> = entries
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut map = Map::new();
        map.insert("$dict".to_string(), Value::Array(pairs));
        Ok(Value::Object(map))
    }
}

/// Port of `warning` (`src/evidex/renames.py:62`).
pub fn warning(entry: Value) -> Result<String, String> {
    let from = py_str(&subscript(&entry, "from")?);
    let to = py_str(&subscript(&entry, "to")?);
    let date = py_str(&subscript(&entry, "date")?);
    let to_again = py_str(&subscript(&entry, "to")?);
    Ok(format!(
        "rule {from} was renamed to {to} on {date}; the record still uses the old id, so update it to {to_again}"
    ))
}

/// Port of `resolve` (`src/evidex/renames.py:69`).
pub fn resolve(report: Value, rule_id: String) -> Result<Value, String> {
    let mut rows = Vec::new();
    for finding in iterate(&subscript(&report, "findings")?)? {
        rows.push(subscript(&finding, "rule_id")?);
    }
    let wanted = Value::String(rule_id.clone());
    if contains(&rows, &wanted) {
        return Ok(tuple2(Value::String(rule_id), Value::Null));
    }
    let renames = renames_in(report)?;
    if let Some(entry) = attr_get(&renames, &rule_id)?.filter(truthy) {
        let to = subscript(&entry, "to")?;
        if contains(&rows, &to) {
            return Ok(tuple2(to, entry));
        }
    }
    Ok(tuple2(Value::String(rule_id), Value::Null))
}
