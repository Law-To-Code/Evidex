//! Python value semantics over rust-anything's tagged JSON values.
//!
//! Shared by the Evidex wave-0 ports. Arguments arrive from the Python wrappers as
//! `serde_json::Value` with rust-anything's markers. Markers decode to Python types the
//! way the bridge documents them: `$undefined`, `$int`, `$num`/`$float`, `$tuple`, `$set`,
//! `$dict`, `$bytes`, `$path`, single-key `$object`, `$utf16`, `$codepoints`, and the
//! standard-library value markers `$date`, `$datetime`, `$time`. Other output-only markers
//! (`$decimal`, `$fraction`, `$uuid`, `$complex`, `$range`, `$timedelta`, `$numpy`, `$repr`,
//! `$cycle`) stay plain dicts, as Python's replay driver does.
//!
//! Above the kinds sit Python's `str()` and `repr()`, truthiness, equality, item access,
//! iteration, float repr and JSON string quoting, with Python's exception texts.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt::Write as _;

use num_bigint::BigInt;
use serde_json::{Map, Value};

pub const MARKERS: &[&str] = &[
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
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
    Date,
    DateTime,
    Time,
}

/// The one-key marker shape, when the key is a known marker name.
pub fn single_marker(map: &Map<String, Value>) -> Option<(&str, &Value)> {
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

fn temporal(map: &Map<String, Value>, name: &str) -> Option<Kind> {
    match single_marker(map)? {
        (key, Value::String(_)) if key == name => Some(match name {
            "$date" => Kind::Date,
            "$datetime" => Kind::DateTime,
            _ => Kind::Time,
        }),
        _ => None,
    }
}

pub fn kind(value: &Value) -> Kind {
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
            if let Some(found) = temporal(map, "$date")
                .or_else(|| temporal(map, "$datetime"))
                .or_else(|| temporal(map, "$time"))
            {
                return found;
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

pub fn class_name(value: &Value) -> Option<String> {
    let Value::Object(map) = value else {
        return None;
    };
    match map.get("$object")? {
        Value::String(name) => Some(name.clone()),
        Value::Object(named) => named.get("name")?.as_str().map(str::to_string),
        _ => None,
    }
}

pub fn type_name(value: &Value) -> String {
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
        Kind::Date => "datetime.date".to_string(),
        Kind::DateTime => "datetime.datetime".to_string(),
        Kind::Time => "datetime.time".to_string(),
    }
}

pub fn decoded_str(value: &Value) -> Option<String> {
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

pub fn decoded_bytes(value: &Value) -> Option<Vec<u8>> {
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

pub fn decoded_path(value: &Value) -> Option<String> {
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

fn temporal_text(value: &Value) -> Option<&str> {
    let Value::Object(map) = value else {
        return None;
    };
    match single_marker(map)? {
        ("$date" | "$datetime" | "$time", Value::String(text)) => Some(text.as_str()),
        _ => None,
    }
}

pub fn float_value(value: &Value) -> Option<f64> {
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

/// Normalize decimal int text the way Python's `int()` does (no leading zeros, no `-0`).
pub fn normalize_int(text: &str) -> Option<String> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0" } else { trimmed };
    if text.starts_with('-') && digits != "0" {
        Some(format!("-{digits}"))
    } else {
        Some(digits.to_string())
    }
}

/// Exact decimal text of a Python `int` (including `$int` values beyond 64 bits).
pub fn int_text(value: &Value) -> Option<String> {
    let raw = match value {
        Value::Number(number) => {
            if let Some(i) = number.as_i64() {
                i.to_string()
            } else {
                number.as_u64()?.to_string()
            }
        }
        Value::Object(map) => match single_marker(map)? {
            ("$int", Value::String(digits)) => digits.clone(),
            _ => return None,
        },
        _ => return None,
    };
    normalize_int(&raw)
}

/// Exact comparison of two normalized decimal integers of any size.
pub fn int_cmp(a: &str, b: &str) -> Ordering {
    let (a_neg, a_digits) = match a.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, a),
    };
    let (b_neg, b_digits) = match b.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, b),
    };
    match (a_neg, b_neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a_digits
            .len()
            .cmp(&b_digits.len())
            .then_with(|| a_digits.cmp(b_digits)),
        (true, true) => b_digits
            .len()
            .cmp(&a_digits.len())
            .then_with(|| b_digits.cmp(a_digits)),
    }
}

/// Exact comparison of a normalized decimal integer with a Python float.
///
/// NaN compares equal here (Python sorts with it unreliably; callers checking equality
/// must test `is_nan` themselves).
pub fn int_float_cmp(digits: &str, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Equal;
    }
    if f == f64::INFINITY {
        return Ordering::Less;
    }
    if f == f64::NEG_INFINITY {
        return Ordering::Greater;
    }
    let n: BigInt = match digits.parse() {
        Ok(value) => value,
        Err(_) => return Ordering::Equal,
    };
    if f == 0.0 {
        return n.cmp(&BigInt::from(0));
    }
    let bits = f.to_bits();
    let negative = bits >> 63 == 1;
    let exponent_bits = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mantissa, exponent) = if exponent_bits == 0 {
        (fraction, 1 - 1023 - 52)
    } else {
        (fraction | (1u64 << 52), exponent_bits - 1023 - 52)
    };
    let mantissa = BigInt::from(mantissa);
    let (num, den) = if exponent >= 0 {
        (mantissa << (exponent as u32), BigInt::from(1))
    } else {
        (mantissa, BigInt::from(1) << ((-exponent) as u32))
    };
    let num = if negative { -num } else { num };
    (n * den).cmp(&num)
}

pub fn sequence(value: &Value) -> Option<Vec<Value>> {
    match value {
        Value::Array(items) => Some(items.clone()),
        Value::Object(map) => match single_marker(map)? {
            ("$tuple" | "$set", inner) => inner.as_array().cloned(),
            _ => None,
        },
        _ => None,
    }
}

pub fn dict_pairs(value: &Value) -> Option<Vec<(Value, Value)>> {
    if kind(value) != Kind::Dict {
        return None;
    }
    let Value::Object(map) = value else {
        return None;
    };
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

pub fn dict_get(value: &Value, key: &str) -> Option<Value> {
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
pub fn attr_get(value: &Value, key: &str) -> Result<Option<Value>, String> {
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
pub fn subscript(value: &Value, key: &str) -> Result<Value, String> {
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

pub fn iterate(value: &Value) -> Result<Vec<Value>, String> {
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

pub fn truthy(value: &Value) -> bool {
    match kind(value) {
        Kind::None => false,
        Kind::Bool => matches!(value, Value::Bool(true)),
        Kind::Int => int_text(value).is_some_and(|digits| digits != "0"),
        Kind::Float => float_value(value).is_some_and(|f| f != 0.0),
        Kind::Str => !decoded_str(value).unwrap_or_default().is_empty(),
        Kind::Bytes => !decoded_bytes(value).unwrap_or_default().is_empty(),
        Kind::List | Kind::Tuple | Kind::Set => !sequence(value).unwrap_or_default().is_empty(),
        Kind::Dict => !dict_pairs(value).unwrap_or_default().is_empty(),
        Kind::Path | Kind::Instance | Kind::Date | Kind::DateTime | Kind::Time => true,
    }
}

pub fn py_eq(a: &Value, b: &Value) -> bool {
    let (ka, kb) = (kind(a), kind(b));
    match (ka, kb) {
        (Kind::None, Kind::None) => true,
        (Kind::Bool, Kind::Bool) => a == b,
        (Kind::Bool, Kind::Int | Kind::Float) => {
            let number = Value::from(u64::from(matches!(a, Value::Bool(true))));
            py_eq(&number, b)
        }
        (Kind::Int | Kind::Float, Kind::Bool) => {
            let number = Value::from(u64::from(matches!(b, Value::Bool(true))));
            py_eq(a, &number)
        }
        (Kind::Int, Kind::Int) => match (int_text(a), int_text(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        },
        (Kind::Int, Kind::Float) => match (int_text(a), float_value(b)) {
            (Some(x), Some(y)) => !y.is_nan() && int_float_cmp(&x, y) == Ordering::Equal,
            _ => false,
        },
        (Kind::Float, Kind::Int) => match (float_value(a), int_text(b)) {
            (Some(x), Some(y)) => !x.is_nan() && int_float_cmp(&y, x) == Ordering::Equal,
            _ => false,
        },
        (Kind::Float, Kind::Float) => float_value(a) == float_value(b),
        (Kind::Str, Kind::Str) => decoded_str(a) == decoded_str(b),
        (Kind::Bytes, Kind::Bytes) => decoded_bytes(a) == decoded_bytes(b),
        (Kind::Path, Kind::Path) => decoded_path(a) == decoded_path(b),
        (Kind::Date, Kind::Date) | (Kind::DateTime, Kind::DateTime) | (Kind::Time, Kind::Time) => {
            temporal_text(a) == temporal_text(b)
        }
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

pub fn contains(items: &[Value], wanted: &Value) -> bool {
    items.iter().any(|item| py_eq(item, wanted))
}

/// Python's `str(bytes)`: `b'...'`, or `b"..."` when bytes hold `'` and not `"`.
pub fn bytes_repr(bytes: &[u8]) -> String {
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

pub fn py_repr_str(text: &str) -> String {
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

/// Python's `repr(float)` / `str(float)` for finite values: shortest round-trip digits,
/// scientific outside [1e-4, 1e16).
pub fn py_float(x: f64) -> String {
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

pub fn py_str(value: &Value) -> String {
    match kind(value) {
        Kind::None => "None".to_string(),
        Kind::Bool => {
            if matches!(value, Value::Bool(true)) {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Kind::Int => int_text(value).unwrap_or_else(|| "0".to_string()),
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
        Kind::Date | Kind::Time => temporal_text(value).unwrap_or_default().to_string(),
        Kind::DateTime => temporal_text(value)
            .unwrap_or_default()
            .replacen('T', " ", 1),
    }
}

pub fn py_repr(value: &Value) -> String {
    match kind(value) {
        Kind::Str => py_repr_str(&decoded_str(value).unwrap_or_default()),
        _ => py_str(value),
    }
}

/// Python's `json.dumps` string escaping; `ascii` is `ensure_ascii`.
pub fn json_quote(text: &str, ascii: bool) -> String {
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
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if ascii && (c as u32) > 0x7e => escape_copy_point(&mut out, c as u32),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn escape_copy_point(out: &mut String, point: u32) {
    if point <= 0xffff {
        let _ = write!(out, "\\u{point:04x}");
    } else {
        let rest = point - 0x10000;
        let high = 0xd800 + (rest >> 10);
        let low = 0xdc00 + (rest & 0x3ff);
        let _ = write!(out, "\\u{high:04x}\\u{low:04x}");
    }
}

fn escape_utf16_unit(out: &mut String, unit: u16) {
    match unit {
        0x22 => out.push_str("\\\""),
        0x5c => out.push_str("\\\\"),
        0x08 => out.push_str("\\b"),
        0x0c => out.push_str("\\f"),
        0x0a => out.push_str("\\n"),
        0x0d => out.push_str("\\r"),
        0x09 => out.push_str("\\t"),
        0x20..=0x7e => out.push(unit as u8 as char),
        other => {
            let _ = write!(out, "\\u{other:04x}");
        }
    }
}

/// JSON-quoted text of a `{"$utf16": [units]}` marker: ASCII escapes every unit,
/// otherwise the units must form valid UTF-16 and the text is written raw.
pub fn json_utf16(inner: &Value, ascii: bool) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $utf16 value".to_string())?;
    let mut units = Vec::with_capacity(items.len());
    for item in items {
        units.push(
            item.as_u64()
                .and_then(|u| u16::try_from(u).ok())
                .ok_or_else(|| "invalid $utf16 unit".to_string())?,
        );
    }
    if ascii {
        let mut out = String::from("\"");
        for unit in units {
            escape_utf16_unit(&mut out, unit);
        }
        out.push('"');
        Ok(out)
    } else {
        let text = String::from_utf16(&units)
            .map_err(|_| "UnicodeEncodeError: surrogates not allowed".to_string())?;
        Ok(json_quote(&text, false))
    }
}

/// JSON-quoted text of a `{"$codepoints": [values]}` marker.
pub fn json_codepoints(inner: &Value, ascii: bool) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $codepoints value".to_string())?;
    let mut points = Vec::with_capacity(items.len());
    for item in items {
        points.push(
            item.as_u64()
                .and_then(|p| u32::try_from(p).ok())
                .ok_or_else(|| "invalid $codepoints value".to_string())?,
        );
    }
    if ascii {
        let mut out = String::from("\"");
        for point in points {
            if point <= 0x7f {
                escape_utf16_unit(&mut out, point as u16);
            } else {
                escape_copy_point(&mut out, point);
            }
        }
        out.push('"');
        Ok(out)
    } else {
        let mut text = String::new();
        for point in points {
            let ch = char::from_u32(point)
                .ok_or_else(|| "UnicodeEncodeError: surrogates not allowed".to_string())?;
            text.push(ch);
        }
        Ok(json_quote(&text, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dates_format_like_python_str() {
        assert_eq!(py_str(&json!({"$date": "2026-01-02"})), "2026-01-02");
        assert_eq!(
            py_str(&json!({"$datetime": "2026-01-02T03:04:05.123456"})),
            "2026-01-02 03:04:05.123456"
        );
        assert_eq!(
            py_str(&json!({"$datetime": "2026-01-02T03:04:05+00:00"})),
            "2026-01-02 03:04:05+00:00"
        );
        assert_eq!(py_str(&json!({"$time": "03:04:05"})), "03:04:05");
        assert_eq!(
            attr_get(&json!({"$date": "2026-01-02"}), "x"),
            Err("AttributeError: 'datetime.date' object has no attribute 'get'".to_string())
        );
    }

    #[test]
    fn json_quotes_del_the_way_python_does() {
        assert_eq!(json_quote("\u{7f}", true), "\"\\u007f\"");
        assert_eq!(json_quote("\u{7f}", false), "\"\u{7f}\"");
        assert_eq!(json_quote("\u{80}", true), "\"\\u0080\"");
        assert_eq!(json_quote("\u{80}", false), "\"\u{80}\"");
        assert_eq!(json_utf16(&json!([127]), true).unwrap(), "\"\\u007f\"");
        assert_eq!(
            json_codepoints(&json!([128512]), true).unwrap(),
            "\"\\ud83d\\ude00\""
        );
    }

    #[test]
    fn big_integers_sort_exactly() {
        let big = "100000000000000000000000000000000000000000000000000";
        assert_eq!(int_text(&json!({"$int": big})).as_deref(), Some(big));
        assert_eq!(int_cmp("-5", "2"), Ordering::Less);
        assert_eq!(int_cmp(big, "2"), Ordering::Greater);
        assert_eq!(int_cmp(big, big), Ordering::Equal);
        assert_eq!(
            int_cmp("-100000000000000000000000000000000000000000000000000", "-5"),
            Ordering::Less
        );
        assert_eq!(normalize_int("-000"), Some("0".to_string()));
    }

    #[test]
    fn integer_float_comparison_is_exact() {
        // 10^17 + 1 is not representable as f64; Python still orders it above 1e17.
        let odd = "100000000000000001";
        assert_eq!(int_float_cmp(odd, 1e17), Ordering::Greater);
        assert_eq!(int_float_cmp("100000000000000000", 1e17), Ordering::Equal);
        assert_eq!(int_float_cmp("-10", -2.5), Ordering::Less);
        assert_eq!(int_float_cmp("2", 2.0), Ordering::Equal);
        assert_eq!(int_float_cmp("-2", -2.0), Ordering::Equal);
        assert_eq!(int_float_cmp("3", 2.9999999999999996), Ordering::Greater);
        assert_eq!(int_float_cmp("0", -0.0), Ordering::Equal);
    }

    #[test]
    fn bools_are_integers_for_equality() {
        assert!(py_eq(&json!(true), &json!(1)));
        assert!(py_eq(&json!(1.0), &json!(true)));
        assert!(py_eq(&json!(false), &json!(0)));
        assert!(!py_eq(&json!(true), &json!(2)));
    }
}
