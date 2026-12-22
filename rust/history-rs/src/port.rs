//! The Rust port of `src/evidex/history.py`.
//!
//! `facts`, `state`, `changes` and `unrecorded` are pure dict/list logic over the tagged
//! value bridge. `read_history` and `record` stay in Python: they read and write the
//! history file and `record` takes a `datetime` argument the PyO3 binding cannot carry.
//! `facts` hashes canonical JSON bytes, reproducing `_canon.sha256_of`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pycompat::{
    Kind, MARKERS, bytes_repr, decoded_str, dict_get, dict_pairs, int_cmp, int_float_cmp, iterate,
    json_codepoints, json_quote, json_utf16, kind, normalize_int, py_eq, py_float, py_str,
    sequence, single_marker, subscript, truthy, type_name,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};

fn hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `_canon.sha256_of`: SHA-256 of Python's `json.dumps(data, sort_keys=True,
/// separators=(",", ":"), ensure_ascii=False, default=_plain)` bytes.
fn sha256_of(data: Value) -> Result<String, String> {
    let text = json_text(&data)?;
    Ok(format!("sha256:{}", hex(text.as_bytes())))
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

fn json_text(value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) => Ok(number_text(number)),
        Value::String(text) => Ok(json_quote(text, false)),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_text(item)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(map) => json_object(map),
    }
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
        out.push_str(&json_text(value)?);
    }
    out.push('}');
    Ok(out)
}

fn json_object(map: &Map<String, Value>) -> Result<String, String> {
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
        return marker(key, inner);
    }
    plain_object(map)
}

fn marker(key: &str, inner: &Value) -> Result<String, String> {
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
        "$date" | "$time" => Ok(json_quote(string_inner(inner)?, false)),
        "$datetime" => Ok(json_quote(string_inner(inner)?, false)),
        "$uuid" | "$decimal" | "$path" => Ok(json_quote(string_inner(inner)?, false)),
        "$bytes" => {
            let bytes = byte_array(inner).ok_or_else(|| "invalid $bytes value".to_string())?;
            Ok(json_quote(&bytes_repr(&bytes), false))
        }
        "$tuple" => json_text(inner),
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
        "$range" => {
            let (start, stop, step) = range_parts(inner)?;
            let mut out = format!("range({start}, {stop}");
            if step != 1 {
                let _ = write!(out, ", {step}");
            }
            out.push(')');
            Ok(json_quote(&out, false))
        }
        "$fraction" => Ok(json_quote(&fraction_text(inner)?, false)),
        "$timedelta" => Ok(json_quote(&timedelta_text(inner)?, false)),
        "$complex" => Ok(json_quote(&complex_text(inner)?, false)),
        "$utf16" => json_utf16(inner, false),
        "$codepoints" => json_codepoints(inner, false),
        "$cycle" => Err("Circular reference detected".to_string()),
        "$repr" => match inner {
            Value::String(text) => Ok(json_quote(text, false)),
            Value::Object(map) => match map.get("text") {
                Some(Value::String(text)) => Ok(json_quote(text, false)),
                _ => Err("invalid $repr value".to_string()),
            },
            _ => Err("invalid $repr value".to_string()),
        },
        other => Err(format!("unsupported value marker {other}")),
    }
}

fn string_inner(inner: &Value) -> Result<&str, String> {
    inner
        .as_str()
        .ok_or_else(|| "expected a string inside the marker".to_string())
}

fn byte_array(inner: &Value) -> Option<Vec<u8>> {
    let items = inner.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(u8::try_from(item.as_u64()?).ok()?);
    }
    Some(out)
}

fn int_from_value(value: &Value) -> Option<i128> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|f| {
                        f.is_finite()
                            && f.fract() == 0.0
                            && *f >= i128::MIN as f64
                            && *f < 170_141_183_460_469_231_731_687_303_715_884_105_728.0
                    })
                    .map(|f| f as i128)
            }),
        Value::String(text) => text.parse::<i128>().ok(),
        Value::Object(map) if map.len() == 1 => match map.get("$int") {
            Some(Value::String(text)) => text.parse::<i128>().ok(),
            _ => None,
        },
        _ => None,
    }
}

fn int_text_from_value(value: &Value) -> Option<String> {
    if let Some(number) = int_from_value(value) {
        return Some(number.to_string());
    }
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(map) if map.len() == 1 => match map.get("$int") {
            Some(Value::String(text)) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn range_parts(inner: &Value) -> Result<(String, String, i128), String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $range value".to_string())?;
    if items.len() != 2 && items.len() != 3 {
        return Err("invalid $range value".to_string());
    }
    let start = int_text_from_value(&items[0]).ok_or_else(|| "invalid $range start".to_string())?;
    let stop = int_text_from_value(&items[1]).ok_or_else(|| "invalid $range stop".to_string())?;
    let step = match items.get(2) {
        Some(value) => int_from_value(value).ok_or_else(|| "invalid $range step".to_string())?,
        None => 1,
    };
    if step == 0 {
        return Err("ValueError: range() arg 3 must not be zero".to_string());
    }
    Ok((start, stop, step))
}

fn fraction_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $fraction value".to_string())?;
    if items.len() != 2 {
        return Err("invalid $fraction value".to_string());
    }
    let num = int_from_value(&items[0]).ok_or_else(|| "invalid numerator".to_string())?;
    let den = int_from_value(&items[1]).ok_or_else(|| "invalid denominator".to_string())?;
    if den == 0 {
        return Err("ZeroDivisionError: Fraction(1, 0)".to_string());
    }
    let negative = (num < 0) ^ (den < 0);
    let num_abs = num.unsigned_abs();
    let den_abs = den.unsigned_abs();
    let g = gcd(num_abs, den_abs);
    let rnum = num_abs / g;
    let rden = den_abs / g;
    let sign = if negative && rnum != 0 { "-" } else { "" };
    if rden == 1 {
        Ok(format!("{sign}{rnum}"))
    } else {
        Ok(format!("{sign}{rnum}/{rden}"))
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn timedelta_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $timedelta value".to_string())?;
    if items.len() != 3 {
        return Err("invalid $timedelta value".to_string());
    }
    let days = int_from_value(&items[0]).ok_or_else(|| "invalid timedelta days".to_string())?;
    let seconds =
        int_from_value(&items[1]).ok_or_else(|| "invalid timedelta seconds".to_string())?;
    let micros =
        int_from_value(&items[2]).ok_or_else(|| "invalid timedelta microseconds".to_string())?;
    const DAY_US: i128 = 86_400_000_000;
    let total = days
        .checked_mul(DAY_US)
        .and_then(|d| d.checked_add(seconds.checked_mul(1_000_000)?))
        .and_then(|d| d.checked_add(micros))
        .ok_or_else(|| "OverflowError: timedelta value too large".to_string())?;
    let whole_days = total.div_euclid(DAY_US);
    let mut rest = total.rem_euclid(DAY_US);
    let hours = rest / 3_600_000_000;
    rest %= 3_600_000_000;
    let minutes = rest / 60_000_000;
    rest %= 60_000_000;
    let secs = rest / 1_000_000;
    let micros = rest % 1_000_000;
    let mut out = String::new();
    if whole_days != 0 {
        let plural = if whole_days == 1 || whole_days == -1 {
            ""
        } else {
            "s"
        };
        let _ = write!(out, "{whole_days} day{plural}, ");
    }
    let _ = write!(out, "{hours}:{minutes:02}:{secs:02}");
    if micros != 0 {
        let _ = write!(out, ".{micros:06}");
    }
    Ok(out)
}

fn f64_from_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse::<f64>().ok(),
        Value::Object(map) if map.len() == 1 => match map.iter().next() {
            Some((key, Value::String(text))) if key == "$int" || key == "$num" => {
                match (key.as_str(), text.as_str()) {
                    (_, "NaN") => Some(f64::NAN),
                    (_, "Infinity") => Some(f64::INFINITY),
                    (_, "-Infinity") => Some(f64::NEG_INFINITY),
                    (_, "-0") => Some(-0.0),
                    _ => text.parse::<f64>().ok(),
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn complex_part(x: f64) -> String {
    let text = py_float(x);
    match text.strip_suffix(".0") {
        Some(stripped) if !stripped.contains('e') => stripped.to_string(),
        _ => text,
    }
}

fn complex_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $complex value".to_string())?;
    if items.len() != 2 {
        return Err("invalid $complex value".to_string());
    }
    let re = f64_from_value(&items[0]).ok_or_else(|| "invalid complex real part".to_string())?;
    let im =
        f64_from_value(&items[1]).ok_or_else(|| "invalid complex imaginary part".to_string())?;
    let re_zero = re == 0.0 && !re.is_sign_negative();
    if re_zero {
        let neg = im.is_sign_negative();
        let body = complex_part(im.abs());
        Ok(if neg {
            format!("-{body}j")
        } else {
            format!("{body}j")
        })
    } else {
        let sign = if im.is_sign_negative() { '-' } else { '+' };
        Ok(format!(
            "({}{sign}{}j)",
            complex_part(re),
            complex_part(im.abs())
        ))
    }
}

enum DictKey {
    Text(String),
    Int(String),
    Float(f64),
    None,
}

fn dict_key_type_error() -> String {
    "TypeError: dict key is not str, int, float, bool or None".to_string()
}

/// A `$utf16` string key (a Python str with a lone surrogate): valid UTF-16 decodes as text;
/// otherwise `json.dumps(...).encode("utf-8")` in Python raises UnicodeEncodeError.
fn utf16_key_text(inner: &Value) -> Result<String, String> {
    let items = inner.as_array().ok_or_else(dict_key_type_error)?;
    let mut units = Vec::with_capacity(items.len());
    for item in items {
        units.push(
            item.as_u64()
                .and_then(|u| u16::try_from(u).ok())
                .ok_or_else(dict_key_type_error)?,
        );
    }
    String::from_utf16(&units).map_err(|_| "UnicodeEncodeError: surrogates not allowed".to_string())
}

/// A `$codepoints` string key; surrogate code points raise UnicodeEncodeError when encoded.
fn codepoints_key_text(inner: &Value) -> Result<String, String> {
    let items = inner.as_array().ok_or_else(dict_key_type_error)?;
    let mut out = String::new();
    for item in items {
        let point = item
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .ok_or_else(dict_key_type_error)?;
        out.push(
            char::from_u32(point)
                .ok_or_else(|| "UnicodeEncodeError: surrogates not allowed".to_string())?,
        );
    }
    Ok(out)
}

fn dict_text(inner: &Value) -> Result<String, String> {
    struct Entry {
        key: DictKey,
        text: String,
        value: Value,
    }
    let pairs = inner
        .as_array()
        .ok_or_else(|| "invalid $dict value".to_string())?;
    let mut entries: Vec<Entry> = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair = pair
            .as_array()
            .filter(|pair| pair.len() == 2)
            .ok_or_else(|| "invalid $dict entry".to_string())?;
        let (key, text) = match &pair[0] {
            Value::String(s) => (DictKey::Text(s.clone()), s.clone()),
            Value::Bool(b) => (
                DictKey::Int(if *b { "1" } else { "0" }.to_string()),
                if *b { "true" } else { "false" }.to_string(),
            ),
            Value::Null => (DictKey::None, "null".to_string()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    (DictKey::Int(i.to_string()), i.to_string())
                } else if let Some(u) = n.as_u64() {
                    (DictKey::Int(u.to_string()), u.to_string())
                } else if let Some(f) = n.as_f64() {
                    (DictKey::Float(f), json_float(f))
                } else {
                    return Err("invalid dict key".to_string());
                }
            }
            Value::Object(map) if map.len() == 1 => match map.iter().next() {
                Some((k, Value::String(digits))) if k == "$int" => {
                    let normalized = normalize_int(digits).ok_or_else(dict_key_type_error)?;
                    (DictKey::Int(normalized.clone()), normalized)
                }
                Some((k, Value::String(token))) if k == "$num" => {
                    let value = match token.as_str() {
                        "NaN" => f64::NAN,
                        "Infinity" => f64::INFINITY,
                        "-Infinity" => f64::NEG_INFINITY,
                        "-0" => -0.0,
                        other => other.parse::<f64>().map_err(|_| dict_key_type_error())?,
                    };
                    (DictKey::Float(value), json_float(value))
                }
                Some((k, inner)) if k == "$utf16" => {
                    let text = utf16_key_text(inner)?;
                    (DictKey::Text(text.clone()), text)
                }
                Some((k, inner)) if k == "$codepoints" => {
                    let text = codepoints_key_text(inner)?;
                    (DictKey::Text(text.clone()), text)
                }
                _ => return Err(dict_key_type_error()),
            },
            _ => return Err(dict_key_type_error()),
        };
        entries.push(Entry {
            key,
            text,
            value: pair[1].clone(),
        });
    }
    let kinds = (
        entries.iter().any(|e| matches!(e.key, DictKey::Text(_))),
        entries
            .iter()
            .any(|e| matches!(e.key, DictKey::Int(_) | DictKey::Float(_))),
        entries.iter().any(|e| matches!(e.key, DictKey::None)),
    );
    if (kinds.0 && (kinds.1 || kinds.2)) || (kinds.1 && kinds.2) || (kinds.2 && entries.len() > 1) {
        return Err("TypeError: dict keys of mixed types cannot be sorted".to_string());
    }
    if kinds.0 {
        entries.sort_by(|a, b| match (&a.key, &b.key) {
            (DictKey::Text(x), DictKey::Text(y)) => x.cmp(y),
            _ => std::cmp::Ordering::Equal,
        });
    } else if kinds.1 {
        entries.sort_by(|a, b| match (&a.key, &b.key) {
            (DictKey::Int(x), DictKey::Int(y)) => int_cmp(x, y),
            (DictKey::Int(x), DictKey::Float(y)) => {
                if y.is_nan() {
                    std::cmp::Ordering::Less
                } else {
                    int_float_cmp(x, *y)
                }
            }
            (DictKey::Float(x), DictKey::Int(y)) => {
                if x.is_nan() {
                    std::cmp::Ordering::Greater
                } else {
                    int_float_cmp(y, *x).reverse()
                }
            }
            (DictKey::Float(x), DictKey::Float(y)) => match (x.is_nan(), y.is_nan()) {
                (true, true) => std::cmp::Ordering::Equal,
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => {
                    let nx = if *x == 0.0 { 0.0 } else { *x };
                    let ny = if *y == 0.0 { 0.0 } else { *y };
                    nx.total_cmp(&ny)
                }
            },
            _ => std::cmp::Ordering::Equal,
        });
    }
    let mut out = String::from("{");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(&entry.text, false));
        out.push(':');
        out.push_str(&json_text(&entry.value)?);
    }
    out.push('}');
    Ok(out)
}

const RECORD_KEYS: [&str; 6] = [
    "confirmed_by",
    "source",
    "locator",
    "collector",
    "confidence",
    "note",
];

fn str_value(text: &str) -> Value {
    Value::String(text.to_string())
}

fn marker_shaped(map: &Map<String, Value>) -> bool {
    match map.len() {
        1 => map
            .keys()
            .next()
            .is_some_and(|key| MARKERS.contains(&key.as_str())),
        2 => {
            (map.contains_key("$object") && map.contains_key("attrs"))
                || (map.contains_key("$repr") && map.contains_key("text"))
        }
        _ => false,
    }
}

/// A Python dict as the transport value: string keys stay a JSON object (escaped under
/// `$object` when its shape would read as a marker), other keys use the `$dict` marker.
fn py_dict(entries: Vec<(Value, Value)>) -> Value {
    if entries
        .iter()
        .all(|(key, _)| matches!(key, Value::String(_)))
    {
        let mut map = Map::new();
        for (key, value) in entries {
            if let Value::String(key) = key {
                map.insert(key, value);
            }
        }
        if marker_shaped(&map) {
            let mut outer = Map::new();
            outer.insert("$object".to_string(), Value::Object(map));
            Value::Object(outer)
        } else {
            Value::Object(map)
        }
    } else {
        let pairs = entries
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut outer = Map::new();
        outer.insert("$dict".to_string(), Value::Array(pairs));
        Value::Object(outer)
    }
}

fn has_key(pairs: &[(Value, Value)], name: &str) -> bool {
    let wanted = str_value(name);
    pairs.iter().any(|(key, _)| py_eq(key, &wanted))
}

/// `_is_fact_record`: names `confirmed_by`, or is a provenance record with source, locator
/// and collector.
fn is_fact_record(node: &Value) -> bool {
    let Some(pairs) = dict_pairs(node) else {
        return false;
    };
    has_key(&pairs, "confirmed_by")
        || (has_key(&pairs, "source") && has_key(&pairs, "locator") && has_key(&pairs, "collector"))
}

/// `isinstance(value, list) and bool(value) and all(...)`.
fn is_record_list(value: &Value) -> bool {
    let Value::Array(items) = value else {
        return false;
    };
    if kind(value) != Kind::List || items.is_empty() {
        return false;
    }
    items
        .iter()
        .all(|item| kind(item) == Kind::Dict && is_fact_record(item))
}

/// `_plain(node)`: the node's entries without its own fact records.
fn plain_dict(node: &Value) -> Result<Value, String> {
    let pairs = dict_pairs(node).ok_or_else(|| {
        format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(node)
        )
    })?;
    let kept = pairs
        .into_iter()
        .filter(|(_, value)| {
            !(kind(value) == Kind::Dict && is_fact_record(value)) && !is_record_list(value)
        })
        .collect();
    Ok(py_dict(kept))
}

fn key_is_record_key(key: &Value) -> bool {
    RECORD_KEYS.iter().any(|name| py_eq(key, &str_value(name)))
}

/// Python's `str.isspace()`: Unicode White_Space plus the four C0 separators.
fn is_py_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}')
}

/// `\d` in Python's regex is a Unicode decimal digit (General Category Nd), not any numeric.
fn is_py_digit(ch: char) -> bool {
    get_general_category(ch) == GeneralCategory::DecimalNumber
}

/// Python `_WHO_ON.match(text)` on `^(.*\S) \((\d{4}-\d{2}-\d{2})\)$`: `.` does not cross a
/// newline, `$` also matches before a single trailing newline, `\S` is Python's non-space set
/// and `\d` is any decimal digit.
fn who_on(text: &str) -> Option<(String, String)> {
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if trimmed.contains('\n') {
        return None;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 14 {
        return None;
    }
    let split = chars.len() - 13;
    let suffix = &chars[split..];
    if suffix[0] != ' '
        || suffix[1] != '('
        || suffix[6] != '-'
        || suffix[9] != '-'
        || suffix[12] != ')'
    {
        return None;
    }
    let digit_positions = [2usize, 3, 4, 5, 7, 8, 10, 11];
    if digit_positions.iter().any(|&i| !is_py_digit(suffix[i])) {
        return None;
    }
    if is_py_space(chars[split - 1]) {
        return None;
    }
    let who: String = chars[..split].iter().collect();
    let on: String = suffix[2..12].iter().collect();
    Some((who, on))
}

fn add_fact(
    out: &mut BTreeMap<String, Value>,
    fact: String,
    value: Value,
    record: &Value,
) -> Result<(), String> {
    let raw = subscript(record, "confirmed_by")?;
    let raw_text = py_str(&raw);
    let (who, on) = match who_on(&raw_text) {
        Some((who, on)) => (who, Some(on)),
        None => (raw_text, None),
    };
    let pairs = dict_pairs(record).ok_or_else(|| {
        format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(record)
        )
    })?;
    let extra_entries = pairs
        .into_iter()
        .filter(|(key, _)| !key_is_record_key(key))
        .collect();
    let extra = py_dict(extra_entries);
    let mut body = Map::new();
    body.insert("value".to_string(), value);
    body.insert("record".to_string(), extra);
    let hash = sha256_of(Value::Object(body))?;
    let info = py_dict(vec![
        (str_value("value_sha256"), str_value(&hash)),
        (str_value("confirmed_by"), str_value(&who)),
        (
            str_value("confirmed_on"),
            on.map_or(Value::Null, Value::String),
        ),
    ]);
    out.insert(fact, info);
    Ok(())
}

fn step_value(node: &Value, index: usize) -> String {
    if kind(node) == Kind::Dict
        && let Some(id) = dict_get(node, "id")
        && kind(&id) == Kind::Str
    {
        return decoded_str(&id).unwrap_or_default();
    }
    index.to_string()
}

fn collect(node: &Value, path: &str, out: &mut BTreeMap<String, Value>) -> Result<(), String> {
    if let Some(pairs) = dict_pairs(node) {
        let superseded = dict_get(node, "confirmed")
            .filter(|confirmed| kind(confirmed) == Kind::Dict)
            .and_then(|confirmed| dict_get(&confirmed, "confirmed_by"))
            .is_some_and(|confirmed_by| truthy(&confirmed_by));
        let plain = plain_dict(node)?;
        for (key, value) in pairs {
            if superseded && py_eq(&key, &str_value("provenance")) {
                continue;
            }
            let key_text = py_str(&key);
            let at = format!("{path}/{key_text}")
                .trim_start_matches('/')
                .to_string();
            if kind(&value) == Kind::Dict && is_fact_record(&value) {
                if dict_get(&value, "confirmed_by").is_some_and(|v| truthy(&v)) {
                    add_fact(out, at, plain.clone(), &value)?;
                }
            } else if is_record_list(&value) {
                if let Value::Array(records) = &value {
                    for (index, record) in records.iter().enumerate() {
                        if dict_get(record, "confirmed_by").is_some_and(|v| truthy(&v)) {
                            add_fact(out, format!("{at}/{index}"), plain.clone(), record)?;
                        }
                    }
                }
            } else if matches!(kind(&value), Kind::Dict | Kind::List) {
                collect(&value, &format!("{path}/{key_text}"), out)?;
            }
        }
    } else if let Value::Array(items) = node {
        for (index, value) in items.iter().enumerate() {
            let step = step_value(value, index);
            collect(value, &format!("{path}/{step}"), out)?;
        }
    }
    Ok(())
}

fn facts_map(inv: &Value) -> Result<BTreeMap<String, Value>, String> {
    let mut out = BTreeMap::new();
    collect(inv, "", &mut out)?;
    Ok(out)
}

fn ensure_hashable(key: &Value) -> Result<(), String> {
    match kind(key) {
        Kind::List | Kind::Dict | Kind::Set => {
            Err(format!("TypeError: unhashable type: '{}'", type_name(key)))
        }
        Kind::Tuple => {
            for item in sequence(key).unwrap_or_default() {
                ensure_hashable(&item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn state_pairs(entries: &[Value]) -> Result<Vec<(Value, Value)>, String> {
    let mut out: Vec<(Value, Value)> = Vec::new();
    for entry in entries {
        let action = subscript(entry, "action")?;
        if py_eq(&action, &str_value("withdrawn")) {
            let fact = subscript(entry, "fact")?;
            if let Err(error) = ensure_hashable(&fact) {
                // Python's `{}.pop(unhashable, None)` returns the default without hashing
                // the key; a non-empty dict hashes it and raises.
                if out.is_empty() {
                    continue;
                }
                return Err(error);
            }
            if let Some(pos) = out.iter().position(|(key, _)| py_eq(key, &fact)) {
                out.remove(pos);
            }
        } else {
            let mut values = Vec::new();
            for name in ["value_sha256", "confirmed_by", "confirmed_on"] {
                let value = subscript(entry, name)?;
                values.push((str_value(name), value));
            }
            let info = py_dict(values);
            let fact = subscript(entry, "fact")?;
            ensure_hashable(&fact)?;
            if let Some(pos) = out.iter().position(|(key, _)| py_eq(key, &fact)) {
                out[pos].1 = info;
            } else {
                out.push((fact, info));
            }
        }
    }
    Ok(out)
}

fn changes_core(
    entries: &[Value],
    inv: &Value,
) -> Result<Vec<(String, Value, Option<Value>)>, String> {
    let was = state_pairs(entries)?;
    let now = facts_map(inv)?;
    let mut out = Vec::new();
    for (fact, value) in &now {
        let fact_value = Value::String(fact.clone());
        let old = was.iter().find(|(key, _)| py_eq(key, &fact_value));
        match old {
            None => out.push(("confirmed".to_string(), fact_value, Some(value.clone()))),
            Some((_, previous)) => {
                if !py_eq(previous, value) {
                    out.push(("changed".to_string(), fact_value, Some(value.clone())));
                }
            }
        }
    }
    for (fact, _) in &was {
        let present = now
            .keys()
            .any(|name| py_eq(fact, &Value::String(name.clone())));
        if !present {
            out.push(("withdrawn".to_string(), fact.clone(), None));
        }
    }
    Ok(out)
}

fn tuple_item(action: &str, fact: Value, now: Option<Value>) -> Value {
    let mut map = Map::new();
    map.insert(
        "$tuple".to_string(),
        Value::Array(vec![str_value(action), fact, now.unwrap_or(Value::Null)]),
    );
    Value::Object(map)
}

/// Port of `facts` (`src/evidex/history.py:113`).
pub fn facts(inv: Value) -> Result<Value, String> {
    let entries = facts_map(&inv)?
        .into_iter()
        .map(|(fact, value)| (Value::String(fact), value))
        .collect();
    Ok(py_dict(entries))
}

/// Port of `state` (`src/evidex/history.py:153`).
pub fn state(entries: Value) -> Result<Value, String> {
    let items = iterate(&entries)?;
    Ok(py_dict(state_pairs(&items)?))
}

/// Port of `changes` (`src/evidex/history.py:164`).
pub fn changes(entries: Value, inv: Value) -> Result<Vec<Value>, String> {
    let items = iterate(&entries)?;
    Ok(changes_core(&items, &inv)?
        .into_iter()
        .map(|(action, fact, now)| tuple_item(&action, fact, now))
        .collect())
}

/// Port of `unrecorded` (`src/evidex/history.py:220`).
pub fn unrecorded(entries: Value, inv: Value) -> Result<Vec<String>, String> {
    let items = iterate(&entries)?;
    let mut out = Vec::new();
    for (action, fact, _) in changes_core(&items, &inv)? {
        let reason = match action.as_str() {
            "confirmed" => "is confirmed in the inventory but not in the history",
            "changed" => "differs from the last confirmation in the history",
            "withdrawn" => "is confirmed in the history but not in the inventory",
            other => return Err(format!("KeyError: '{other}'")),
        };
        out.push(format!("{} {reason}", py_str(&fact)));
    }
    Ok(out)
}
