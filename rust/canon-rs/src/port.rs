//! The Rust port of `src/evidex/_canon.py`.
//!
//! `canonical_bytes` turns a value into the exact bytes Python's
//! `json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_plain)`
//! writes: keys sorted by code point, no spaces, raw UTF-8, Python's float repr, dates as ISO
//! text. `legacy_sha256_of` writes the older form (`ensure_ascii=True`, `default=str`).
//!
//! The argument arrives as rust-anything's tagged JSON value; shared decoding, float repr and
//! string quoting live in `pycompat` (`$int`, `$num`, `$date`, `$datetime`, `$time`, `$bytes`,
//! `$path`, `$tuple`, `$dict`, `$object`, `$utf16`, `$codepoints`, ...).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use pycompat::{
    bytes_repr, int_cmp, int_float_cmp, json_codepoints, json_quote, json_utf16, normalize_int,
    py_float, single_marker,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

pub fn canonical_bytes(data: Value) -> Result<Vec<u8>, String> {
    Ok(json_text(&data, false)?.into_bytes())
}

pub fn sha256_of(data: Value) -> Result<String, String> {
    let bytes = canonical_bytes(data)?;
    Ok(format!("sha256:{}", hex(&bytes)))
}

pub fn legacy_sha256_of(data: Value) -> Result<String, String> {
    let text = json_text(&data, true)?;
    Ok(format!("sha256:{}", hex(text.as_bytes())))
}

fn hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Python's JSON float token: `NaN`/`Infinity`/`-Infinity`, else the shortest repr.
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

/// `ascii` is the legacy mode: `ensure_ascii=True` and `default=str` instead of `_plain`.
fn json_text(value: &Value, ascii: bool) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) => Ok(number_text(number)),
        Value::String(text) => Ok(json_quote(text, ascii)),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_text(item, ascii)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(map) => json_object(map, ascii),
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

fn plain_object(map: &Map<String, Value>, ascii: bool) -> Result<String, String> {
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::from("{");
    for (i, (key, value)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(key, ascii));
        out.push(':');
        out.push_str(&json_text(value, ascii)?);
    }
    out.push('}');
    Ok(out)
}

fn json_object(map: &Map<String, Value>, ascii: bool) -> Result<String, String> {
    if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
        return Err("cannot reproduce str() of a Python object instance".to_string());
    }
    if map.len() == 2
        && map.contains_key("$repr")
        && map.contains_key("text")
        && let Some(Value::String(text)) = map.get("text")
    {
        return Ok(json_quote(text, ascii));
    }
    if let Some((key, inner)) = single_marker(map) {
        return marker(key, inner, ascii);
    }
    plain_object(map, ascii)
}

fn marker(key: &str, inner: &Value, ascii: bool) -> Result<String, String> {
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
        "$date" | "$time" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$datetime" => {
            let text = string_inner(inner)?;
            // `_plain` uses isoformat ("T"); str(datetime) uses a space.
            if ascii {
                Ok(json_quote(&text.replacen('T', " ", 1), ascii))
            } else {
                Ok(json_quote(text, ascii))
            }
        }
        "$uuid" | "$decimal" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$path" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$bytes" => {
            let bytes = byte_array(inner).ok_or_else(|| "invalid $bytes value".to_string())?;
            Ok(json_quote(&bytes_repr(&bytes), ascii))
        }
        "$tuple" => json_text(inner, ascii),
        "$object" => match inner {
            Value::Object(map) => plain_object(map, ascii),
            _ => Err("invalid $object value".to_string()),
        },
        "$dict" => dict_text(inner, ascii),
        "$set" => {
            let items = inner
                .as_array()
                .ok_or_else(|| "invalid $set value".to_string())?;
            if items.is_empty() {
                Ok(json_quote("set()", ascii))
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
            Ok(json_quote(&out, ascii))
        }
        "$fraction" => Ok(json_quote(&fraction_text(inner)?, ascii)),
        "$timedelta" => Ok(json_quote(&timedelta_text(inner)?, ascii)),
        "$complex" => Ok(json_quote(&complex_text(inner)?, ascii)),
        "$utf16" => json_utf16(inner, ascii),
        "$codepoints" => json_codepoints(inner, ascii),
        "$cycle" => Err("Circular reference detected".to_string()),
        "$repr" => match inner {
            Value::String(text) => Ok(json_quote(text, ascii)),
            Value::Object(map) => match map.get("text") {
                Some(Value::String(text)) => Ok(json_quote(text, ascii)),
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

fn dict_text(inner: &Value, ascii: bool) -> Result<String, String> {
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
        out.push_str(&json_quote(&entry.text, ascii));
        out.push(':');
        out.push_str(&json_text(&entry.value, ascii)?);
    }
    out.push('}');
    Ok(out)
}
