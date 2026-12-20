//! The Rust port of `src/evidex/_canon.py`.
//!
//! `canonical_bytes` turns a value into the exact bytes Python's
//! `json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_plain)`
//! writes: keys sorted by code point, no spaces, raw UTF-8, Python's float repr, dates as ISO
//! text. `legacy_sha256_of` writes the older form (`ensure_ascii=True`, `default=str`).
//!
//! The argument arrives as rust-anything's tagged JSON value (`$int`, `$num`, `$date`,
//! `$datetime`, `$time`, `$bytes`, `$path`, `$tuple`, `$dict`, `$object` markers).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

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

/// `ascii` is the legacy mode: `ensure_ascii=True` and `default=str` instead of `_plain`.
fn json_text(value: &Value, ascii: bool) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) => Ok(number_text(number)),
        Value::String(text) => Ok(quote(text, ascii)),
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
        py_float(f)
    } else {
        number.to_string()
    }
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
        return Ok(quote(text, ascii));
    }
    if map.len() == 1
        && let Some((key, inner)) = map.iter().next()
        && MARKERS.contains(&key.as_str())
    {
        return marker(key, inner, ascii);
    }
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::from("{");
    for (i, (key, value)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&quote(key, ascii));
        out.push(':');
        out.push_str(&json_text(value, ascii)?);
    }
    out.push('}');
    Ok(out)
}

fn marker(key: &str, inner: &Value, ascii: bool) -> Result<String, String> {
    match key {
        "$int" => match inner {
            Value::String(digits) if is_int_text(digits) => Ok(digits.clone()),
            _ => Err("invalid $int value".to_string()),
        },
        "$num" => match inner.as_str() {
            Some("NaN") => Ok("NaN".to_string()),
            Some("Infinity") => Ok("Infinity".to_string()),
            Some("-Infinity") => Ok("-Infinity".to_string()),
            Some("-0") => Ok("-0.0".to_string()),
            Some(other) => Ok(py_float(
                other
                    .parse::<f64>()
                    .map_err(|_| format!("invalid $num value {other}"))?,
            )),
            None => Err("invalid $num value".to_string()),
        },
        "$date" | "$time" => Ok(quote(string_inner(inner)?, ascii)),
        "$datetime" => {
            let text = string_inner(inner)?;
            // `_plain` uses isoformat ("T"); str(datetime) uses a space.
            if ascii {
                Ok(quote(&text.replacen('T', " ", 1), ascii))
            } else {
                Ok(quote(text, ascii))
            }
        }
        "$uuid" | "$decimal" => Ok(quote(string_inner(inner)?, ascii)),
        "$path" => Ok(quote(string_inner(inner)?, ascii)),
        "$bytes" => {
            let bytes = byte_array(inner).ok_or_else(|| "invalid $bytes value".to_string())?;
            Ok(quote(&bytes_repr(&bytes), ascii))
        }
        "$tuple" => json_text(inner, ascii),
        "$object" => match inner {
            Value::Object(map) => json_object(map, ascii),
            _ => Err("invalid $object value".to_string()),
        },
        "$dict" => dict_text(inner, ascii),
        "$set" => {
            let items = inner
                .as_array()
                .ok_or_else(|| "invalid $set value".to_string())?;
            if items.is_empty() {
                Ok(quote("set()", ascii))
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
            Ok(quote(&out, ascii))
        }
        "$fraction" => Ok(quote(&fraction_text(inner)?, ascii)),
        "$timedelta" => Ok(quote(&timedelta_text(inner)?, ascii)),
        "$complex" => Ok(quote(&complex_text(inner)?, ascii)),
        "$utf16" => utf16_text(inner, ascii),
        "$codepoints" => codepoint_text(inner, ascii),
        "$cycle" => Err("Circular reference detected".to_string()),
        "$repr" => match inner {
            Value::String(text) => Ok(quote(text, ascii)),
            Value::Object(map) => match map.get("text") {
                Some(Value::String(text)) => Ok(quote(text, ascii)),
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

fn is_int_text(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn byte_array(inner: &Value) -> Option<Vec<u8>> {
    let items = inner.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(u8::try_from(item.as_u64()?).ok()?);
    }
    Some(out)
}

/// Python's `str(bytes)`: `b'...'`, or `b"..."` when the bytes hold `'` and not `"`.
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

fn quote(text: &str, ascii: bool) -> String {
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

fn utf16_text(inner: &Value, ascii: bool) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $utf16 value".to_string())?;
    let mut units = Vec::with_capacity(items.len());
    for item in items {
        let unit = item
            .as_u64()
            .and_then(|u| u16::try_from(u).ok())
            .ok_or_else(|| "invalid $utf16 unit".to_string())?;
        units.push(unit);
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
        Ok(quote(&text, false))
    }
}

fn codepoint_text(inner: &Value, ascii: bool) -> Result<String, String> {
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
        Ok(quote(&text, false))
    }
}

/// Python's `repr(float)`: shortest round-trip digits, scientific outside [1e-4, 1e16).
fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-Infinity" } else { "Infinity" }.to_string();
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

fn int_from_value(value: &Value) -> Option<i128> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|f| f.fract() == 0.0)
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
        Value::Object(map) => match map.get("$int") {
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
    let mut num = int_from_value(&items[0]).ok_or_else(|| "invalid numerator".to_string())?;
    let mut den = int_from_value(&items[1]).ok_or_else(|| "invalid denominator".to_string())?;
    if den == 0 {
        return Err("ZeroDivisionError: Fraction(1, 0)".to_string());
    }
    if den < 0 {
        num = -num;
        den = -den;
    }
    let g = gcd(num.unsigned_abs(), den.unsigned_abs()) as i128;
    num /= g;
    den /= g;
    if den == 1 {
        Ok(num.to_string())
    } else {
        Ok(format!("{num}/{den}"))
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
    Int(i128),
    Float(f64),
    None,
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
                DictKey::Int(i128::from(*b)),
                if *b { "true" } else { "false" }.to_string(),
            ),
            Value::Null => (DictKey::None, "null".to_string()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    (DictKey::Int(i128::from(i)), i.to_string())
                } else if let Some(u) = n.as_u64() {
                    (DictKey::Int(i128::from(u)), u.to_string())
                } else if let Some(f) = n.as_f64() {
                    (DictKey::Float(f), py_float(f))
                } else {
                    return Err("invalid dict key".to_string());
                }
            }
            Value::Object(map) if map.len() == 1 => match map.iter().next() {
                Some((k, Value::String(digits))) if k == "$int" && is_int_text(digits) => {
                    let as_int = digits.parse::<i128>().unwrap_or(0);
                    (DictKey::Int(as_int), digits.clone())
                }
                Some((k, Value::String(token))) if k == "$num" => {
                    let text = match token.as_str() {
                        "NaN" => "NaN".to_string(),
                        "Infinity" => "Infinity".to_string(),
                        "-Infinity" => "-Infinity".to_string(),
                        "-0" => "-0.0".to_string(),
                        other => py_float(other.parse::<f64>().unwrap_or(f64::NAN)),
                    };
                    let value = match token.as_str() {
                        "NaN" => f64::NAN,
                        "Infinity" => f64::INFINITY,
                        "-Infinity" => f64::NEG_INFINITY,
                        "-0" => -0.0,
                        other => other.parse::<f64>().unwrap_or(f64::NAN),
                    };
                    (DictKey::Float(value), text)
                }
                _ => {
                    return Err(
                        "TypeError: dict key is not str, int, float, bool or None".to_string()
                    );
                }
            },
            _ => {
                return Err("TypeError: dict key is not str, int, float, bool or None".to_string());
            }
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
            (DictKey::Int(x), DictKey::Int(y)) => x.cmp(y),
            (DictKey::Int(x), DictKey::Float(y)) => (*x as f64).total_cmp(y),
            (DictKey::Float(x), DictKey::Int(y)) => x.total_cmp(&(*y as f64)),
            (DictKey::Float(x), DictKey::Float(y)) => x.total_cmp(y),
            _ => std::cmp::Ordering::Equal,
        });
    }
    let mut out = String::from("{");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&quote(&entry.text, ascii));
        out.push(':');
        out.push_str(&json_text(&entry.value, ascii)?);
    }
    out.push('}');
    Ok(out)
}
