//! Small Python-compatible scalar and JSON helpers shared by the YAML layer and record files.

use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};

/// Python's str.isprintable(): ASCII space is printable; categories Other, Separator and
/// Line/Paragraph separators are not.
pub fn py_is_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    !matches!(
        get_general_category(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::SpaceSeparator
    )
}

/// The decimal digit value (0-9) of a Unicode Nd character, like int() accepts.
pub fn decimal_digit_value(c: char) -> Option<u32> {
    if get_general_category(c) != GeneralCategory::DecimalNumber {
        return None;
    }
    let mut code = c as u32;
    let mut offset = 0u32;
    while code > 0 {
        let Some(prev) = char::from_u32(code - 1) else {
            break;
        };
        if get_general_category(prev) != GeneralCategory::DecimalNumber {
            break;
        }
        offset += 1;
        code -= 1;
    }
    Some(offset % 10)
}

/// Python's repr(str): choose single quotes unless the text holds a single quote and no
/// double quote, escape backslash, control/non-printable characters and the chosen quote.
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
            c if !py_is_printable(c) => {
                let cp = c as u32;
                if cp <= 0xFF {
                    let _ = write!(out, "\\x{cp:02x}");
                } else if cp <= 0xFFFF {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let _ = write!(out, "\\U{cp:08x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn py_float_from_shortest(raw: &str) -> String {
    let (negative, body) = match raw.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, raw),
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

/// Python's repr(float) / str(float), with CPython shortest tie-breaking via ryu.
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
    let mut buffer = ryu::Buffer::new();
    py_float_from_shortest(buffer.format_finite(x))
}

/// Python's str(value) for a JSON value.
pub fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => {
            if n.is_f64() {
                n.as_f64().map(py_float).unwrap_or_else(|| n.to_string())
            } else {
                n.to_string()
            }
        }
        Value::String(s) => s.clone(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!("{{{}}}", py_repr_map(map)),
    }
}

fn py_repr_map(map: &Map<String, Value>) -> String {
    map.iter()
        .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Python's repr(value) for a JSON value.
pub fn py_repr(value: &Value) -> String {
    match value {
        Value::String(s) => py_repr_str(s),
        _ => py_str(value),
    }
}

/// Python's json.dumps(text, ensure_ascii=ascii) for one string, without trailing newline.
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
            c if ascii && (c as u32) > 0x7e => {
                let point = c as u32;
                if point <= 0xffff {
                    let _ = write!(out, "\\u{point:04x}");
                } else {
                    let rest = point - 0x10000;
                    let high = 0xd800 + (rest >> 10);
                    let low = 0xdc00 + (rest & 0x3ff);
                    let _ = write!(out, "\\u{high:04x}\\u{low:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Python str.strip(): Unicode whitespace plus the four C0 separators.
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

pub fn py_strip(text: &str) -> &str {
    text.trim_matches(py_space)
}

pub fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if n.is_f64() {
                n.as_f64().is_some_and(|f| f != 0.0)
            } else {
                let text = n.to_string();
                text.bytes().any(|b| b != b'0' && b != b'-' && b != b'+')
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// Canonical JSON bytes mirroring evidex._canon.canonical_bytes: sorted keys, no spaces,
/// UTF-8.
pub fn canonical_bytes(data: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical(data, &mut out);
    out.into_bytes()
}

fn write_canonical(data: &Value, out: &mut String) {
    match data {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if n.is_f64() {
                out.push_str(&py_float(n.as_f64().unwrap_or(0.0)));
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => out.push_str(&json_quote(s, false)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(key, false));
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Python pathlib.Path(path) string normalization on the host filesystem: collapse
/// duplicate separators and dot components, drop a trailing slash, and turn "" into ".".
pub fn py_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}
