//! The Rust port of `src/evidex/acceptances.py`.
//!
//! `load_acceptances` reads YAML through `_records.read_record_file`, `new_acceptance` takes
//! Python `datetime.date` arguments that the generated PyO3 binding rejects, and `add_to_file`
//! reads and writes YAML on the filesystem; all three stay in Python. The five pure dict/list
//! exports reproduce Python semantics over rust-anything's tagged JSON values through
//! `pycompat`, including the small `_records` validators, canonical hashing, report ids and
//! rule-rename resolution they depend on.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt::Write as _;

use pycompat::{
    Kind, attr_get, bytes_repr, contains, decoded_bytes, decoded_str, dict_pairs, float_value,
    int_cmp, int_float_cmp, int_text, iterate, json_codepoints, json_quote, json_utf16, kind,
    normalize_int, py_eq, py_float, py_repr, py_str, sequence, single_marker, subscript, truthy,
    type_name,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};

const ENTRY_KEYS: [&str; 8] = [
    "id",
    "rule",
    "facts_fingerprint",
    "accepted_by",
    "role",
    "reason",
    "accepted_on",
    "review_by",
];
const MAX_DAYS: i64 = 365;
const SOON_DAYS: i64 = 30;
const ACCEPTABLE: [&str; 2] = ["failed", "needs_review"];

fn record_error(message: &str) -> String {
    format!("evidex._records.RecordError: {message}")
}

/// Python's default `str.strip()`: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(text: &str) -> &str {
    text.trim_matches(py_space)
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

fn parse_digits(bytes: &[u8], pos: usize, count: usize) -> Option<(i32, usize)> {
    let mut value = 0i32;
    for offset in 0..count {
        let digit = *bytes.get(pos + offset)?;
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i32::from(digit - b'0');
    }
    Some((value, pos + count))
}

fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, month: i32) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn valid_date(year: i32, month: i32, day: i32) -> bool {
    (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
}

fn ymd_to_ord(year: i32, month: i32, day: i32) -> i64 {
    let y = i64::from(year - 1);
    let days_before_year = 365 * y + y / 4 - y / 100 + y / 400;
    const BEFORE: [i32; 13] = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mut before = i64::from(BEFORE[month as usize]);
    if month > 2 && is_leap(year) {
        before += 1;
    }
    days_before_year + before + i64::from(day)
}

fn ord_to_ymd(ord: i64) -> (i32, i32, i32) {
    let mut lo = 1i64;
    let mut hi = 10001i64;
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if ord >= ymd_to_ord(mid as i32, 1, 1) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let year = lo as i32;
    let mut remaining = ord - ymd_to_ord(year, 1, 1);
    let mut month = 1i32;
    while month < 12 {
        let length = i64::from(days_in_month(year, month));
        if remaining < length {
            break;
        }
        remaining -= length;
        month += 1;
    }
    (year, month, (remaining + 1) as i32)
}

fn weekday(year: i32, month: i32, day: i32) -> i32 {
    ((ymd_to_ord(year, month, day) + 6) % 7) as i32
}

fn iso_to_ymd(iso_year: i32, iso_week: i32, iso_day: i32) -> Option<(i32, i32, i32)> {
    if !(1..=9999).contains(&iso_year) {
        return None;
    }
    if !(1..=53).contains(&iso_week) {
        return None;
    }
    if iso_week == 53 {
        let first_weekday = weekday(iso_year, 1, 1);
        if !(first_weekday == 3 || (first_weekday == 2 && is_leap(iso_year))) {
            return None;
        }
    }
    if !(1..=7).contains(&iso_day) {
        return None;
    }
    let first_day = ymd_to_ord(iso_year, 1, 1);
    let first_weekday = (first_day + 6) % 7;
    let mut week1_monday = first_day - first_weekday;
    if first_weekday > 3 {
        week1_monday += 7;
    }
    let offset = i64::from(iso_week - 1) * 7 + i64::from(iso_day - 1);
    Some(ord_to_ymd(week1_monday + offset))
}

/// CPython's `parse_isoformat_date`: returns the last parsed position.
fn parse_date_part(bytes: &[u8], len: usize) -> Option<(i32, i32, i32, usize)> {
    let (year, mut pos) = parse_digits(bytes, 0, 4)?;
    let uses_separator = bytes.get(pos).copied() == Some(b'-');
    if uses_separator {
        pos += 1;
    }
    if bytes.get(pos).copied() == Some(b'W') {
        pos += 1;
        let (week, next) = parse_digits(bytes, pos, 2)?;
        pos = next;
        let (iso_day, end) = if pos < len {
            if uses_separator {
                if bytes.get(pos).copied() != Some(b'-') {
                    return None;
                }
                pos += 1;
            }
            let (day, next) = parse_digits(bytes, pos, 1)?;
            (day, next)
        } else {
            (1, pos)
        };
        let (y, m, d) = iso_to_ymd(year, week, iso_day)?;
        return Some((y, m, d, end));
    }
    let (month, next) = parse_digits(bytes, pos, 2)?;
    pos = next;
    if uses_separator {
        if bytes.get(pos).copied() != Some(b'-') {
            return None;
        }
        pos += 1;
    }
    let (day, next) = parse_digits(bytes, pos, 2)?;
    Some((year, month, day, next))
}

fn parse_date_iso(text: &str) -> Option<(i32, i32, i32)> {
    let bytes = text.as_bytes();
    if !matches!(bytes.len(), 7 | 8 | 10) {
        return None;
    }
    let (year, month, day, _pos) = parse_date_part(bytes, bytes.len())?;
    // CPython 3.14's date.fromisoformat accepts basic/week dates with trailing bytes
    // (e.g. '20260102ZZ' -> 2026-01-02), so only the length and parsed prefix are checked.
    if !valid_date(year, month, day) {
        return None;
    }
    Some((year, month, day))
}

/// `datetime.date.fromisoformat(value)` for a value that must be a Python `str`.
fn parse_iso_date_value(value: &Value) -> Result<(i32, i32, i32), String> {
    if kind(value) != Kind::Str {
        return Err("TypeError: fromisoformat: argument must be str".to_string());
    }
    let text = decoded_str(value).unwrap_or_default();
    parse_date_iso(&text)
        .ok_or_else(|| format!("ValueError: Invalid isoformat string: {}", py_repr(value)))
}

fn iso_text(year: i32, month: i32, day: i32) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

fn ord_of(ymd: (i32, i32, i32)) -> i64 {
    ymd_to_ord(ymd.0, ymd.1, ymd.2)
}

/// Port of `known` (`src/evidex/_records.py:36`).
fn known(doc: &Value, keys: &[&str], where_: &str) -> Result<(), String> {
    let mut extra: Vec<String> = Vec::new();
    for key in iterate(doc)? {
        let found = keys
            .iter()
            .any(|name| py_eq(&key, &Value::String((*name).to_string())));
        if !found {
            extra.push(py_str(&key));
        }
    }
    extra.sort();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(record_error(&format!(
            "{where_}: unknown key(s) {}; use only {}",
            extra.join(", "),
            keys.join(", ")
        )))
    }
}

fn text_field(doc: &Value, key: &str, where_: &str) -> Result<String, String> {
    let value = attr_get(doc, key)?;
    let missing = match &value {
        None => true,
        Some(v) => {
            kind(v) == Kind::None
                || (kind(v) == Kind::Str
                    && decoded_str(v).is_some_and(|text| py_strip(&text).is_empty()))
        }
    };
    if missing {
        return Err(record_error(&format!(
            "{where_}: {key}: missing; give it as text"
        )));
    }
    let Some(value) = value else {
        return Ok(String::new());
    };
    if !matches!(kind(&value), Kind::Str | Kind::Int | Kind::Float) {
        return Err(record_error(&format!("{where_}: {key}: give it as text")));
    }
    Ok(py_strip(&py_str(&value)).to_string())
}

fn date_field(doc: &Value, key: &str, where_: &str) -> Result<((i32, i32, i32), String), String> {
    let value = attr_get(doc, key)?;
    let missing = match &value {
        None => true,
        Some(v) => {
            kind(v) == Kind::None
                || (kind(v) == Kind::Str && decoded_str(v).is_some_and(|text| text.is_empty()))
        }
    };
    if missing {
        return Err(record_error(&format!(
            "{where_}: {key}: missing; give a date as YYYY-MM-DD"
        )));
    }
    let Some(value) = value else {
        return Err(record_error(&format!(
            "{where_}: give accepted_on and review_by"
        )));
    };
    let candidate = py_str(&value);
    let Some(ymd) = parse_date_iso(&candidate) else {
        return Err(record_error(&format!(
            "{where_}: {key}: {} is not a date; use YYYY-MM-DD",
            py_repr(&value)
        )));
    };
    Ok((ymd, iso_text(ymd.0, ymd.1, ymd.2)))
}

fn py_replace_underscore(value: &Value) -> Result<String, String> {
    if kind(value) != Kind::Str {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'replace'",
            type_name(value)
        ));
    }
    Ok(decoded_str(value).unwrap_or_default().replace('_', " "))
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
    plain_object_text(map)
}

fn plain_object_text(map: &Map<String, Value>) -> Result<String, String> {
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
            Value::Object(map) => plain_object_text(map),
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
                sequence(a).unwrap_or_default(),
                sequence(b).unwrap_or_default(),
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

fn finding_id(finding: &Value) -> Result<String, String> {
    let data = Value::Object(Map::from_iter([
        ("law".to_string(), subscript(finding, "law")?),
        ("rule_id".to_string(), subscript(finding, "rule_id")?),
    ]));
    let digest = sha256_of(&data)?;
    let hex = digest.split_once(':').map(|(_, rest)| rest).unwrap_or("");
    let short: String = hex.chars().take(16).collect();
    Ok(format!("f-{short}"))
}

fn facts_fingerprint(finding: &Value) -> Result<String, String> {
    let rule_id = subscript(finding, "rule_id")?;
    let result = subscript(finding, "result")?;
    let mut facts: Vec<String> = Vec::new();
    for entry in items_or_empty(finding, "evidence")? {
        let key = fact_key(&entry)?;
        if !facts.contains(&key) {
            facts.push(key);
        }
    }
    facts.sort();
    let mut checks: Vec<(Value, Value)> = Vec::new();
    for check in items_or_empty(finding, "checks")? {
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
        let id = finding_id(finding)?;
        set_item(finding, "finding_id", Value::String(id))?;
    }
    if !attr_get(finding, "facts_fingerprint")?
        .as_ref()
        .is_some_and(truthy)
    {
        let fingerprint = facts_fingerprint(finding)?;
        set_item(finding, "facts_fingerprint", Value::String(fingerprint))?;
    }
    Ok(())
}

fn with_ids(report: &mut Value) -> Result<Value, String> {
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

/// Port of `record_id` (`src/evidex/acceptances.py:47`).
pub fn record_id(entry: Value) -> Result<String, String> {
    if let Some(id) = attr_get(&entry, "id")?
        && truthy(&id)
    {
        return Ok(py_str(&id));
    }
    let mut data = Map::new();
    for key in ["rule", "facts_fingerprint", "accepted_on"] {
        let value = attr_get(&entry, key)?.unwrap_or(Value::Null);
        data.insert(key.to_string(), Value::String(py_str(&value)));
    }
    let digest = sha256_of(&Value::Object(data))?;
    let hex = digest.split_once(':').map(|(_, rest)| rest).unwrap_or("");
    let short: String = hex.chars().take(12).collect();
    Ok(format!("ar-{short}"))
}

/// Port of `check_entry` (`src/evidex/acceptances.py:54`).
pub fn check_entry(entry: Value, r#where: String) -> Result<Value, String> {
    known(&entry, &ENTRY_KEYS, &r#where)?;
    let rule = text_field(&entry, "rule", &r#where)?;
    let facts_fingerprint = text_field(&entry, "facts_fingerprint", &r#where)?;
    let accepted_by = text_field(&entry, "accepted_by", &r#where)?;
    let role = text_field(&entry, "role", &r#where)?;
    let reason = text_field(&entry, "reason", &r#where)?;
    if !facts_fingerprint.starts_with("sha256:") {
        return Err(record_error(&format!(
            "{}: facts_fingerprint: copy it from the report (it starts with sha256:), or use `evidex accept`, which copies it for you",
            r#where
        )));
    }
    if reason.chars().count() < 10 {
        return Err(record_error(&format!(
            "{}: reason: say why the risk is accepted, in a sentence",
            r#where
        )));
    }
    let (on_ymd, on_iso) = date_field(&entry, "accepted_on", &r#where)?;
    let (by_ymd, by_iso) = date_field(&entry, "review_by", &r#where)?;
    let on_ord = ord_of(on_ymd);
    let by_ord = ord_of(by_ymd);
    if by_ord <= on_ord {
        return Err(record_error(&format!(
            "{}: review_by ({}) must be after accepted_on ({})",
            r#where, by_iso, on_iso
        )));
    }
    let days = by_ord - on_ord;
    if days > MAX_DAYS {
        return Err(record_error(&format!(
            "{}: review_by is {} days after accepted_on; an acceptance lasts at most {} days, then a person decides again",
            r#where, days, MAX_DAYS
        )));
    }
    let mut out = Map::new();
    out.insert("rule".to_string(), Value::String(rule));
    out.insert(
        "facts_fingerprint".to_string(),
        Value::String(facts_fingerprint),
    );
    out.insert("accepted_by".to_string(), Value::String(accepted_by));
    out.insert("role".to_string(), Value::String(role));
    out.insert("reason".to_string(), Value::String(reason));
    out.insert("accepted_on".to_string(), Value::String(on_iso));
    out.insert("review_by".to_string(), Value::String(by_iso));
    let mut for_id = out.clone();
    let entry_id = attr_get(&entry, "id")?.unwrap_or(Value::Null);
    for_id.insert("id".to_string(), entry_id);
    let id = record_id(Value::Object(for_id))?;
    out.insert("id".to_string(), Value::String(id));
    Ok(Value::Object(out))
}

/// `resolve(report, rule_id)` from `renames.py`, returning `(id, rename entry or None)`.
fn resolve_acceptance(report: &Value, rule_id: &Value) -> Result<(Value, Value), String> {
    let mut rows = Vec::new();
    for finding in iterate(&subscript(report, "findings")?)? {
        rows.push(subscript(&finding, "rule_id")?);
    }
    if contains(&rows, rule_id) {
        return Ok((rule_id.clone(), Value::Null));
    }
    let mut renames: Vec<(Value, Value)> = Vec::new();
    if let Some(renamed) = attr_get(report, "renamed_rules")?.filter(truthy) {
        for entry in iterate(&renamed)? {
            let key = subscript(&entry, "from")?;
            if let Some(slot) = renames.iter_mut().find(|(known, _)| py_eq(known, &key)) {
                slot.1 = entry;
            } else {
                renames.push((key, entry));
            }
        }
    }
    if let Some((_, entry)) = renames.iter().find(|(key, _)| py_eq(key, rule_id))
        && truthy(entry)
    {
        let to = subscript(entry, "to")?;
        if contains(&rows, &to) {
            return Ok((to, entry.clone()));
        }
    }
    Ok((rule_id.clone(), Value::Null))
}

fn with_rule_id(finding: &Value, rule_id: &Value) -> Result<Value, String> {
    let Some(pairs) = dict_pairs(finding) else {
        return Err(format!(
            "TypeError: '{}' object is not a mapping",
            type_name(finding)
        ));
    };
    let wanted = Value::String("rule_id".to_string());
    let mut out: Vec<(Value, Value)> = Vec::new();
    let mut found = false;
    for (key, value) in pairs {
        if py_eq(&key, &wanted) {
            out.push((key, rule_id.clone()));
            found = true;
        } else {
            out.push((key, value));
        }
    }
    if !found {
        out.push((wanted, rule_id.clone()));
    }
    if out.iter().all(|(key, _)| kind(key) == Kind::Str) {
        let mut map = Map::new();
        for (key, value) in out {
            map.insert(decoded_str(&key).unwrap_or_default(), value);
        }
        Ok(Value::Object(map))
    } else {
        let pairs: Vec<Value> = out
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut map = Map::new();
        map.insert("$dict".to_string(), Value::Array(pairs));
        Ok(Value::Object(map))
    }
}

fn write_findings(report: &mut Value, findings: &[Value], shape: u8) -> Result<(), String> {
    let list = Value::Array(findings.to_vec());
    let value = match shape {
        0 => list,
        1 => {
            let mut map = Map::new();
            map.insert("$tuple".to_string(), list);
            Value::Object(map)
        }
        2 => {
            let mut map = Map::new();
            map.insert("$set".to_string(), list);
            Value::Object(map)
        }
        _ => return Ok(()),
    };
    set_item(report, "findings", value)
}

fn process_acceptance(
    report: &Value,
    findings: &mut [Value],
    rows: &[(Value, usize)],
    covered: &mut Vec<(Value, Value)>,
    on_ord: i64,
    a: &Value,
) -> Result<Value, String> {
    let rule = subscript(a, "rule")?;
    let (rid, renamed) = resolve_acceptance(report, &rule)?;
    let renamed_flag = truthy(&renamed);
    let f_index = rows
        .iter()
        .find(|(key, _)| py_eq(key, &rid))
        .map(|(_, index)| *index);
    let mut item = Map::new();
    item.insert("record".to_string(), subscript(a, "id")?);
    item.insert("rule_id".to_string(), rule.clone());
    item.insert("review_by".to_string(), subscript(a, "review_by")?);
    if renamed_flag {
        item.insert("renamed_to".to_string(), rid.clone());
    }
    if let Some(index) = f_index {
        if let Some((_, covered_by)) = covered.iter().find(|(key, _)| py_eq(key, &rid)) {
            item.insert(
                "finding_id".to_string(),
                subscript(&findings[index], "finding_id")?,
            );
            item.insert("status".to_string(), Value::String("duplicate".to_string()));
            item.insert(
                "note".to_string(),
                Value::String(format!(
                    concat!(
                        "Record {} already covers this row (the rule was renamed). ",
                        "Keep one record per rule and remove this one."
                    ),
                    py_str(covered_by)
                )),
            );
            return Ok(Value::Object(item));
        }
        covered.push((rid.clone(), subscript(a, "id")?));
    }
    let Some(index) = f_index else {
        item.insert("finding_id".to_string(), Value::Null);
        item.insert(
            "status".to_string(),
            Value::String("no_such_rule".to_string()),
        );
        item.insert(
            "note".to_string(),
            Value::String(
                "No row in this report has this rule, so the acceptance covers nothing."
                    .to_string(),
            ),
        );
        return Ok(Value::Object(item));
    };
    let finding_id = subscript(&findings[index], "finding_id")?;
    item.insert("finding_id".to_string(), finding_id);
    let result = subscript(&findings[index], "result")?;
    let acceptable = ACCEPTABLE
        .iter()
        .any(|name| py_eq(&result, &Value::String((*name).to_string())));
    if !acceptable {
        item.insert(
            "status".to_string(),
            Value::String("not_needed".to_string()),
        );
        item.insert(
            "note".to_string(),
            Value::String(format!(
                concat!(
                    "The row is {} now, so there is no risk to accept. ",
                    "Remove the record."
                ),
                py_replace_underscore(&result)?
            )),
        );
        return Ok(Value::Object(item));
    }
    let review_by_value = subscript(a, "review_by")?;
    let review_ymd = parse_iso_date_value(&review_by_value)?;
    let review_ord = ord_of(review_ymd);
    let seen = if renamed_flag {
        let modified = with_rule_id(&findings[index], &rule)?;
        Value::String(facts_fingerprint(&modified)?)
    } else {
        subscript(&findings[index], "facts_fingerprint")?
    };
    let wanted = subscript(a, "facts_fingerprint")?;
    let (status, note) = if !py_eq(&seen, &wanted) {
        (
            "lapsed",
            concat!(
                "The facts behind this row changed after the risk was accepted, so the acceptance ",
                "no longer covers it. A person must look again and accept it anew if it still holds."
            )
            .to_string(),
        )
    } else {
        let accepted_on_value = subscript(a, "accepted_on")?;
        let accepted_on_ymd = parse_iso_date_value(&accepted_on_value)?;
        if on_ord < ord_of(accepted_on_ymd) {
            (
                "not_yet_given",
                format!(
                    concat!(
                        "The report's date is before the decision ({}), so the acceptance ",
                        "did not cover the row on that date."
                    ),
                    py_str(&accepted_on_value)
                ),
            )
        } else if on_ord > review_ord {
            (
                "expired",
                format!(
                    "The review date {} has passed. A person must decide again.",
                    py_str(&review_by_value)
                ),
            )
        } else {
            let left = review_ord - on_ord;
            let mut text = format!("Accepted until {}.", py_str(&review_by_value));
            if left <= SOON_DAYS {
                text.push_str(&format!(" Due for review in {left} day(s)."));
            }
            ("accepted", text)
        }
    };
    let mut final_note = note;
    if renamed_flag {
        final_note.push_str(&format!(
            " The record uses the old id {}; update it to {}.",
            py_str(&rule),
            py_str(&rid)
        ));
    }
    let mut risk = Map::new();
    risk.insert("status".to_string(), Value::String(status.to_string()));
    risk.insert("record".to_string(), subscript(a, "id")?);
    risk.insert("accepted_by".to_string(), subscript(a, "accepted_by")?);
    risk.insert("role".to_string(), subscript(a, "role")?);
    risk.insert("reason".to_string(), subscript(a, "reason")?);
    risk.insert("accepted_on".to_string(), subscript(a, "accepted_on")?);
    risk.insert("review_by".to_string(), review_by_value);
    risk.insert("note".to_string(), Value::String(final_note.clone()));
    set_item(&mut findings[index], "accepted_risk", Value::Object(risk))?;
    item.insert("status".to_string(), Value::String(status.to_string()));
    item.insert("note".to_string(), Value::String(final_note));
    Ok(Value::Object(item))
}

/// Port of `apply_acceptances` (`src/evidex/acceptances.py:106`).
pub fn apply_acceptances(report: &mut Value, acceptances: Vec<Value>) -> Result<Value, String> {
    let _ = with_ids(report)?;
    let run = subscript(report, "run")?;
    let run_date = subscript(&run, "date")?;
    let on_ymd = parse_iso_date_value(&run_date)?;
    let on_ord = ord_of(on_ymd);
    let raw_findings = subscript(report, "findings")?;
    let (mut findings, shape) = match &raw_findings {
        Value::Array(items) => (items.clone(), 0u8),
        Value::Object(map) if map.len() == 1 && map.contains_key("$tuple") => {
            match sequence(&raw_findings) {
                Some(items) => (items, 1u8),
                None => {
                    for finding in iterate(&raw_findings)? {
                        let _ = subscript(&finding, "rule_id")?;
                    }
                    return Err("TypeError: findings is not a sequence".to_string());
                }
            }
        }
        Value::Object(map) if map.len() == 1 && map.contains_key("$set") => {
            match sequence(&raw_findings) {
                Some(items) => (items, 2u8),
                None => {
                    for finding in iterate(&raw_findings)? {
                        let _ = subscript(&finding, "rule_id")?;
                    }
                    return Err("TypeError: findings is not a sequence".to_string());
                }
            }
        }
        _ => {
            for finding in iterate(&raw_findings)? {
                let _ = subscript(&finding, "rule_id")?;
            }
            return Err("TypeError: findings is not a sequence".to_string());
        }
    };
    let mut rows: Vec<(Value, usize)> = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        let key = subscript(finding, "rule_id")?;
        if let Some(slot) = rows.iter_mut().find(|(known, _)| py_eq(known, &key)) {
            slot.1 = index;
        } else {
            rows.push((key, index));
        }
    }
    let mut listed: Vec<Value> = Vec::new();
    let mut covered: Vec<(Value, Value)> = Vec::new();
    let mut failure: Option<String> = None;
    let snapshot = report.clone();
    for a in &acceptances {
        match process_acceptance(&snapshot, &mut findings, &rows, &mut covered, on_ord, a) {
            Ok(item) => listed.push(item),
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
        if let Err(error) = write_findings(report, &findings, shape) {
            failure = Some(error);
            break;
        }
    }
    if failure.is_none()
        && let Err(error) = write_findings(report, &findings, shape)
    {
        failure = Some(error);
    }
    if let Some(error) = failure {
        return Err(error);
    }
    set_item(report, "risk_acceptances", Value::Array(listed))?;
    Ok(report.clone())
}

/// Python's `days <= soon_days`; an explicit `None` reaches the comparison and fails.
fn le_soon(days: i64, soon: Option<&Value>) -> Result<bool, String> {
    let Some(value) = soon else {
        return Err(
            "TypeError: '<=' not supported between instances of 'int' and 'NoneType'".to_string(),
        );
    };
    match kind(value) {
        Kind::Bool => Ok(days <= i64::from(matches!(value, Value::Bool(true)))),
        Kind::Int => Ok(
            int_cmp(&days.to_string(), &int_text(value).unwrap_or_default()) != Ordering::Greater,
        ),
        Kind::Float => Ok((days as f64) <= float_value(value).unwrap_or(f64::NAN)),
        _ => Err(format!(
            "TypeError: '<=' not supported between instances of 'int' and '{}'",
            type_name(value)
        )),
    }
}

/// Port of `acceptance_warnings` (`src/evidex/acceptances.py:193`).
///
/// `soon_days` defaults to `SOON_DAYS` in the source; an explicit `None` stays `None`.
pub fn acceptance_warnings(
    report: Value,
    soon_days: Option<Option<Value>>,
) -> Result<Vec<String>, String> {
    let soon = match soon_days {
        None => Some(Value::from(SOON_DAYS)),
        Some(inner) => inner,
    };
    let mut out: Vec<String> = Vec::new();
    let run = subscript(&report, "run")?;
    let run_date = subscript(&run, "date")?;
    let on_ymd = parse_iso_date_value(&run_date)?;
    let on_ord = ord_of(on_ymd);
    let entries = match attr_get(&report, "risk_acceptances")? {
        Some(value) if truthy(&value) => iterate(&value)?,
        _ => Vec::new(),
    };
    for a in &entries {
        if let Some(renamed_to) = attr_get(a, "renamed_to")?
            && truthy(&renamed_to)
        {
            let record = subscript(a, "record")?;
            let rule_id = subscript(a, "rule_id")?;
            out.push(format!(
                concat!("accepted risk {}: rule {} is now {}; ", "update the record"),
                py_str(&record),
                py_str(&rule_id),
                py_str(&renamed_to)
            ));
        }
        let status = subscript(a, "status")?;
        if !py_eq(&status, &Value::String("accepted".to_string())) {
            let record = subscript(a, "record")?;
            let rule_id = subscript(a, "rule_id")?;
            let shown_status = py_replace_underscore(&status)?;
            let note = subscript(a, "note")?;
            out.push(format!(
                "accepted risk {} ({}): {}. {}",
                py_str(&record),
                py_str(&rule_id),
                shown_status,
                py_str(&note)
            ));
        } else {
            let review_by = subscript(a, "review_by")?;
            let review_ymd = parse_iso_date_value(&review_by)?;
            if le_soon(ord_of(review_ymd) - on_ord, soon.as_ref())? {
                let record = subscript(a, "record")?;
                let rule_id = subscript(a, "rule_id")?;
                out.push(format!(
                    "accepted risk {} ({}): due for review by {}",
                    py_str(&record),
                    py_str(&rule_id),
                    py_str(&review_by)
                ));
            }
        }
    }
    Ok(out)
}

/// Port of `is_accepted` (`src/evidex/acceptances.py:212`).
pub fn is_accepted(finding: Value) -> Result<bool, String> {
    let risk = match attr_get(&finding, "accepted_risk")? {
        Some(value) if truthy(&value) => value,
        _ => Value::Object(Map::new()),
    };
    let status = attr_get(&risk, "status")?;
    Ok(status.is_some_and(|value| py_eq(&value, &Value::String("accepted".to_string()))))
}
