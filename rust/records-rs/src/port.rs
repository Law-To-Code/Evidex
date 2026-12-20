//! The Rust port of `src/evidex/_records.py`.
//!
//! `read_record_file`, `known` and `write_yaml` stay in Python. The exported helpers accept a
//! rust-anything tagged JSON value; `date` and `moment` reproduce CPython 3.14's
//! `fromisoformat` grammar and return `$date` / `$datetime` markers.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use pycompat::{Kind, attr_get, decoded_str, kind, py_repr, py_str, truthy};
use serde_json::{Map, Value};

fn record_error(where_: &str, key: &str, message: &str) -> String {
    format!("evidex._records.RecordError: {where_}: {key}: {message}")
}

fn marker(name: &str, text: String) -> Value {
    let mut map = Map::new();
    map.insert(name.to_string(), Value::String(text));
    Value::Object(map)
}

/// Python's default `str.strip()`: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(text: &str) -> &str {
    text.trim_matches(py_space)
}

fn is_empty_text(value: &Value) -> bool {
    kind(value) == Kind::Str && decoded_str(value).is_some_and(|text| text.is_empty())
}

/// Port of `text` (`src/evidex/_records.py:41`).
///
/// `required` defaults to `True` in the source.
pub fn text(
    doc: Value,
    key: String,
    r#where: String,
    required: bool,
) -> Result<Option<String>, String> {
    let value = attr_get(&doc, &key)?;
    let blank = match &value {
        None => true,
        Some(v) => {
            kind(v) == Kind::None
                || (kind(v) == Kind::Str
                    && decoded_str(v).is_some_and(|text| py_strip(&text).is_empty()))
        }
    };
    if blank {
        if required {
            return Err(record_error(&r#where, &key, "missing; give it as text"));
        }
        return Ok(None);
    }
    let Some(value) = value else {
        return Ok(None);
    };
    if !matches!(kind(&value), Kind::Str | Kind::Int | Kind::Float) {
        return Err(record_error(&r#where, &key, "give it as text"));
    }
    Ok(Some(py_strip(&py_str(&value)).to_string()))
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

/// CPython's `parse_isoformat_date`: `len` bounds the ISO week day check.
fn parse_date_part(bytes: &[u8], len: usize) -> Option<(i32, i32, i32)> {
    let (year, mut pos) = parse_digits(bytes, 0, 4)?;
    let uses_separator = bytes.get(pos).copied() == Some(b'-');
    if uses_separator {
        pos += 1;
    }
    if bytes.get(pos).copied() == Some(b'W') {
        pos += 1;
        let (week, next) = parse_digits(bytes, pos, 2)?;
        pos = next;
        let iso_day = if pos < len {
            if uses_separator {
                if bytes.get(pos).copied() != Some(b'-') {
                    return None;
                }
                pos += 1;
            }
            let (day, _) = parse_digits(bytes, pos, 1)?;
            day
        } else {
            1
        };
        return iso_to_ymd(year, week, iso_day);
    }
    let (month, next) = parse_digits(bytes, pos, 2)?;
    pos = next;
    if uses_separator {
        if bytes.get(pos).copied() != Some(b'-') {
            return None;
        }
        pos += 1;
    }
    let (day, _) = parse_digits(bytes, pos, 2)?;
    Some((year, month, day))
}

fn parse_date_iso(text: &str) -> Option<(i32, i32, i32)> {
    let bytes = text.as_bytes();
    if !matches!(bytes.len(), 7 | 8 | 10) {
        return None;
    }
    let (year, month, day) = parse_date_part(bytes, bytes.len())?;
    if !valid_date(year, month, day) {
        return None;
    }
    Some((year, month, day))
}

/// Port of `date` (`src/evidex/_records.py:52`).
///
/// `required` defaults to `True` in the source.
pub fn date(
    doc: Value,
    key: String,
    r#where: String,
    required: bool,
) -> Result<Option<Value>, String> {
    let value = attr_get(&doc, &key)?;
    let missing = match &value {
        None => true,
        Some(v) => kind(v) == Kind::None || is_empty_text(v),
    };
    if missing {
        if required {
            return Err(record_error(
                &r#where,
                &key,
                "missing; give a date as YYYY-MM-DD",
            ));
        }
        return Ok(None);
    }
    let Some(value) = value else {
        return Ok(None);
    };
    let Some((year, month, day)) = parse_date_iso(&py_str(&value)) else {
        let message = format!("{} is not a date; use YYYY-MM-DD", py_repr(&value));
        return Err(record_error(&r#where, &key, &message));
    };
    let text = format!("{year:04}-{month:02}-{day:02}");
    Ok(Some(marker("$date", text)))
}

fn byte_at(bytes: &[u8], pos: usize) -> u8 {
    match bytes.get(pos) {
        Some(&byte) => byte,
        None => 0,
    }
}

/// CPython's `parse_hh_mm_ss_ff`: returns `(hour, minute, second, microsecond, status)`.
fn parse_hh_mm_ss_ff(
    bytes: &[u8],
    start: usize,
    end: usize,
) -> Result<(i32, i32, i32, i32, i32), i32> {
    let mut hour = 0i32;
    let mut minute = 0i32;
    let mut second = 0i32;
    let mut microsecond = 0i32;
    let mut pos = start;
    let mut has_separator = true;
    for i in 0..3 {
        let Some((value, next)) = parse_digits(bytes, pos, 2) else {
            return Err(-3);
        };
        pos = next;
        match i {
            0 => hour = value,
            1 => minute = value,
            _ => second = value,
        }
        let c = byte_at(bytes, pos);
        pos += 1;
        if i == 0 {
            has_separator = c == b':';
        }
        if c == b'.' || c == b',' {
            if i < 2 || pos >= end {
                return Err(-3);
            }
            break;
        } else if pos >= end {
            return Ok((hour, minute, second, microsecond, i32::from(c != 0)));
        } else if has_separator && c == b':' {
            if i == 2 {
                return Err(-4);
            }
        } else if !has_separator {
            pos -= 1;
        } else {
            return Err(-4);
        }
    }
    let remaining = end.saturating_sub(pos);
    let to_parse = remaining.min(6);
    if to_parse == 0 {
        return Err(-3);
    }
    let Some((fraction, next)) = parse_digits(bytes, pos, to_parse) else {
        return Err(-3);
    };
    pos = next;
    microsecond = fraction;
    if to_parse < 6 {
        const CORRECTION: [i32; 5] = [100_000, 10_000, 1_000, 100, 10];
        microsecond *= CORRECTION[to_parse - 1];
    }
    let mut scan = pos;
    while byte_at(bytes, scan).is_ascii_digit() {
        scan += 1;
    }
    Ok((
        hour,
        minute,
        second,
        microsecond,
        i32::from(byte_at(bytes, scan) != 0),
    ))
}

struct TimeParts {
    hour: i32,
    minute: i32,
    second: i32,
    microsecond: i32,
    tz: Option<(i64, i64)>,
}

/// CPython's `parse_isoformat_time` over the time part of the string.
fn parse_time_part(bytes: &[u8]) -> Option<TimeParts> {
    let len = bytes.len();
    let tz_pos = bytes
        .iter()
        .position(|&byte| matches!(byte, b'Z' | b'+' | b'-'))
        .unwrap_or(len);
    let (hour, minute, second, microsecond, status) = parse_hh_mm_ss_ff(bytes, 0, tz_pos).ok()?;
    if tz_pos == len {
        if status == 1 {
            return None;
        }
        return Some(TimeParts {
            hour,
            minute,
            second,
            microsecond,
            tz: None,
        });
    }
    match bytes.get(tz_pos) {
        Some(&b'Z') => {
            if tz_pos + 1 != len {
                return None;
            }
            Some(TimeParts {
                hour,
                minute,
                second,
                microsecond,
                tz: Some((0, 0)),
            })
        }
        Some(&byte) if byte == b'+' || byte == b'-' => {
            let sign: i64 = if byte == b'-' { -1 } else { 1 };
            let (tzh, tzm, tzs, tzus, tz_status) =
                parse_hh_mm_ss_ff(bytes, tz_pos + 1, len).ok()?;
            if tz_status != 0 {
                return None;
            }
            let offset = i64::from(tzh) * 3600 + i64::from(tzm) * 60 + i64::from(tzs);
            Some(TimeParts {
                hour,
                minute,
                second,
                microsecond,
                tz: Some((sign * offset, sign * i64::from(tzus))),
            })
        }
        _ => None,
    }
}

/// CPython's `_find_isoformat_datetime_separator`; `None` stands for `-1`.
fn find_separator(bytes: &[u8], len: usize) -> Option<usize> {
    if len == 7 {
        return Some(7);
    }
    if bytes.get(4).copied() == Some(b'-') {
        if bytes.get(5).copied() == Some(b'W') {
            if len < 8 {
                return None;
            }
            if len > 8 && bytes.get(8).copied() == Some(b'-') {
                if len == 9 {
                    return None;
                }
                if len > 10 && bytes.get(10).is_some_and(|c| c.is_ascii_digit()) {
                    return Some(8);
                }
                return Some(10);
            }
            return Some(8);
        }
        return Some(10);
    }
    if bytes.get(4).copied() == Some(b'W') {
        let mut idx = 7usize;
        while idx < len && bytes.get(idx).is_some_and(|c| c.is_ascii_digit()) {
            idx += 1;
        }
        if idx < 9 {
            return Some(idx);
        }
        return Some(if idx.is_multiple_of(2) { 7 } else { 8 });
    }
    Some(8)
}

struct MomentParts {
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    microsecond: i32,
    tz: Option<i64>,
}

fn parse_moment_iso(text: &str) -> Option<MomentParts> {
    if text.chars().count() < 7 {
        return None;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let separator = find_separator(bytes, len)?;
    let (mut year, mut month, mut day) = parse_date_part(bytes, separator)?;
    let mut hour = 0i32;
    let mut minute = 0i32;
    let mut second = 0i32;
    let mut microsecond = 0i32;
    let mut tz: Option<i64> = None;
    if len > separator {
        let first = match bytes.get(separator) {
            Some(&byte) => byte,
            None => return None,
        };
        let width = if first & 0x80 == 0 {
            1
        } else {
            match first & 0xf0 {
                0xe0 => 3,
                0xf0 => 4,
                _ => 2,
            }
        };
        let start = separator + width;
        if start > len {
            return None;
        }
        let parsed = parse_time_part(&bytes[start..])?;
        hour = parsed.hour;
        minute = parsed.minute;
        second = parsed.second;
        microsecond = parsed.microsecond;
        if let Some((offset, usec)) = parsed.tz {
            let total = offset * 1_000_000 + usec;
            if total <= -86_400_000_000 || total >= 86_400_000_000 {
                return None;
            }
            tz = Some(total);
        }
    }
    if hour == 24 && (1..=12).contains(&month) {
        let length = days_in_month(year, month);
        if day <= length {
            if minute == 0 && second == 0 && microsecond == 0 {
                hour = 0;
                day += 1;
                if day > length {
                    day = 1;
                    month += 1;
                    if month > 12 {
                        month = 1;
                        year += 1;
                    }
                }
            } else {
                return None;
            }
        }
    }
    if !valid_date(year, month, day) {
        return None;
    }
    if !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || !(0..=999_999).contains(&microsecond)
    {
        return None;
    }
    Some(MomentParts {
        year,
        month,
        day,
        hour,
        minute,
        second,
        microsecond,
        tz,
    })
}

fn format_isoformat(parts: &MomentParts) -> String {
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    );
    if parts.microsecond != 0 {
        let _ = write!(out, ".{:06}", parts.microsecond);
    }
    if let Some(total) = parts.tz {
        let (sign, absolute) = if total < 0 {
            ('-', -total)
        } else {
            ('+', total)
        };
        let hours = absolute / 3_600_000_000;
        let rest = absolute % 3_600_000_000;
        let minutes = rest / 60_000_000;
        let rest = rest % 60_000_000;
        let seconds = rest / 1_000_000;
        let micros = rest % 1_000_000;
        if micros != 0 {
            let _ = write!(
                out,
                "{sign}{hours:02}:{minutes:02}:{seconds:02}.{micros:06}"
            );
        } else if seconds != 0 {
            let _ = write!(out, "{sign}{hours:02}:{minutes:02}:{seconds:02}");
        } else {
            let _ = write!(out, "{sign}{hours:02}:{minutes:02}");
        }
    }
    out
}

/// Port of `moment` (`src/evidex/_records.py:64`).
///
/// `required` defaults to `True` in the source.
pub fn moment(
    doc: Value,
    key: String,
    r#where: String,
    required: bool,
) -> Result<Option<Value>, String> {
    let value = attr_get(&doc, &key)?;
    let missing = match &value {
        None => true,
        Some(v) => kind(v) == Kind::None || is_empty_text(v),
    };
    if missing {
        if required {
            return Err(record_error(
                &r#where,
                &key,
                "missing; give a date and time with its zone",
            ));
        }
        return Ok(None);
    }
    let Some(value) = value else {
        return Ok(None);
    };
    let text = py_str(&value).replace('Z', "+00:00");
    let Some(parsed) = parse_moment_iso(&text) else {
        let message = format!(
            "{} is not a date and time; use e.g. 2026-12-18T09:30:00+07:00",
            py_repr(&value)
        );
        return Err(record_error(&r#where, &key, &message));
    };
    if parsed.tz.is_none() {
        let message = format!(
            "{} has no time zone, so the hours cannot be counted; add one, e.g. +07:00 or Z",
            py_repr(&value)
        );
        return Err(record_error(&r#where, &key, &message));
    }
    Ok(Some(marker("$datetime", format_isoformat(&parsed))))
}

/// Port of `items` (`src/evidex/_records.py:85`).
pub fn items(doc: Value, key: String, r#where: String) -> Result<Vec<Value>, String> {
    let raw = attr_get(&doc, &key)?;
    let value = match raw {
        Some(v) if truthy(&v) => v,
        _ => Value::Array(Vec::new()),
    };
    let Value::Array(list) = value else {
        return Err(record_error(&r#where, &key, "give a list of entries"));
    };
    if list.iter().any(|entry| kind(entry) != Kind::Dict) {
        return Err(record_error(&r#where, &key, "give a list of entries"));
    }
    Ok(list)
}
