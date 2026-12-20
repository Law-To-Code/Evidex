//! The Rust port of `src/evidex/packs/currency.py`.
//!
//! `pack_currency` stays in Python: its `on` argument is a `datetime.date`, which does not
//! cross the generated PyO3 binding (`TypeError: unsupported argument type date`).
//! `max_source_age` stays in Python: it returns the override unchanged whatever its Python
//! type (str, float, bool, big int), which the binding's `int | None` signature cannot carry.
//! `other_versions` stays in Python: it reads pack files from disk (filesystem). The exported
//! functions work on the pack's own fields; dates arrive as `{"$date": "YYYY-MM-DD"}` markers
//! in `serde_json::Value` parameters and are returned the same way.

#![forbid(unsafe_code)]

use pycompat::{Kind, attr_get, decoded_str, iterate, kind, py_eq, py_str, subscript};
use serde_json::{Map, Value};

const OUT_OF_DATE: &str = "out_of_date";
const CURRENT: &str = "current";

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Inverse of `days_from_civil`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

fn parse_iso_date(text: &str) -> Result<i64, String> {
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = bytes.get(range)?;
        if part.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(part).ok()?.parse::<i64>().ok()
        } else {
            None
        }
    };
    let (year, month, day) = if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        (digits(0..4), digits(5..7), digits(8..10))
    } else if bytes.len() == 8 {
        (digits(0..4), digits(4..6), digits(6..8))
    } else {
        (None, None, None)
    };
    let invalid = || format!("ValueError: Invalid isoformat string: '{text}'");
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return Err(invalid());
    };
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
    {
        return Err(invalid());
    }
    Ok(days_from_civil(year, month, day))
}

fn iso_date(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn date_marker(days: i64) -> Value {
    let mut map = Map::new();
    map.insert("$date".to_string(), Value::String(iso_date(days)));
    Value::Object(map)
}

/// `_date(value)`: `None` for `None` and `""`; a date as-is; anything else through
/// `dt.date.fromisoformat(str(value))`.
fn date_of(value: Option<Value>) -> Result<Option<i64>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    match kind(&value) {
        Kind::None => Ok(None),
        Kind::Date => parse_iso_date(&py_str(&value)).map(Some),
        Kind::Str => {
            let text = decoded_str(&value).unwrap_or_default();
            if text.is_empty() {
                Ok(None)
            } else {
                parse_iso_date(&text).map(Some)
            }
        }
        _ => parse_iso_date(&py_str(&value)).map(Some),
    }
}

/// Port of `newest_retrieval` (`src/evidex/packs/currency.py:39`).
pub fn newest_retrieval(pack: Value) -> Result<Option<Value>, String> {
    let meta = subscript(&pack, "pack")?;
    let sources = match attr_get(&meta, "sources")? {
        Some(value) => iterate(&value)?,
        None => Vec::new(),
    };
    let mut newest: Option<i64> = None;
    for source in sources {
        let retrieved = attr_get(&source, "retrieved_on")?;
        if let Some(day) = date_of(retrieved)? {
            newest = Some(match newest {
                Some(previous) if previous >= day => previous,
                _ => day,
            });
        }
    }
    Ok(newest.map(date_marker))
}

/// Port of `summary_line` (`src/evidex/packs/currency.py:191`).
pub fn summary_line(pack_id: String, currency: Value) -> Result<String, String> {
    let status = subscript(&currency, "status")?;
    if py_eq(&status, &Value::String(CURRENT.to_string())) {
        let read = subscript(&currency, "newest_source_read_on")?;
        let days = subscript(&currency, "max_source_age_days")?;
        return Ok(format!(
            "{pack_id}: current (law text read on {}; check again within {} days)",
            py_str(&read),
            py_str(&days)
        ));
    }
    let word = if py_eq(&status, &Value::String(OUT_OF_DATE.to_string())) {
        "OUT OF DATE"
    } else {
        "note"
    };
    let warnings = iterate(&subscript(&currency, "warnings")?)?;
    let mut messages: Vec<Value> = Vec::with_capacity(warnings.len());
    for warning in warnings {
        messages.push(subscript(&warning, "message")?);
    }
    let mut texts: Vec<String> = Vec::with_capacity(messages.len());
    for (index, message) in messages.iter().enumerate() {
        if kind(message) != Kind::Str {
            return Err(format!(
                "TypeError: sequence item {index}: expected str instance, {} found",
                pycompat::type_name(message)
            ));
        }
        texts.push(decoded_str(message).unwrap_or_default());
    }
    Ok(format!("{pack_id}: {word}: {}", texts.join(" ")))
}
