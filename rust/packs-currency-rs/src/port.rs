//! The Rust port of `src/evidex/packs/currency.py`.
//!
//! `other_versions` stays in Python: it reads pack files from disk (filesystem). The exported
//! functions work on the pack's own fields. Dates arrive as `{"$date": "YYYY-MM-DD"}` markers
//! in `serde_json::Value` parameters and are returned the same way.

#![forbid(unsafe_code)]

use pycompat::{Kind, attr_get, decoded_str, iterate, kind, py_eq, py_str, subscript, truthy};
use serde_json::{Map, Value};

const DEFAULT_MAX_SOURCE_AGE_DAYS: i64 = 180;
const ENDS_SOON_DAYS: i64 = 90;
const OUT_OF_DATE: &str = "out_of_date";
const NOTICE: &str = "notice";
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

/// `int(value)` for the one value `max_source_age` reads.
fn py_int(value: &Value) -> Result<i64, String> {
    match kind(value) {
        Kind::Bool => Ok(i64::from(matches!(value, Value::Bool(true)))),
        Kind::Int => pycompat::int_text(value)
            .and_then(|text| text.parse::<i64>().ok())
            .ok_or_else(|| "OverflowError: int too large".to_string()),
        Kind::Float => {
            let number = pycompat::float_value(value).unwrap_or(f64::NAN);
            if number.is_nan() {
                Err("ValueError: cannot convert float NaN to integer".to_string())
            } else if number.is_infinite() {
                Err("OverflowError: cannot convert float infinity to integer".to_string())
            } else {
                Ok(number.trunc() as i64)
            }
        }
        Kind::Str => {
            let text = decoded_str(value).unwrap_or_default();
            let cleaned: String = text.trim().replace('_', "");
            cleaned.parse::<i64>().map_err(|_| {
                format!("ValueError: invalid literal for int() with base 10: '{text}'")
            })
        }
        Kind::None => Err(
            "TypeError: int() argument must be a string, a bytes-like object or a real number, not 'NoneType'"
                .to_string(),
        ),
        _ => Err(format!(
            "TypeError: int() argument must be a string, a bytes-like object or a real number, not '{}'",
            pycompat::type_name(value)
        )),
    }
}

fn warn(level: &str, code: &str, message: String) -> Value {
    let mut map = Map::new();
    map.insert("level".to_string(), Value::String(level.to_string()));
    map.insert("code".to_string(), Value::String(code.to_string()));
    map.insert("message".to_string(), Value::String(message));
    Value::Object(map)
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

fn max_source_age_inner(pack: &Value, r#override: Option<i64>) -> Result<i64, String> {
    if let Some(value) = r#override {
        return Ok(value);
    }
    let meta = subscript(pack, "pack")?;
    match attr_get(&meta, "review_every_days")?.filter(truthy) {
        Some(value) => py_int(&value),
        None => Ok(DEFAULT_MAX_SOURCE_AGE_DAYS),
    }
}

/// Port of `max_source_age` (`src/evidex/packs/currency.py:45`).
///
/// `r#override` defaults to `None` in the source.
pub fn max_source_age(pack: Value, r#override: Option<i64>) -> Result<i64, String> {
    max_source_age_inner(&pack, r#override)
}

#[derive(Clone, Copy)]
enum On {
    Day(i64),
    Invalid,
}

fn on_date(value: &Value) -> On {
    if kind(value) == Kind::Date
        && let Ok(day) = parse_iso_date(&py_str(value))
    {
        return On::Day(day);
    }
    On::Invalid
}

fn on_day(on: On) -> Result<i64, String> {
    match on {
        On::Day(day) => Ok(day),
        On::Invalid => Err(
            "TypeError: unsupported operand type(s) for -: 'object' and 'datetime.date'"
                .to_string(),
        ),
    }
}

/// Port of `pack_currency` (`src/evidex/packs/currency.py:56`).
///
/// `max_age_days` and `other_versions` default to `None` in the source.
pub fn pack_currency(
    pack: Value,
    on: Value,
    max_age_days: Option<i64>,
    other_versions: Option<Value>,
) -> Result<Value, String> {
    let meta = subscript(&pack, "pack")?;
    let pid_value = subscript(&meta, "id")?;
    let pid = py_str(&pid_value);
    let limit = max_source_age_inner(&pack, max_age_days)?;
    let on = on_date(&on);
    let mut warnings: Vec<Value> = Vec::new();

    let newest_value = newest_retrieval(pack.clone())?;
    let newest = date_of(newest_value.clone())?;
    if newest.is_none() {
        warnings.push(warn(
            OUT_OF_DATE,
            "source_date_unknown",
            format!(
                "No source of {pid} says when it was read, so nobody can tell how old the copy of the law is."
            ),
        ));
    } else if let Some(newest_day) = newest {
        let today = on_day(on)?;
        let age = today - newest_day;
        let plural = if limit == 1 { "" } else { "s" };
        if age > limit {
            warnings.push(warn(
                OUT_OF_DATE,
                "source_old",
                format!(
                    "The law text in {pid} was last read on {}, {age} days before {}, which is more than the {limit} day{plural} allowed. Check the law for changes and read its sources again.",
                    iso_date(newest_day),
                    iso_date(today)
                ),
            ));
        }
    }

    if let Some(end) = date_of(attr_get(&meta, "effective_to")?)? {
        let today = on_day(on)?;
        let days_left = end - today;
        if days_left < 0 {
            warnings.push(warn(
                OUT_OF_DATE,
                "no_longer_in_force",
                format!(
                    "{pid} stopped applying on {}. Use the pack for the version in force.",
                    iso_date(end)
                ),
            ));
        } else if days_left <= ENDS_SOON_DAYS {
            warnings.push(warn(
                NOTICE,
                "ends_soon",
                format!(
                    "{pid} stops applying on {}, in {days_left} days. A newer pack will be needed from then.",
                    iso_date(end)
                ),
            ));
        }
    }

    if let Some(changes) = attr_get(&meta, "known_changes")?.filter(truthy) {
        for change in iterate(&changes)? {
            let when = date_of(attr_get(&change, "effective_from")?)?;
            let what = py_str(&subscript(&change, "summary")?);
            let status = subscript(&change, "status")?;
            if py_eq(&status, &Value::String("adopted".to_string())) {
                if let Some(when) = when {
                    let today = on_day(on)?;
                    if when <= today {
                        warnings.push(warn(
                            OUT_OF_DATE,
                            "change_in_force",
                            format!(
                                "A change to the law has applied since {} and {pid} does not include it yet: {what}",
                                iso_date(when)
                            ),
                        ));
                    } else {
                        warnings.push(warn(
                            NOTICE,
                            "change_coming",
                            format!(
                                "A change to the law is adopted and applies from {}: {what}",
                                iso_date(when)
                            ),
                        ));
                    }
                } else {
                    warnings.push(warn(
                        NOTICE,
                        "change_coming",
                        format!("A change to the law is adopted and applies: {what}"),
                    ));
                }
            } else {
                let checked = date_of(attr_get(&change, "checked_on")?)?;
                let note = checked
                    .map(|day| format!(" (status last checked {})", iso_date(day)))
                    .unwrap_or_default();
                warnings.push(warn(
                    NOTICE,
                    "change_proposed",
                    format!("A change to the law is proposed, not law yet{note}: {what}"),
                ));
            }
        }
    }

    for other in match other_versions {
        Some(value) if truthy(&value) => iterate(&value)?,
        _ => Vec::new(),
    } {
        let other_meta = subscript(&other, "pack")?;
        let other_id = subscript(&other_meta, "id")?;
        if !py_eq(&other_id, &pid_value) {
            continue;
        }
        let start = date_of(attr_get(&other_meta, "effective_from")?)?;
        let mine = date_of(attr_get(&meta, "effective_from")?)?;
        let Some(start) = start else {
            continue;
        };
        if let Some(mine) = mine
            && start <= mine
        {
            continue;
        }
        let today = on_day(on)?;
        let (level, code) = if start <= today {
            (OUT_OF_DATE, "newer_version_in_force")
        } else {
            (NOTICE, "newer_version")
        };
        let verb = if start <= today {
            "has applied since"
        } else {
            "applies from"
        };
        let version = match attr_get(&other_meta, "version_of_text")? {
            Some(value) => py_str(&value),
            None => "version not named".to_string(),
        };
        warnings.push(warn(
            level,
            code,
            format!(
                "A newer version of {pid} {verb} {} ({version}).",
                iso_date(start)
            ),
        ));
    }

    let has_out_of_date = warnings.iter().any(|warning| {
        pycompat::dict_get(warning, "level")
            .is_some_and(|level| py_eq(&level, &Value::String(OUT_OF_DATE.to_string())))
    });
    let status = if has_out_of_date {
        OUT_OF_DATE
    } else if warnings.is_empty() {
        CURRENT
    } else {
        NOTICE
    };
    let today = match on {
        On::Day(day) => day,
        On::Invalid => {
            return Err("AttributeError: 'object' object has no attribute 'isoformat'".to_string());
        }
    };
    let mut out = Map::new();
    out.insert("status".to_string(), Value::String(status.to_string()));
    out.insert("checked_on".to_string(), Value::String(iso_date(today)));
    out.insert(
        "newest_source_read_on".to_string(),
        newest
            .map(|day| Value::String(iso_date(day)))
            .unwrap_or(Value::Null),
    );
    out.insert("max_source_age_days".to_string(), Value::from(limit));
    out.insert("warnings".to_string(), Value::Array(warnings));
    Ok(Value::Object(out))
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
    let mut messages = Vec::with_capacity(warnings.len());
    for warning in warnings {
        let message = subscript(&warning, "message")?;
        if kind(&message) == Kind::Str {
            messages.push(decoded_str(&message).unwrap_or_default());
        } else {
            return Err(format!(
                "TypeError: sequence item 0: expected str instance, {} found",
                pycompat::type_name(&message)
            ));
        }
    }
    Ok(format!("{pack_id}: {word}: {}", messages.join(" ")))
}
