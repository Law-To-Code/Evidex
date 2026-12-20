//! The Rust port of `src/evidex/plan.py`.
//!
//! `load_plan` stays in Python (it reads YAML through `_records.read_record_file`), and
//! `update_plan` stays in Python: its `_title` loads `obligation_types.yaml` through
//! `evidex.core.obligation_types` and `_files.load_yaml` (PyYAML decision pending).
//! `overdue`, `summary`, `to_csv` and `issue_payloads` stay in Python because their `dt.date`
//! arguments cannot cross the generated binding (`pyconv::from_py` rejects date objects).
//! `save_plan` returns nothing and `set_fields` takes `**kwargs`. The four exports here work on
//! tagged JSON values using the shared `pycompat` helpers for Python's dict/list/string rules.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use pycompat::{
    Kind, attr_get, decoded_str, iterate, kind, py_eq, py_repr, py_str, subscript, truthy,
    type_name,
};
use serde_json::{Map, Value};

const FMT_KEY: &str = "evidex_plan";
const TOP_KEYS: [&str; 5] = [FMT_KEY, "system", "updated_on", "updated_from", "items"];
const ITEM_KEYS: [&str; 13] = [
    "id",
    "rule",
    "title",
    "state",
    "result",
    "owner",
    "reviewer",
    "due",
    "opened_on",
    "closed_on",
    "closed_by",
    "accepted_until",
    "history",
];
const STATES: [&str; 3] = ["open", "closed", "reopened"];

fn record_error(message: impl AsRef<str>) -> String {
    format!("evidex._records.RecordError: {}", message.as_ref())
}

/// Python's `str.isspace()`: Unicode White_Space plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(text: &str) -> &str {
    text.trim_matches(py_space)
}

/// `known(doc, keys, where)`: reject keys that are not in `keys`.
fn known(doc: &Value, keys: &[&str], where_: &str) -> Result<(), String> {
    let mut extra = Vec::new();
    for key in iterate(doc)? {
        let allowed = kind(&key) == Kind::Str
            && decoded_str(&key).is_some_and(|name| keys.contains(&name.as_str()));
        if !allowed {
            extra.push(py_str(&key));
        }
    }
    if !extra.is_empty() {
        extra.sort();
        return Err(record_error(format!(
            "{where_}: unknown key(s) {}; use only {}",
            extra.join(", "),
            keys.join(", ")
        )));
    }
    Ok(())
}

/// `text(doc, key, where, required=...)`.
fn text(doc: &Value, key: &str, where_: &str, required: bool) -> Result<Option<String>, String> {
    let value = attr_get(doc, key)?;
    let blank = match &value {
        None => true,
        Some(v) => {
            kind(v) == Kind::None
                || (kind(v) == Kind::Str && decoded_str(v).is_some_and(|s| py_strip(&s).is_empty()))
        }
    };
    if blank {
        if required {
            return Err(record_error(format!(
                "{where_}: {key}: missing; give it as text"
            )));
        }
        return Ok(None);
    }
    let Some(value) = value else {
        return Ok(None);
    };
    if !matches!(kind(&value), Kind::Str | Kind::Int | Kind::Float) {
        return Err(record_error(format!("{where_}: {key}: give it as text")));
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

/// `date(item, key, where, required=False)`, returned as its ISO text.
fn date_field(
    item: &Value,
    key: &str,
    where_: &str,
    required: bool,
) -> Result<Option<String>, String> {
    let value = attr_get(item, key)?;
    let missing = match &value {
        None => true,
        Some(v) => {
            kind(v) == Kind::None || (kind(v) == Kind::Str && decoded_str(v).as_deref() == Some(""))
        }
    };
    if missing {
        if required {
            return Err(record_error(format!(
                "{where_}: {key}: missing; give a date as YYYY-MM-DD"
            )));
        }
        return Ok(None);
    }
    let value = value.unwrap_or(Value::Null);
    let Some((year, month, day)) = parse_date_iso(&py_str(&value)) else {
        return Err(record_error(format!(
            "{where_}: {key}: {} is not a date; use YYYY-MM-DD",
            py_repr(&value)
        )));
    };
    Ok(Some(format!("{year:04}-{month:02}-{day:02}")))
}

/// `value[key] = new_value` on a Python dict, as tagged by the bridge.
fn set_key(value: &mut Value, key: &str, new_value: Value) -> Result<(), String> {
    let Value::Object(map) = value else {
        return Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(value)
        ));
    };
    if map.len() == 1 {
        if let Some(Value::Object(inner)) = map.get_mut("$object") {
            inner.insert(key.to_string(), new_value);
            return Ok(());
        }
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            let wanted = Value::String(key.to_string());
            for pair in pairs.iter_mut() {
                if let Some(arr) = pair.as_array_mut()
                    && arr.len() == 2
                    && py_eq(&arr[0], &wanted)
                {
                    arr[1] = new_value;
                    return Ok(());
                }
            }
            pairs.push(Value::Array(vec![wanted, new_value]));
            return Ok(());
        }
    }
    map.insert(key.to_string(), new_value);
    Ok(())
}

/// Python's `str.casefold()` for the letters that differ from `str.lower()`.
fn casefold(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ſ' => out.push('s'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

/// `" ".join(value.split()).casefold()`.
fn person_key(text: &str) -> String {
    let words: Vec<&str> = text
        .split(py_space)
        .filter(|part| !part.is_empty())
        .collect();
    casefold(&words.join(" "))
}

/// Port of `new_plan` (`src/evidex/plan.py:69`).
pub fn new_plan(system: String) -> Result<Value, String> {
    let mut map = Map::new();
    map.insert(FMT_KEY.to_string(), Value::from(1));
    map.insert("system".to_string(), Value::String(system));
    map.insert("updated_on".to_string(), Value::Null);
    map.insert("updated_from".to_string(), Value::Null);
    map.insert("items".to_string(), Value::Array(Vec::new()));
    Ok(Value::Object(map))
}

/// Port of `same_person` (`src/evidex/plan.py:73`).
pub fn same_person(a: Option<String>, b: Option<String>) -> Result<bool, String> {
    let (Some(a), Some(b)) = (a, b) else {
        return Ok(false);
    };
    if a.is_empty() || b.is_empty() {
        return Ok(false);
    }
    Ok(person_key(&a) == person_key(&b))
}

/// Port of `check_plan` (`src/evidex/plan.py:77`).
///
/// `r#where` defaults to `"fix plan"` in the source.
pub fn check_plan(doc: &mut Value, r#where: String) -> Result<Value, String> {
    let where_ = r#where;
    known(doc, &TOP_KEYS, &where_)?;
    let raw = attr_get(doc, "items")?;
    let present = raw.filter(truthy);
    let mut list: Vec<Value> = match &present {
        Some(value) => {
            if kind(value) != Kind::List {
                return Err(record_error(format!(
                    "{where_}: items: give a list of entries"
                )));
            }
            let entries = value.as_array().cloned().unwrap_or_default();
            if entries.iter().any(|entry| kind(entry) != Kind::Dict) {
                return Err(record_error(format!(
                    "{where_}: items: give a list of entries"
                )));
            }
            entries
        }
        None => Vec::new(),
    };
    let mut seen: HashSet<String> = HashSet::new();
    for index in 0..list.len() {
        let at = format!("{where_}: items[{}]", index + 1);
        let item = &mut list[index];
        known(item, &ITEM_KEYS, &at)?;
        let iid = text(item, "id", &at, true)?.unwrap_or_default();
        if !seen.insert(iid.clone()) {
            return Err(record_error(format!("{at}: id {iid} is listed twice")));
        }
        text(item, "rule", &at, true)?;
        let state = attr_get(item, "state")?;
        let valid_state = state.as_ref().is_some_and(|value| {
            kind(value) == Kind::Str
                && decoded_str(value).is_some_and(|name| STATES.contains(&name.as_str()))
        });
        if !valid_state {
            return Err(record_error(format!(
                "{at}: state: must be one of {}",
                STATES.join(", ")
            )));
        }
        let owner = text(item, "owner", &at, false)?;
        let reviewer = text(item, "reviewer", &at, false)?;
        if same_person(owner, reviewer.clone())? {
            return Err(record_error(format!(
                "{at}: the reviewer ({}) is the owner; a fix is checked by someone other than the person who made it",
                reviewer.unwrap_or_default()
            )));
        }
        let due = date_field(item, "due", &at, false)?;
        let due_value = match due {
            Some(iso) => Value::String(iso),
            None => Value::Null,
        };
        set_key(item, "due", due_value)?;
        let bad_history = match attr_get(item, "history")? {
            Some(history) => truthy(&history) && kind(&history) != Kind::List,
            None => false,
        };
        if present.is_some() {
            set_key(doc, "items", Value::Array(list.clone()))?;
        }
        if bad_history {
            return Err(record_error(format!("{at}: history: must be a list")));
        }
    }
    if present.is_some() {
        set_key(doc, "items", Value::Array(list))?;
    }
    Ok(doc.clone())
}

/// Port of `is_open` (`src/evidex/plan.py:242`).
pub fn is_open(item: Value) -> Result<bool, String> {
    let state = subscript(&item, "state")?;
    Ok(!py_eq(&state, &Value::String("closed".to_string())))
}
