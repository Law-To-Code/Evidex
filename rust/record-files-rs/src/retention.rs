//! Confirmed retention schedule comparison mirroring src/evidex/retention.py.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{Map, Value};
use yaml_rs::py::{is_truthy, py_strip};

use crate::date::Date;
use crate::records::{
    Result, date, fallback, items, known, read_record_file, record_error, text, value_py_str,
};

pub const FMT_KEY: &str = "evidex_retention";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "categories", "notes"];
pub const ENTRY_KEYS: &[&str] = &[
    "category",
    "period_days",
    "starts",
    "basis",
    "erasure_exceptions",
    "confirmed_by",
    "confirmed_on",
];
pub const STATES: &[&str] = &[
    "matches",
    "expiry_longer",
    "expiry_shorter",
    "no_expiry_seen",
    "different_start",
    "not_scheduled",
    "not_in_inventory",
];
pub const CONCERNS: &[&str] = &["expiry_longer", "no_expiry_seen", "not_scheduled"];

#[derive(Clone, Debug)]
pub struct Entry {
    pub category: String,
    pub period_days: i64,
    pub starts: String,
    pub basis: String,
    pub erasure_exceptions: Vec<String>,
    pub confirmed_by: Option<String>,
    pub confirmed_on: Option<Date>,
}

#[derive(Clone, Debug)]
pub struct Schedule {
    pub categories: Vec<Entry>,
    pub path: String,
}

pub fn load_schedule(path: &Path) -> Result<Schedule> {
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_)?;
    let mut out: Vec<Entry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (i, e) in items(&doc, "categories", &where_)?.iter().enumerate() {
        let at = format!("{where_}: categories[{i}]");
        known(e, ENTRY_KEYS, &at)?;
        let cat = text(e, "category", &at, true)?.unwrap();
        if !seen.insert(cat.clone()) {
            return record_error(format!(
                "{at}: category {cat} is listed twice; keep one period per category"
            ));
        }
        let period = match e.get("period_days") {
            Some(Value::Number(n)) if n.is_f64() => {
                return record_error(format!(
                    "{at}: period_days: give a whole number of days, 0 or more"
                ));
            }
            Some(Value::Number(n)) if n.is_i64() => n.as_i64().unwrap(),
            Some(Value::Number(n)) if n.is_u64() => {
                let Some(value) = n.as_u64().filter(|u| *u <= i64::MAX as u64) else {
                    return Err(crate::records::Error::Fallback);
                };
                value as i64
            }
            Some(Value::Number(_)) => return Err(crate::records::Error::Fallback),
            _ => {
                return record_error(format!(
                    "{at}: period_days: give a whole number of days, 0 or more"
                ));
            }
        };
        if period < 0 {
            return record_error(format!(
                "{at}: period_days: give a whole number of days, 0 or more"
            ));
        }
        let exceptions_val = e.get("erasure_exceptions");
        let exceptions: Vec<String> = match exceptions_val {
            None | Some(Value::Null) => Vec::new(),
            Some(v) if !is_truthy(v) => Vec::new(),
            Some(Value::Array(list)) => {
                let mut out = Vec::with_capacity(list.len());
                for item in list {
                    let Some(s) = item.as_str() else {
                        return record_error(format!(
                            "{at}: erasure_exceptions: give a list of short texts"
                        ));
                    };
                    if py_strip(s).is_empty() {
                        return record_error(format!(
                            "{at}: erasure_exceptions: give a list of short texts"
                        ));
                    }
                    out.push(py_strip(s).to_string());
                }
                out
            }
            _ => {
                return record_error(format!(
                    "{at}: erasure_exceptions: give a list of short texts"
                ));
            }
        };
        let by = text(e, "confirmed_by", &at, false)?;
        let on = date(e, "confirmed_on", &at, false)?;
        if by.is_some() != on.is_some() {
            return record_error(format!(
                "{at}: confirmed_by and confirmed_on go together; give both or neither"
            ));
        }
        out.push(Entry {
            category: cat,
            period_days: period,
            starts: text(e, "starts", &at, false)?.unwrap_or_else(|| "collection".to_string()),
            basis: text(e, "basis", &at, true)?.unwrap(),
            erasure_exceptions: exceptions,
            confirmed_by: by,
            confirmed_on: on,
        });
    }
    if out.is_empty() {
        return record_error(format!(
            "{where_}: categories: the schedule lists no category"
        ));
    }
    Ok(Schedule {
        categories: out,
        path: where_,
    })
}

fn lock_state(lock: Option<&Value>, period: i64) -> Option<&'static str> {
    let lock = lock?;
    if !is_truthy(lock) {
        return None;
    }
    let obj = lock.as_object()?;
    if obj.get("legal_hold").is_some_and(is_truthy) {
        return Some("legal_hold");
    }
    let days = obj.get("days");
    match days {
        Some(Value::Number(n)) if !n.is_f64() => {
            if let Some(days) = n.as_i64() {
                if days > period {
                    Some("longer_than_period")
                } else {
                    Some("within_period")
                }
            } else if let Some(days) = n.as_u64() {
                if days > period as u64 {
                    Some("longer_than_period")
                } else {
                    Some("within_period")
                }
            } else if n.to_string().starts_with('-') {
                Some("within_period")
            } else {
                Some("longer_than_period")
            }
        }
        _ => Some("length_unknown"),
    }
}

fn row_text(
    cid: &str,
    sid: Option<&str>,
    state: &str,
    e: &Entry,
    ttl: Option<i64>,
    ls: Option<&str>,
    lock: Option<&Value>,
) -> String {
    let where_ = match sid {
        Some(sid) => format!("{cid} in {sid}"),
        None => format!("{cid} (no store named)"),
    };
    let p = e.period_days;
    let ttl = ttl.unwrap_or(0);
    let mut out = match state {
        "matches" => format!("{where_}: the store deletes after {ttl} days, as the schedule says."),
        "expiry_longer" => format!(
            "{where_}: the store keeps data {ttl} days, longer than the {p} days scheduled."
        ),
        "expiry_shorter" => format!(
            "{where_}: the store deletes after {ttl} days, sooner than the {p} days scheduled."
        ),
        "no_expiry_seen" => format!(
            "{where_}: the schedule says {p} days, but no expiry rule was seen on the store."
        ),
        _ => format!(
            "{where_}: the schedule counts {p} days from {}; the store's expiry counts from when each object is written, so a person compares the two.",
            e.starts
        ),
    };
    match ls {
        Some("legal_hold") => {
            out.push_str(" A legal hold stops deletion until someone releases it.");
        }
        Some("longer_than_period") => {
            let days = lock
                .and_then(Value::as_object)
                .and_then(|o| o.get("days"))
                .map(value_py_str)
                .unwrap_or_else(|| "None".to_string());
            out.push_str(&format!(
                " A lock refuses deletion for {days} days, longer than the period."
            ));
        }
        Some("length_unknown") => {
            out.push_str(
                " A lock refuses deletion, but its length could not be read; a person checks it.",
            );
        }
        _ => {}
    }
    if matches!(ls, Some("legal_hold" | "longer_than_period")) {
        if e.erasure_exceptions.is_empty() {
            out.push_str(
                " The schedule names no exception, so an erasure request could not be met in time.",
            );
        } else {
            out.push_str(" The schedule names an exception for erasure requests; a lawyer checks that it covers this.");
        }
    }
    if e.confirmed_by.is_none() {
        out.push_str(" This period is not confirmed by anyone.");
    }
    out
}

pub fn compare(schedule: &Schedule, inv: &Value) -> Result<Vec<Value>> {
    let mut stores: HashMap<String, &Value> = HashMap::new();
    if let Some(list) = inv.get("stores").and_then(Value::as_array) {
        for s in list {
            let Some(id) = s.get("id").and_then(Value::as_str) else {
                return fallback();
            };
            stores.insert(id.to_string(), s);
        }
    }
    let mut cats: Vec<(String, &Value)> = Vec::new();
    if let Some(list) = inv.get("data_categories").and_then(Value::as_array) {
        for c in list {
            let Some(id) = c.get("id").and_then(Value::as_str) else {
                return fallback();
            };
            cats.push((id.to_string(), c));
        }
    }
    let mut cat_ids: HashSet<String> = HashSet::new();
    for (cid, _) in &cats {
        cat_ids.insert(cid.clone());
    }
    let entries: HashMap<String, &Entry> = schedule
        .categories
        .iter()
        .map(|e| (e.category.clone(), e))
        .collect();
    let mut rows: Vec<Value> = Vec::new();
    for (cid, cat) in &cats {
        let Some(e) = entries.get(cid) else {
            let mut row = Map::new();
            row.insert("category".into(), Value::String(cid.clone()));
            row.insert("store".into(), Value::Null);
            row.insert("state".into(), Value::String("not_scheduled".into()));
            row.insert("period_days".into(), Value::Null);
            rows.push(Value::Object(row));
            continue;
        };
        let stores_value = cat.get("stores");
        let store_list: Vec<Option<Value>> = match stores_value {
            Some(v) if is_truthy(v) => match v.as_array() {
                Some(arr) => arr.iter().cloned().map(Some).collect(),
                None => return fallback(),
            },
            _ => vec![None],
        };
        for sid_value in store_list {
            let sid_str = sid_value.as_ref().and_then(Value::as_str);
            let truthy_sid = sid_value.as_ref().is_some_and(is_truthy);
            let s = if truthy_sid {
                sid_str.and_then(|sid| stores.get(sid).copied())
            } else {
                None
            };
            let ttl_value = s.and_then(|st| st.get("ttl_days"));
            let ttl: Option<i64> = match ttl_value {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) if n.is_i64() => Some(n.as_i64().unwrap()),
                Some(_) => return fallback(),
            };
            let lock = s
                .and_then(|st| st.get("erasure_lock"))
                .filter(|v| is_truthy(v));
            let state = if e.starts != "collection" {
                "different_start"
            } else if ttl.is_none() {
                "no_expiry_seen"
            } else if ttl == Some(e.period_days) {
                "matches"
            } else if ttl.unwrap() > e.period_days {
                "expiry_longer"
            } else {
                "expiry_shorter"
            };
            let ls = lock_state(lock, e.period_days);
            let lock_days = match lock {
                Some(Value::Object(o)) => o.get("days").cloned().unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let sid_display = sid_str;
            let text = row_text(cid, sid_display, state, e, ttl, ls, lock);
            let mut row = Map::new();
            row.insert("category".into(), Value::String(cid.clone()));
            row.insert("store".into(), sid_value.unwrap_or(Value::Null));
            row.insert("state".into(), Value::String(state.into()));
            row.insert("period_days".into(), Value::from(e.period_days));
            row.insert("starts".into(), Value::String(e.starts.clone()));
            row.insert(
                "ttl_days".into(),
                ttl.map(Value::from).unwrap_or(Value::Null),
            );
            row.insert(
                "lock".into(),
                ls.map(|s| Value::String(s.to_string()))
                    .unwrap_or(Value::Null),
            );
            row.insert("lock_days".into(), lock_days);
            row.insert(
                "erasure_conflict".into(),
                Value::Bool(matches!(ls, Some("longer_than_period" | "legal_hold"))),
            );
            row.insert(
                "exceptions_named".into(),
                Value::Bool(!e.erasure_exceptions.is_empty()),
            );
            row.insert("confirmed".into(), Value::Bool(e.confirmed_by.is_some()));
            row.insert("text".into(), Value::String(text));
            rows.push(Value::Object(row));
        }
    }
    for e in &schedule.categories {
        if !cat_ids.contains(&e.category) {
            let mut row = Map::new();
            row.insert("category".into(), Value::String(e.category.clone()));
            row.insert("store".into(), Value::Null);
            row.insert("state".into(), Value::String("not_in_inventory".into()));
            row.insert("period_days".into(), Value::from(e.period_days));
            row.insert(
                "text".into(),
                Value::String(format!(
                    "The schedule names {}, but the inventory holds no such data category.",
                    e.category
                )),
            );
            rows.push(Value::Object(row));
        }
    }
    for r in &mut rows {
        if let Some(obj) = r.as_object_mut()
            && !obj.contains_key("text")
        {
            let cid = obj
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            obj.insert(
                "text".into(),
                Value::String(format!("{cid} has no period in the confirmed schedule.")),
            );
        }
    }
    Ok(rows)
}

pub fn apply_schedule(report: &mut Value, schedule: &Schedule, inv: &Value) -> Result<()> {
    let rows = compare(schedule, inv)?;
    let notes: Vec<String> = rows
        .iter()
        .filter(|r| {
            let state = r.get("state").and_then(Value::as_str).unwrap_or("");
            let conflict = r.get("erasure_conflict").is_some_and(is_truthy);
            let lock = r.get("lock").and_then(Value::as_str) == Some("length_unknown");
            CONCERNS.contains(&state) || conflict || lock
        })
        .filter_map(|r| r.get("text").and_then(Value::as_str).map(str::to_string))
        .collect();
    if let Some(findings) = report.get_mut("findings").and_then(Value::as_array_mut) {
        for f in findings.iter_mut() {
            let is_retention =
                f.get("core_obligation").and_then(Value::as_str) == Some("retention");
            if !is_retention || notes.is_empty() {
                continue;
            }
            let Some(obj) = f.as_object_mut() else {
                return fallback();
            };
            let reasons = obj
                .entry("review_reasons")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(list) = reasons {
                for n in &notes {
                    let present = list.iter().any(|v| v.as_str() == Some(n.as_str()));
                    if !present {
                        list.push(Value::String(n.clone()));
                    }
                }
            } else {
                return fallback();
            }
        }
    }
    if let Some(obj) = report.as_object_mut() {
        obj.insert("retention_schedule".into(), Value::Array(rows));
    }
    Ok(())
}

pub fn summary_lines(rows: &[Value]) -> Vec<String> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for r in rows {
        let state = r.get("state").and_then(Value::as_str).unwrap_or("");
        if let Some((_, n)) = counts.iter_mut().find(|(s, _)| s == state) {
            *n += 1;
        } else {
            counts.push((state.to_string(), 1));
        }
    }
    let line = counts
        .iter()
        .map(|(s, n)| format!("{n} {}", s.replace('_', " ")))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = vec![format!("retention schedule: {line}")];
    let conflicts = rows
        .iter()
        .filter(|r| r.get("erasure_conflict").is_some_and(is_truthy))
        .count();
    if conflicts > 0 {
        out.push(format!(
            "retention schedule: {conflicts} store(s) refuse deletion longer than the period"
        ));
    }
    out
}
