//! The Rust port of `src/evidex/retention.py`.
//!
//! `load_schedule` stays in Python (it calls `_records.read_record_file`; the PyYAML
//! decision is pending). `compare`, `apply_schedule` and `summary_lines` use the
//! shared Python value semantics in `pycompat`.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use pycompat::{
    Kind, attr_get, contains, decoded_bytes, decoded_str, dict_pairs, int_cmp, int_float_cmp,
    int_text, iterate, kind, py_eq, py_str, sequence, subscript, truthy, type_name,
};
use serde_json::{Map, Value};

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

/// Python's `hash()` failure for a dict key that cannot be hashed.
fn hash_check(value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => Err(format!(
            "TypeError: unhashable type: '{}'",
            type_name(value)
        )),
        Kind::Tuple => {
            for item in sequence(value).unwrap_or_default() {
                hash_check(&item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// An insertion-ordered Python dict with Python equality, used for the id/category maps.
struct PyMap {
    entries: Vec<(Value, Value)>,
}

impl PyMap {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn position(&self, key: &Value) -> Option<usize> {
        self.entries.iter().position(|(k, _)| py_eq(k, key))
    }

    fn get(&self, key: &Value) -> Result<Option<Value>, String> {
        hash_check(key)?;
        Ok(self.position(key).map(|i| self.entries[i].1.clone()))
    }

    fn contains_key(&self, key: &Value) -> Result<bool, String> {
        hash_check(key)?;
        Ok(self.position(key).is_some())
    }

    fn insert(&mut self, key: Value, value: Value) -> Result<(), String> {
        hash_check(&key)?;
        match self.position(&key) {
            Some(index) => self.entries[index].1 = value,
            None => self.entries.push((key, value)),
        }
        Ok(())
    }
}

fn int_like_text(value: &Value) -> Option<String> {
    match kind(value) {
        Kind::Int => int_text(value),
        Kind::Bool => Some(if matches!(value, Value::Bool(true)) {
            "1".to_string()
        } else {
            "0".to_string()
        }),
        _ => None,
    }
}

/// Python's `a > b` for the value kinds the schedule can hold.
fn py_gt(a: &Value, b: &Value) -> Result<bool, String> {
    let (ka, kb) = (kind(a), kind(b));
    let numeric = |k: Kind| matches!(k, Kind::Int | Kind::Bool | Kind::Float);
    if numeric(ka) && numeric(kb) {
        return Ok(match (ka, kb) {
            (Kind::Float, Kind::Float) => {
                let (x, y) = (
                    pycompat::float_value(a).unwrap_or(f64::NAN),
                    pycompat::float_value(b).unwrap_or(f64::NAN),
                );
                x > y
            }
            (Kind::Float, Kind::Int | Kind::Bool) => {
                let x = pycompat::float_value(a).unwrap_or(f64::NAN);
                let y = int_like_text(b).unwrap_or_default();
                !x.is_nan() && int_float_cmp(&y, x) == Ordering::Less
            }
            (Kind::Int | Kind::Bool, Kind::Float) => {
                let x = int_like_text(a).unwrap_or_default();
                let y = pycompat::float_value(b).unwrap_or(f64::NAN);
                !y.is_nan() && int_float_cmp(&x, y) == Ordering::Greater
            }
            _ => {
                let x = int_like_text(a).unwrap_or_default();
                let y = int_like_text(b).unwrap_or_default();
                int_cmp(&x, &y) == Ordering::Greater
            }
        });
    }
    match (ka, kb) {
        (Kind::Str, Kind::Str) => {
            Ok(decoded_str(a).unwrap_or_default() > decoded_str(b).unwrap_or_default())
        }
        (Kind::Bytes, Kind::Bytes) => {
            Ok(decoded_bytes(a).unwrap_or_default() > decoded_bytes(b).unwrap_or_default())
        }
        (Kind::List, Kind::List) | (Kind::Tuple, Kind::Tuple) => {
            let x = sequence(a).unwrap_or_default();
            let y = sequence(b).unwrap_or_default();
            for (left, right) in x.iter().zip(&y) {
                if !py_eq(left, right) {
                    return py_gt(left, right);
                }
            }
            Ok(x.len() > y.len())
        }
        (Kind::Set, Kind::Set) => {
            let x = sequence(a).unwrap_or_default();
            let y = sequence(b).unwrap_or_default();
            Ok(y.iter().all(|item| contains(&x, item)) && x.len() > y.len())
        }
        (Kind::Date, Kind::Date) | (Kind::DateTime, Kind::DateTime) | (Kind::Time, Kind::Time) => {
            Ok(py_str(a) > py_str(b))
        }
        _ => Err(format!(
            "TypeError: '>' not supported between instances of '{}' and '{}'",
            type_name(a),
            type_name(b)
        )),
    }
}

/// Port of `_lock_state` (`src/evidex/retention.py:108`).
fn lock_state(lock: &Value, period: &Value) -> Result<Option<String>, String> {
    if !truthy(lock) {
        return Ok(None);
    }
    if attr_get(lock, "legal_hold")?.is_some_and(|value| truthy(&value)) {
        return Ok(Some("legal_hold".to_string()));
    }
    let days = attr_get(lock, "days")?.unwrap_or(Value::Null);
    if kind(&days) != Kind::Int {
        return Ok(Some("length_unknown".to_string()));
    }
    if py_gt(&days, period)? {
        Ok(Some("longer_than_period".to_string()))
    } else {
        Ok(Some("within_period".to_string()))
    }
}

/// Port of `_say` (`src/evidex/retention.py:177`).
#[allow(clippy::too_many_arguments)]
fn say(
    cid: &Value,
    sid: &Value,
    state: &str,
    entry: &Value,
    ttl: &Value,
    lock_state: Option<&str>,
    lock: &Value,
) -> Result<String, String> {
    let where_ = if truthy(sid) {
        format!("{} in {}", py_str(cid), py_str(sid))
    } else {
        format!("{} (no store named)", py_str(cid))
    };
    let period = subscript(entry, "period_days")?;
    let mut out = match state {
        "matches" => format!(
            "{where_}: the store deletes after {} days, as the schedule says.",
            py_str(ttl)
        ),
        "expiry_longer" => format!(
            "{where_}: the store keeps data {} days, longer than the {} days scheduled.",
            py_str(ttl),
            py_str(&period)
        ),
        "expiry_shorter" => format!(
            "{where_}: the store deletes after {} days, sooner than the {} days scheduled.",
            py_str(ttl),
            py_str(&period)
        ),
        "no_expiry_seen" => format!(
            "{where_}: the schedule says {} days, but no expiry rule was seen on the store.",
            py_str(&period)
        ),
        "different_start" => {
            let starts = subscript(entry, "starts")?;
            format!(
                "{where_}: the schedule counts {} days from {}; the store's expiry counts from when each object is written, so a person compares the two.",
                py_str(&period),
                py_str(&starts)
            )
        }
        _ => return Err(format!("KeyError: '{state}'")),
    };
    match lock_state {
        Some("legal_hold") => {
            out.push_str(" A legal hold stops deletion until someone releases it.");
        }
        Some("longer_than_period") => {
            let days = attr_get(lock, "days")?.unwrap_or(Value::Null);
            out.push_str(&format!(
                " A lock refuses deletion for {} days, longer than the period.",
                py_str(&days)
            ));
        }
        Some("length_unknown") => {
            out.push_str(
                " A lock refuses deletion, but its length could not be read; a person checks it.",
            );
        }
        _ => {}
    }
    if matches!(lock_state, Some("legal_hold" | "longer_than_period")) {
        let exceptions = subscript(entry, "erasure_exceptions")?;
        if truthy(&exceptions) {
            out.push_str(" The schedule names an exception for erasure requests; a lawyer checks that it covers this.");
        } else {
            out.push_str(
                " The schedule names no exception, so an erasure request could not be met in time.",
            );
        }
    }
    let confirmed = subscript(entry, "confirmed_by")?;
    if !truthy(&confirmed) {
        out.push_str(" This period is not confirmed by anyone.");
    }
    Ok(out)
}

fn collect_id_map(inv: &Value, section: &str) -> Result<PyMap, String> {
    let iterable = match attr_get(inv, section)? {
        Some(value) => value,
        None => Value::Array(Vec::new()),
    };
    let mut map = PyMap::new();
    for item in iterate(&iterable)? {
        let id = subscript(&item, "id")?;
        map.insert(id, item)?;
    }
    Ok(map)
}

fn collect_entries(schedule: &Value) -> Result<PyMap, String> {
    let categories = subscript(schedule, "categories")?;
    let mut map = PyMap::new();
    for entry in iterate(&categories)? {
        let category = subscript(&entry, "category")?;
        map.insert(category, entry)?;
    }
    Ok(map)
}

/// Port of `compare` (`src/evidex/retention.py:121`).
pub fn compare(schedule: Value, inv: Value) -> Result<Vec<Value>, String> {
    let stores = collect_id_map(&inv, "stores")?;
    let cats = collect_id_map(&inv, "data_categories")?;
    let entries = collect_entries(&schedule)?;
    let mut rows: Vec<Value> = Vec::new();
    for (cid, cat) in &cats.entries {
        let Some(entry) = entries.get(cid)? else {
            let mut row = Map::new();
            row.insert("category".to_string(), cid.clone());
            row.insert("store".to_string(), Value::Null);
            row.insert("state".to_string(), text("not_scheduled"));
            row.insert("period_days".to_string(), Value::Null);
            rows.push(Value::Object(row));
            continue;
        };
        let sid_source = match attr_get(cat, "stores")? {
            Some(value) if truthy(&value) => iterate(&value)?,
            _ => vec![Value::Null],
        };
        for sid in sid_source {
            let store = if truthy(&sid) {
                stores.get(&sid)?
            } else {
                None
            };
            let ttl = match &store {
                Some(value) if truthy(value) => attr_get(value, "ttl_days")?.unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let lock = match &store {
                Some(value) if truthy(value) => {
                    attr_get(value, "erasure_lock")?.unwrap_or(Value::Null)
                }
                _ => Value::Null,
            };
            let starts = subscript(&entry, "starts")?;
            let state = if !py_eq(&starts, &text("collection")) {
                "different_start"
            } else {
                let period = subscript(&entry, "period_days")?;
                if kind(&ttl) == Kind::None {
                    "no_expiry_seen"
                } else if py_eq(&ttl, &period) {
                    "matches"
                } else if py_gt(&ttl, &period)? {
                    "expiry_longer"
                } else {
                    "expiry_shorter"
                }
            };
            let period = subscript(&entry, "period_days")?;
            let lock_kind = lock_state(&lock, &period)?;
            let lock_days = if truthy(&lock) {
                attr_get(&lock, "days")?.unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let conflict = matches!(
                lock_kind.as_deref(),
                Some("longer_than_period" | "legal_hold")
            );
            let exceptions = subscript(&entry, "erasure_exceptions")?;
            let confirmed_by = subscript(&entry, "confirmed_by")?;
            let text_value = say(cid, &sid, state, &entry, &ttl, lock_kind.as_deref(), &lock)?;
            let mut row = Map::new();
            row.insert("category".to_string(), cid.clone());
            row.insert("store".to_string(), sid.clone());
            row.insert("state".to_string(), text(state));
            row.insert("period_days".to_string(), period);
            row.insert("starts".to_string(), starts);
            row.insert("ttl_days".to_string(), ttl);
            row.insert(
                "lock".to_string(),
                lock_kind.map_or(Value::Null, Value::String),
            );
            row.insert("lock_days".to_string(), lock_days);
            row.insert("erasure_conflict".to_string(), Value::Bool(conflict));
            row.insert(
                "exceptions_named".to_string(),
                Value::Bool(truthy(&exceptions)),
            );
            row.insert("confirmed".to_string(), Value::Bool(truthy(&confirmed_by)));
            row.insert("text".to_string(), Value::String(text_value));
            rows.push(Value::Object(row));
        }
    }
    for (cid, entry) in &entries.entries {
        if !cats.contains_key(cid)? {
            let period = subscript(entry, "period_days")?;
            let mut row = Map::new();
            row.insert("category".to_string(), cid.clone());
            row.insert("store".to_string(), Value::Null);
            row.insert("state".to_string(), text("not_in_inventory"));
            row.insert("period_days".to_string(), period);
            row.insert(
                "text".to_string(),
                Value::String(format!(
                    "The schedule names {}, but the inventory holds no such data category.",
                    py_str(cid)
                )),
            );
            rows.push(Value::Object(row));
        }
    }
    for row in rows.iter_mut() {
        if let Value::Object(map) = row
            && !map.contains_key("text")
        {
            let category = map.get("category").cloned().unwrap_or(Value::Null);
            map.insert(
                "text".to_string(),
                Value::String(format!(
                    "{} has no period in the confirmed schedule.",
                    py_str(&category)
                )),
            );
        }
    }
    Ok(rows)
}

fn pairs_set(pairs: &mut Vec<(Value, Value)>, key: Value, value: Value) -> Result<(), String> {
    hash_check(&key)?;
    match pairs.iter().position(|(k, _)| py_eq(k, &key)) {
        Some(index) => pairs[index].1 = value,
        None => pairs.push((key, value)),
    }
    Ok(())
}

fn pairs_position(pairs: &[(Value, Value)], key: &Value) -> Result<Option<usize>, String> {
    hash_check(key)?;
    Ok(pairs.iter().position(|(k, _)| py_eq(k, key)))
}

#[derive(Clone, Copy)]
enum ReportShape {
    Plain,
    WrappedObject,
    DictMarker,
}

fn report_shape(report: &Value) -> Option<ReportShape> {
    if kind(report) != Kind::Dict {
        return None;
    }
    let Value::Object(map) = report else {
        return None;
    };
    if map.len() == 1 {
        if map.get("$object").is_some_and(Value::is_object) {
            return Some(ReportShape::WrappedObject);
        }
        if map.get("$dict").is_some_and(Value::is_array) {
            return Some(ReportShape::DictMarker);
        }
    }
    Some(ReportShape::Plain)
}

fn keys_to_map(pairs: &[(Value, Value)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, value) in pairs {
        let name = decoded_str(key).unwrap_or_else(|| py_str(key));
        map.insert(name, value.clone());
    }
    map
}

fn rebuild_report(shape: ReportShape, pairs: &[(Value, Value)]) -> Value {
    match shape {
        ReportShape::Plain => Value::Object(keys_to_map(pairs)),
        ReportShape::WrappedObject => {
            let mut outer = Map::new();
            outer.insert("$object".to_string(), Value::Object(keys_to_map(pairs)));
            Value::Object(outer)
        }
        ReportShape::DictMarker => {
            let entries = pairs
                .iter()
                .map(|(k, v)| Value::Array(vec![k.clone(), v.clone()]))
                .collect();
            let mut outer = Map::new();
            outer.insert("$dict".to_string(), Value::Array(entries));
            Value::Object(outer)
        }
    }
}

fn dict_set(value: &mut Value, key: &str, new_value: Value) -> Result<(), String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(value)
        ));
    }
    let key_value = text(key);
    let Value::Object(map) = value else {
        return Err("TypeError: 'dict' object does not support item assignment".to_string());
    };
    if map.len() == 1 {
        if map.get("$object").is_some_and(Value::is_object)
            && let Some(Value::Object(inner)) = map.get_mut("$object")
        {
            inner.insert(key.to_string(), new_value);
            return Ok(());
        }
        if map.get("$dict").is_some_and(Value::is_array)
            && let Some(Value::Array(pairs)) = map.get_mut("$dict")
        {
            for pair in pairs.iter_mut() {
                if let Some(arr) = pair.as_array_mut()
                    && arr.len() == 2
                    && py_eq(&arr[0], &key_value)
                {
                    arr[1] = new_value;
                    return Ok(());
                }
            }
            pairs.push(Value::Array(vec![key_value, new_value]));
            return Ok(());
        }
    }
    map.insert(key.to_string(), new_value);
    Ok(())
}

fn dict_get_mut<'a>(value: &'a mut Value, key: &str) -> Result<Option<&'a mut Value>, String> {
    if kind(value) != Kind::Dict {
        return Ok(None);
    }
    let Value::Object(map) = value else {
        return Ok(None);
    };
    let wrapped_object = map.len() == 1 && map.get("$object").is_some_and(Value::is_object);
    let dict_marker = map.len() == 1 && map.get("$dict").is_some_and(Value::is_array);
    if wrapped_object {
        if let Some(Value::Object(inner)) = map.get_mut("$object") {
            return Ok(inner.get_mut(key));
        }
        return Ok(None);
    }
    if dict_marker {
        let key_value = text(key);
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            for pair in pairs.iter_mut() {
                let matches = pair
                    .as_array()
                    .is_some_and(|arr| arr.len() == 2 && py_eq(&arr[0], &key_value));
                if matches && let Some(arr) = pair.as_array_mut() {
                    return Ok(Some(&mut arr[1]));
                }
            }
        }
        return Ok(None);
    }
    Ok(map.get_mut(key))
}

fn apply_finding(finding: &mut Value, notes: &[Value]) -> Result<(), String> {
    let core = attr_get(finding, "core_obligation")?.unwrap_or(Value::Null);
    if !py_eq(&core, &text("retention")) || notes.is_empty() {
        return Ok(());
    }
    if attr_get(finding, "review_reasons")?.is_none() {
        dict_set(finding, "review_reasons", Value::Array(Vec::new()))?;
    }
    let Some(target) = dict_get_mut(finding, "review_reasons")? else {
        return Ok(());
    };
    if kind(target) != Kind::List {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'extend'",
            type_name(target)
        ));
    }
    let Value::Array(items) = target else {
        return Err("TypeError: 'list' object expected".to_string());
    };
    for note in notes {
        if !contains(items, note) {
            items.push(note.clone());
        }
    }
    Ok(())
}

fn apply_findings(findings: &mut Value, notes: &[Value]) -> Result<(), String> {
    match kind(findings) {
        Kind::List => {
            if let Value::Array(items) = findings {
                for finding in items.iter_mut() {
                    apply_finding(finding, notes)?;
                }
            }
            Ok(())
        }
        Kind::Tuple | Kind::Set => {
            let marker = if kind(findings) == Kind::Tuple {
                "$tuple"
            } else {
                "$set"
            };
            if let Value::Object(map) = findings
                && let Some(Value::Array(items)) = map.get_mut(marker)
            {
                for finding in items.iter_mut() {
                    apply_finding(finding, notes)?;
                }
            }
            Ok(())
        }
        Kind::Dict => {
            let pairs = dict_pairs(findings).unwrap_or_default();
            for (key, _) in &pairs {
                let _ = attr_get(key, "core_obligation")?;
            }
            Ok(())
        }
        Kind::Str => {
            let value = decoded_str(findings).unwrap_or_default();
            if let Some(first) = value.chars().next() {
                let _ = attr_get(&Value::String(first.to_string()), "core_obligation")?;
            }
            Ok(())
        }
        Kind::Bytes => {
            let value = decoded_bytes(findings).unwrap_or_default();
            if let Some(first) = value.first() {
                let _ = attr_get(&Value::Number((*first).into()), "core_obligation")?;
            }
            Ok(())
        }
        _ => Err(format!(
            "TypeError: '{}' object is not iterable",
            type_name(findings)
        )),
    }
}

/// Port of `apply_schedule` (`src/evidex/retention.py:207`).
///
/// The original changes `report` in place.
pub fn apply_schedule(report: &mut Value, schedule: Value, inv: Value) -> Result<Value, String> {
    let rows = compare(schedule, inv)?;
    let Some(shape) = report_shape(report) else {
        return Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(report)
        ));
    };
    let mut pairs = dict_pairs(report).unwrap_or_default();
    let outcome = (|| -> Result<(), String> {
        pairs_set(
            &mut pairs,
            text("retention_schedule"),
            Value::Array(rows.clone()),
        )?;
        let mut notes: Vec<Value> = Vec::new();
        for row in &rows {
            let state = subscript(row, "state")?;
            let mut concern = false;
            for name in ["expiry_longer", "no_expiry_seen", "not_scheduled"] {
                if py_eq(&state, &text(name)) {
                    concern = true;
                    break;
                }
            }
            let selected =
                concern || truthy(&attr_get(row, "erasure_conflict")?.unwrap_or(Value::Null)) || {
                    let lock = attr_get(row, "lock")?.unwrap_or(Value::Null);
                    py_eq(&lock, &text("length_unknown"))
                };
            if selected {
                notes.push(subscript(row, "text")?);
            }
        }
        let findings_key = text("findings");
        let Some(index) = pairs_position(&pairs, &findings_key)? else {
            return Err("KeyError: 'findings'".to_string());
        };
        apply_findings(&mut pairs[index].1, &notes)?;
        Ok(())
    })();
    *report = rebuild_report(shape, &pairs);
    outcome?;
    Ok(report.clone())
}

/// Port of `summary_lines` (`src/evidex/retention.py:223`).
pub fn summary_lines(rows: Value) -> Result<Vec<String>, String> {
    let rows = iterate(&rows)?;
    let mut counts: Vec<(Value, u64)> = Vec::new();
    for row in &rows {
        let state = subscript(row, "state")?;
        hash_check(&state)?;
        match counts.iter().position(|(key, _)| py_eq(key, &state)) {
            Some(index) => counts[index].1 += 1,
            None => counts.push((state, 1)),
        }
    }
    let mut parts: Vec<String> = Vec::new();
    for (state, count) in &counts {
        if kind(state) != Kind::Str {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'replace'",
                type_name(state)
            ));
        }
        let name = decoded_str(state).unwrap_or_default().replace('_', " ");
        parts.push(format!("{count} {name}"));
    }
    let line = parts.join(", ");
    let mut out = vec![format!("retention schedule: {line}")];
    let mut conflicts: u64 = 0;
    for row in &rows {
        let conflict = attr_get(row, "erasure_conflict")?.unwrap_or(Value::Null);
        if truthy(&conflict) {
            conflicts += 1;
        }
    }
    if conflicts != 0 {
        out.push(format!(
            "retention schedule: {conflicts} store(s) refuse deletion longer than the period"
        ));
    }
    Ok(out)
}
