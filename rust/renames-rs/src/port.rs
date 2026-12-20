//! The Rust port of `src/evidex/renames.py`.
//!
//! Renamed rule ids: an old id keeps working, with a warning, and is never reused. Arguments
//! arrive as rust-anything's tagged JSON values; `pycompat` decodes them to Python types,
//! including `$date`/`$datetime`/`$time` values that YAML loads as `datetime` objects.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, contains, decoded_str, iterate, kind, py_repr, py_str, subscript, truthy,
    type_name,
};
use serde_json::{Map, Value};

fn tuple2(first: Value, second: Value) -> Value {
    let mut map = Map::new();
    map.insert("$tuple".to_string(), Value::Array(vec![first, second]));
    Value::Object(map)
}

/// Port of `pack_renames` (`src/evidex/renames.py:24`).
pub fn pack_renames(pack: Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let Some(renamed) = attr_get(&pack, "renamed_rules")?.filter(truthy) else {
        return Ok(out);
    };
    for entry in iterate(&renamed)? {
        let law = subscript(&subscript(&pack, "pack")?, "id")?;
        let from = subscript(&entry, "from")?;
        let to = subscript(&entry, "to")?;
        let date = subscript(&entry, "date")?;
        let mut row = Map::new();
        row.insert("law".to_string(), law);
        row.insert("from".to_string(), from);
        row.insert("to".to_string(), to);
        row.insert("date".to_string(), Value::String(py_str(&date)));
        if let Some(reason) = attr_get(&entry, "reason")?.filter(truthy) {
            row.insert("reason".to_string(), reason);
        }
        out.push(Value::Object(row));
    }
    Ok(out)
}

/// Port of `rename_errors` (`src/evidex/renames.py:35`).
pub fn rename_errors(pack: Value) -> Result<Vec<String>, String> {
    let pid_value = subscript(&subscript(&pack, "pack")?, "id")?;
    let mut current = Vec::new();
    for rule in iterate(&subscript(&pack, "rules")?)? {
        current.push(subscript(&rule, "id")?);
    }
    let mut errors = Vec::new();
    let mut seen: Vec<Value> = Vec::new();
    if let Some(renamed) = attr_get(&pack, "renamed_rules")?.filter(truthy) {
        for entry in iterate(&renamed)? {
            let old = subscript(&entry, "from")?;
            let new = subscript(&entry, "to")?;
            for (which, rid) in [("from", &old), ("to", &new)] {
                if kind(&pid_value) != Kind::Str {
                    return Err(format!(
                        "TypeError: can only concatenate str (not \"{}\") to str",
                        type_name(&pid_value)
                    ));
                }
                let prefix = format!("{}/", decoded_str(&pid_value).unwrap_or_default());
                if kind(rid) != Kind::Str {
                    return Err(format!(
                        "AttributeError: '{}' object has no attribute 'startswith'",
                        type_name(rid)
                    ));
                }
                let rid_text = decoded_str(rid).unwrap_or_default();
                if !rid_text.starts_with(&prefix) {
                    errors.push(format!(
                        "renamed_rules: {which} {} must start with {prefix}",
                        py_repr(rid)
                    ));
                }
            }
            if contains(&current, &old) {
                errors.push(format!(
                    "renamed_rules: {} is still a rule, so it cannot be renamed; never reuse an old id",
                    py_str(&old)
                ));
            }
            if !contains(&current, &new) {
                errors.push(format!(
                    "renamed_rules: {} is renamed to {}, which is not a rule in this pack",
                    py_str(&old),
                    py_str(&new)
                ));
            }
            if contains(&seen, &old) {
                errors.push(format!("renamed_rules: {} is renamed twice", py_str(&old)));
            }
            seen.push(old);
        }
    }
    Ok(errors)
}

/// Port of `renames_in` (`src/evidex/renames.py:57`).
pub fn renames_in(report: Value) -> Result<Value, String> {
    let mut entries: Vec<(Value, Value)> = Vec::new();
    if let Some(renamed) = attr_get(&report, "renamed_rules")?.filter(truthy) {
        for entry in iterate(&renamed)? {
            entries.push((subscript(&entry, "from")?, entry));
        }
    }
    if entries.iter().all(|(key, _)| kind(key) == Kind::Str) {
        let mut map = Map::new();
        for (key, value) in entries {
            map.insert(decoded_str(&key).unwrap_or_default(), value);
        }
        Ok(Value::Object(map))
    } else {
        let pairs: Vec<Value> = entries
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut map = Map::new();
        map.insert("$dict".to_string(), Value::Array(pairs));
        Ok(Value::Object(map))
    }
}

/// Port of `warning` (`src/evidex/renames.py:62`).
pub fn warning(entry: Value) -> Result<String, String> {
    let from = py_str(&subscript(&entry, "from")?);
    let to = py_str(&subscript(&entry, "to")?);
    let date = py_str(&subscript(&entry, "date")?);
    let to_again = py_str(&subscript(&entry, "to")?);
    Ok(format!(
        "rule {from} was renamed to {to} on {date}; the record still uses the old id, so update it to {to_again}"
    ))
}

/// Port of `resolve` (`src/evidex/renames.py:69`).
pub fn resolve(report: Value, rule_id: String) -> Result<Value, String> {
    let mut rows = Vec::new();
    for finding in iterate(&subscript(&report, "findings")?)? {
        rows.push(subscript(&finding, "rule_id")?);
    }
    let wanted = Value::String(rule_id.clone());
    if contains(&rows, &wanted) {
        return Ok(tuple2(Value::String(rule_id), Value::Null));
    }
    let renames = renames_in(report)?;
    if let Some(entry) = attr_get(&renames, &rule_id)?.filter(truthy) {
        let to = subscript(&entry, "to")?;
        if contains(&rows, &to) {
            return Ok(tuple2(to, entry));
        }
    }
    Ok(tuple2(Value::String(rule_id), Value::Null))
}
