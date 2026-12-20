//! The Rust port of `src/evidex/imports.py`.
//!
//! `read_sarif`, `load_imports`, `save`, `merge` and `link` stay in Python: `read_sarif`
//! reads and validates a SARIF file from the filesystem, `load_imports` reads YAML through
//! `_records.read_record_file`, `save` writes YAML, and `merge`/`link` take `datetime.date`
//! arguments that the generated PyO3 binding rejects with
//! `TypeError: unsupported argument type date`. The ported functions reproduce Python's dict
//! semantics through `pycompat`; `apply_imports` calls the `renames-rs` port of
//! `renames.resolve`.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, contains, decoded_str, dict_get, iterate, kind, py_eq, sequence, subscript,
    truthy, type_name,
};
use serde_json::{Map, Value};

fn unhashable_type(value: &Value) -> Option<String> {
    match kind(value) {
        Kind::List => Some("list".to_string()),
        Kind::Dict => Some("dict".to_string()),
        Kind::Set => Some("set".to_string()),
        Kind::Tuple => sequence(value)
            .unwrap_or_default()
            .iter()
            .find_map(unhashable_type),
        _ => None,
    }
}

fn hash_check(value: &Value, context: &str) -> Result<(), String> {
    match unhashable_type(value) {
        Some(name) => Err(format!(
            "TypeError: cannot use '{}' as a {context} (unhashable type: '{name}')",
            type_name(value)
        )),
        None => Ok(()),
    }
}

fn is_object_wrapper(map: &Map<String, Value>) -> bool {
    map.len() == 1 && map.get("$object").is_some_and(Value::is_object)
}

fn is_dict_marker(map: &Map<String, Value>) -> bool {
    map.len() == 1 && map.contains_key("$dict")
}

/// A mutable Python dict entry, for plain maps, `$object` wrappers and `$dict` pair lists.
fn dict_entry_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    let Value::Object(map) = value else {
        return None;
    };
    if is_dict_marker(map) {
        let wanted = Value::String(key.to_string());
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            for pair in pairs.iter_mut() {
                if let Value::Array(kv) = pair
                    && kv.len() == 2
                    && py_eq(&kv[0], &wanted)
                {
                    return Some(&mut kv[1]);
                }
            }
        }
        return None;
    }
    if is_object_wrapper(map) {
        return match map.get_mut("$object") {
            Some(Value::Object(inner)) => inner.get_mut(key),
            _ => None,
        };
    }
    map.get_mut(key)
}

/// `value[key] = item` on a Python dict; false when `value` is not a dict.
fn dict_set_mut(value: &mut Value, key: &str, item: Value) -> bool {
    let Value::Object(map) = value else {
        return false;
    };
    if is_dict_marker(map) {
        let wanted = Value::String(key.to_string());
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            for pair in pairs.iter_mut() {
                if let Value::Array(kv) = pair
                    && kv.len() == 2
                    && py_eq(&kv[0], &wanted)
                {
                    kv[1] = item;
                    return true;
                }
            }
            pairs.push(Value::Array(vec![wanted, item]));
        }
        return true;
    }
    if is_object_wrapper(map)
        && let Some(Value::Object(inner)) = map.get_mut("$object")
    {
        inner.insert(key.to_string(), item);
        return true;
    }
    map.insert(key.to_string(), item);
    true
}

fn setdefault_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    if kind(value) != Kind::Dict {
        return None;
    }
    if dict_entry_mut(value, key).is_none() {
        dict_set_mut(value, key, Value::Array(Vec::new()));
    }
    dict_entry_mut(value, key)
}

fn sequence_entry_mut(value: &mut Value, index: usize) -> Option<&mut Value> {
    match value {
        Value::Array(items) => items.get_mut(index),
        Value::Object(map) if map.len() == 1 && map.contains_key("$tuple") => {
            match map.get_mut("$tuple") {
                Some(Value::Array(items)) => items.get_mut(index),
                _ => None,
            }
        }
        _ => None,
    }
}

const SHOWN: [&str; 10] = [
    "id",
    "tool",
    "tool_rule",
    "message",
    "location",
    "level",
    "linked_by",
    "role",
    "linked_on",
    "note",
];

/// Port of `new_file` (`src/evidex/imports.py:152`).
pub fn new_file() -> Result<Value, String> {
    let mut map = Map::new();
    map.insert("evidex_imports".to_string(), Value::Number(1.into()));
    map.insert("items".to_string(), Value::Array(Vec::new()));
    Ok(Value::Object(map))
}

/// Port of `unlink` (`src/evidex/imports.py:226`).
///
/// The original changes the matching item in `doc` in place and returns it.
pub fn unlink(doc: &mut Value, fid: String) -> Result<Value, String> {
    let items = iterate(&subscript(doc, "items")?)?;
    let wanted = Value::String(fid.clone());
    let mut found = None;
    for (index, item) in items.iter().enumerate() {
        if py_eq(&subscript(item, "id")?, &wanted) {
            found = Some(index);
            break;
        }
    }
    let Some(index) = found else {
        return Err(format!(
            "evidex._records.RecordError: no imported finding has the id {fid}"
        ));
    };
    if kind(&items[index]) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'update'",
            type_name(&items[index])
        ));
    }
    let items_value =
        dict_entry_mut(doc, "items").ok_or_else(|| "TypeError: items is not a list".to_string())?;
    let item = sequence_entry_mut(items_value, index)
        .ok_or_else(|| "TypeError: items is not a list".to_string())?;
    dict_set_mut(item, "status", Value::String("candidate".to_string()));
    for key in ["linked_to", "linked_by", "role", "linked_on"] {
        dict_set_mut(item, key, Value::Null);
    }
    Ok(item.clone())
}

/// `resolve(report, rule_id)` from `renames.py`, as `(id, rename entry)`.
///
/// The Python function accepts any hashable value: dict/set contexts hash `rule_id`, the
/// `rule_id` rows and rename keys recursively (so a tuple holding a list is unhashable).
fn resolve_pair(report: &Value, linked: &Value) -> Result<(Value, Value), String> {
    hash_check(linked, "set element")?;
    let mut rows = Vec::new();
    for finding in iterate(&subscript(report, "findings")?)? {
        let key = subscript(&finding, "rule_id")?;
        hash_check(&key, "set element")?;
        rows.push(key);
    }
    if contains(&rows, linked) {
        return Ok((linked.clone(), Value::Null));
    }
    let mut found = None;
    if let Some(renamed) = attr_get(report, "renamed_rules")?.filter(truthy) {
        for candidate in iterate(&renamed)? {
            let from = subscript(&candidate, "from")?;
            hash_check(&from, "dict key")?;
            if py_eq(&from, linked) {
                found = Some(candidate);
            }
        }
    }
    if let Some(entry) = found.filter(truthy) {
        let to = subscript(&entry, "to")?;
        hash_check(&to, "set element")?;
        if contains(&rows, &to) {
            return Ok((to, entry));
        }
    }
    if kind(linked) == Kind::Str
        && let Some(text) = decoded_str(linked)
    {
        let out = renames_rs::port::resolve(report.clone(), text)?;
        if let Some(parts) = sequence(&out)
            && parts.len() == 2
        {
            return Ok((parts[0].clone(), parts[1].clone()));
        }
    }
    Ok((linked.clone(), Value::Null))
}

/// Port of `apply_imports` (`src/evidex/imports.py:246`).
///
/// The original changes `report` in place: this port takes it by `&mut` and must leave it as
/// the original does. `record` keeps the arguments after each call and the output; `diff`
/// compares both.
pub fn apply_imports(report: &mut Value, doc: Value) -> Result<Value, String> {
    let findings = subscript(report, "findings")?;
    let finding_rows = iterate(&findings)?;
    let mut rows: Vec<(Value, usize)> = Vec::new();
    for (index, finding) in finding_rows.iter().enumerate() {
        let key = subscript(finding, "rule_id")?;
        hash_check(&key, "dict key")?;
        if let Some(existing) = rows.iter_mut().find(|(known, _)| py_eq(known, &key)) {
            existing.1 = index;
        } else {
            rows.push((key, index));
        }
    }
    let items = iterate(&subscript(&doc, "items")?)?;
    let linked_status = Value::String("linked".to_string());
    let mut unmatched: Vec<Value> = Vec::new();
    let mut renamed: Vec<Value> = Vec::new();
    let mut linked: u64 = 0;
    for item in &items {
        if !py_eq(&subscript(item, "status")?, &linked_status) {
            continue;
        }
        let linked_to = subscript(item, "linked_to")?;
        let (rid, entry) = resolve_pair(report, &linked_to)?;
        if truthy(&entry) {
            renamed.push(subscript(item, "id")?);
        }
        let Some((_, row_index)) = rows.iter().find(|(known, _)| py_eq(known, &rid)) else {
            unmatched.push(subscript(item, "id")?);
            continue;
        };
        let row_index = *row_index;
        linked += 1;
        let mut shown = Map::new();
        for key in SHOWN {
            if let Some(value) = attr_get(item, key)?
                && kind(&value) != Kind::None
            {
                shown.insert(key.to_string(), subscript(item, key)?);
            }
        }
        let in_last_import = !matches!(dict_get(item, "in_last_import"), Some(Value::Bool(false)));
        shown.insert("in_last_import".to_string(), Value::Bool(in_last_import));
        let findings =
            dict_entry_mut(report, "findings").ok_or_else(|| "KeyError: 'findings'".to_string())?;
        let row = sequence_entry_mut(findings, row_index)
            .ok_or_else(|| "TypeError: findings is not a list".to_string())?;
        if kind(row) != Kind::Dict {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'setdefault'",
                type_name(row)
            ));
        }
        let slot = setdefault_mut(row, "supporting_imports")
            .ok_or_else(|| "AttributeError: object has no attribute 'setdefault'".to_string())?;
        let entry = Value::Object(shown);
        match slot {
            Value::Array(list) => list.push(entry),
            other => {
                return Err(format!(
                    "AttributeError: '{}' object has no attribute 'append'",
                    type_name(other)
                ));
            }
        }
    }
    let candidate_status = Value::String("candidate".to_string());
    let mut candidates: u64 = 0;
    for item in &items {
        if py_eq(&subscript(item, "status")?, &candidate_status) {
            candidates += 1;
        }
    }
    let mut note = format!(
        "{linked} imported finding(s) are linked to a row and shown with it; they never change a result. {candidates} more wait for a person to link them."
    );
    if !unmatched.is_empty() {
        note.push_str(&format!(
            " {} are linked to a rule that is not in this report.",
            unmatched.len()
        ));
    }
    if !renamed.is_empty() {
        note.push_str(&format!(
            " {} are linked to an old rule id that the pack renamed; they are shown with the new rule. Link them again to the new id.",
            renamed.len()
        ));
    }
    let mut imported = Map::new();
    imported.insert("linked".to_string(), Value::Number(linked.into()));
    imported.insert("candidates".to_string(), Value::Number(candidates.into()));
    imported.insert(
        "linked_to_missing_rule".to_string(),
        Value::Array(unmatched),
    );
    imported.insert("linked_to_renamed_rule".to_string(), Value::Array(renamed));
    imported.insert("note".to_string(), Value::String(note));
    if !dict_set_mut(report, "imported_findings", Value::Object(imported)) {
        return Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(report)
        ));
    }
    Ok(report.clone())
}
