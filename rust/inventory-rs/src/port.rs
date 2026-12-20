//! The Rust port of `src/evidex/inventory/__init__.py`.
//!
//! `reference_errors` checks ids and cross-references; `validate_inventory` and
//! `load_inventory` stay in Python (the PyYAML decision is pending).

#![forbid(unsafe_code)]

use pycompat::{attr_get, contains, iterate, py_repr, py_str, subscript, truthy};
use serde_json::Value;

const SECTIONS: [&str; 6] = [
    "data_subjects",
    "data_categories",
    "stores",
    "flows",
    "purposes",
    "automated_decisions",
];

/// `inv.get(key, []) or []`, iterated.
fn items(inv: &Value, key: &str) -> Result<Vec<Value>, String> {
    match attr_get(inv, key)?.filter(truthy) {
        Some(value) => iterate(&value),
        None => Ok(Vec::new()),
    }
}

/// `{item["id"] for item in items}`, kept as a list with Python equality.
fn id_set(items: &[Value]) -> Result<Vec<Value>, String> {
    let mut ids: Vec<Value> = Vec::new();
    for item in items {
        let id = subscript(item, "id")?;
        if !contains(&ids, &id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Port of `reference_errors` (`src/evidex/inventory/__init__.py:14`).
pub fn reference_errors(inv: Value) -> Result<Vec<String>, String> {
    let mut errors = Vec::new();
    for section in SECTIONS {
        let mut seen: Vec<Value> = Vec::new();
        for item in items(&inv, section)? {
            let id = attr_get(&item, "id")?.unwrap_or(Value::Null);
            if contains(&seen, &id) {
                let raw = subscript(&item, "id")?;
                errors.push(format!("{section}: duplicate id {}", py_repr(&raw)));
            }
            if !contains(&seen, &id) {
                seen.push(id);
            }
        }
    }
    let stores = id_set(&items(&inv, "stores")?)?;
    let categories = id_set(&items(&inv, "data_categories")?)?;
    for cat in items(&inv, "data_categories")? {
        for sid in items(&cat, "stores")? {
            if !contains(&stores, &sid) {
                errors.push(format!(
                    "data_categories/{}: unknown store {}",
                    py_str(&subscript(&cat, "id")?),
                    py_repr(&sid)
                ));
            }
        }
    }
    for flow in items(&inv, "flows")? {
        for cid in items(&flow, "data_categories")? {
            if !contains(&categories, &cid) {
                errors.push(format!(
                    "flows/{}: unknown data category {}",
                    py_str(&subscript(&flow, "id")?),
                    py_repr(&cid)
                ));
            }
        }
    }
    for purpose in items(&inv, "purposes")? {
        for cid in items(&purpose, "data_categories")? {
            if !contains(&categories, &cid) {
                errors.push(format!(
                    "purposes/{}: unknown data category {}",
                    py_str(&subscript(&purpose, "id")?),
                    py_repr(&cid)
                ));
            }
        }
    }
    Ok(errors)
}
