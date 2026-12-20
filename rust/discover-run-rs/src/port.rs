//! The Rust port of `src/evidex/discover/run.py`.
//!
//! `discover` stays in Python (it orchestrates filesystem, PostgreSQL and site readers,
//! YAML answer files and inventory validation) and `make_detector` stays in Python (it
//! returns a kept detector class instance). `unmatched_databases` is a pure dict function.

#![forbid(unsafe_code)]

use pycompat::{attr_get, iterate, py_eq, subscript, truthy};
use serde_json::{Map, Value, json};

fn empty_dict() -> Value {
    Value::Object(Map::new())
}

/// Port of `unmatched_databases` (`src/evidex/discover/run.py:125`).
pub fn unmatched_databases(inv: Value) -> Result<Value, String> {
    let mut read: Vec<Value> = Vec::new();
    let mut infra: Vec<Value> = Vec::new();
    let stores = attr_get(&inv, "stores")?.unwrap_or_else(|| Value::Array(Vec::new()));
    let relational = Value::String("relational_database".to_string());
    for store in iterate(&stores)? {
        let store_type = attr_get(&store, "type")?;
        if !store_type
            .as_ref()
            .is_some_and(|value| py_eq(value, &relational))
        {
            continue;
        }
        let provenance = match attr_get(&store, "provenance")? {
            Some(value) if truthy(&value) => value,
            _ => empty_dict(),
        };
        let source = attr_get(&provenance, "source")?;
        let id = subscript(&store, "id")?;
        let iac = Value::String("iac".to_string());
        if source.as_ref().is_some_and(|value| py_eq(value, &iac)) {
            infra.push(id);
        } else {
            read.push(id);
        }
    }
    if read.is_empty() || infra.is_empty() {
        return Ok(json!({"$tuple": [[], []]}));
    }
    Ok(json!({"$tuple": [read, infra]}))
}
