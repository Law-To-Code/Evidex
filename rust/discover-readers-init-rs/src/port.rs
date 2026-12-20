//! The Rust port of `src/evidex/discover/readers/__init__.py`.
//!
//! `walk`, `problem` and `inside` stay in Python: they walk and resolve the filesystem
//! (`pathlib`, `os.walk`) or take an `Exception`. `scan_entry` is the pure part: it only
//! reads its arguments and builds a dict, so it is ported here. `held_something` arrives as
//! the `$set` marker the bridge writes for a Python set.

#![forbid(unsafe_code)]

use pycompat::{Kind, contains, decoded_str, dict_get, kind, sequence, type_name};
use serde_json::{Value, json};

const HELD_NOTHING_SHOWN: usize = 20;

/// `name in held` with Python's container and error rules.
fn holds(held: &Value, name: &str) -> Result<bool, String> {
    match kind(held) {
        Kind::Dict => Ok(dict_get(held, name).is_some()),
        Kind::List | Kind::Tuple | Kind::Set => Ok(contains(
            &sequence(held).unwrap_or_default(),
            &Value::String(name.to_string()),
        )),
        Kind::Str => Ok(decoded_str(held).unwrap_or_default().contains(name)),
        Kind::Bytes => Err("TypeError: a bytes-like object is required, not 'str'".to_string()),
        _ => Err(format!(
            "TypeError: argument of type '{}' is not a container or iterable",
            type_name(held)
        )),
    }
}

/// Port of `scan_entry` (`src/evidex/discover/readers/__init__.py:182`).
pub fn scan_entry(
    reader: String,
    unit: String,
    read: Vec<String>,
    held_something: Value,
    failed: i64,
) -> Result<Value, String> {
    let mut empty = Vec::new();
    for name in &read {
        if !holds(&held_something, name)? {
            empty.push(Value::String(name.clone()));
        }
    }
    Ok(json!({
        "reader": reader,
        "unit": unit,
        "read": read.len(),
        "held_nothing": empty.len(),
        "held_nothing_examples": empty.into_iter().take(HELD_NOTHING_SHOWN).collect::<Vec<_>>(),
        "failed": failed,
    }))
}
