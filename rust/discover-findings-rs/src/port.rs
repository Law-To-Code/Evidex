//! The Rust port of `src/evidex/discover/findings.py`.
//!
//! `add_findings` stays in Python (it calls `by_name`, whose catalogue is loaded from YAML,
//! and consumes the readers.Findings dataclass). `tables_by_category` is a pure dict/regex
//! function over tagged JSON values; its table names and category sets are returned as plain
//! JSON with `$set` markers.

#![forbid(unsafe_code)]

use pycompat::{Kind, attr_get, decoded_str, iterate, kind, py_eq, subscript, type_name};
use serde_json::{Map, Value};

/// Python's `str.strip()` whitespace: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Match `\((?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)\.[A-Za-z0-9_]+\)\s*$` at the end of `locator`
/// and return group 1 (the table name, not yet lower-cased).
fn table_in_locator(locator: &str) -> Option<String> {
    let trimmed = locator.trim_end_matches(py_space);
    let chars: Vec<char> = trimmed.strip_suffix(')')?.chars().collect();
    let mut i = chars.len();
    let column_end = i;
    while i > 0 && is_word(chars[i - 1]) {
        i -= 1;
    }
    if i == column_end || i == 0 || chars[i - 1] != '.' {
        return None;
    }
    i -= 1;
    let table_end = i;
    while i > 0 && is_word(chars[i - 1]) {
        i -= 1;
    }
    if i == table_end || i == 0 {
        return None;
    }
    let table_start = i;
    if chars[i - 1] == '(' {
        return Some(chars[table_start..table_end].iter().collect());
    }
    if chars[i - 1] != '.' {
        return None;
    }
    i -= 1;
    let schema_end = i;
    while i > 0 && is_word(chars[i - 1]) {
        i -= 1;
    }
    if i == schema_end || i == 0 || chars[i - 1] != '(' {
        return None;
    }
    Some(chars[table_start..table_end].iter().collect())
}

fn sort_key(value: &Value) -> String {
    if kind(value) == Kind::Str {
        decoded_str(value).unwrap_or_default()
    } else {
        pycompat::py_repr(value)
    }
}

/// Port of `tables_by_category` (`src/evidex/discover/findings.py:77`).
pub fn tables_by_category(inv: Value) -> Result<Value, String> {
    let mut out: Vec<(String, Vec<Value>)> = Vec::new();
    let categories = attr_get(&inv, "data_categories")?.unwrap_or_else(|| Value::Array(Vec::new()));
    for cat in iterate(&categories)? {
        let evidence = attr_get(&cat, "evidence")?.unwrap_or_else(|| Value::Array(Vec::new()));
        for ev in iterate(&evidence)? {
            let locator = attr_get(&ev, "locator")?.unwrap_or_else(|| Value::String(String::new()));
            if kind(&locator) != Kind::Str {
                return Err(format!(
                    "TypeError: expected string or bytes-like object, got '{}'",
                    type_name(&locator)
                ));
            }
            let text = decoded_str(&locator).unwrap_or_default();
            let Some(table) = table_in_locator(&text) else {
                continue;
            };
            let source = attr_get(&ev, "source")?;
            let schema = Value::String("schema".to_string());
            let code = Value::String("code".to_string());
            let source_ok = source
                .as_ref()
                .is_some_and(|value| py_eq(value, &schema) || py_eq(value, &code));
            if !source_ok {
                continue;
            }
            let id = subscript(&cat, "id")?;
            if matches!(kind(&id), Kind::List | Kind::Dict | Kind::Set) {
                return Err(format!("TypeError: unhashable type: '{}'", type_name(&id)));
            }
            let table = table.to_lowercase();
            match out.iter_mut().find(|(name, _)| *name == table) {
                Some((_, items)) => {
                    if !items.iter().any(|item| py_eq(item, &id)) {
                        items.push(id);
                    }
                }
                None => out.push((table, vec![id])),
            }
        }
    }
    let mut map = Map::new();
    for (table, mut items) in out {
        items.sort_by_key(sort_key);
        let mut set = Map::new();
        set.insert("$set".to_string(), Value::Array(items));
        map.insert(table, Value::Object(set));
    }
    Ok(Value::Object(map))
}
