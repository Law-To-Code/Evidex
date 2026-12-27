//! Conservative inventory validation for native history commands.
//!
//! Returns Ok(Some(doc)) only when the document satisfies the bundled inventory schema and
//! reference rules; otherwise returns Ok(None) so the CLI falls back to Python for the exact
//! ValidationFailed message (Wave 2 replaces this with full native validation).

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use serde_json::Value;
use yaml_rs::load_document;

use crate::records::Result;

const COMMON_SCHEMA: &str = include_str!("../../../src/evidex/schemas/common.schema.json");
const INVENTORY_SCHEMA: &str = include_str!("../../../src/evidex/schemas/inventory.schema.json");

fn common_schema() -> &'static Value {
    static COMMON: OnceLock<Value> = OnceLock::new();
    COMMON.get_or_init(|| serde_json::from_str(COMMON_SCHEMA).expect("common schema"))
}

fn inventory_schema() -> &'static Value {
    static INVENTORY: OnceLock<Value> = OnceLock::new();
    INVENTORY.get_or_init(|| serde_json::from_str(INVENTORY_SCHEMA).expect("inventory schema"))
}

fn resolve_ref<'a>(reference: &str, root: &'a Value, common: &'a Value) -> Option<&'a Value> {
    let (file, pointer) = reference.split_once('#')?;
    let base = if file == "common.schema.json" {
        common
    } else if file.is_empty() {
        root
    } else {
        return None;
    };
    let mut current = base;
    for part in pointer.split('/').skip(1) {
        let key = part.replace("~1", "/").replace("~0", "~");
        current = current.get(key)?;
    }
    Some(current)
}

fn type_matches(kind: &str, value: &Value) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => match value {
            Value::Number(n) => n.is_i64() || n.is_u64(),
            _ => false,
        },
        _ => false,
    }
}

fn equal_json(a: &Value, b: &Value) -> bool {
    a == b
}

fn pattern_matches(pattern: &str, text: &str) -> Option<bool> {
    match pattern {
        "^[A-Z]{2}$" => Some(text.len() == 2 && text.bytes().all(|b| b.is_ascii_uppercase())),
        "^[a-z0-9][a-z0-9_.-]*$" => Some({
            let b = text.as_bytes();
            !b.is_empty()
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && b[1..].iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
                })
        }),
        _ => None,
    }
}

fn validate(schema: &Value, value: &Value, root: &Value, common: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    for key in obj.keys() {
        const KNOWN: &[&str] = &[
            "$id",
            "$schema",
            "$ref",
            "$defs",
            "title",
            "description",
            "type",
            "required",
            "properties",
            "additionalProperties",
            "items",
            "enum",
            "minLength",
            "minimum",
            "pattern",
            "format",
            "not",
        ];
        if !KNOWN.contains(&key.as_str()) {
            return false;
        }
    }
    if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
        let Some(target) = resolve_ref(reference, root, common) else {
            return false;
        };
        if !validate(target, value, root, common) {
            return false;
        }
    }
    if let Some(type_spec) = obj.get("type") {
        let ok = match type_spec {
            Value::String(kind) => type_matches(kind, value),
            Value::Array(kinds) => kinds
                .iter()
                .filter_map(Value::as_str)
                .any(|kind| type_matches(kind, value)),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    if let Some(Value::Array(variants)) = obj.get("enum")
        && !variants
            .iter()
            .any(|candidate| equal_json(candidate, value))
    {
        return false;
    }
    if let Some(required) = obj.get("required").and_then(Value::as_array) {
        let Some(value_obj) = value.as_object() else {
            return false;
        };
        for key in required {
            let Some(key) = key.as_str() else {
                return false;
            };
            if !value_obj.contains_key(key) {
                return false;
            }
        }
    }
    let properties = obj.get("properties").and_then(Value::as_object);
    if let (Some(properties), Some(value_obj)) = (properties, value.as_object()) {
        for (key, subschema) in properties {
            if let Some(field) = value_obj.get(key)
                && !validate(subschema, field, root, common)
            {
                return false;
            }
        }
    }
    if let Some(additional) = obj.get("additionalProperties")
        && let Some(value_obj) = value.as_object()
    {
        for (key, field) in value_obj {
            if properties.is_none_or(|p| !p.contains_key(key)) {
                match additional {
                    Value::Bool(false) => return false,
                    Value::Bool(true) => {}
                    subschema => {
                        if !validate(subschema, field, root, common) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    if let Some(items) = obj.get("items")
        && let Some(list) = value.as_array()
    {
        for item in list {
            if !validate(items, item, root, common) {
                return false;
            }
        }
    }
    if let Some(text) = value.as_str()
        && let Some(min_length) = obj.get("minLength").and_then(Value::as_u64)
        && (text.chars().count() as u64) < min_length
    {
        return false;
    }
    if let Some(minimum) = obj.get("minimum").and_then(Value::as_f64)
        && let Value::Number(number) = value
        && number.as_f64().is_some_and(|n| n < minimum)
    {
        return false;
    }
    if let Some(pattern) = obj.get("pattern").and_then(Value::as_str)
        && let Some(text) = value.as_str()
        && !matches!(pattern_matches(pattern, text), Some(true))
    {
        return false;
    }
    if let Some(fmt) = obj.get("format").and_then(Value::as_str)
        && let Some(text) = value.as_str()
    {
        match fmt {
            "iri" | "uri" => {
                let Some((scheme, rest)) = text.split_once(':') else {
                    return false;
                };
                let mut chars = scheme.chars();
                let valid_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                    && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                if !valid_scheme
                    || rest.is_empty()
                    || text.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    if let Some(not_schema) = obj.get("not")
        && validate(not_schema, value, root, common)
    {
        return false;
    }
    true
}

fn reference_errors(inv: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let get_list = |section: &str| -> Vec<&Value> {
        inv.get(section)
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    };
    for section in [
        "data_subjects",
        "data_categories",
        "stores",
        "flows",
        "purposes",
        "automated_decisions",
    ] {
        let mut seen: HashSet<String> = HashSet::new();
        for item in get_list(section) {
            let id = item
                .get("id")
                .map(crate::records::value_py_str)
                .unwrap_or_else(|| "None".to_string());
            if !seen.insert(id.clone()) {
                errors.push(format!("{section}: duplicate id {id:?}"));
            }
        }
    }
    let store_ids: HashSet<String> = get_list("stores")
        .iter()
        .filter_map(|s| s.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    let category_ids: HashSet<String> = get_list("data_categories")
        .iter()
        .filter_map(|c| c.get("id").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    for cat in get_list("data_categories") {
        let cid = cat.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some(stores) = cat.get("stores").and_then(Value::as_array) {
            for sid in stores {
                if let Some(sid) = sid.as_str()
                    && !store_ids.contains(sid)
                {
                    errors.push(format!("data_categories/{cid}: unknown store {sid:?}"));
                }
            }
        }
    }
    for flow in get_list("flows") {
        let fid = flow.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some(cats) = flow.get("data_categories").and_then(Value::as_array) {
            for cid in cats {
                if let Some(cid) = cid.as_str()
                    && !category_ids.contains(cid)
                {
                    errors.push(format!("flows/{fid}: unknown data category {cid:?}"));
                }
            }
        }
    }
    for purpose in get_list("purposes") {
        let pid = purpose.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some(cats) = purpose.get("data_categories").and_then(Value::as_array) {
            for cid in cats {
                if let Some(cid) = cid.as_str()
                    && !category_ids.contains(cid)
                {
                    errors.push(format!("purposes/{pid}: unknown data category {cid:?}"));
                }
            }
        }
    }
    errors
}

/// Validate an in-memory inventory against `inventory.schema.json` and cross-references.
pub fn validate_inventory_value(inv: &Value) -> std::result::Result<(), Vec<String>> {
    let root = inventory_schema();
    let common = common_schema();
    if !validate(root, inv, root, common) {
        let mut errs = reference_errors(inv);
        if errs.is_empty() {
            errs.push("does not match the inventory schema".to_string());
        }
        return Err(errs);
    }
    let errs = reference_errors(inv);
    if !errs.is_empty() {
        return Err(errs);
    }
    Ok(())
}

/// Load and validate an inventory document. Returns `Err(Error::Record(...))` on parse,
/// schema, or cross-reference errors.
pub fn load_inventory_strict(path: &Path) -> Result<Value> {
    let doc = load_document(path).map_err(|e| crate::records::Error::Record(e.to_string()))?;
    if let Err(errs) = validate_inventory_value(&doc) {
        let mut msg = format!("inventory: {} problem(s)", errs.len());
        for e in errs {
            msg.push_str("\n  - ");
            msg.push_str(&e);
        }
        return Err(crate::records::Error::Record(msg));
    }
    Ok(doc)
}

/// Load an inventory; `Ok(None)` means parse, schema, or reference validation failed.
pub fn load_inventory_for_native(path: &Path) -> Result<Option<Value>> {
    Ok(load_inventory_strict(path).ok())
}
