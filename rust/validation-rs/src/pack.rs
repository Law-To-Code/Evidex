//! Rule-pack schema and binding validation mirroring src/evidex/packs/__init__.py.

use std::collections::HashSet;
use std::path::Path;

use core_data_rs::{CHECKS, DATA_CATEGORIES, NOT_ASSESSED, NOTICE_ITEMS, OBLIGATION_TYPES};
use serde_json::Value;
use yaml_rs::load_document;

const COMMON_SCHEMA: &str = include_str!("../../../src/evidex/schemas/common.schema.json");
const PACK_SCHEMA: &str = include_str!("../../../src/evidex/schemas/rule-pack.schema.json");

#[derive(Debug)]
pub enum PackOutcome {
    Valid,
    /// ValidationFailed errors to print as path: rule pack: N problem(s)...
    Problems(Vec<String>),
    /// Parse/schema issues where Python's jsonschema emits the exact canonical message.
    Fallback,
}

fn arr(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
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
        "integer" => matches!(value, Value::Number(n) if n.is_i64() || n.is_u64()),
        _ => false,
    }
}

fn pattern_matches(pattern: &str, text: &str) -> Option<bool> {
    let b = text.as_bytes();
    match pattern {
        "^[a-f0-9]{64}$" => {
            Some(b.len() == 64 && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        }
        "^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$" => {
            let mut parts = text.split('-');
            let first = parts.next()?;
            Some(
                (2..=3).contains(&first.len())
                    && first.bytes().all(|c| c.is_ascii_lowercase())
                    && parts.all(|p| {
                        (2..=8).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphanumeric())
                    }),
            )
        }
        "^[a-z]{2}-[a-z0-9-]+$" => Some(
            b.len() >= 4
                && b[0].is_ascii_lowercase()
                && b[1].is_ascii_lowercase()
                && b[2] == b'-'
                && b[3..]
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-'),
        ),
        "^[a-z]{2}-[a-z0-9-]+/[A-Za-z0-9-]+$" => {
            let Some((left, right)) = text.split_once('/') else {
                return Some(false);
            };
            let lb = left.as_bytes();
            let rb = right.as_bytes();
            Some(
                lb.len() >= 4
                    && lb[0].is_ascii_lowercase()
                    && lb[1].is_ascii_lowercase()
                    && lb[2] == b'-'
                    && lb[3..]
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                    && !rb.is_empty()
                    && rb.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'),
            )
        }
        "^[a-z_]+$" => {
            Some(!b.is_empty() && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'_'))
        }
        "^[a-z_]+\\.[a-z0-9_]+$" => {
            let Some((left, right)) = text.split_once('.') else {
                return Some(false);
            };
            let lb = left.as_bytes();
            let rb = right.as_bytes();
            Some(
                !lb.is_empty()
                    && lb.iter().all(|c| c.is_ascii_lowercase() || *c == b'_')
                    && !rb.is_empty()
                    && rb
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_'),
            )
        }
        _ => None,
    }
}

fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_uri(text: &str) -> bool {
    text.contains(':') && !text.contains(' ')
}

fn validate(schema: &Value, value: &Value, root: &Value, common: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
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
        "const",
        "minLength",
        "maxLength",
        "minimum",
        "pattern",
        "format",
        "not",
        "oneOf",
        "allOf",
        "minItems",
        "maxItems",
        "uniqueItems",
        "if",
        "then",
        "else",
    ];
    if obj.keys().any(|k| !KNOWN.contains(&k.as_str())) {
        return false;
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
        && !variants.iter().any(|candidate| candidate == value)
    {
        return false;
    }
    if let Some(constant) = obj.get("const")
        && constant != value
    {
        return false;
    }
    if let Some(required) = obj.get("required").and_then(Value::as_array) {
        let Some(value_obj) = value.as_object() else {
            return false;
        };
        if required
            .iter()
            .any(|key| key.as_str().is_none_or(|k| !value_obj.contains_key(k)))
        {
            return false;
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
    if let Some(list) = value.as_array() {
        if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
            && (list.len() as u64) < min_items
        {
            return false;
        }
        if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
            && (list.len() as u64) > max_items
        {
            return false;
        }
        if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
            for i in 0..list.len() {
                for j in i + 1..list.len() {
                    if list[i] == list[j] {
                        return false;
                    }
                }
            }
        }
    }
    if let Some(text) = value.as_str() {
        let count = text.chars().count() as u64;
        if let Some(min_length) = obj.get("minLength").and_then(Value::as_u64)
            && count < min_length
        {
            return false;
        }
        if let Some(max_length) = obj.get("maxLength").and_then(Value::as_u64)
            && count > max_length
        {
            return false;
        }
        if let Some(pattern) = obj.get("pattern").and_then(Value::as_str)
            && !matches!(pattern_matches(pattern, text), Some(true))
        {
            return false;
        }
        if let Some(format) = obj.get("format").and_then(Value::as_str) {
            let ok = match format {
                "date" => is_date(text),
                "uri" => is_uri(text),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    if let Value::Number(number) = value
        && let Some(minimum) = obj.get("minimum").and_then(Value::as_f64)
        && number.as_f64().is_some_and(|n| n < minimum)
    {
        return false;
    }
    if let Some(not_schema) = obj.get("not")
        && validate(not_schema, value, root, common)
    {
        return false;
    }
    if let Some(Value::Array(variants)) = obj.get("oneOf") {
        let count = variants
            .iter()
            .filter(|sub| validate(sub, value, root, common))
            .count();
        if count != 1 {
            return false;
        }
    }
    if let Some(Value::Array(all)) = obj.get("allOf") {
        for sub in all {
            if !validate(sub, value, root, common) {
                return false;
            }
        }
    }
    if let Some(if_schema) = obj.get("if") {
        let branch = if validate(if_schema, value, root, common) {
            obj.get("then")
        } else {
            obj.get("else")
        };
        if let Some(sub) = branch
            && !validate(sub, value, root, common)
        {
            return false;
        }
    }
    true
}

fn rename_errors(pack: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let pid = pack["pack"]["id"].as_str().unwrap_or("");
    let current: HashSet<&str> = arr(pack.get("rules"))
        .iter()
        .filter_map(|r| r.get("id").and_then(Value::as_str))
        .collect();
    let mut seen = HashSet::new();
    for r in arr(pack.get("renamed_rules")) {
        let old = r.get("from").and_then(Value::as_str).unwrap_or("");
        let new = r.get("to").and_then(Value::as_str).unwrap_or("");
        for (which, rid) in [("from", old), ("to", new)] {
            if !rid.starts_with(&format!("{pid}/")) {
                errors.push(format!(
                    "renamed_rules: {which} {} must start with {pid}/",
                    yaml_rs::py::py_repr_str(rid)
                ));
            }
        }
        if current.contains(old) {
            errors.push(format!(
                "renamed_rules: {old} is still a rule, so it cannot be renamed; never reuse an old id"
            ));
        }
        if !current.contains(new) {
            errors.push(format!(
                "renamed_rules: {old} is renamed to {new}, which is not a rule in this pack"
            ));
        }
        if !seen.insert(old) {
            errors.push(format!("renamed_rules: {old} is renamed twice"));
        }
    }
    errors
}

pub fn binding_errors(pack: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let known_obligations: HashSet<&str> = OBLIGATION_TYPES.iter().map(|t| t.id).collect();
    let catalogue: HashSet<&str> = CHECKS.iter().map(|c| c.id).collect();
    let notice: HashSet<&str> = NOTICE_ITEMS.iter().map(|i| i.id).collect();
    let not_assessed: HashSet<&str> = NOT_ASSESSED.iter().map(|i| i.id).collect();
    let pack_id = pack["pack"]["id"].as_str().unwrap_or("");
    let mut seen = HashSet::new();
    for rule in arr(pack.get("rules")) {
        let rid = rule["id"].as_str().unwrap_or("");
        if !rid.starts_with(&format!("{pack_id}/")) {
            errors.push(format!(
                "rule {rid}: id must start with the pack id {}",
                yaml_rs::py::py_repr_str(pack_id)
            ));
        }
        if !seen.insert(rid) {
            errors.push(format!("rule {rid}: duplicate id"));
        }
        let obligation = rule
            .get("core_obligation")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !known_obligations.contains(obligation) {
            errors.push(format!(
                "rule {rid}: unknown core obligation {}",
                yaml_rs::py::py_repr_str(obligation)
            ));
        }
        for cid in arr(rule.get("checks")) {
            let cid_str = cid.as_str().unwrap_or("");
            if !catalogue.contains(cid_str) {
                errors.push(format!(
                    "rule {rid}: unknown check {}",
                    yaml_rs::py::py_repr_str(cid_str)
                ));
            }
        }
        for item in arr(rule.get("parameters").and_then(|p| p.get("required_items"))) {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            if !notice.contains(id) {
                errors.push(format!(
                    "rule {rid}: unknown notice item {}",
                    yaml_rs::py::py_repr_str(id)
                ));
            }
        }
        for item in arr(rule.get("does_not_assess")) {
            let id = item.as_str().unwrap_or("");
            if !not_assessed.contains(id) {
                errors.push(format!(
                    "rule {rid}: unknown does_not_assess item {}",
                    yaml_rs::py::py_repr_str(id)
                ));
            }
        }
        let cards = arr(rule.get("cards"));
        let mut langs = HashSet::new();
        for c in cards {
            if let Some(lang) = c.get("language").and_then(Value::as_str)
                && !langs.insert(lang)
            {
                errors.push(format!("rule {rid}: two cards in the same language"));
            }
        }
        for c in cards {
            let reviewed_by = c.get("reviewed_by").is_some_and(yaml_rs::py::is_truthy);
            let reviewed_on = c.get("reviewed_on").is_some_and(yaml_rs::py::is_truthy);
            if reviewed_by != reviewed_on {
                errors.push(format!(
                    "rule {rid}: card {}: reviewed_by and reviewed_on go together",
                    c.get("language").and_then(Value::as_str).unwrap_or("")
                ));
            }
        }
        if let Some(eval) = rule.get("evaluate") {
            let always = eval
                .get("needs_review_if")
                .and_then(Value::as_str)
                .map(yaml_rs::py::py_strip)
                == Some("true");
            if always && eval.get("passed_if").is_some() {
                errors.push(format!(
                    "rule {rid}: always goes to review, so it cannot have passed_if"
                ));
            }
        }
    }
    errors.extend(rename_errors(pack));
    let status = pack["pack"].get("law_status");
    if status.and_then(|s| s.get("status")).and_then(Value::as_str) == Some("repealed")
        && status
            .and_then(|s| s.get("repealed_on"))
            .is_none_or(Value::is_null)
    {
        errors.push("law_status: a repealed law needs repealed_on".into());
    }
    if status.and_then(|s| s.get("status")).and_then(Value::as_str) == Some("draft")
        && status
            .and_then(|s| s.get("adopted_on"))
            .is_some_and(|v| !v.is_null())
    {
        errors.push("law_status: a draft has no adopted_on; use enacted or in_force".into());
    }
    let known_categories: HashSet<&str> = DATA_CATEGORIES.iter().map(|c| c.id).collect();
    if let Some(classes) = pack.get("category_classes").and_then(Value::as_object) {
        for (name, cls) in classes {
            for cid in arr(cls.get("categories")) {
                let cid = cid.as_str().unwrap_or("");
                if !known_categories.contains(cid) {
                    errors.push(format!(
                        "category class {name}: unknown data category {}",
                        yaml_rs::py::py_repr_str(cid)
                    ));
                }
            }
        }
    }
    errors
}

pub fn validate_pack_path(path: &Path) -> PackOutcome {
    let doc = match load_document(path) {
        Ok(doc) => doc,
        Err(_) => return PackOutcome::Fallback,
    };
    let common: Value = serde_json::from_str(COMMON_SCHEMA).unwrap_or(Value::Null);
    let root: Value = serde_json::from_str(PACK_SCHEMA).unwrap_or(Value::Null);
    if !validate(&root, &doc, &root, &common) {
        return PackOutcome::Fallback;
    }
    let errors = binding_errors(&doc);
    if errors.is_empty() {
        PackOutcome::Valid
    } else {
        PackOutcome::Problems(errors)
    }
}
