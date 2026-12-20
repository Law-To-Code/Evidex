//! The Rust port of `src/evidex/scope/questions.py`.
//!
//! `questions` stays in Python: it returns `list[evidex.scope.models.Question]` dataclasses
//! that the generated PyO3 binding flattens to dicts (the recorded `$object` + `attrs`
//! return cannot come back through the binding), and it calls the core YAML loaders
//! `data_categories()` and `notice_items()`. The other four functions operate on tagged
//! JSON values using `pycompat`.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, class_name, decoded_str, dict_pairs, iterate, kind, py_eq, py_repr, py_str,
    sequence, subscript, truthy, type_name,
};
use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

fn empty_list() -> Value {
    Value::Array(Vec::new())
}

fn empty_dict() -> Value {
    Value::Object(Map::new())
}

/// `dict.get(key, default)`, keeping a present `None` distinct from a missing key.
fn get_or(value: &Value, key: &str, default: Value) -> Result<Value, String> {
    Ok(attr_get(value, key)?.unwrap_or(default))
}

/// `value or {}` for an already-fetched attribute.
fn or_empty(value: Option<Value>) -> Value {
    match value {
        Some(value) if truthy(&value) => value,
        _ => empty_dict(),
    }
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

/// `sep.join(value)`, with Python's TypeError for non-string items.
fn join(value: &Value, sep: &str) -> Result<String, String> {
    let items = iterate(value)?;
    let mut parts = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if kind(item) != Kind::Str {
            return Err(format!(
                "TypeError: sequence item {index}: expected str instance, {} found",
                type_name(item)
            ));
        }
        parts.push(decoded_str(item).unwrap_or_default());
    }
    Ok(parts.join(sep))
}

fn is_false(value: &Value) -> bool {
    matches!(value, Value::Bool(false))
}

/// `_unconfirmed(item)`.
fn unconfirmed(item: &Value) -> Result<bool, String> {
    let provenance = or_empty(attr_get(item, "provenance")?);
    let source = attr_get(&provenance, "source")?;
    if source
        .as_ref()
        .is_some_and(|value| py_eq(value, &text("user_answer")))
    {
        return Ok(false);
    }
    let confirmed = attr_get(&provenance, "confirmed_by")?;
    Ok(!confirmed.as_ref().is_some_and(truthy))
}

/// `_found_items(inv)`: (key, what was found, where) for unconfirmed reader findings.
fn found_items(inv: &Value) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    for s in iterate(&get_or(inv, "stores", empty_list())?)? {
        let found = attr_get(&s, "found_fields")?;
        if found.as_ref().is_some_and(truthy) {
            let confirmed = or_empty(attr_get(&s, "confirmed")?);
            let confirmed_by = attr_get(&confirmed, "confirmed_by")?;
            if !confirmed_by.as_ref().is_some_and(truthy) {
                let key = format!("store:{}", py_str(&subscript(&s, "id")?));
                let found_fields = subscript(&s, "found_fields")?;
                let mut what_parts = Vec::new();
                for k in iterate(&found_fields)? {
                    let field = subscript(&s, &py_str(&k))?;
                    what_parts.push(format!("{} {}", py_str(&k), py_repr(&field)));
                }
                let pairs = dict_pairs(&found_fields).ok_or_else(|| {
                    format!(
                        "AttributeError: '{}' object has no attribute 'items'",
                        type_name(&found_fields)
                    )
                })?;
                let mut where_parts = Vec::with_capacity(pairs.len());
                for (k, v) in &pairs {
                    let field = subscript(&s, &py_str(k))?;
                    where_parts.push(format!("{} {} ({})", py_str(k), py_repr(&field), py_str(v)));
                }
                out.push((key, what_parts.join("; "), where_parts.join("; ")));
            }
        }
    }
    for f in iterate(&get_or(inv, "flows", empty_list())?)? {
        if unconfirmed(&f)? {
            let key = format!("flow:{}", py_str(&subscript(&f, "id")?));
            let to = subscript(&f, "to")?;
            let locator = subscript(&subscript(&f, "provenance")?, "locator")?;
            out.push((
                key,
                format!("the code sends data to {}", py_str(&to)),
                py_str(&locator),
            ));
        }
    }
    for d in iterate(&get_or(inv, "automated_decisions", empty_list())?)? {
        if unconfirmed(&d)? {
            let human = attr_get(&d, "human_review_step")?.unwrap_or(Value::Null);
            let step = if is_false(&human) {
                "no human step seen"
            } else {
                "a person may be involved"
            };
            let key = format!("decision:{}", py_str(&subscript(&d, "id")?));
            let output = attr_get(&d, "output")?.unwrap_or(Value::Null);
            let locator = subscript(&subscript(&d, "provenance")?, "locator")?;
            out.push((
                key,
                format!("sets {} from a score, {}", py_str(&output), step),
                py_str(&locator),
            ));
        }
    }
    for j in iterate(&get_or(inv, "deletion_jobs", empty_list())?)? {
        if unconfirmed(&j)? {
            let key = format!("job:{}", py_str(&subscript(&j, "id")?));
            let deletes = subscript(&j, "deletes")?;
            let what = format!("deletes from {}", join(&deletes, ", ")?);
            let locator = subscript(&subscript(&j, "provenance")?, "locator")?;
            out.push((key, what, py_str(&locator)));
        }
    }
    for f in iterate(&get_or(inv, "collection_points", empty_list())?)? {
        if unconfirmed(&f)? {
            let seen = attr_get(&f, "notice_link_seen")?.unwrap_or(Value::Null);
            hash_check(&seen)?;
            let link = if py_eq(&seen, &Value::Bool(true)) {
                let target = attr_get(&f, "notice_link")?.unwrap_or(Value::Null);
                format!("links to {}", py_str(&target))
            } else if py_eq(&seen, &Value::Bool(false)) {
                "no link to a privacy notice on the page".to_string()
            } else if kind(&seen) == Kind::None {
                "link not known".to_string()
            } else {
                return Err(format!("KeyError: {}", py_repr(&seen)));
            };
            let key = format!("form:{}", py_str(&subscript(&f, "id")?));
            let fields = subscript(&f, "fields")?;
            let what = format!("collects {}; {}", join(&fields, ", ")?, link);
            let locator = subscript(&subscript(&f, "provenance")?, "locator")?;
            out.push((key, what, py_str(&locator)));
        }
    }
    Ok(out)
}

/// Port of `findings_to_confirm` (`src/evidex/scope/questions.py:297`).
pub fn findings_to_confirm(inv: serde_json::Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (key, what, where_) in found_items(&inv)? {
        if key.starts_with("store:") {
            out.push(format!("{key}: {where_}"));
        } else {
            out.push(format!("{key}: {what} ({where_})"));
        }
    }
    Ok(out)
}

fn map_insert(entries: &mut Vec<(String, Value)>, key: String, value: Value) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| *k == key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

fn map_get<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Port of `finding_statements` (`src/evidex/scope/questions.py:305`).
pub fn finding_statements(inv: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut items: Vec<(String, Value)> = Vec::new();
    for x in iterate(&get_or(&inv, "flows", empty_list())?)? {
        let key = format!("flow:{}", py_str(&subscript(&x, "id")?));
        map_insert(&mut items, key, x);
    }
    for x in iterate(&get_or(&inv, "automated_decisions", empty_list())?)? {
        let key = format!("decision:{}", py_str(&subscript(&x, "id")?));
        map_insert(&mut items, key, x);
    }
    for x in iterate(&get_or(&inv, "deletion_jobs", empty_list())?)? {
        let key = format!("job:{}", py_str(&subscript(&x, "id")?));
        map_insert(&mut items, key, x);
    }
    let mut out = Map::new();
    for (key, what, _) in found_items(&inv)? {
        let item = match map_get(&items, &key) {
            Some(value) if truthy(value) => value.clone(),
            _ => empty_dict(),
        };
        let mut extra: Vec<String> = Vec::new();
        if let Some(value) = attr_get(&item, "data_categories")?.filter(truthy) {
            extra.push(format!("data: {}", join(&value, ", ")?));
        }
        if let Some(value) = attr_get(&item, "inputs")?.filter(truthy) {
            extra.push(format!("reads: {}", join(&value, ", ")?));
        }
        let after = attr_get(&item, "after_days")?.unwrap_or(Value::Null);
        if kind(&after) != Kind::None {
            extra.push(format!("after {} days", py_str(&after)));
        }
        let mut statement = format!("{key}: {what}");
        if !extra.is_empty() {
            statement.push_str(&format!(" ({})", extra.join("; ")));
        }
        out.insert(statement, Value::String(key));
    }
    Ok(Value::Object(out))
}

fn is_py_decimal_digit(c: char) -> bool {
    get_general_category(c) == GeneralCategory::DecimalNumber
}

/// `_LINE.sub("", text, count=1)` for `re.compile(r":\d+(?= \(|$)")`.
fn strip_line_number(text: &str) -> String {
    let mut index = 0;
    while index < text.len() {
        let Some(ch) = text[index..].chars().next() else {
            break;
        };
        if ch != ':' {
            index += ch.len_utf8();
            continue;
        }
        let start = index;
        let mut pos = index + 1;
        let mut digits = 0;
        while pos < text.len() {
            let Some(next) = text[pos..].chars().next() else {
                break;
            };
            if !is_py_decimal_digit(next) {
                break;
            }
            pos += next.len_utf8();
            digits += 1;
        }
        if digits > 0 {
            let rest = &text[pos..];
            if rest.is_empty() || rest == "\n" || rest.starts_with(" (") {
                let mut out = String::with_capacity(text.len() - (pos - start));
                out.push_str(&text[..start]);
                out.push_str(rest);
                return out;
            }
        }
        index = start + ch.len_utf8();
    }
    text.to_string()
}

/// Port of `guess_statements` (`src/evidex/scope/questions.py:335`).
pub fn guess_statements(inv: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut out = Map::new();
    for cat in iterate(&get_or(&inv, "data_categories", empty_list())?)? {
        for e in iterate(&get_or(&cat, "evidence", empty_list())?)? {
            let confirmed = attr_get(&e, "confirmed_by")?;
            if confirmed.as_ref().is_some_and(truthy) {
                continue;
            }
            let confidence = attr_get(&e, "confidence")?.unwrap_or(Value::Null);
            if py_eq(&confidence, &text("high")) {
                continue;
            }
            let locator = subscript(&e, "locator")?;
            if kind(&locator) != Kind::Str {
                return Err(format!(
                    "TypeError: expected string or bytes-like object, got '{}'",
                    type_name(&locator)
                ));
            }
            let stripped = strip_line_number(&decoded_str(&locator).unwrap_or_default());
            let cat_id = subscript(&cat, "id")?;
            let key = format!("{}: {}", stripped, py_str(&cat_id));
            out.insert(key, locator);
        }
    }
    Ok(Value::Object(out))
}

fn instance_attrs(value: &Value) -> Option<&Map<String, Value>> {
    let Value::Object(map) = value else {
        return None;
    };
    if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
        return match map.get("attrs") {
            Some(Value::Object(attrs)) => Some(attrs),
            _ => None,
        };
    }
    if map.len() == 1
        && let Some(Value::Object(inner)) = map.get("$object")
        && inner.len() == 2
        && inner.contains_key("$object")
        && inner.contains_key("attrs")
    {
        return match inner.get("attrs") {
            Some(Value::Object(attrs)) => Some(attrs),
            _ => None,
        };
    }
    None
}

fn object_name(value: &Value) -> String {
    if let Some(name) = class_name(value) {
        return name;
    }
    if let Value::Object(map) = value
        && map.len() == 1
        && let Some(Value::Object(inner)) = map.get("$object")
        && let Some(Value::String(name)) = inner.get("$object")
    {
        return name.clone();
    }
    type_name(value)
}

fn question_field(q: &Value, name: &str) -> Result<Value, String> {
    if let Some(attrs) = instance_attrs(q) {
        if let Some(value) = attrs.get(name) {
            return Ok(value.clone());
        }
        return Err(format!(
            "AttributeError: '{}' object has no attribute '{name}'",
            object_name(q)
        ));
    }
    Err(format!(
        "AttributeError: '{}' object has no attribute '{name}'",
        type_name(q)
    ))
}

const NOTE: &str = concat!(
    "These are questions only a person at the company can answer. Write the answers in a new ",
    "YAML file with three parts: answered_by (your name and role), answered_on (today's date, ",
    "YYYY-MM-DD) and answers (each question's id, then the answer, shaped like its ",
    "example_answer). Then run `evidex discover` again with --answers and that file. The report ",
    "names the person in answered_by as the one who confirmed each answer."
);

/// Port of `questions_document` (`src/evidex/scope/questions.py:346`).
pub fn questions_document(qs: Vec<serde_json::Value>) -> Result<serde_json::Value, String> {
    let mut questions = Vec::with_capacity(qs.len());
    for q in qs {
        let id = question_field(&q, "id")?;
        let question = question_field(&q, "text")?;
        let feeds = iterate(&question_field(&q, "feeds")?)?;
        let note = question_field(&q, "note")?;
        let about = question_field(&q, "about")?;
        let mut row = Map::new();
        row.insert("id".to_string(), id);
        row.insert("question".to_string(), question);
        row.insert("needed_for".to_string(), Value::Array(feeds));
        if truthy(&note) {
            row.insert("note".to_string(), note);
        }
        if truthy(&about) {
            row.insert("about".to_string(), Value::Array(iterate(&about)?));
        }
        row.insert("example_answer".to_string(), question_field(&q, "example")?);
        questions.push(Value::Object(row));
    }
    let mut doc = Map::new();
    doc.insert("note".to_string(), Value::String(NOTE.to_string()));
    doc.insert("questions".to_string(), Value::Array(questions));
    Ok(Value::Object(doc))
}
