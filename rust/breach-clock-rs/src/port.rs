//! The Rust port of `src/evidex/breach_clock.py`.
//!
//! `load_incident` stays in Python (it reads YAML through `_records.read_record_file`), and
//! `run_clock`, `readiness` and `breach_clock` stay in Python because their `dt.datetime` /
//! `dt.date` arguments cannot cross the generated binding (`pyconv::from_py` rejects them).
//! `clock_definition` and `to_text` operate on tagged JSON values using the shared
//! `pycompat` helpers for Python's truthiness, item access, text and errors.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, decoded_str, iterate, kind, py_eq, py_repr_str, py_str, subscript, truthy,
    type_name,
};
use serde_json::{Map, Value};

fn empty_dict() -> Value {
    Value::Object(Map::new())
}

/// `value or {}` for an already-fetched attribute.
fn or_empty(value: Option<Value>) -> Value {
    match value {
        Some(value) if truthy(&value) => value,
        _ => empty_dict(),
    }
}

/// Port of `clock_definition` (`src/evidex/breach_clock.py:95`).
pub fn clock_definition(pack: Value, to: String) -> Result<Option<Value>, String> {
    let regime = or_empty(attr_get(&pack, "regime")?);
    let breach_notification = or_empty(attr_get(&regime, "breach_notification")?);
    let key = format!("to_{to}");
    let Some(fact) = attr_get(&breach_notification, &key)?.filter(truthy) else {
        return Ok(None);
    };
    let pack_info = subscript(&pack, "pack")?;
    let pack_id = subscript(&pack_info, "id")?;
    let version_of_text = subscript(&pack_info, "version_of_text")?;
    let start_event = match attr_get(&fact, "clock_starts")? {
        Some(value) if truthy(&value) => value,
        _ => Value::String("aware".to_string()),
    };
    let stop_event = match to.as_str() {
        "regulator" => Value::String("notified_regulator".to_string()),
        "people" => Value::String("notified_people".to_string()),
        _ => return Err(format!("KeyError: {}", py_repr_str(&to))),
    };
    let deadline_hours = attr_get(&fact, "deadline_hours")?.unwrap_or(Value::Null);
    let required = attr_get(&fact, "required")?.unwrap_or(Value::Null);
    let citation = attr_get(&fact, "citation")?.unwrap_or(Value::Null);
    let mut out = Map::new();
    out.insert("pack".to_string(), pack_id);
    out.insert("version_of_text".to_string(), version_of_text);
    out.insert("notice_to".to_string(), Value::String(to));
    out.insert("start_event".to_string(), start_event);
    out.insert("stop_event".to_string(), stop_event);
    out.insert("deadline_hours".to_string(), deadline_hours);
    out.insert("required".to_string(), required);
    out.insert("citation".to_string(), citation);
    Ok(Some(Value::Object(out)))
}

/// `value.replace('_', ' ')`: bytes has a `.replace` that refuses str arguments; only a str
/// accepts these arguments.
fn replace_underscores(value: &Value) -> Result<String, String> {
    match kind(value) {
        Kind::Str => Ok(decoded_str(value).unwrap_or_default().replace('_', " ")),
        Kind::Bytes => Err("TypeError: a bytes-like object is required, not 'str'".to_string()),
        Kind::Path => Err(
            "TypeError: Path.replace() takes 2 positional arguments but 3 were given".to_string(),
        ),
        _ => Err(format!(
            "AttributeError: '{}' object has no attribute 'replace'",
            type_name(value)
        )),
    }
}

/// `" ".join(value)`, with Python's TypeError for non-string items.
fn space_join(value: &Value) -> Result<String, String> {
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
    Ok(parts.join(" "))
}

/// Port of `to_text` (`src/evidex/breach_clock.py:271`).
pub fn to_text(result: Value) -> Result<String, String> {
    let incident = subscript(&result, "incident")?;
    let title_found = attr_get(&result, "title")?;
    let mut heading = format!("Breach clock for {}", py_str(&incident));
    if title_found.as_ref().is_some_and(truthy) {
        let title = subscript(&result, "title")?;
        heading.push_str(&format!(": {}", py_str(&title)));
    }
    let mut lines = vec![heading];
    let as_of = subscript(&result, "as_of")?;
    let note = subscript(&result, "note")?;
    lines.push(format!("As of {}. {}", py_str(&as_of), py_str(&note)));
    let clocks = iterate(&subscript(&result, "clocks")?)?;
    for clock in &clocks {
        let pack = subscript(clock, "pack")?;
        let notice_to = subscript(clock, "notice_to")?;
        let head = format!("{}, notice to the {}", py_str(&pack), py_str(&notice_to));
        let state = subscript(clock, "state")?;
        if py_eq(&state, &Value::String("computed".to_string())) {
            let summary = subscript(clock, "summary")?;
            lines.push(format!("- {}: {}", head, py_str(&summary)));
            let problems = subscript(clock, "problems")?;
            for problem in iterate(&problems)? {
                lines.push(format!("  note: {}", py_str(&problem)));
            }
        } else {
            let state_text = replace_underscores(&state)?;
            let problems = subscript(clock, "problems")?;
            let joined = space_join(&problems)?;
            lines.push(format!("- {}: {}. {}", head, state_text, joined));
        }
    }
    if let Some(readiness) = attr_get(&result, "readiness")?.filter(truthy) {
        let contact = subscript(&readiness, "contact")?;
        let runbook = subscript(&readiness, "runbook")?;
        let last_tested = subscript(&readiness, "last_tested")?;
        lines.push(format!(
            "Readiness: contact {}, runbook {}, last tested {}.",
            py_str(&contact),
            py_str(&runbook),
            py_str(&last_tested)
        ));
    }
    Ok(format!("{}\n", lines.join("\n")))
}
