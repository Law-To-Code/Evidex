//! The Rust port of `src/evidex/bundle.py`, including the pure helpers from
//! `src/evidex/history.py` that travel in the same unit.
//!
//! `make_bundle`, `verify_bundle` and `record` stay in Python: they copy or read files, load
//! YAML documents and sign with a key. The pure dict/list and canonical-hash logic is here;
//! arguments arrive as rust-anything's tagged JSON values and `pycompat` decodes them.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt::Write as _;

use pycompat::{
    Kind, bytes_repr, decoded_str, dict_get, dict_pairs, int_cmp, int_float_cmp, iterate,
    json_codepoints, json_quote, json_utf16, kind, normalize_int, py_eq, py_float, py_str,
    sequence, single_marker, subscript, truthy, type_name,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};

const MARKER_KEYS: &[&str] = &[
    "$bytes",
    "$codepoints",
    "$complex",
    "$cycle",
    "$date",
    "$datetime",
    "$decimal",
    "$dict",
    "$float",
    "$fraction",
    "$int",
    "$num",
    "$numpy",
    "$object",
    "$path",
    "$range",
    "$repr",
    "$set",
    "$time",
    "$timedelta",
    "$tuple",
    "$undefined",
    "$utf16",
    "$uuid",
];

const RECORD_KEYS: &[&str] = &[
    "confirmed_by",
    "source",
    "locator",
    "collector",
    "confidence",
    "note",
];

const WITHDRAWN: &str = "withdrawn"; // recorded-literal: action name in src/evidex/history.py

fn marker_shaped(map: &Map<String, Value>) -> bool {
    match map.len() {
        1 => map
            .keys()
            .next()
            .is_some_and(|key| MARKER_KEYS.contains(&key.as_str())),
        2 => {
            (map.contains_key("$object") && map.contains_key("attrs"))
                || (map.contains_key("$repr") && map.contains_key("text"))
        }
        _ => false,
    }
}

/// A plain Python dict as a tagged value: a marker-shaped dict is escaped under `$object`, the
/// way the generated conversion does, so it is not read back as a marker.
fn plain_object(map: Map<String, Value>) -> Value {
    if marker_shaped(&map) {
        let mut outer = Map::new();
        outer.insert("$object".to_string(), Value::Object(map));
        Value::Object(outer)
    } else {
        Value::Object(map)
    }
}

fn pairs_to_value(pairs: Vec<(Value, Value)>) -> Value {
    let string_keys = pairs
        .iter()
        .all(|(key, _)| kind(key) == Kind::Str && decoded_str(key).is_some());
    if string_keys {
        let mut map = Map::new();
        for (key, value) in pairs {
            map.insert(decoded_str(&key).unwrap_or_default(), value);
        }
        plain_object(map)
    } else {
        let rows: Vec<Value> = pairs
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut outer = Map::new();
        outer.insert("$dict".to_string(), Value::Array(rows));
        Value::Object(outer)
    }
}

fn ensure_hashable(value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => Err(unhashable(value)),
        Kind::Tuple => {
            for item in sequence(value).unwrap_or_default() {
                ensure_hashable(&item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn unhashable(value: &Value) -> String {
    format!("TypeError: unhashable type: '{}'", type_name(value))
}

fn is_py_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}')
}

fn py_strip(text: &str) -> &str {
    text.trim_matches(is_py_space)
}

/// `\d` in Python's regex is a Unicode decimal digit (General Category Nd), not any numeric.
fn is_py_digit(ch: char) -> bool {
    get_general_category(ch) == GeneralCategory::DecimalNumber
}

/// `re.match(r"^(.*\S) \((\d{4}-\d{2}-\d{2})\)$", text)`: Python's `$` also matches before a
/// single trailing newline, and `.` does not cross a newline.
fn who_on(text: &str) -> Option<(String, String)> {
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if trimmed.contains('\n') {
        return None;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 14 {
        return None;
    }
    let split = chars.len() - 13;
    let suffix = &chars[split..];
    if suffix[0] != ' '
        || suffix[1] != '('
        || suffix[6] != '-'
        || suffix[9] != '-'
        || suffix[12] != ')'
    {
        return None;
    }
    let digit_positions = [2usize, 3, 4, 5, 7, 8, 10, 11];
    if digit_positions.iter().any(|&i| !is_py_digit(suffix[i])) {
        return None;
    }
    if is_py_space(chars[split - 1]) {
        return None;
    }
    let who: String = chars[..split].iter().collect();
    let on: String = suffix[2..12].iter().collect();
    Some((who, on))
}

fn has_key(node: &Value, wanted: &str) -> bool {
    let wanted = Value::String(wanted.to_string());
    dict_pairs(node)
        .unwrap_or_default()
        .iter()
        .any(|(key, _)| py_eq(key, &wanted))
}

fn is_fact_record(node: &Value) -> bool {
    has_key(node, "confirmed_by")
        || (has_key(node, "source") && has_key(node, "locator") && has_key(node, "collector"))
}

fn is_record_list(value: &Value) -> bool {
    if kind(value) != Kind::List {
        return false;
    }
    let items = sequence(value).unwrap_or_default();
    !items.is_empty()
        && items
            .iter()
            .all(|item| kind(item) == Kind::Dict && is_fact_record(item))
}

fn walk(node: &Value, path: &str, out: &mut Vec<(String, Value)>) {
    match kind(node) {
        Kind::Dict => {
            if is_fact_record(node) {
                out.push((
                    if path.is_empty() { "/" } else { path }.to_string(),
                    node.clone(),
                ));
            }
            let confirmed = dict_get(node, "confirmed");
            let superseded = confirmed.as_ref().is_some_and(|value| {
                kind(value) == Kind::Dict
                    && dict_get(value, "confirmed_by").as_ref().is_some_and(truthy)
            });
            for (key, value) in dict_pairs(node).unwrap_or_default() {
                if superseded && py_eq(&key, &Value::String("provenance".to_string())) {
                    continue;
                }
                let child = format!("{}/{}", path, py_str(&key));
                walk(&value, &child, out);
            }
        }
        Kind::List => {
            for (i, value) in sequence(node).unwrap_or_default().into_iter().enumerate() {
                let child = format!("{}/{}", path, i);
                walk(&value, &child, out);
            }
        }
        _ => {}
    }
}

/// Port of `canonical` (`src/evidex/bundle.py:90`).
pub fn canonical(manifest: Value) -> Result<Vec<u8>, String> {
    canonical_bytes(manifest)
}

/// Port of `confirmations` (`src/evidex/bundle.py:126`).
pub fn confirmations(inv: Value, answers: Value) -> Result<Value, String> {
    if kind(&answers) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&answers)
        ));
    }
    let mut by_person: Vec<((String, String), Value)> = Vec::new();
    for (name, doc) in dict_pairs(&answers).unwrap_or_default() {
        if kind(&doc) != Kind::Dict {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'get'",
                type_name(&doc)
            ));
        }
        let by_text = match dict_get(&doc, "answered_by") {
            Some(value) => py_str(&value),
            None => String::new(),
        };
        let on_text = match dict_get(&doc, "answered_on") {
            Some(value) => py_str(&value),
            None => String::new(),
        };
        let key = (
            py_strip(&by_text).to_string(),
            py_strip(&on_text).to_string(),
        );
        if let Some(pos) = by_person.iter().position(|(existing, _)| existing == &key) {
            by_person[pos].1 = name;
        } else {
            by_person.push((key, name));
        }
    }
    let mut found: Vec<(String, Value)> = Vec::new();
    walk(&inv, "", &mut found);
    let mut rows: Vec<(String, Value)> = Vec::new();
    let mut open: u64 = 0;
    for (where_, node) in found {
        let Some(raw) = dict_get(&node, "confirmed_by").filter(truthy) else {
            open += 1;
            continue;
        };
        let raw_text = py_str(&raw);
        let (who, on) = match who_on(&raw_text) {
            Some((who, on)) => (who, Some(on)),
            None => (raw_text, None),
        };
        let mut row = Map::new();
        row.insert("fact".to_string(), Value::String(where_.clone()));
        row.insert("confirmed_by".to_string(), Value::String(who.clone()));
        row.insert(
            "confirmed_on".to_string(),
            match &on {
                Some(text) => Value::String(text.clone()),
                None => Value::Null,
            },
        );
        if let Some(locator) = dict_get(&node, "locator").filter(truthy) {
            row.insert("locator".to_string(), locator);
        }
        let wanted_on = on.unwrap_or_default();
        let answer = by_person
            .iter()
            .find(|((by, date), _)| by == &who && date == &wanted_on)
            .map(|(_, name)| name.clone())
            .unwrap_or(Value::Null);
        row.insert("answer_file".to_string(), answer);
        rows.push((where_, Value::Object(row)));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let rows: Vec<Value> = rows.into_iter().map(|(_, row)| row).collect();
    let mut result = Map::new();
    result.insert(
        "$tuple".to_string(),
        Value::Array(vec![Value::Array(rows), Value::from(open)]),
    );
    Ok(Value::Object(result))
}

fn plain_node(node: &Value) -> Value {
    let mut pairs = Vec::new();
    for (key, value) in dict_pairs(node).unwrap_or_default() {
        if kind(&value) == Kind::Dict && is_fact_record(&value) {
            continue;
        }
        if is_record_list(&value) {
            continue;
        }
        pairs.push((key, value));
    }
    pairs_to_value(pairs)
}

fn add_fact(
    out: &mut Vec<(String, Value)>,
    fact: String,
    value: Value,
    record: &Value,
) -> Result<(), String> {
    let raw =
        dict_get(record, "confirmed_by").ok_or_else(|| "KeyError: 'confirmed_by'".to_string())?;
    let raw_text = py_str(&raw);
    let (who, on) = match who_on(&raw_text) {
        Some((who, on)) => (who, Some(on)),
        None => (raw_text, None),
    };
    let extra: Vec<(Value, Value)> = dict_pairs(record)
        .unwrap_or_default()
        .into_iter()
        .filter(|(key, _)| {
            !RECORD_KEYS
                .iter()
                .any(|name| py_eq(key, &Value::String((*name).to_string())))
        })
        .collect();
    let mut payload = Map::new();
    payload.insert("value".to_string(), value);
    payload.insert("record".to_string(), pairs_to_value(extra));
    let hash = sha256_of(Value::Object(payload))?;
    let mut row = Map::new();
    row.insert("value_sha256".to_string(), Value::String(hash));
    row.insert("confirmed_by".to_string(), Value::String(who));
    row.insert(
        "confirmed_on".to_string(),
        match on {
            Some(text) => Value::String(text),
            None => Value::Null,
        },
    );
    let row = Value::Object(row);
    if let Some(existing) = out.iter_mut().find(|(key, _)| key == &fact) {
        existing.1 = row;
    } else {
        out.push((fact, row));
    }
    Ok(())
}

fn step(node: &Value, key: usize) -> String {
    if kind(node) == Kind::Dict
        && let Some(id) = dict_get(node, "id")
        && kind(&id) == Kind::Str
    {
        return decoded_str(&id).unwrap_or_default();
    }
    key.to_string()
}

fn collect_facts(node: &Value, path: &str, out: &mut Vec<(String, Value)>) -> Result<(), String> {
    match kind(node) {
        Kind::Dict => {
            let confirmed = dict_get(node, "confirmed");
            let superseded = confirmed.as_ref().is_some_and(|value| {
                kind(value) == Kind::Dict
                    && dict_get(value, "confirmed_by").as_ref().is_some_and(truthy)
            });
            for (key, value) in dict_pairs(node).unwrap_or_default() {
                if superseded && py_eq(&key, &Value::String("provenance".to_string())) {
                    continue;
                }
                let at = format!("{}/{}", path, py_str(&key))
                    .trim_start_matches('/')
                    .to_string();
                if kind(&value) == Kind::Dict && is_fact_record(&value) {
                    if dict_get(&value, "confirmed_by")
                        .as_ref()
                        .is_some_and(truthy)
                    {
                        add_fact(out, at, plain_node(node), &value)?;
                    }
                } else if is_record_list(&value) {
                    for (i, rec) in sequence(&value).unwrap_or_default().iter().enumerate() {
                        if dict_get(rec, "confirmed_by").as_ref().is_some_and(truthy) {
                            add_fact(out, format!("{at}/{i}"), plain_node(node), rec)?;
                        }
                    }
                } else if matches!(kind(&value), Kind::Dict | Kind::List) {
                    collect_facts(&value, &format!("{}/{}", path, py_str(&key)), out)?;
                }
            }
        }
        Kind::List => {
            for (i, value) in sequence(node).unwrap_or_default().iter().enumerate() {
                collect_facts(value, &format!("{}/{}", path, step(value, i)), out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn facts_pairs(inv: &Value) -> Result<Vec<(String, Value)>, String> {
    let mut out: Vec<(String, Value)> = Vec::new();
    collect_facts(inv, "", &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Port of `facts` (`src/evidex/history.py:113`).
pub fn facts(inv: Value) -> Result<Value, String> {
    let mut map = Map::new();
    for (fact, row) in facts_pairs(&inv)? {
        map.insert(fact, row);
    }
    Ok(plain_object(map))
}

fn state_pairs(entries: &[Value]) -> Result<Vec<(Value, Value)>, String> {
    let mut out: Vec<(Value, Value)> = Vec::new();
    for entry in entries {
        let action = subscript(entry, "action")?;
        if py_eq(&action, &Value::String(WITHDRAWN.to_string())) {
            let fact = subscript(entry, "fact")?;
            if let Err(error) = ensure_hashable(&fact) {
                // Python's `{}.pop(unhashable, None)` returns the default without hashing
                // the key; a non-empty dict hashes it and raises.
                if out.is_empty() {
                    continue;
                }
                return Err(error);
            }
            if let Some(pos) = out.iter().position(|(key, _)| py_eq(key, &fact)) {
                out.remove(pos);
            }
        } else {
            let mut row = Map::new();
            for key in ["value_sha256", "confirmed_by", "confirmed_on"] {
                let value = subscript(entry, key)?;
                row.insert(key.to_string(), value);
            }
            let fact = subscript(entry, "fact")?;
            ensure_hashable(&fact)?;
            let value = Value::Object(row);
            if let Some(pos) = out.iter().position(|(key, _)| py_eq(key, &fact)) {
                out[pos].1 = value;
            } else {
                out.push((fact, value));
            }
        }
    }
    Ok(out)
}

/// Port of `state` (`src/evidex/history.py:153`).
pub fn state(entries: Value) -> Result<Value, String> {
    let items = iterate(&entries)?;
    Ok(pairs_to_value(state_pairs(&items)?))
}

struct Change {
    action: &'static str,
    fact: Value,
    value: Option<Value>,
}

fn compute_changes(entries: &[Value], inv: &Value) -> Result<Vec<Change>, String> {
    let was = state_pairs(entries)?;
    let now = facts_pairs(inv)?;
    let mut out: Vec<Change> = Vec::new();
    for (fact, value) in &now {
        let wanted = Value::String(fact.clone());
        match was.iter().find(|(key, _)| py_eq(key, &wanted)) {
            None => out.push(Change {
                action: "confirmed",
                fact: wanted,
                value: Some(value.clone()),
            }),
            Some((_, old)) => {
                if !py_eq(old, value) {
                    out.push(Change {
                        action: "changed",
                        fact: wanted,
                        value: Some(value.clone()),
                    });
                }
            }
        }
    }
    for (fact, _) in &was {
        let present = now
            .iter()
            .any(|(other, _)| py_eq(&Value::String(other.clone()), fact));
        if !present {
            out.push(Change {
                action: WITHDRAWN,
                fact: fact.clone(),
                value: None,
            });
        }
    }
    Ok(out)
}

/// Port of `changes` (`src/evidex/history.py:164`).
pub fn changes(entries: Value, inv: Value) -> Result<Vec<Value>, String> {
    let items = iterate(&entries)?;
    let mut rows = Vec::new();
    for change in compute_changes(&items, &inv)? {
        let third = match change.value {
            Some(value) => value,
            None => Value::Null,
        };
        let mut tuple = Map::new();
        tuple.insert(
            "$tuple".to_string(),
            Value::Array(vec![
                Value::String(change.action.to_string()),
                change.fact,
                third,
            ]),
        );
        rows.push(Value::Object(tuple));
    }
    Ok(rows)
}

/// Port of `unrecorded` (`src/evidex/history.py:220`).
pub fn unrecorded(entries: Value, inv: Value) -> Result<Vec<String>, String> {
    let items = iterate(&entries)?;
    let mut lines = Vec::new();
    for change in compute_changes(&items, &inv)? {
        let words = match change.action {
            "confirmed" => "is confirmed in the inventory but not in the history",
            "changed" => "differs from the last confirmation in the history",
            _ => "is confirmed in the history but not in the inventory",
        };
        lines.push(format!("{} {}", py_str(&change.fact), words));
    }
    Ok(lines)
}

fn canonical_bytes(data: Value) -> Result<Vec<u8>, String> {
    Ok(json_text(&data, false)?.into_bytes())
}

fn sha256_of(data: Value) -> Result<String, String> {
    let bytes = canonical_bytes(data)?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(format!("sha256:{out}"))
}

fn json_float(x: f64) -> String {
    if x.is_nan() {
        "NaN".to_string()
    } else if x == f64::INFINITY {
        "Infinity".to_string()
    } else if x == f64::NEG_INFINITY {
        "-Infinity".to_string()
    } else {
        py_float(x)
    }
}

fn json_text(value: &Value, ascii: bool) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Number(number) => Ok(number_text(number)),
        Value::String(text) => Ok(json_quote(text, ascii)),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_text(item, ascii)?);
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(map) => json_object(map, ascii),
    }
}

fn number_text(number: &Number) -> String {
    if let Some(i) = number.as_i64() {
        i.to_string()
    } else if let Some(u) = number.as_u64() {
        u.to_string()
    } else if let Some(f) = number.as_f64() {
        json_float(f)
    } else {
        number.to_string()
    }
}

fn json_object(map: &Map<String, Value>, ascii: bool) -> Result<String, String> {
    if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
        return Err("cannot reproduce str() of a Python object instance".to_string());
    }
    if map.len() == 2
        && map.contains_key("$repr")
        && map.contains_key("text")
        && let Some(Value::String(text)) = map.get("text")
    {
        return Ok(json_quote(text, ascii));
    }
    if let Some((key, inner)) = single_marker(map) {
        return marker(key, inner, ascii);
    }
    plain_json_object(map, ascii)
}

fn plain_json_object(map: &Map<String, Value>, ascii: bool) -> Result<String, String> {
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::from("{");
    for (i, (key, value)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(key, ascii));
        out.push(':');
        out.push_str(&json_text(value, ascii)?);
    }
    out.push('}');
    Ok(out)
}

fn marker(key: &str, inner: &Value, ascii: bool) -> Result<String, String> {
    match key {
        "$int" => normalize_int(inner.as_str().unwrap_or_default())
            .ok_or_else(|| "invalid $int value".to_string()),
        "$num" => match inner.as_str() {
            Some("NaN") => Ok("NaN".to_string()),
            Some("Infinity") => Ok("Infinity".to_string()),
            Some("-Infinity") => Ok("-Infinity".to_string()),
            Some("-0") => Ok("-0.0".to_string()),
            Some(other) => Ok(json_float(
                other
                    .parse::<f64>()
                    .map_err(|_| format!("invalid $num value {other}"))?,
            )),
            None => Err("invalid $num value".to_string()),
        },
        "$date" | "$time" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$datetime" => {
            let text = string_inner(inner)?;
            if ascii {
                Ok(json_quote(&text.replacen('T', " ", 1), ascii))
            } else {
                Ok(json_quote(text, ascii))
            }
        }
        "$uuid" | "$decimal" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$path" => Ok(json_quote(string_inner(inner)?, ascii)),
        "$bytes" => {
            let bytes = byte_array(inner).ok_or_else(|| "invalid $bytes value".to_string())?;
            Ok(json_quote(&bytes_repr(&bytes), ascii))
        }
        "$tuple" => json_text(inner, ascii),
        "$object" => match inner {
            Value::Object(map) => plain_json_object(map, ascii),
            _ => Err("invalid $object value".to_string()),
        },
        "$dict" => dict_text(inner, ascii),
        "$set" => {
            let items = inner
                .as_array()
                .ok_or_else(|| "invalid $set value".to_string())?;
            if items.is_empty() {
                Ok(json_quote("set()", ascii))
            } else {
                Err("cannot reproduce Python set iteration order".to_string())
            }
        }
        "$range" => {
            let (start, stop, step) = range_parts(inner)?;
            let mut out = format!("range({start}, {stop}");
            if step != 1 {
                let _ = write!(out, ", {step}");
            }
            out.push(')');
            Ok(json_quote(&out, ascii))
        }
        "$fraction" => Ok(json_quote(&fraction_text(inner)?, ascii)),
        "$timedelta" => Ok(json_quote(&timedelta_text(inner)?, ascii)),
        "$complex" => Ok(json_quote(&complex_text(inner)?, ascii)),
        "$utf16" => json_utf16(inner, ascii),
        "$codepoints" => json_codepoints(inner, ascii),
        "$cycle" => Err("Circular reference detected".to_string()),
        "$repr" => match inner {
            Value::String(text) => Ok(json_quote(text, ascii)),
            Value::Object(map) => match map.get("text") {
                Some(Value::String(text)) => Ok(json_quote(text, ascii)),
                _ => Err("invalid $repr value".to_string()),
            },
            _ => Err("invalid $repr value".to_string()),
        },
        other => Err(format!("unsupported value marker {other}")),
    }
}

fn string_inner(inner: &Value) -> Result<&str, String> {
    inner
        .as_str()
        .ok_or_else(|| "expected a string inside the marker".to_string())
}

fn byte_array(inner: &Value) -> Option<Vec<u8>> {
    let items = inner.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(u8::try_from(item.as_u64()?).ok()?);
    }
    Some(out)
}

fn int_from_value(value: &Value) -> Option<i128> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|f| {
                        f.is_finite()
                            && f.fract() == 0.0
                            && *f >= i128::MIN as f64
                            && *f < 170_141_183_460_469_231_731_687_303_715_884_105_728.0
                    })
                    .map(|f| f as i128)
            }),
        Value::String(text) => text.parse::<i128>().ok(),
        Value::Object(map) if map.len() == 1 => match map.get("$int") {
            Some(Value::String(text)) => text.parse::<i128>().ok(),
            _ => None,
        },
        _ => None,
    }
}

fn int_text_from_value(value: &Value) -> Option<String> {
    if let Some(number) = int_from_value(value) {
        return Some(number.to_string());
    }
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(map) if map.len() == 1 => match map.get("$int") {
            Some(Value::String(text)) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn range_parts(inner: &Value) -> Result<(String, String, i128), String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $range value".to_string())?;
    if items.len() != 2 && items.len() != 3 {
        return Err("invalid $range value".to_string());
    }
    let start = int_text_from_value(&items[0]).ok_or_else(|| "invalid $range start".to_string())?;
    let stop = int_text_from_value(&items[1]).ok_or_else(|| "invalid $range stop".to_string())?;
    let step = match items.get(2) {
        Some(value) => int_from_value(value).ok_or_else(|| "invalid $range step".to_string())?,
        None => 1,
    };
    if step == 0 {
        return Err("ValueError: range() arg 3 must not be zero".to_string());
    }
    Ok((start, stop, step))
}

fn fraction_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $fraction value".to_string())?;
    if items.len() != 2 {
        return Err("invalid $fraction value".to_string());
    }
    let num = int_from_value(&items[0]).ok_or_else(|| "invalid numerator".to_string())?;
    let den = int_from_value(&items[1]).ok_or_else(|| "invalid denominator".to_string())?;
    if den == 0 {
        return Err("ZeroDivisionError: Fraction(1, 0)".to_string());
    }
    let negative = (num < 0) ^ (den < 0);
    let num_abs = num.unsigned_abs();
    let den_abs = den.unsigned_abs();
    let g = gcd(num_abs, den_abs);
    let rnum = num_abs / g;
    let rden = den_abs / g;
    let sign = if negative && rnum != 0 { "-" } else { "" };
    if rden == 1 {
        Ok(format!("{sign}{rnum}"))
    } else {
        Ok(format!("{sign}{rnum}/{rden}"))
    }
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn timedelta_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $timedelta value".to_string())?;
    if items.len() != 3 {
        return Err("invalid $timedelta value".to_string());
    }
    let days = int_from_value(&items[0]).ok_or_else(|| "invalid timedelta days".to_string())?;
    let seconds =
        int_from_value(&items[1]).ok_or_else(|| "invalid timedelta seconds".to_string())?;
    let micros =
        int_from_value(&items[2]).ok_or_else(|| "invalid timedelta microseconds".to_string())?;
    const DAY_US: i128 = 86_400_000_000;
    let total = days
        .checked_mul(DAY_US)
        .and_then(|d| d.checked_add(seconds.checked_mul(1_000_000)?))
        .and_then(|d| d.checked_add(micros))
        .ok_or_else(|| "OverflowError: timedelta value too large".to_string())?;
    let whole_days = total.div_euclid(DAY_US);
    let mut rest = total.rem_euclid(DAY_US);
    let hours = rest / 3_600_000_000;
    rest %= 3_600_000_000;
    let minutes = rest / 60_000_000;
    rest %= 60_000_000;
    let secs = rest / 1_000_000;
    let micros = rest % 1_000_000;
    let mut out = String::new();
    if whole_days != 0 {
        let plural = if whole_days == 1 || whole_days == -1 {
            ""
        } else {
            "s"
        };
        let _ = write!(out, "{whole_days} day{plural}, ");
    }
    let _ = write!(out, "{hours}:{minutes:02}:{secs:02}");
    if micros != 0 {
        let _ = write!(out, ".{micros:06}");
    }
    Ok(out)
}

fn f64_from_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.parse::<f64>().ok(),
        Value::Object(map) if map.len() == 1 => match map.iter().next() {
            Some((key, Value::String(text))) if key == "$int" || key == "$num" => {
                match (key.as_str(), text.as_str()) {
                    (_, "NaN") => Some(f64::NAN),
                    (_, "Infinity") => Some(f64::INFINITY),
                    (_, "-Infinity") => Some(f64::NEG_INFINITY),
                    (_, "-0") => Some(-0.0),
                    _ => text.parse::<f64>().ok(),
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn complex_part(x: f64) -> String {
    let text = py_float(x);
    match text.strip_suffix(".0") {
        Some(stripped) if !stripped.contains('e') => stripped.to_string(),
        _ => text,
    }
}

fn complex_text(inner: &Value) -> Result<String, String> {
    let items = inner
        .as_array()
        .ok_or_else(|| "invalid $complex value".to_string())?;
    if items.len() != 2 {
        return Err("invalid $complex value".to_string());
    }
    let re = f64_from_value(&items[0]).ok_or_else(|| "invalid complex real part".to_string())?;
    let im =
        f64_from_value(&items[1]).ok_or_else(|| "invalid complex imaginary part".to_string())?;
    let re_zero = re == 0.0 && !re.is_sign_negative();
    if re_zero {
        let neg = im.is_sign_negative();
        let body = complex_part(im.abs());
        Ok(if neg {
            format!("-{body}j")
        } else {
            format!("{body}j")
        })
    } else {
        let sign = if im.is_sign_negative() { '-' } else { '+' };
        Ok(format!(
            "({}{sign}{}j)",
            complex_part(re),
            complex_part(im.abs())
        ))
    }
}

enum DictKey {
    Text(String),
    Int(String),
    Float(f64),
    None,
}

fn dict_key_type_error() -> String {
    "TypeError: dict key is not str, int, float, bool or None".to_string()
}

/// A `$utf16` string key (a Python str with a lone surrogate): valid UTF-16 decodes as text;
/// otherwise `json.dumps(...).encode("utf-8")` in Python raises UnicodeEncodeError.
fn utf16_key_text(inner: &Value) -> Result<String, String> {
    let items = inner.as_array().ok_or_else(dict_key_type_error)?;
    let mut units = Vec::with_capacity(items.len());
    for item in items {
        units.push(
            item.as_u64()
                .and_then(|u| u16::try_from(u).ok())
                .ok_or_else(dict_key_type_error)?,
        );
    }
    String::from_utf16(&units).map_err(|_| "UnicodeEncodeError: surrogates not allowed".to_string())
}

/// A `$codepoints` string key; surrogate code points raise UnicodeEncodeError when encoded.
fn codepoints_key_text(inner: &Value) -> Result<String, String> {
    let items = inner.as_array().ok_or_else(dict_key_type_error)?;
    let mut out = String::new();
    for item in items {
        let point = item
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .ok_or_else(dict_key_type_error)?;
        out.push(
            char::from_u32(point)
                .ok_or_else(|| "UnicodeEncodeError: surrogates not allowed".to_string())?,
        );
    }
    Ok(out)
}

fn dict_text(inner: &Value, ascii: bool) -> Result<String, String> {
    struct Entry {
        key: DictKey,
        text: String,
        value: Value,
    }
    let pairs = inner
        .as_array()
        .ok_or_else(|| "invalid $dict value".to_string())?;
    let mut entries: Vec<Entry> = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair = pair
            .as_array()
            .filter(|pair| pair.len() == 2)
            .ok_or_else(|| "invalid $dict entry".to_string())?;
        let (key, text) = match &pair[0] {
            Value::String(s) => (DictKey::Text(s.clone()), s.clone()),
            Value::Bool(b) => (
                DictKey::Int(if *b { "1" } else { "0" }.to_string()),
                if *b { "true" } else { "false" }.to_string(),
            ),
            Value::Null => (DictKey::None, "null".to_string()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    (DictKey::Int(i.to_string()), i.to_string())
                } else if let Some(u) = n.as_u64() {
                    (DictKey::Int(u.to_string()), u.to_string())
                } else if let Some(f) = n.as_f64() {
                    (DictKey::Float(f), json_float(f))
                } else {
                    return Err("invalid dict key".to_string());
                }
            }
            Value::Object(map) if map.len() == 1 => match map.iter().next() {
                Some((k, Value::String(digits))) if k == "$int" => {
                    let normalized = normalize_int(digits).ok_or_else(dict_key_type_error)?;
                    (DictKey::Int(normalized.clone()), normalized)
                }
                Some((k, Value::String(token))) if k == "$num" => {
                    let value = match token.as_str() {
                        "NaN" => f64::NAN,
                        "Infinity" => f64::INFINITY,
                        "-Infinity" => f64::NEG_INFINITY,
                        "-0" => -0.0,
                        other => other.parse::<f64>().map_err(|_| dict_key_type_error())?,
                    };
                    (DictKey::Float(value), json_float(value))
                }
                Some((k, inner)) if k == "$utf16" => {
                    let text = utf16_key_text(inner)?;
                    (DictKey::Text(text.clone()), text)
                }
                Some((k, inner)) if k == "$codepoints" => {
                    let text = codepoints_key_text(inner)?;
                    (DictKey::Text(text.clone()), text)
                }
                _ => return Err(dict_key_type_error()),
            },
            _ => return Err(dict_key_type_error()),
        };
        entries.push(Entry {
            key,
            text,
            value: pair[1].clone(),
        });
    }
    let kinds = (
        entries.iter().any(|e| matches!(e.key, DictKey::Text(_))),
        entries
            .iter()
            .any(|e| matches!(e.key, DictKey::Int(_) | DictKey::Float(_))),
        entries.iter().any(|e| matches!(e.key, DictKey::None)),
    );
    if (kinds.0 && (kinds.1 || kinds.2)) || (kinds.1 && kinds.2) || (kinds.2 && entries.len() > 1) {
        return Err("TypeError: dict keys of mixed types cannot be sorted".to_string());
    }
    if kinds.0 {
        entries.sort_by(|a, b| match (&a.key, &b.key) {
            (DictKey::Text(x), DictKey::Text(y)) => x.cmp(y),
            _ => Ordering::Equal,
        });
    } else if kinds.1 {
        entries.sort_by(|a, b| match (&a.key, &b.key) {
            (DictKey::Int(x), DictKey::Int(y)) => int_cmp(x, y),
            (DictKey::Int(x), DictKey::Float(y)) => {
                if y.is_nan() {
                    Ordering::Less
                } else {
                    int_float_cmp(x, *y)
                }
            }
            (DictKey::Float(x), DictKey::Int(y)) => {
                if x.is_nan() {
                    Ordering::Greater
                } else {
                    int_float_cmp(y, *x).reverse()
                }
            }
            (DictKey::Float(x), DictKey::Float(y)) => match (x.is_nan(), y.is_nan()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    let nx = if *x == 0.0 { 0.0 } else { *x };
                    let ny = if *y == 0.0 { 0.0 } else { *y };
                    nx.total_cmp(&ny)
                }
            },
            _ => Ordering::Equal,
        });
    }
    let mut out = String::from("{");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(&entry.text, ascii));
        out.push(':');
        out.push_str(&json_text(&entry.value, ascii)?);
    }
    out.push('}');
    Ok(out)
}
