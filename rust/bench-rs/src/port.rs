//! The Rust port of `src/evidex/bench/__init__.py`.
//!
//! `case_answers`, `score_case` and `summarise` are pure dict/list math over rust-anything's
//! tagged JSON values. `load_benchmark`, `run_case`, `score_readers` and `run_benchmark`
//! stay in Python: they read YAML, resolve filesystem paths, run discovery/evaluation and
//! drive the OPA subprocess.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use pycompat::{
    Kind, MARKERS, attr_get, contains, decoded_str, dict_pairs, float_value, int_cmp,
    int_float_cmp, int_text, iterate, kind, py_eq, py_repr, subscript, truthy, type_name,
};
use serde_json::{Map, Value};

/// The marker-shaped dict rule from the recorder: a one-key marker dict, or an
/// `$object`/`attrs` or `$repr`/`text` pair, must be wrapped so it stays a dict.
fn marker_shaped(map: &Map<String, Value>) -> bool {
    match map.len() {
        1 => map.keys().all(|key| MARKERS.contains(&key.as_str())),
        2 => {
            (map.contains_key("$object") && map.contains_key("attrs"))
                || (map.contains_key("$repr") && map.contains_key("text"))
        }
        _ => false,
    }
}

/// A Python dict as a JSON value: a plain object when every key is a plain string, an
/// `$object` wrapper when it reads like a marker, and `$dict` pairs otherwise.
fn encode_dict_value(pairs: Vec<(Value, Value)>) -> Result<Value, String> {
    if pairs.iter().all(|(key, _)| matches!(key, Value::String(_))) {
        let map: Map<String, Value> = pairs
            .into_iter()
            .filter_map(|(key, value)| match key {
                Value::String(text) => Some((text, value)),
                _ => None,
            })
            .collect();
        if marker_shaped(&map) {
            let mut outer = Map::new();
            outer.insert("$object".to_string(), Value::Object(map));
            Ok(Value::Object(outer))
        } else {
            Ok(Value::Object(map))
        }
    } else {
        let items: Vec<Value> = pairs
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut outer = Map::new();
        outer.insert("$dict".to_string(), Value::Array(items));
        Ok(Value::Object(outer))
    }
}

fn is_hashable(value: &Value) -> bool {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => false,
        Kind::Tuple => {
            let items = pycompat::sequence(value).unwrap_or_default();
            items.iter().all(is_hashable)
        }
        _ => true,
    }
}

fn unhashable(value: &Value) -> String {
    match kind(value) {
        Kind::Tuple => {
            for item in pycompat::sequence(value).unwrap_or_default() {
                if !is_hashable(&item) {
                    return unhashable(&item);
                }
            }
            format!("TypeError: unhashable type: '{}'", type_name(value))
        }
        _ => format!("TypeError: unhashable type: '{}'", type_name(value)),
    }
}

/// `pairs[key] = value` with Python's dict key equality and insertion order.
fn insert_pair(pairs: &mut Vec<(Value, Value)>, key: Value, value: Value) -> Result<(), String> {
    if !is_hashable(&key) {
        return Err(unhashable(&key));
    }
    if let Some(slot) = pairs.iter_mut().find(|(existing, _)| py_eq(existing, &key)) {
        slot.1 = value;
    } else {
        pairs.push((key, value));
    }
    Ok(())
}

/// `doc[key] = value` for a dict-like value, keeping its JSON shape.
fn set_item(doc: &mut Value, key: &str, value: Value) -> Result<(), String> {
    if kind(doc) != Kind::Dict {
        return Err(format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(doc)
        ));
    }
    let mut pairs = dict_pairs(doc).unwrap_or_default();
    insert_pair(&mut pairs, Value::String(key.to_string()), value)?;
    *doc = encode_dict_value(pairs)?;
    Ok(())
}

/// `value.pop(key, None)` for a dict-like value.
fn pop_item(value: &mut Value, key: &Value) -> Result<(), String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'pop'",
            type_name(value)
        ));
    }
    if !is_hashable(key) {
        return Err(unhashable(key));
    }
    let mut pairs = dict_pairs(value).unwrap_or_default();
    if let Some(index) = pairs.iter().position(|(existing, _)| py_eq(existing, key)) {
        pairs.remove(index);
    }
    *value = encode_dict_value(pairs)?;
    Ok(())
}

/// `mapping.update(other)` for a dict-like value and a mapping or iterable of pairs.
fn update_dict(value: &mut Value, other: &Value) -> Result<(), String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'update'",
            type_name(value)
        ));
    }
    let mut pairs = dict_pairs(value).unwrap_or_default();
    if kind(other) == Kind::Dict {
        for (key, item) in dict_pairs(other).unwrap_or_default() {
            insert_pair(&mut pairs, key, item)?;
        }
    } else {
        let items = iterate(other)?;
        for (index, item) in items.iter().enumerate() {
            let sequence = match kind(item) {
                Kind::List | Kind::Tuple | Kind::Str | Kind::Bytes | Kind::Set | Kind::Dict => {
                    iterate(item)?
                }
                _ => {
                    return Err(format!(
                        "TypeError: cannot convert dictionary update sequence element #{index} to a sequence"
                    ));
                }
            };
            if sequence.len() != 2 {
                return Err(format!(
                    "ValueError: dictionary update sequence element #{index} has length {}; 2 is required",
                    sequence.len()
                ));
            }
            insert_pair(&mut pairs, sequence[0].clone(), sequence[1].clone())?;
        }
    }
    *value = encode_dict_value(pairs)?;
    Ok(())
}

/// `mapping.get(key)` for any Python key.
fn dict_get_any(value: &Value, key: &Value) -> Result<Option<Value>, String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'get'",
            type_name(value)
        ));
    }
    if !is_hashable(key) {
        return Err(unhashable(key));
    }
    Ok(dict_pairs(value)
        .unwrap_or_default()
        .into_iter()
        .find(|(existing, _)| py_eq(existing, key))
        .map(|(_, item)| item))
}

/// Python's `left in right`.
fn py_in(needle: &Value, haystack: &Value) -> Result<bool, String> {
    match kind(haystack) {
        Kind::Str => {
            if kind(needle) != Kind::Str {
                return Err(format!(
                    "TypeError: 'in <string>' requires string as left operand, not {}",
                    type_name(needle)
                ));
            }
            let text = decoded_str(haystack).unwrap_or_default();
            let wanted = decoded_str(needle).unwrap_or_default();
            Ok(text.contains(&wanted))
        }
        Kind::Dict | Kind::Set => {
            if !is_hashable(needle) {
                return Err(unhashable(needle));
            }
            let items = iterate(haystack)?;
            Ok(contains(&items, needle))
        }
        _ => {
            let items = iterate(haystack)?;
            Ok(contains(&items, needle))
        }
    }
}

fn int_literal_error(text: &str) -> String {
    format!(
        "ValueError: invalid literal for int() with base 10: {}",
        py_repr(&Value::String(text.to_string()))
    )
}

/// Python's `int(text)` for a base-10 string (whitespace, sign and digit underscores).
fn parse_int_text(text: &str) -> Result<i64, String> {
    let trimmed = text.trim();
    let (negative, rest) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    if rest.is_empty() {
        return Err(int_literal_error(text));
    }
    let mut digits = String::new();
    let bytes = rest.as_bytes();
    let mut previous_digit = false;
    for (index, byte) in bytes.iter().enumerate() {
        if byte.is_ascii_digit() {
            digits.push(char::from(*byte));
            previous_digit = true;
        } else if *byte == b'_' {
            let next_digit = bytes
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_digit());
            if !previous_digit || !next_digit {
                return Err(int_literal_error(text));
            }
            previous_digit = false;
        } else {
            return Err(int_literal_error(text));
        }
    }
    if digits.is_empty() {
        return Err(int_literal_error(text));
    }
    let magnitude: i64 = digits.parse().map_err(|_| {
        format!(
            "OverflowError: int too large to convert to i64: {}",
            py_repr(&Value::String(text.to_string()))
        )
    })?;
    Ok(if negative { -magnitude } else { magnitude })
}

/// Python's `int(value)`.
fn py_int(value: &Value) -> Result<i64, String> {
    match kind(value) {
        Kind::Bool => Ok(i64::from(matches!(value, Value::Bool(true)))),
        Kind::Int => {
            let text = int_text(value).unwrap_or_default();
            text.trim()
                .parse::<i64>()
                .map_err(|_| "OverflowError: int too large to convert".to_string())
        }
        Kind::Float => {
            let number = float_value(value).unwrap_or(f64::NAN);
            if number.is_nan() {
                return Err("ValueError: cannot convert float NaN to integer".to_string());
            }
            if number.is_infinite() {
                return Err("OverflowError: cannot convert float infinity to integer".to_string());
            }
            Ok(number.trunc() as i64)
        }
        Kind::Str => parse_int_text(&decoded_str(value).unwrap_or_default()),
        _ => Err(format!(
            "TypeError: int() argument must be a string, a bytes-like object or a real number, not '{}'",
            type_name(value)
        )),
    }
}

/// Port of `case_answers` (`src/evidex/bench/__init__.py:67`).
pub fn case_answers(bench: Value, case: Value) -> Result<Value, String> {
    let mut doc = subscript(&bench, "base_answers")?;
    if let Some(flag) = attr_get(&case, "drop_all_answers")?
        && truthy(&flag)
    {
        set_item(&mut doc, "answers", Value::Object(Map::new()))?;
    }
    let drop_raw = attr_get(&case, "drop_answers")?;
    let drop_keys = match drop_raw {
        Some(value) if truthy(&value) => iterate(&value)?,
        _ => Vec::new(),
    };
    for qid in drop_keys {
        let mut answers = subscript(&doc, "answers")?;
        pop_item(&mut answers, &qid)?;
        set_item(&mut doc, "answers", answers)?;
    }
    let mut answers = subscript(&doc, "answers")?;
    let new_raw = attr_get(&case, "answers")?;
    let new_answers = match new_raw {
        Some(value) if truthy(&value) => value,
        _ => Value::Object(Map::new()),
    };
    update_dict(&mut answers, &new_answers)?;
    set_item(&mut doc, "answers", answers)?;
    Ok(doc)
}

/// Port of `score_case` (`src/evidex/bench/__init__.py:111`).
pub fn score_case(case: Value, report: Value) -> Result<Value, String> {
    let findings = subscript(&report, "findings")?;
    let finding_items = iterate(&findings)?;
    let mut rows: Vec<(Value, Value)> = Vec::new();
    for finding in finding_items {
        let rule_id = subscript(&finding, "rule_id")?;
        insert_pair(&mut rows, rule_id, finding)?;
    }
    let planted_raw = attr_get(&case, "planted")?;
    let planted_items = match planted_raw {
        Some(value) => iterate(&value)?,
        None => Vec::new(),
    };
    let mut planted: Vec<Value> = Vec::with_capacity(planted_items.len());
    for p in planted_items {
        let rule = subscript(&p, "rule")?;
        if !is_hashable(&rule) {
            return Err(unhashable(&rule));
        }
        let row = rows
            .iter()
            .find(|(key, _)| py_eq(key, &rule))
            .map(|(_, value)| value.clone());
        let mut caught = false;
        if let Some(row_value) = &row
            && truthy(row_value)
        {
            let row_result = subscript(row_value, "result")?;
            let wanted_result = subscript(&p, "result")?;
            if py_eq(&row_result, &wanted_result) {
                let gap_contains = subscript(&p, "gap_contains")?;
                let gap = match attr_get(row_value, "gap")? {
                    Some(value) if truthy(&value) => value,
                    _ => Value::String(String::new()),
                };
                caught = py_in(&gap_contains, &gap)?;
            }
        }
        if kind(&p) != Kind::Dict {
            return Err(format!(
                "TypeError: '{}' object is not a mapping",
                type_name(&p)
            ));
        }
        let mut pairs = dict_pairs(&p).unwrap_or_default();
        insert_pair(
            &mut pairs,
            Value::String("caught".to_string()),
            Value::Bool(caught),
        )?;
        let got = match &row {
            Some(row_value) if truthy(row_value) => subscript(row_value, "result")?,
            _ => Value::Null,
        };
        insert_pair(&mut pairs, Value::String("got".to_string()), got)?;
        planted.push(encode_dict_value(pairs)?);
    }
    let expected = subscript(&case, "expected")?;
    if kind(&expected) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&expected)
        ));
    }
    let expected_items = dict_pairs(&expected).unwrap_or_default();
    let mut mismatch_pairs: Vec<(Value, Value)> = Vec::new();
    for (rule, want) in expected_items {
        if !is_hashable(&rule) {
            return Err(unhashable(&rule));
        }
        let row = rows
            .iter()
            .find(|(key, _)| py_eq(key, &rule))
            .map(|(_, value)| value.clone());
        let different = match &row {
            None => true,
            Some(row_value) => {
                let row_result = subscript(row_value, "result")?;
                !py_eq(&row_result, &want)
            }
        };
        if different {
            let got = match &row {
                Some(row_value) => subscript(row_value, "result")?,
                None => Value::Null,
            };
            let mut value_pairs = Vec::new();
            insert_pair(
                &mut value_pairs,
                Value::String("expected".to_string()),
                want,
            )?;
            insert_pair(&mut value_pairs, Value::String("got".to_string()), got)?;
            insert_pair(&mut mismatch_pairs, rule, encode_dict_value(value_pairs)?)?;
        }
    }
    let mismatches = encode_dict_value(mismatch_pairs)?;
    let case_id = subscript(&case, "id")?;
    let mut result_pairs: Vec<(Value, Value)> = Vec::new();
    insert_pair(&mut result_pairs, Value::String("id".to_string()), case_id)?;
    let mut results_pairs: Vec<(Value, Value)> = Vec::new();
    for (rule, finding) in &rows {
        let result = subscript(finding, "result")?;
        insert_pair(&mut results_pairs, rule.clone(), result)?;
    }
    let results = encode_dict_value(results_pairs)?;
    insert_pair(
        &mut result_pairs,
        Value::String("results".to_string()),
        results,
    )?;
    insert_pair(
        &mut result_pairs,
        Value::String("planted".to_string()),
        Value::Array(planted),
    )?;
    insert_pair(
        &mut result_pairs,
        Value::String("mismatches".to_string()),
        mismatches,
    )?;
    encode_dict_value(result_pairs)
}

struct RuleEntry {
    key: Value,
    fields: Map<String, Value>,
}

fn default_entry() -> Map<String, Value> {
    let mut fields = Map::new();
    for key in [
        "planted",
        "caught",
        "failed_rows",
        "true_failed_rows",
        "unsafe_passes",
        "mismatches",
    ] {
        fields.insert(key.to_string(), Value::from(0i64));
    }
    fields
}

fn entry_index(rules: &mut Vec<RuleEntry>, rule: &Value) -> Result<usize, String> {
    if !is_hashable(rule) {
        return Err(unhashable(rule));
    }
    if let Some(index) = rules.iter().position(|entry| py_eq(&entry.key, rule)) {
        return Ok(index);
    }
    let index = rules.len();
    rules.push(RuleEntry {
        key: rule.clone(),
        fields: default_entry(),
    });
    Ok(index)
}

fn field_int(fields: &Map<String, Value>, key: &str) -> Result<i64, String> {
    let Some(value) = fields.get(key) else {
        return Err(format!("KeyError: '{key}'"));
    };
    if let Some(number) = value.as_i64() {
        return Ok(number);
    }
    if let Some(number) = value.as_u64() {
        return i64::try_from(number).map_err(|_| "OverflowError: int too large".to_string());
    }
    int_text(value)
        .and_then(|text| text.trim().parse::<i64>().ok())
        .ok_or_else(|| {
            format!(
                "TypeError: '{}' object cannot be interpreted as an integer",
                type_name(value)
            )
        })
}

fn add_field(fields: &mut Map<String, Value>, key: &str, amount: i64) -> Result<(), String> {
    let current = field_int(fields, key)?;
    let next = current
        .checked_add(amount)
        .ok_or_else(|| "OverflowError: integer overflow".to_string())?;
    fields.insert(key.to_string(), Value::from(next));
    Ok(())
}

fn numeric_key(value: &Value) -> Option<f64> {
    match kind(value) {
        Kind::Bool => Some(if matches!(value, Value::Bool(true)) {
            1.0
        } else {
            0.0
        }),
        Kind::Int | Kind::Float => float_value(value),
        _ => None,
    }
}

/// Python `<` on two sequence keys: element-wise using `==` first (as CPython's tuple
/// comparison does), then `<` on the first unequal pair, then length.
fn compare_tuples(left: &[Value], right: &[Value]) -> Result<Ordering, String> {
    for (a, b) in left.iter().zip(right) {
        if py_eq(a, b) {
            continue;
        }
        let ordering = compare_keys(a, b)?;
        if ordering == Ordering::Equal {
            // Incomparable under `<` (NaN): Python's `<` is false both ways, so keep order.
            return Ok(Ordering::Equal);
        }
        return Ok(ordering);
    }
    Ok(left.len().cmp(&right.len()))
}

/// Python `<` on two rule keys, or the TypeError Python raises when the types cannot be
/// ordered.
fn compare_keys(left: &Value, right: &Value) -> Result<Ordering, String> {
    if kind(left) == Kind::Str && kind(right) == Kind::Str {
        return Ok(decoded_str(left)
            .unwrap_or_default()
            .cmp(&decoded_str(right).unwrap_or_default()));
    }
    match (kind(left), kind(right)) {
        (Kind::Bytes, Kind::Bytes) => Ok(pycompat::decoded_bytes(left)
            .unwrap_or_default()
            .cmp(&pycompat::decoded_bytes(right).unwrap_or_default())),
        (Kind::Tuple, Kind::Tuple) => compare_tuples(
            &pycompat::sequence(left).unwrap_or_default(),
            &pycompat::sequence(right).unwrap_or_default(),
        ),
        (Kind::Int, Kind::Int) => Ok(int_cmp(
            &int_text(left).unwrap_or_default(),
            &int_text(right).unwrap_or_default(),
        )),
        (Kind::Int, Kind::Float) => {
            let f = float_value(right).unwrap_or(f64::NAN);
            Ok(if f.is_nan() {
                Ordering::Less
            } else {
                int_float_cmp(&int_text(left).unwrap_or_default(), f)
            })
        }
        (Kind::Float, Kind::Int) => {
            let f = float_value(left).unwrap_or(f64::NAN);
            Ok(if f.is_nan() {
                Ordering::Greater
            } else {
                int_float_cmp(&int_text(right).unwrap_or_default(), f).reverse()
            })
        }
        (Kind::Float, Kind::Float)
        | (Kind::Bool, Kind::Int | Kind::Float)
        | (Kind::Int | Kind::Float, Kind::Bool)
        | (Kind::Bool, Kind::Bool) => match (numeric_key(left), numeric_key(right)) {
            (Some(a), Some(b)) => Ok(match (a.is_nan(), b.is_nan()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    let na = if a == 0.0 { 0.0 } else { a };
                    let nb = if b == 0.0 { 0.0 } else { b };
                    na.total_cmp(&nb)
                }
            }),
            _ => Err(format!(
                "TypeError: '<' not supported between instances of '{}' and '{}'",
                type_name(left),
                type_name(right)
            )),
        },
        _ => Err(format!(
            "TypeError: '<' not supported between instances of '{}' and '{}'",
            type_name(left),
            type_name(right)
        )),
    }
}

/// Python's `len(value)`.
fn py_len(value: &Value) -> Result<i64, String> {
    let length = match kind(value) {
        Kind::List | Kind::Tuple | Kind::Set => pycompat::sequence(value).map(|items| items.len()),
        Kind::Dict => dict_pairs(value).map(|pairs| pairs.len()),
        Kind::Str => decoded_str(value).map(|text| text.chars().count()),
        Kind::Bytes => pycompat::decoded_bytes(value).map(|bytes| bytes.len()),
        _ => None,
    };
    match length {
        Some(count) => Ok(count as i64),
        None => Err(format!(
            "TypeError: object of type '{}' has no len()",
            type_name(value)
        )),
    }
}

/// Port of `summarise` (`src/evidex/bench/__init__.py:131`).
pub fn summarise(bench: Value, scored: Value) -> Result<Value, String> {
    let mut rules: Vec<RuleEntry> = Vec::new();
    let cases_raw = subscript(&bench, "cases")?;
    let case_items = iterate(&cases_raw)?;
    let mut cases: Vec<(Value, Value)> = Vec::new();
    for case in case_items {
        let id = subscript(&case, "id")?;
        insert_pair(&mut cases, id, case)?;
    }
    let scored_items = iterate(&scored)?;
    for s in &scored_items {
        let sid = subscript(s, "id")?;
        if !is_hashable(&sid) {
            return Err(unhashable(&sid));
        }
        let case = cases
            .iter()
            .find(|(key, _)| py_eq(key, &sid))
            .map(|(_, value)| value.clone())
            .ok_or_else(|| format!("KeyError: {}", py_repr(&sid)))?;
        let mut planted_failed: Vec<Value> = Vec::new();
        let planted_raw = attr_get(&case, "planted")?;
        let case_planted = match planted_raw {
            Some(value) => iterate(&value)?,
            None => Vec::new(),
        };
        for p in case_planted {
            let result = subscript(&p, "result")?;
            if py_eq(&result, &Value::String("failed".to_string())) {
                let rule = subscript(&p, "rule")?;
                if !is_hashable(&rule) {
                    return Err(unhashable(&rule));
                }
                if !contains(&planted_failed, &rule) {
                    planted_failed.push(rule);
                }
            }
        }
        let scored_planted = iterate(&subscript(s, "planted")?)?;
        for p in scored_planted {
            let rule = subscript(&p, "rule")?;
            let index = entry_index(&mut rules, &rule)?;
            add_field(&mut rules[index].fields, "planted", 1)?;
            let caught_value = subscript(&p, "caught")?;
            let caught = py_int(&caught_value)?;
            add_field(&mut rules[index].fields, "caught", caught)?;
        }
        let results_value = subscript(s, "results")?;
        if kind(&results_value) != Kind::Dict {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'items'",
                type_name(&results_value)
            ));
        }
        let result_items = dict_pairs(&results_value).unwrap_or_default();
        let failed = Value::String("failed".to_string());
        let passed = Value::String("passed".to_string());
        for (rule, result) in result_items {
            let index = entry_index(&mut rules, &rule)?;
            if py_eq(&result, &failed) {
                add_field(&mut rules[index].fields, "failed_rows", 1)?;
                let true_failed = i64::from(contains(&planted_failed, &rule));
                add_field(&mut rules[index].fields, "true_failed_rows", true_failed)?;
            }
            if py_eq(&result, &passed) {
                let expected = subscript(&case, "expected")?;
                let expected_result = dict_get_any(&expected, &rule)?;
                let is_passed = match expected_result {
                    Some(value) => py_eq(&value, &passed),
                    None => false,
                };
                if !is_passed {
                    add_field(&mut rules[index].fields, "unsafe_passes", 1)?;
                }
            }
        }
        let mismatches = iterate(&subscript(s, "mismatches")?)?;
        for rule in mismatches {
            let index = entry_index(&mut rules, &rule)?;
            add_field(&mut rules[index].fields, "mismatches", 1)?;
        }
    }
    for entry in &mut rules {
        let planted = field_int(&entry.fields, "planted")?;
        let recall = if planted != 0 {
            let caught = field_int(&entry.fields, "caught")?;
            Value::from(caught as f64 / planted as f64)
        } else {
            Value::Null
        };
        entry.fields.insert("recall".to_string(), recall);
        let failed_rows = field_int(&entry.fields, "failed_rows")?;
        let precision = if failed_rows != 0 {
            let true_failed_rows = field_int(&entry.fields, "true_failed_rows")?;
            Value::from(true_failed_rows as f64 / failed_rows as f64)
        } else {
            Value::Null
        };
        entry.fields.insert("precision".to_string(), precision);
    }
    let one = Value::from(1.0f64);
    let mut ok = true;
    for entry in &rules {
        let recall = entry.fields.get("recall").cloned().unwrap_or(Value::Null);
        let recall_ok = py_eq(&recall, &Value::Null) || py_eq(&recall, &one);
        let precision = entry
            .fields
            .get("precision")
            .cloned()
            .unwrap_or(Value::Null);
        let precision_ok = py_eq(&precision, &Value::Null) || py_eq(&precision, &one);
        let unsafe_passes = entry
            .fields
            .get("unsafe_passes")
            .cloned()
            .unwrap_or(Value::Null);
        let mismatches = entry
            .fields
            .get("mismatches")
            .cloned()
            .unwrap_or(Value::Null);
        if !(recall_ok && precision_ok && !truthy(&unsafe_passes) && !truthy(&mismatches)) {
            ok = false;
            break;
        }
    }
    let benchmark = subscript(&bench, "benchmark")?;
    let law = subscript(&bench, "law")?;
    let cases_count = py_len(&scored)?;
    let mut sorted = rules;
    if sorted.len() > 1 {
        let left = &sorted[0].key;
        for other in &sorted[1..] {
            compare_keys(left, &other.key)?;
        }
        let mut failure = None;
        sorted.sort_by(|a, b| match compare_keys(&a.key, &b.key) {
            Ok(ordering) => ordering,
            Err(message) => {
                if failure.is_none() {
                    failure = Some(message);
                }
                Ordering::Equal
            }
        });
        if let Some(message) = failure {
            return Err(message);
        }
    }
    let rules_pairs: Vec<(Value, Value)> = sorted
        .into_iter()
        .map(|entry| (entry.key, Value::Object(entry.fields)))
        .collect();
    let rules_value = encode_dict_value(rules_pairs)?;
    let mut out_pairs: Vec<(Value, Value)> = Vec::new();
    insert_pair(
        &mut out_pairs,
        Value::String("benchmark".to_string()),
        benchmark,
    )?;
    insert_pair(&mut out_pairs, Value::String("law".to_string()), law)?;
    insert_pair(
        &mut out_pairs,
        Value::String("cases".to_string()),
        Value::from(cases_count),
    )?;
    insert_pair(
        &mut out_pairs,
        Value::String("rules".to_string()),
        rules_value,
    )?;
    insert_pair(
        &mut out_pairs,
        Value::String("ok".to_string()),
        Value::Bool(ok),
    )?;
    insert_pair(
        &mut out_pairs,
        Value::String("case_results".to_string()),
        scored,
    )?;
    insert_pair(
        &mut out_pairs,
        Value::String("labels_reviewed".to_string()),
        Value::Bool(false),
    )?;
    encode_dict_value(out_pairs)
}
