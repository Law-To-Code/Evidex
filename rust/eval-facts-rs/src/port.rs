//! The Rust port of `src/evidex/eval/facts.py`.
//!
//! `run_checks` stays in Python: it calls `checks()` in `evidex.core`, which loads
//! `checks.yaml` through the evidex.core YAML loader. `build_facts` is pure dict/list logic;
//! it reproduces Python's truthiness, item access, `str()`, sorting and errors through the
//! shared `pycompat` helpers. The text rules follow CPython 3.14 (Unicode 16.0): `py_lower`
//! pins final sigma and the code points Unicode 17 added, which Rust's tables lowercase but
//! Python 16 leaves alone.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use pycompat::{
    Kind, attr_get, contains, decoded_bytes, decoded_str, dict_pairs, float_value, int_cmp,
    int_float_cmp, int_text, iterate, kind, py_eq, py_str, sequence, subscript, truthy, type_name,
};
use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};

const NONE_WORDS: [&str; 11] = [
    "",
    "none",
    "none yet",
    "no",
    "nothing",
    "not yet",
    "not set",
    "unknown",
    "n/a",
    "na",
    "manual review only",
];

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

fn empty_dict() -> Value {
    Value::Object(Map::new())
}

/// `value.get(key)` -> Python `None` when missing.
fn get_null(value: &Value, key: &str) -> Result<Value, String> {
    Ok(attr_get(value, key)?.unwrap_or(Value::Null))
}

/// `value or {}` for a fetched dict attribute.
fn or_empty(value: Option<Value>) -> Value {
    match value {
        Some(value) if truthy(&value) => value,
        _ => empty_dict(),
    }
}

/// `value.get(key) or []`.
fn list_or_empty(value: &Value, key: &str) -> Result<Value, String> {
    match attr_get(value, key)? {
        Some(value) if truthy(&value) => Ok(value),
        _ => Ok(Value::Array(Vec::new())),
    }
}

/// `_confirmed`: `bool(prov and prov.get("confirmed_by"))`.
fn confirmed(prov: Option<Value>) -> Result<bool, String> {
    match prov {
        Some(prov) if truthy(&prov) => {
            Ok(attr_get(&prov, "confirmed_by")?.is_some_and(|found| truthy(&found)))
        }
        _ => Ok(false),
    }
}

/// `_by`: `(prov or {}).get("confirmed_by") or None`.
fn confirmed_by(prov: Option<Value>) -> Result<Value, String> {
    let prov = match prov {
        Some(prov) if truthy(&prov) => prov,
        _ => empty_dict(),
    };
    match attr_get(&prov, "confirmed_by")? {
        Some(found) if truthy(&found) => Ok(found),
        _ => Ok(Value::Null),
    }
}

/// Python's `str.strip()` whitespace: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// Python's Cased property, near enough: lowercase/uppercase plus titlecase letters.
fn cased(c: char) -> bool {
    c.is_lowercase()
        || c.is_uppercase()
        || get_general_category(c) == GeneralCategory::TitlecaseLetter
}

/// Python's Case_Ignorable property: Mn, Me, Cf, Lm, Sk and Word_Break punctuation.
fn case_ignorable(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::NonspacingMark
            | GeneralCategory::EnclosingMark
            | GeneralCategory::Format
            | GeneralCategory::ModifierLetter
            | GeneralCategory::ModifierSymbol
    ) || matches!(
        c,
        '\u{0027}'
            | '\u{002E}'
            | '\u{003A}'
            | '\u{00B7}'
            | '\u{0387}'
            | '\u{05F4}'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{2024}'
            | '\u{2027}'
            | '\u{FE13}'
            | '\u{FE52}'
            | '\u{FE55}'
            | '\u{FF07}'
            | '\u{FF0E}'
            | '\u{FF1A}'
    )
}

/// Unicode Final_Sigma test for U+03A3 at `index`.
fn final_sigma(chars: &[char], index: usize) -> bool {
    let mut before = false;
    let mut i = index;
    while i > 0 {
        i -= 1;
        let c = chars[i];
        if case_ignorable(c) {
            continue;
        }
        before = cased(c);
        break;
    }
    if !before {
        return false;
    }
    let mut j = index + 1;
    while j < chars.len() {
        let c = chars[j];
        if case_ignorable(c) {
            j += 1;
            continue;
        }
        return !cased(c);
    }
    true
}

/// `str.lower()`: Rust's tables map 48 code points Unicode 17 added; Python 16 leaves them.
fn py_lower(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (index, &c) in chars.iter().enumerate() {
        if c == '\u{03A3}' {
            out.push(if final_sigma(&chars, index) {
                '\u{03C2}'
            } else {
                '\u{03C3}'
            });
            continue;
        }
        let o = c as u32;
        if matches!(
            o,
            0xA7CE
                | 0xA7D2
                | 0xA7D4
                | 0xA7DD
                | 0xA7E2
                | 0xAB6C
                | 0xAB6D
                | (0x16EA0..=0x16EB8)
                | 0x1DF40
                | 0x1DF48
                | 0x1DF4A
                | 0x1DF4D
                | 0x1DF51
                | 0x1DF68
                | 0x1DF6A
                | 0x1DF6C
                | 0x1DF6E
                | 0x1DF72
                | 0x1DF74
                | 0x1DF76
                | 0x1DF78
                | 0x1DF7A
                | 0x1DF7C
                | 0x1DF7E
        ) {
            out.push(c);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// The type name Python blames when hashing an unhashable value; tuples blame their element.
fn unhashable_kind(value: &Value) -> Option<String> {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => Some(type_name(value)),
        Kind::Tuple => sequence(value)
            .unwrap_or_default()
            .iter()
            .find_map(unhashable_kind),
        _ => None,
    }
}

/// Python's `hash()` failure for a value that cannot be put in a set.
fn hash_check(value: &Value) -> Result<(), String> {
    match unhashable_kind(value) {
        Some(kind_name) => Err(format!("TypeError: unhashable type: '{kind_name}'")),
        None => Ok(()),
    }
}

/// `set(iterable)` as an insertion-ordered list with Python equality.
fn to_py_set(value: &Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for item in iterate(value)? {
        hash_check(&item)?;
        if !out.iter().any(|seen| py_eq(seen, &item)) {
            out.push(item);
        }
    }
    Ok(out)
}

fn intish(value: &Value) -> String {
    if kind(value) == Kind::Bool {
        if matches!(value, Value::Bool(true)) {
            "1".to_string()
        } else {
            "0".to_string()
        }
    } else {
        int_text(value).unwrap_or_default()
    }
}

/// Python's `a < b` over the value kinds an inventory can hold.
fn py_lt(a: &Value, b: &Value) -> Result<bool, String> {
    if py_eq(a, b) {
        return Ok(false);
    }
    let (ka, kb) = (kind(a), kind(b));
    match (ka, kb) {
        (Kind::Bool | Kind::Int | Kind::Float, Kind::Bool | Kind::Int | Kind::Float) => {
            let a_float = ka == Kind::Float;
            let b_float = kb == Kind::Float;
            let ordering = match (a_float, b_float) {
                (false, false) => int_cmp(&intish(a), &intish(b)),
                (true, true) => {
                    let (x, y) = (
                        float_value(a).unwrap_or(f64::NAN),
                        float_value(b).unwrap_or(f64::NAN),
                    );
                    if x.is_nan() || y.is_nan() {
                        return Ok(false);
                    }
                    x.partial_cmp(&y).unwrap_or(Ordering::Equal)
                }
                (false, true) => {
                    let y = float_value(b).unwrap_or(f64::NAN);
                    if y.is_nan() {
                        return Ok(false);
                    }
                    int_float_cmp(&intish(a), y)
                }
                (true, false) => {
                    let x = float_value(a).unwrap_or(f64::NAN);
                    if x.is_nan() {
                        return Ok(false);
                    }
                    int_float_cmp(&intish(b), x).reverse()
                }
            };
            Ok(ordering == Ordering::Less)
        }
        (Kind::Str, Kind::Str) => {
            Ok(decoded_str(a).unwrap_or_default() < decoded_str(b).unwrap_or_default())
        }
        (Kind::Bytes, Kind::Bytes) => {
            Ok(decoded_bytes(a).unwrap_or_default() < decoded_bytes(b).unwrap_or_default())
        }
        (Kind::List, Kind::List) | (Kind::Tuple, Kind::Tuple) => {
            let x = sequence(a).unwrap_or_default();
            let y = sequence(b).unwrap_or_default();
            for (p, q) in x.iter().zip(&y) {
                if !py_eq(p, q) {
                    return py_lt(p, q);
                }
            }
            Ok(x.len() < y.len())
        }
        _ => Err(format!(
            "TypeError: '<' not supported between instances of '{}' and '{}'",
            type_name(a),
            type_name(b)
        )),
    }
}

/// `sorted(values)`, stopping on the first Python ordering error.
fn py_sorted(values: &[Value]) -> Result<Vec<Value>, String> {
    let mut items = values.to_vec();
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && py_lt(&items[j], &items[j - 1])? {
            items.swap(j, j - 1);
            j -= 1;
        }
    }
    Ok(items)
}

/// Python's `item in container`.
fn py_contains(container: &Value, item: &Value) -> Result<bool, String> {
    match kind(container) {
        Kind::List | Kind::Tuple => Ok(contains(&sequence(container).unwrap_or_default(), item)),
        Kind::Set => {
            if kind(item) == Kind::Set {
                return Ok(false);
            }
            if let Some(inner) = unhashable_kind(item) {
                return Err(format!(
                    "TypeError: cannot use '{}' as a set element (unhashable type: '{inner}')",
                    type_name(item)
                ));
            }
            Ok(contains(&sequence(container).unwrap_or_default(), item))
        }
        Kind::Dict => {
            if let Some(inner) = unhashable_kind(item) {
                return Err(format!(
                    "TypeError: cannot use '{}' as a dict key (unhashable type: '{inner}')",
                    type_name(item)
                ));
            }
            Ok(dict_pairs(container)
                .unwrap_or_default()
                .iter()
                .any(|(key, _)| py_eq(key, item)))
        }
        Kind::Str => {
            if kind(item) != Kind::Str {
                return Err(format!(
                    "TypeError: 'in <string>' requires string as left operand, not {}",
                    type_name(item)
                ));
            }
            Ok(decoded_str(container)
                .unwrap_or_default()
                .contains(&decoded_str(item).unwrap_or_default()))
        }
        Kind::Bytes => {
            let haystack = decoded_bytes(container).unwrap_or_default();
            if kind(item) == Kind::Bytes {
                let needle = decoded_bytes(item).unwrap_or_default();
                if needle.is_empty() {
                    return Ok(true);
                }
                return Ok(haystack
                    .windows(needle.len())
                    .any(|window| window == needle.as_slice()));
            }
            if matches!(kind(item), Kind::Int | Kind::Bool) {
                let digits = if kind(item) == Kind::Bool {
                    if matches!(item, Value::Bool(true)) {
                        "1".to_string()
                    } else {
                        "0".to_string()
                    }
                } else {
                    int_text(item).unwrap_or_default()
                };
                if int_cmp(&digits, "0") == Ordering::Less
                    || int_cmp(&digits, "255") == Ordering::Greater
                {
                    return Err("ValueError: byte must be in range(0, 256)".to_string());
                }
                let byte: u8 = digits.parse().unwrap_or(0);
                return Ok(haystack.contains(&byte));
            }
            Err(format!(
                "TypeError: a bytes-like object is required, not '{}'",
                type_name(item)
            ))
        }
        _ => Err(format!(
            "TypeError: argument of type '{}' is not iterable",
            type_name(container)
        )),
    }
}

/// Python's `container[0]` for the evidence fallback.
fn index_zero(value: &Value) -> Result<Value, String> {
    match kind(value) {
        Kind::List | Kind::Tuple => {
            let kind_name = if kind(value) == Kind::Tuple {
                "tuple"
            } else {
                "list"
            };
            let items = sequence(value).unwrap_or_default();
            items
                .into_iter()
                .next()
                .ok_or_else(|| format!("IndexError: {kind_name} index out of range"))
        }
        Kind::Bytes => decoded_bytes(value)
            .unwrap_or_default()
            .first()
            .map(|byte| Value::Number((*byte).into()))
            .ok_or_else(|| "IndexError: index out of range".to_string()),
        Kind::Str => decoded_str(value)
            .unwrap_or_default()
            .chars()
            .next()
            .map(|c| Value::String(c.to_string()))
            .ok_or_else(|| "IndexError: string index out of range".to_string()),
        Kind::Dict => {
            let zero = Value::Number(0.into());
            let pairs = dict_pairs(value).unwrap_or_default();
            for (key, found) in pairs {
                if py_eq(&key, &zero) {
                    return Ok(found);
                }
            }
            Err("KeyError: 0".to_string())
        }
        _ => Err(format!(
            "TypeError: '{}' object is not subscriptable",
            type_name(value)
        )),
    }
}

/// Port of `build_facts` (`src/evidex/eval/facts.py:58`).
pub fn build_facts(inv: Value) -> Result<Value, String> {
    let coverage = or_empty(attr_get(&inv, "coverage")?);
    let open_qs =
        to_py_set(&attr_get(&coverage, "open_questions")?.unwrap_or(Value::Array(Vec::new())))?;
    let answered =
        to_py_set(&attr_get(&coverage, "answered")?.unwrap_or(Value::Array(Vec::new())))?;
    let org = or_empty(attr_get(&inv, "organisation")?);
    let cats_value = list_or_empty(&inv, "data_categories")?;
    let cats = iterate(&cats_value)?;

    let mut store_ids_with_data: Vec<Value> = Vec::new();
    for c in &cats {
        let stores_value = attr_get(c, "stores")?.unwrap_or(Value::Array(Vec::new()));
        for sid in iterate(&stores_value)? {
            hash_check(&sid)?;
            if !store_ids_with_data.iter().any(|seen| py_eq(seen, &sid)) {
                store_ids_with_data.push(sid);
            }
        }
    }

    let stores_value = list_or_empty(&inv, "stores")?;
    let store_items = iterate(&stores_value)?;
    let mut stores = Vec::with_capacity(store_items.len());
    for s in &store_items {
        let id = subscript(s, "id")?;
        let country = get_null(s, "country")?;
        let public = get_null(s, "public")?;
        let encryption_at_rest = get_null(s, "encryption_at_rest")?;
        // Python evaluates the default eagerly: s["id"] in store_ids_with_data.
        hash_check(&id)?;
        let holds_default = Value::Bool(store_ids_with_data.iter().any(|seen| py_eq(seen, &id)));
        let holds_personal_data = attr_get(s, "holds_personal_data")?.unwrap_or(holds_default);
        let confirmed_value = {
            let from_confirmed = confirmed(attr_get(s, "confirmed")?)?;
            if from_confirmed {
                true
            } else {
                confirmed(attr_get(s, "provenance")?)?
            }
        };
        let locator = {
            let selected = match attr_get(s, "provenance")? {
                Some(value) if truthy(&value) => value,
                _ => match attr_get(s, "confirmed")? {
                    Some(value) if truthy(&value) => value,
                    _ => empty_dict(),
                },
            };
            attr_get(&selected, "locator")?.unwrap_or_else(|| id.clone())
        };
        let found_fields = attr_get(s, "found_fields")?.unwrap_or(Value::Null);
        let field_locators = if truthy(&found_fields) {
            found_fields
        } else {
            empty_dict()
        };
        let confirmed_by_value = {
            let from_confirmed = confirmed_by(attr_get(s, "confirmed")?)?;
            if truthy(&from_confirmed) {
                from_confirmed
            } else {
                confirmed_by(attr_get(s, "provenance")?)?
            }
        };
        let mut map = Map::new();
        map.insert("id".to_string(), id);
        map.insert("country".to_string(), country);
        map.insert("public".to_string(), public);
        map.insert("encryption_at_rest".to_string(), encryption_at_rest);
        map.insert("holds_personal_data".to_string(), holds_personal_data);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("locator".to_string(), locator);
        map.insert("field_locators".to_string(), field_locators);
        map.insert("confirmed_by".to_string(), confirmed_by_value);
        stores.push(Value::Object(map));
    }

    let flows_value = list_or_empty(&inv, "flows")?;
    let flow_items = iterate(&flows_value)?;
    let mut flows = Vec::with_capacity(flow_items.len());
    for f in &flow_items {
        let id = subscript(f, "id")?;
        let to = get_null(f, "to")?;
        let destination_country = get_null(f, "destination_country")?;
        let mechanism = get_null(f, "mechanism")?;
        let derogation_claimed = get_null(f, "derogation_claimed")?;
        let confirmed_value = confirmed(attr_get(f, "provenance")?)?;
        let locator = {
            let provenance = subscript(f, "provenance")?;
            subscript(&provenance, "locator")?
        };
        let confirmed_by_value = confirmed_by(attr_get(f, "provenance")?)?;
        let mut map = Map::new();
        map.insert("id".to_string(), id);
        map.insert("to".to_string(), to);
        map.insert("destination_country".to_string(), destination_country);
        map.insert("mechanism".to_string(), mechanism);
        map.insert("derogation_claimed".to_string(), derogation_claimed);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("locator".to_string(), locator);
        map.insert("confirmed_by".to_string(), confirmed_by_value);
        flows.push(Value::Object(map));
    }

    let decisions_value = list_or_empty(&inv, "automated_decisions")?;
    let decision_items = iterate(&decisions_value)?;
    let mut decisions = Vec::with_capacity(decision_items.len());
    for d in &decision_items {
        let id = subscript(d, "id")?;
        let component = get_null(d, "component")?;
        let inputs = list_or_empty(d, "inputs")?;
        let human_review_step = get_null(d, "human_review_step")?;
        let contest_channel = get_null(d, "contest_channel")?;
        let significant_effect = get_null(d, "significant_effect")?;
        let exception_claimed = get_null(d, "exception_claimed")?;
        let confirmed_value = confirmed(attr_get(d, "provenance")?)?;
        let locator = {
            let provenance = subscript(d, "provenance")?;
            subscript(&provenance, "locator")?
        };
        let confirmed_by_value = confirmed_by(attr_get(d, "provenance")?)?;
        let mut map = Map::new();
        map.insert("id".to_string(), id);
        map.insert("component".to_string(), component);
        map.insert("inputs".to_string(), inputs);
        map.insert("human_review_step".to_string(), human_review_step);
        map.insert("contest_channel".to_string(), contest_channel);
        map.insert("significant_effect".to_string(), significant_effect);
        map.insert("exception_claimed".to_string(), exception_claimed);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("locator".to_string(), locator);
        map.insert("confirmed_by".to_string(), confirmed_by_value);
        decisions.push(Value::Object(map));
    }

    let jobs_value = list_or_empty(&inv, "deletion_jobs")?;
    let job_items = iterate(&jobs_value)?;
    let mut jobs = Vec::with_capacity(job_items.len());
    for j in &job_items {
        let id = subscript(j, "id")?;
        let categories = list_or_empty(j, "data_categories")?;
        let confirmed_value = confirmed(attr_get(j, "provenance")?)?;
        let locator = {
            let provenance = subscript(j, "provenance")?;
            subscript(&provenance, "locator")?
        };
        let mut map = Map::new();
        map.insert("id".to_string(), id);
        map.insert("categories".to_string(), categories);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("locator".to_string(), locator);
        jobs.push(Value::Object(map));
    }

    let mut categories = Vec::with_capacity(cats.len());
    for c in &cats {
        let ret = match attr_get(c, "retention")? {
            Some(value) if truthy(&value) => value,
            _ => empty_dict(),
        };
        let deleted_by = if truthy(&ret) {
            let raw = attr_get(&ret, "deleted_by")?.unwrap_or(Value::String(String::new()));
            let rendered = py_str(&raw);
            py_lower(py_strip(&rendered))
        } else {
            String::new()
        };
        let cid = subscript(c, "id")?;
        let mut by_job: Vec<Value> = Vec::new();
        for j in &jobs {
            let job_categories = subscript(j, "categories")?;
            if py_contains(&job_categories, &cid)? {
                by_job.push(j.clone());
            }
        }
        let period_raw = attr_get(&ret, "period")?.unwrap_or(Value::String(String::new()));
        let period_text = py_str(&period_raw);
        let period_lower = py_lower(py_strip(&period_text));
        let has_period = !NONE_WORDS.contains(&period_lower.as_str());
        let has_deleted_by = py_contains(&ret, &text("deleted_by"))?;
        let deletion_named =
            truthy(&ret) && has_deleted_by && !NONE_WORDS.contains(&deleted_by.as_str());
        let mut deletion_found = Vec::with_capacity(by_job.len());
        for j in &by_job {
            deletion_found.push(subscript(j, "locator")?);
        }
        let deletion_found_confirmed = if by_job.is_empty() {
            false
        } else {
            let mut all = true;
            for j in &by_job {
                if !truthy(&subscript(j, "confirmed")?) {
                    all = false;
                    break;
                }
            }
            all
        };
        let deletion_absent = truthy(&ret)
            && has_deleted_by
            && NONE_WORDS.contains(&deleted_by.as_str())
            && by_job.is_empty();
        let locator = {
            let provenance_selected = match attr_get(&ret, "provenance")? {
                Some(value) if truthy(&value) => value,
                _ => empty_dict(),
            };
            let found = attr_get(&provenance_selected, "locator")?;
            match found {
                Some(value) if truthy(&value) => value,
                _ => {
                    let evidence = match attr_get(c, "evidence")? {
                        Some(value) if truthy(&value) => value,
                        _ => Value::Array(vec![empty_dict()]),
                    };
                    let first = index_zero(&evidence)?;
                    attr_get(&first, "locator")?.unwrap_or_else(|| cid.clone())
                }
            }
        };
        let confirmed_value = confirmed(attr_get(&ret, "provenance")?)?;
        let confirmed_by_value = confirmed_by(attr_get(&ret, "provenance")?)?;
        let mut map = Map::new();
        map.insert("id".to_string(), cid);
        map.insert("has_period".to_string(), Value::Bool(has_period));
        map.insert("deletion_named".to_string(), Value::Bool(deletion_named));
        map.insert("deletion_found".to_string(), Value::Array(deletion_found));
        map.insert(
            "deletion_found_confirmed".to_string(),
            Value::Bool(deletion_found_confirmed),
        );
        map.insert("deletion_absent".to_string(), Value::Bool(deletion_absent));
        map.insert("locator".to_string(), locator);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("confirmed_by".to_string(), confirmed_by_value);
        categories.push(Value::Object(map));
    }

    let documents_value = list_or_empty(&inv, "documents")?;
    let mut notice = None;
    for d in iterate(&documents_value)? {
        let kind_value = attr_get(&d, "kind")?;
        if notice.is_none() && kind_value.is_some_and(|value| py_eq(&value, &text("notice"))) {
            notice = Some(d);
        }
    }
    let notice = match notice {
        Some(n) => {
            let locator = subscript(&n, "path_or_url")?;
            let shown_before_submit = get_null(&n, "shown_before_submit")?;
            let items_present = get_null(&n, "items_present")?;
            let already_informed =
                matches!(attr_get(&n, "already_informed")?, Some(Value::Bool(true)));
            let confirmed_value = confirmed(attr_get(&n, "provenance")?)?;
            let confirmed_by_value = confirmed_by(attr_get(&n, "provenance")?)?;
            let mut map = Map::new();
            map.insert("locator".to_string(), locator);
            map.insert("shown_before_submit".to_string(), shown_before_submit);
            map.insert("items_present".to_string(), items_present);
            map.insert(
                "already_informed".to_string(),
                Value::Bool(already_informed),
            );
            map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
            map.insert("confirmed_by".to_string(), confirmed_by_value);
            Some(Value::Object(map))
        }
        None => None,
    };

    let forms_value = list_or_empty(&inv, "collection_points")?;
    let form_items = iterate(&forms_value)?;
    let mut forms = Vec::with_capacity(form_items.len());
    for f in &form_items {
        let id = subscript(f, "id")?;
        let link_seen = get_null(f, "notice_link_seen")?;
        let confirmed_value = confirmed(attr_get(f, "provenance")?)?;
        let locator = {
            let provenance = subscript(f, "provenance")?;
            subscript(&provenance, "locator")?
        };
        let confirmed_by_value = confirmed_by(attr_get(f, "provenance")?)?;
        let mut map = Map::new();
        map.insert("id".to_string(), id);
        map.insert("link_seen".to_string(), link_seen);
        map.insert("confirmed".to_string(), Value::Bool(confirmed_value));
        map.insert("locator".to_string(), locator);
        map.insert("confirmed_by".to_string(), confirmed_by_value);
        forms.push(Value::Object(map));
    }

    let purposes_value = list_or_empty(&inv, "purposes")?;
    let mut bases = Vec::new();
    for p in iterate(&purposes_value)? {
        let claimed = match attr_get(&p, "lawful_basis_claimed")? {
            Some(value) if truthy(&value) => value,
            _ => Value::String(String::new()),
        };
        bases.push(Value::String(py_lower(&py_str(&claimed))));
    }

    let mut out = Map::new();
    out.insert(
        "open_questions".to_string(),
        Value::Array(py_sorted(&open_qs)?),
    );

    let mut organisation = Map::new();
    {
        let establishments_value = list_or_empty(&org, "establishments")?;
        let mut countries = Vec::new();
        for e in iterate(&establishments_value)? {
            countries.push(subscript(&e, "country")?);
        }
        organisation.insert(
            "establishment_countries".to_string(),
            Value::Array(countries),
        );
        organisation.insert(
            "establishments_known".to_string(),
            Value::Bool(attr_get(&org, "establishments")?.is_some_and(|value| truthy(&value))),
        );
        organisation.insert("offers_to".to_string(), get_null(&org, "offers_to")?);
        organisation.insert(
            "dpo_appointed".to_string(),
            get_null(&org, "dpo_appointed")?,
        );
    }
    out.insert("organisation".to_string(), Value::Object(organisation));
    out.insert(
        "subjects_known".to_string(),
        Value::Bool(attr_get(&inv, "data_subjects")?.is_some_and(|value| truthy(&value))),
    );
    {
        let subjects_value = list_or_empty(&inv, "data_subjects")?;
        let mut subject_countries: Vec<Value> = Vec::new();
        for s in iterate(&subjects_value)? {
            let countries_value = list_or_empty(&s, "countries")?;
            for c in iterate(&countries_value)? {
                hash_check(&c)?;
                if !subject_countries.iter().any(|seen| py_eq(seen, &c)) {
                    subject_countries.push(c);
                }
            }
        }
        out.insert(
            "subject_countries".to_string(),
            Value::Array(py_sorted(&subject_countries)?),
        );
    }
    out.insert(
        "purposes_known".to_string(),
        Value::Bool(attr_get(&inv, "purposes")?.is_some_and(|value| truthy(&value))),
    );
    out.insert("bases".to_string(), Value::Array(bases));
    out.insert("categories".to_string(), Value::Array(categories));
    out.insert("stores".to_string(), Value::Array(stores));
    out.insert("flows".to_string(), Value::Array(flows));
    let flows_truthy = attr_get(&inv, "flows")?.is_some_and(|value| truthy(&value));
    let recipients_known = flows_truthy || contains(&answered, &text("recipients"));
    out.insert(
        "recipients_known".to_string(),
        Value::Bool(recipients_known),
    );
    out.insert("decisions".to_string(), Value::Array(decisions));
    let decisions_truthy =
        attr_get(&inv, "automated_decisions")?.is_some_and(|value| truthy(&value));
    let decisions_known = decisions_truthy || contains(&answered, &text("automated_decisions"));
    out.insert("decisions_known".to_string(), Value::Bool(decisions_known));
    let notice_present = notice.is_some();
    out.insert("notice".to_string(), notice.unwrap_or(Value::Null));
    let notice_known = notice_present || contains(&answered, &text("notice"));
    out.insert("notice_known".to_string(), Value::Bool(notice_known));
    out.insert("forms".to_string(), Value::Array(forms));
    out.insert("deletion_jobs".to_string(), Value::Array(jobs));
    Ok(Value::Object(out))
}
