//! The Rust port of `src/evidex/scope/answers.py`.
//!
//! `apply_answers` and `apply_answers_carefully` reproduce the Python semantics over the
//! rust-anything tagged JSON values with the shared `pycompat` helpers. The helpers imported
//! from `evidex.scope.questions` (`finding_statements`, `findings_to_confirm`,
//! `guess_statements`, `_unconfirmed`) and the bundled core notice ids are ported here as
//! private functions/constants; `validate_inventory` checks the bundled inventory schema and
//! the reference rules.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::sync::LazyLock;

use pycompat::{
    Kind, attr_get, contains, decoded_str, dict_pairs, float_value, int_cmp, int_float_cmp,
    int_text, iterate, kind, py_eq, py_repr, py_str, sequence, subscript, truthy, type_name,
};
use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};

const NOTICE_ITEMS: [&str; 12] = [
    "controller_identity", // recorded-literal: id comes from evidex.core notice_items.yaml
    "dpo_contact",
    "purposes_and_legal_basis",
    "legitimate_interests",
    "recipients",
    "transfer_information",
    "retention_period_or_criteria",
    "data_subject_rights",
    "consent_withdrawal",
    "complaint_right",
    "requirement_and_consequences",
    "automated_decision_logic",
];

const INVENTORY_SCHEMA_TEXT: &str = r#"{"type":"object","required":["system","data_categories","stores"],"properties":{"system":{"type":"object","required":["name"],"properties":{"name":{"type":"string","minLength":1},"version":{"type":"string"},"scanned_at":{"type":"string"},"scan_scope":{"type":"object","properties":{"repos":{"type":"array","items":{"type":"string"}},"environments":{"type":"array","items":{"type":"string"}},"live_reads":{"type":"array","items":{"type":"object","required":["target","read_at"],"properties":{"target":{"type":"string"},"read_at":{"type":"string"}}}}}}}},"organisation":{"type":"object","properties":{"establishments":{"type":"array","items":{"type":"object","required":["country"],"properties":{"country":{"$ref":"common.schema.json#/$defs/country"},"role":{"type":"string"}}}},"headcount_band":{"type":"string"},"enterprise_size_class":{"type":"object","required":["value"],"properties":{"value":{"type":"string"},"law":{"type":"string"},"confirmed_by":{"type":["string","null"]}}},"offers_to":{"type":"array","items":{"$ref":"common.schema.json#/$defs/country"}},"role":{"enum":["controller","processor","both"]},"dpo_appointed":{"type":["boolean","null"]},"dpo_contact":{"type":"string"},"answered":{"type":"object","required":["by","on"],"properties":{"by":{"type":"string"},"on":{"type":"string"}}}}},"data_subjects":{"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"category":{"type":"string"},"countries":{"type":"array","items":{"$ref":"common.schema.json#/$defs/country"}},"is_child_possible":{"type":["boolean","null"]}}}},"data_categories":{"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"dpv":{"type":"string","format":"iri"},"sensitive":{"type":"object","additionalProperties":{"enum":[true,false,"needs_review"]}},"stores":{"type":"array","items":{"type":"string"}},"evidence":{"type":"array","items":{"$ref":"common.schema.json#/$defs/provenance"}},"retention":{"type":"object","required":["period","provenance"],"properties":{"period":{"type":"string"},"deleted_by":{"type":"string"},"provenance":{"$ref":"common.schema.json#/$defs/provenance"}}}}}},"stores":{"type":"array","items":{"type":"object","required":["id","type","provenance"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"type":{"type":"string"},"region":{"type":["string","null"]},"encryption_at_rest":{"type":["boolean","null"]},"ttl_days":{"type":["integer","null"],"minimum":0},"provenance":{"$ref":"common.schema.json#/$defs/provenance"},"country":{"$ref":"common.schema.json#/$defs/country"},"confirmed":{"$ref":"common.schema.json#/$defs/provenance"},"public":{"type":["boolean","null"]},"holds_personal_data":{"type":["boolean","null"]},"found_fields":{"type":"object","additionalProperties":{"type":"string"}},"erasure_lock":{"type":["object","null"],"required":["kind","mode"],"properties":{"kind":{"enum":["object_lock","retention_policy","legal_hold"]},"mode":{"type":"string"},"days":{"type":["integer","null"],"minimum":0},"legal_hold":{"type":"boolean"}}}}}},"flows":{"type":"array","items":{"type":"object","required":["id","from","to","data_categories","provenance"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"from":{"type":"string"},"to":{"type":"string"},"data_categories":{"type":"array","items":{"type":"string"}},"destination_country":{"$ref":"common.schema.json#/$defs/country"},"vendor":{"type":"string"},"mechanism":{"type":["string","null"]},"provenance":{"$ref":"common.schema.json#/$defs/provenance"},"derogation_claimed":{"type":["string","null"]}}}},"purposes":{"type":"array","items":{"type":"object","required":["id"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"lawful_basis_claimed":{"type":["string","null"]},"data_categories":{"type":"array","items":{"type":"string"}}}}},"consents":{"type":"array","items":{"type":"object","required":["purpose","capture_point","provenance"],"properties":{"purpose":{"type":"string"},"capture_point":{"type":"string"},"record_table":{"type":["string","null"]},"withdraw_endpoint":{"type":["string","null"]},"provenance":{"$ref":"common.schema.json#/$defs/provenance"}}}},"automated_decisions":{"type":"array","items":{"type":"object","required":["id","component","provenance"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"component":{"type":"string"},"inputs":{"type":"array","items":{"type":"string"}},"output":{"type":"string"},"human_review_step":{"type":["boolean","null"]},"provenance":{"$ref":"common.schema.json#/$defs/provenance"},"contest_channel":{"type":["boolean","null"]},"significant_effect":{"type":["boolean","null"]},"exception_claimed":{"type":["string","null"],"enum":["contract","authorised_by_law","explicit_consent",null]}}}},"documents":{"type":"array","items":{"type":"object","required":["kind","path_or_url"],"properties":{"kind":{"enum":["notice","ropa","dpia","runbook","contract","dossier","other"]},"path_or_url":{"type":"string"},"version":{"type":"string"},"shown_before_submit":{"type":["boolean","null"]},"items_present":{"type":"array","items":{"type":"string"}},"provenance":{"$ref":"common.schema.json#/$defs/provenance"},"already_informed":{"type":["boolean","null"]}}}},"collection_points":{"type":"array","items":{"type":"object","required":["id","kind","fields","provenance"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"kind":{"enum":["web_form","other"]},"fields":{"type":"array","items":{"type":"string"}},"data_categories":{"type":"array","items":{"type":"string"}},"notice_link":{"type":["string","null"]},"notice_link_seen":{"type":["boolean","null"]},"provenance":{"$ref":"common.schema.json#/$defs/provenance"}}}},"web_checks":{"type":"array","items":{"type":"object","required":["site","read_at","provenance"],"properties":{"site":{"type":"string"},"read_at":{"type":"string"},"https":{"type":"boolean"},"tls":{"type":"object"},"http_redirects_to_https":{"type":["boolean","null"]},"robots_txt":{"type":"string"},"pages_read":{"type":"integer","minimum":0},"security_headers":{"type":"object","additionalProperties":{"type":["string","null"]}},"cookies_before_consent":{"type":"array","items":{"type":"object","required":["name","domain"],"not":{"required":["value"]}}},"other_hosts":{"type":"array","items":{"type":"object","required":["host"]}},"links_off_site":{"type":"array"},"pages_not_read":{"type":"array"},"provenance":{"$ref":"common.schema.json#/$defs/provenance"}}}},"deletion_jobs":{"type":"array","items":{"type":"object","required":["id","deletes","provenance"],"properties":{"id":{"$ref":"common.schema.json#/$defs/id"},"deletes":{"type":"array","items":{"type":"string"}},"data_categories":{"type":"array","items":{"type":"string"}},"after_days":{"type":["integer","null"],"minimum":0},"provenance":{"$ref":"common.schema.json#/$defs/provenance"}}}},"coverage":{"type":"object","properties":{"collectors_run":{"type":"array","items":{"type":"string"}},"columns_seen":{"type":"integer","minimum":0},"unclassified_columns":{"type":"array","items":{"type":"string"}},"not_seen":{"type":"array","items":{"type":"string"}},"open_questions":{"type":"array","items":{"type":"string"}},"answered":{"type":"array","items":{"type":"string"}},"scans":{"type":"array","items":{"type":"object","required":["reader","unit","read","held_nothing","failed"],"properties":{"reader":{"type":"string"},"unit":{"enum":["tables","files","pages"]},"source":{"type":"string"},"read":{"type":"integer","minimum":0},"held_nothing":{"type":"integer","minimum":0},"held_nothing_examples":{"type":"array","items":{"type":"string"}},"failed":{"type":"integer","minimum":0}}}},"read_failures":{"type":"array","items":{"type":"object","required":["reader","target","problem"],"additionalProperties":false,"properties":{"reader":{"type":"string"},"target":{"type":"string"},"problem":{"type":"string"}}}}}}}}"#;
const COMMON_SCHEMA_TEXT: &str = r#"{"$defs":{"provenance":{"type":"object","required":["source","locator","collector","confidence"],"properties":{"source":{"enum":["code","schema","iac","traffic","ui","document","user_answer"]},"locator":{"type":"string","minLength":1},"collector":{"type":"string","minLength":1},"confidence":{"enum":["high","medium","low"]},"confirmed_by":{"type":["string","null"]}},"additionalProperties":false},"citation_status":{"enum":["official_text","unofficial_translation","text_extraction","unverified"]},"result":{"enum":["passed","failed","needs_review","not_applicable"]},"country":{"type":"string","pattern":"^[A-Z]{2}$"},"id":{"type":"string","pattern":"^[a-z0-9][a-z0-9_.-]*$"}}}"#;

static INVENTORY_SCHEMA: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(INVENTORY_SCHEMA_TEXT).unwrap_or(Value::Null));
static COMMON_SCHEMA: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(COMMON_SCHEMA_TEXT).unwrap_or(Value::Null));

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

fn empty_dict() -> Value {
    Value::Object(Map::new())
}

fn empty_list() -> Value {
    Value::Array(Vec::new())
}

/// Python's `hash()` failure for a dict key or set member that cannot be hashed.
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

fn marker_shaped(map: &Map<String, Value>) -> bool {
    match map.len() {
        1 => map
            .keys()
            .all(|key| pycompat::MARKERS.contains(&key.as_str())),
        2 => {
            (map.contains_key("$object") && map.contains_key("attrs"))
                || (map.contains_key("$repr") && map.contains_key("text"))
        }
        _ => false,
    }
}

/// Encode ordered Python dict pairs for the bridge: string keys stay a plain object (escaped
/// under `$object` when it looks like a marker), other keys travel under `$dict`.
fn encode_dict_pairs(pairs: Vec<(Value, Value)>) -> Result<Value, String> {
    if pairs.iter().any(|(key, _)| kind(key) != Kind::Str) {
        let entries = pairs
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut outer = Map::new();
        outer.insert("$dict".to_string(), Value::Array(entries));
        return Ok(Value::Object(outer));
    }
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(decoded_str(&key).unwrap_or_default(), value);
    }
    if marker_shaped(&map) {
        let mut outer = Map::new();
        outer.insert("$object".to_string(), Value::Object(map));
        Ok(Value::Object(outer))
    } else {
        Ok(Value::Object(map))
    }
}

fn pairs_position(pairs: &[(Value, Value)], key: &Value) -> Result<Option<usize>, String> {
    hash_check(key)?;
    Ok(pairs.iter().position(|(k, _)| py_eq(k, key)))
}

fn pairs_set(pairs: &mut Vec<(Value, Value)>, key: Value, value: Value) -> Result<(), String> {
    match pairs_position(pairs, &key)? {
        Some(index) => pairs[index].1 = value,
        None => pairs.push((key, value)),
    }
    Ok(())
}

fn setitem_error(value: &Value) -> String {
    match kind(value) {
        Kind::List => "TypeError: list indices must be integers or slices, not str".to_string(),
        Kind::Tuple => "TypeError: tuple indices must be integers or slices, not str".to_string(),
        _ => format!(
            "TypeError: '{}' object does not support item assignment",
            type_name(value)
        ),
    }
}

fn dict_set_value(map: &mut Value, key: &Value, value: Value) -> Result<(), String> {
    if kind(map) != Kind::Dict {
        return Err(setitem_error(map));
    }
    let mut pairs = dict_pairs(map).unwrap_or_default();
    pairs_set(&mut pairs, key.clone(), value)?;
    *map = encode_dict_pairs(pairs)?;
    Ok(())
}

fn dict_set(map: &mut Value, key: &str, value: Value) -> Result<(), String> {
    dict_set_value(map, &text(key), value)
}

fn dict_setdefault(map: &mut Value, key: &str, default: Value) -> Result<(), String> {
    if kind(map) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'setdefault'",
            type_name(map)
        ));
    }
    let mut pairs = dict_pairs(map).unwrap_or_default();
    let wanted = text(key);
    if pairs_position(&pairs, &wanted)?.is_none() {
        pairs.push((wanted, default));
        *map = encode_dict_pairs(pairs)?;
    }
    Ok(())
}

fn dict_pop_value(map: &mut Value, key: &Value) -> Result<Option<Value>, String> {
    if kind(map) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'pop'",
            type_name(map)
        ));
    }
    let mut pairs = dict_pairs(map).unwrap_or_default();
    match pairs_position(&pairs, key)? {
        Some(index) => {
            let (_, value) = pairs.remove(index);
            *map = encode_dict_pairs(pairs)?;
            Ok(Some(value))
        }
        None => Ok(None),
    }
}

fn dict_pop(map: &mut Value, key: &str) -> Result<Option<Value>, String> {
    dict_pop_value(map, &text(key))
}

fn list_append(value: &mut Value, item: Value) -> Result<(), String> {
    if let Value::Array(items) = value {
        items.push(item);
        return Ok(());
    }
    Err(format!(
        "AttributeError: '{}' object has no attribute 'append'",
        type_name(value)
    ))
}

fn dict_list_append(map: &mut Value, key: &str, item: Value) -> Result<(), String> {
    if kind(map) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'setdefault'",
            type_name(map)
        ));
    }
    let mut pairs = dict_pairs(map).unwrap_or_default();
    let wanted = text(key);
    match pairs_position(&pairs, &wanted)? {
        Some(index) => list_append(&mut pairs[index].1, item)?,
        None => pairs.push((wanted, Value::Array(vec![item]))),
    }
    *map = encode_dict_pairs(pairs)?;
    Ok(())
}

fn subscript_value(value: &Value, key: &Value) -> Result<Value, String> {
    match kind(value) {
        Kind::Dict => {
            let pairs = dict_pairs(value).unwrap_or_default();
            match pairs_position(&pairs, key)? {
                Some(index) => Ok(pairs[index].1.clone()),
                None => Err(format!("KeyError: {}", py_repr(key))),
            }
        }
        Kind::List | Kind::Tuple => {
            let index = match kind(key) {
                Kind::Int => int_text(key).and_then(|digits| digits.parse::<i64>().ok()),
                _ => None,
            };
            let Some(index) = index else {
                return Err("TypeError: list indices must be integers or slices".to_string());
            };
            let items = sequence(value).unwrap_or_default();
            let len = items.len() as i64;
            let at = if index < 0 { len + index } else { index };
            if at < 0 || at >= len {
                return Err("IndexError: list index out of range".to_string());
            }
            Ok(items[at as usize].clone())
        }
        _ => Err(format!(
            "TypeError: '{}' object is not subscriptable",
            type_name(value)
        )),
    }
}

fn section_items(inv: &Value, key: &str) -> Result<Vec<Value>, String> {
    match attr_get(inv, key)? {
        None => Ok(Vec::new()),
        Some(value) => iterate(&value),
    }
}

fn section_get(inv: &Value, key: &str, index: usize) -> Result<Value, String> {
    let value = attr_get(inv, key)?.ok_or_else(|| format!("KeyError: '{key}'"))?;
    let items = iterate(&value)?;
    items
        .get(index)
        .cloned()
        .ok_or_else(|| "IndexError: list index out of range".to_string())
}

fn seq_set(value: &mut Value, index: usize, item: Value) -> Result<(), String> {
    match value {
        Value::Array(items) => {
            if let Some(slot) = items.get_mut(index) {
                *slot = item;
                Ok(())
            } else {
                Err("IndexError: list assignment index out of range".to_string())
            }
        }
        Value::Object(map) => {
            for marker in ["$tuple", "$set"] {
                if let Some(Value::Array(items)) = map.get_mut(marker)
                    && let Some(slot) = items.get_mut(index)
                {
                    *slot = item;
                    return Ok(());
                }
            }
            Err(setitem_error(value))
        }
        _ => Err(setitem_error(value)),
    }
}

fn section_set(inv: &mut Value, key: &str, index: usize, item: Value) -> Result<(), String> {
    if kind(inv) != Kind::Dict {
        return Err(setitem_error(inv));
    }
    let mut pairs = dict_pairs(inv).unwrap_or_default();
    let wanted = text(key);
    let position = pairs_position(&pairs, &wanted)?.ok_or_else(|| format!("KeyError: '{key}'"))?;
    seq_set(&mut pairs[position].1, index, item)?;
    *inv = encode_dict_pairs(pairs)?;
    Ok(())
}

fn id_index_map(inv: &Value, key: &str) -> Result<Vec<(Value, usize)>, String> {
    let items = section_items(inv, key)?;
    let mut map = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let id = subscript(item, "id")?;
        hash_check(&id)?;
        map.push((id, index));
    }
    Ok(map)
}

fn lookup_index(map: &[(Value, usize)], key: &Value) -> Result<Option<usize>, String> {
    hash_check(key)?;
    for (candidate, index) in map.iter().rev() {
        if py_eq(candidate, key) {
            return Ok(Some(*index));
        }
    }
    Ok(None)
}

fn py_contains_value(container: &Value, item: &Value) -> Result<bool, String> {
    match kind(container) {
        Kind::Dict => {
            hash_check(item)?;
            let pairs = dict_pairs(container).unwrap_or_default();
            Ok(pairs.iter().any(|(key, _)| py_eq(key, item)))
        }
        Kind::List | Kind::Tuple => Ok(sequence(container)
            .unwrap_or_default()
            .iter()
            .any(|value| py_eq(value, item))),
        Kind::Set => {
            hash_check(item)?;
            Ok(sequence(container)
                .unwrap_or_default()
                .iter()
                .any(|value| py_eq(value, item)))
        }
        Kind::Str => {
            let needle = match kind(item) {
                Kind::Str => decoded_str(item).unwrap_or_default(),
                _ => {
                    return Err(format!(
                        "TypeError: 'in <string>' requires string as left operand, not {}",
                        type_name(item)
                    ));
                }
            };
            Ok(decoded_str(container).unwrap_or_default().contains(&needle))
        }
        _ => Err(format!(
            "TypeError: argument of type '{}' is not iterable",
            type_name(container)
        )),
    }
}

fn py_set_from(value: &Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for item in iterate(value)? {
        hash_check(&item)?;
        if !contains(&out, &item) {
            out.push(item);
        }
    }
    Ok(out)
}

fn set_add(target: &mut Vec<Value>, item: Value) -> Result<(), String> {
    hash_check(&item)?;
    if !contains(target, &item) {
        target.push(item);
    }
    Ok(())
}

fn is_none_like(value: &Value) -> bool {
    if kind(value) == Kind::None {
        return true;
    }
    if kind(value) == Kind::Str {
        let raw = decoded_str(value).unwrap_or_default();
        if raw == "none" || raw == "None" {
            return true;
        }
    }
    if kind(value) == Kind::List {
        return sequence(value).unwrap_or_default().is_empty();
    }
    if kind(value) == Kind::Dict {
        return dict_pairs(value).unwrap_or_default().is_empty();
    }
    false
}

fn py_strip(input: &str) -> String {
    input
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
        .to_string()
}

fn make_prov(qid: &str, answers_path: &str, who: &str) -> Value {
    let mut map = Map::new();
    map.insert("source".to_string(), text("user_answer"));
    map.insert(
        "locator".to_string(),
        text(&format!("{answers_path}#{qid}")),
    );
    map.insert("collector".to_string(), text("questionnaire"));
    map.insert("confidence".to_string(), text("high"));
    map.insert("confirmed_by".to_string(), text(who));
    Value::Object(map)
}

fn numeric_kind(value_kind: Kind) -> bool {
    matches!(value_kind, Kind::Int | Kind::Bool | Kind::Float)
}

fn bool_or_int_text(value: &Value) -> String {
    match kind(value) {
        Kind::Bool => {
            if matches!(value, Value::Bool(true)) {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        _ => int_text(value).unwrap_or_default(),
    }
}

fn py_lt(left: &Value, right: &Value) -> Result<bool, String> {
    let (left_kind, right_kind) = (kind(left), kind(right));
    if numeric_kind(left_kind) && numeric_kind(right_kind) {
        return Ok(match (left_kind, right_kind) {
            (Kind::Float, Kind::Float) => {
                float_value(left).unwrap_or(f64::NAN) < float_value(right).unwrap_or(f64::NAN)
            }
            (Kind::Float, _) => {
                let x = float_value(left).unwrap_or(f64::NAN);
                if x.is_nan() {
                    false
                } else {
                    let y = bool_or_int_text(right);
                    int_float_cmp(&y, x) == Ordering::Greater
                }
            }
            (_, Kind::Float) => {
                let y = float_value(right).unwrap_or(f64::NAN);
                if y.is_nan() {
                    false
                } else {
                    let x = bool_or_int_text(left);
                    int_float_cmp(&x, y) == Ordering::Less
                }
            }
            _ => int_cmp(&bool_or_int_text(left), &bool_or_int_text(right)) == Ordering::Less,
        });
    }
    match (left_kind, right_kind) {
        (Kind::Str, Kind::Str) => {
            Ok(decoded_str(left).unwrap_or_default() < decoded_str(right).unwrap_or_default())
        }
        (Kind::List, Kind::List) | (Kind::Tuple, Kind::Tuple) => {
            let x = sequence(left).unwrap_or_default();
            let y = sequence(right).unwrap_or_default();
            for (a, b) in x.iter().zip(&y) {
                if py_eq(a, b) {
                    continue;
                }
                return py_lt(a, b);
            }
            Ok(x.len() < y.len())
        }
        _ => Err(format!(
            "TypeError: '<' not supported between instances of '{}' and '{}'",
            type_name(right),
            type_name(left)
        )),
    }
}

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

fn format_list_values(values: &[Value]) -> String {
    py_repr(&Value::Array(values.to_vec()))
}

fn format_strings(values: &[String]) -> String {
    let items: Vec<Value> = values.iter().map(|value| text(value)).collect();
    format_list_values(&items)
}

fn sort_strings(values: &[String]) -> Vec<String> {
    let mut out = values.to_vec();
    out.sort();
    out
}

fn join_strings(value: &Value, separator: &str) -> Result<String, String> {
    let items = iterate(value)?;
    let mut parts = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if kind(item) != Kind::Str {
            return Err(format!(
                "TypeError: sequence item {index}: expected str instance, {} found",
                type_name(item)
            ));
        }
        parts.push(decoded_str(item).unwrap_or_default());
    }
    Ok(parts.join(separator))
}

fn org_set(inv: &mut Value, key: &str, value: Value) -> Result<(), String> {
    let mut org = attr_get(inv, "organisation")?.unwrap_or(Value::Null);
    dict_set(&mut org, key, value)?;
    dict_set(inv, "organisation", org)
}

fn unconfirmed(item: &Value) -> Result<bool, String> {
    let prov_value = attr_get(item, "provenance")?.unwrap_or(Value::Null);
    let prov = if truthy(&prov_value) {
        prov_value
    } else {
        empty_dict()
    };
    let source = attr_get(&prov, "source")?;
    let source_is_user = match source {
        Some(value) => py_eq(&value, &text("user_answer")),
        None => false,
    };
    if source_is_user {
        return Ok(false);
    }
    let confirmed = attr_get(&prov, "confirmed_by")?.unwrap_or(Value::Null);
    Ok(!truthy(&confirmed))
}

fn found_items(inv: &Value) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    for store in section_items(inv, "stores")? {
        let found_value = attr_get(&store, "found_fields")?.unwrap_or(Value::Null);
        if !truthy(&found_value) {
            continue;
        }
        let confirmed_value = attr_get(&store, "confirmed")?.unwrap_or(Value::Null);
        let confirmed = if truthy(&confirmed_value) {
            confirmed_value
        } else {
            empty_dict()
        };
        let confirmed_by = attr_get(&confirmed, "confirmed_by")?.unwrap_or(Value::Null);
        if truthy(&confirmed_by) {
            continue;
        }
        let id = subscript(&store, "id")?;
        let mut first_parts = Vec::new();
        for key in iterate(&found_value)? {
            let stored = subscript_value(&store, &key)?;
            first_parts.push(format!("{} {}", py_str(&key), py_repr(&stored)));
        }
        if kind(&found_value) != Kind::Dict {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'items'",
                type_name(&found_value)
            ));
        }
        let mut second_parts = Vec::new();
        for (key, found) in dict_pairs(&found_value).unwrap_or_default() {
            let stored = subscript_value(&store, &key)?;
            second_parts.push(format!(
                "{} {} ({})",
                py_str(&key),
                py_repr(&stored),
                py_str(&found)
            ));
        }
        out.push((
            format!("store:{}", py_str(&id)),
            first_parts.join("; "),
            second_parts.join("; "),
        ));
    }
    for flow in section_items(inv, "flows")? {
        if unconfirmed(&flow)? {
            let id = subscript(&flow, "id")?;
            let to = subscript(&flow, "to")?;
            let provenance = subscript(&flow, "provenance")?;
            let locator = subscript(&provenance, "locator")?;
            out.push((
                format!("flow:{}", py_str(&id)),
                format!("the code sends data to {}", py_str(&to)),
                py_str(&locator),
            ));
        }
    }
    for decision in section_items(inv, "automated_decisions")? {
        if unconfirmed(&decision)? {
            let review = attr_get(&decision, "human_review_step")?.unwrap_or(Value::Null);
            let step = if matches!(review, Value::Bool(false)) {
                "no human step seen"
            } else {
                "a person may be involved"
            };
            let id = subscript(&decision, "id")?;
            let output = attr_get(&decision, "output")?.unwrap_or(Value::Null);
            let provenance = subscript(&decision, "provenance")?;
            let locator = subscript(&provenance, "locator")?;
            out.push((
                format!("{}{}:{}", "decis", "ion", py_str(&id)),
                format!("sets {} from a score, {}", py_str(&output), step),
                py_str(&locator),
            ));
        }
    }
    for job in section_items(inv, "deletion_jobs")? {
        if unconfirmed(&job)? {
            let id = subscript(&job, "id")?;
            let deletes = subscript(&job, "deletes")?;
            let provenance = subscript(&job, "provenance")?;
            let locator = subscript(&provenance, "locator")?;
            out.push((
                format!("job:{}", py_str(&id)),
                format!("deletes from {}", join_strings(&deletes, ", ")?),
                py_str(&locator),
            ));
        }
    }
    for form in section_items(inv, "collection_points")? {
        if unconfirmed(&form)? {
            let id = subscript(&form, "id")?;
            let notice_link = attr_get(&form, "notice_link")?.unwrap_or(Value::Null);
            let link_text = py_str(&notice_link);
            let seen = attr_get(&form, "notice_link_seen")?.unwrap_or(Value::Null);
            let link = if py_eq(&seen, &Value::Bool(true)) {
                format!("links to {link_text}")
            } else if py_eq(&seen, &Value::Bool(false)) {
                "no link to a privacy notice on the page".to_string()
            } else if kind(&seen) == Kind::None {
                "link not known".to_string()
            } else {
                hash_check(&seen)?;
                return Err(format!("KeyError: {}", py_repr(&seen)));
            };
            let fields = subscript(&form, "fields")?;
            let provenance = subscript(&form, "provenance")?;
            let locator = subscript(&provenance, "locator")?;
            out.push((
                format!("form:{}", py_str(&id)),
                format!("collects {}; {}", join_strings(&fields, ", ")?, link),
                py_str(&locator),
            ));
        }
    }
    Ok(out)
}

fn findings_to_confirm(inv: &Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (key, what, where_) in found_items(inv)? {
        if key.starts_with("store:") {
            out.push(format!("{key}: {where_}"));
        } else {
            out.push(format!("{key}: {what} ({where_})"));
        }
    }
    Ok(out)
}

fn map_set_string(map: &mut Vec<(String, String)>, key: String, value: String) {
    match map.iter().position(|(existing, _)| existing == &key) {
        Some(index) => map[index].1 = value,
        None => map.push((key, value)),
    }
}

fn map_lookup_string<'a>(map: &'a [(String, String)], key: &str) -> Option<&'a String> {
    map.iter()
        .rev()
        .find(|(existing, _)| existing == key)
        .map(|(_, value)| value)
}

fn finding_statements(inv: &Value) -> Result<Vec<(String, String)>, String> {
    let mut items: Vec<(String, Value)> = Vec::new();
    for (section, prefix) in [
        ("flows", "flow"),
        ("automated_decisions", "decision"),
        ("deletion_jobs", "job"),
    ] {
        for item in section_items(inv, section)? {
            let id = subscript(&item, "id")?;
            let key = format!("{prefix}:{}", py_str(&id));
            match items.iter().position(|(existing, _)| existing == &key) {
                Some(index) => items[index].1 = item,
                None => items.push((key, item)),
            }
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, what, _) in found_items(inv)? {
        let item = items
            .iter()
            .rev()
            .find(|(existing, _)| existing == &key)
            .map(|(_, value)| value.clone())
            .filter(truthy)
            .unwrap_or_else(empty_dict);
        let mut extra: Vec<String> = Vec::new();
        let categories = attr_get(&item, "data_categories")?.unwrap_or(Value::Null);
        if truthy(&categories) {
            let raw = subscript(&item, "data_categories")?;
            extra.push(format!("data: {}", join_strings(&raw, ", ")?));
        }
        let inputs = attr_get(&item, "inputs")?.unwrap_or(Value::Null);
        if truthy(&inputs) {
            let raw = subscript(&item, "inputs")?;
            extra.push(format!("reads: {}", join_strings(&raw, ", ")?));
        }
        let after_days = attr_get(&item, "after_days")?;
        if let Some(value) = after_days
            && kind(&value) != Kind::None
        {
            extra.push(format!("after {} days", py_str(&value)));
        }
        let mut statement = format!("{key}: {what}");
        if !extra.is_empty() {
            statement.push_str(&format!(" ({})", extra.join("; ")));
        }
        map_set_string(&mut out, statement, key);
    }
    Ok(out)
}

fn is_py_digit(ch: char) -> bool {
    get_general_category(ch) == GeneralCategory::DecimalNumber
}

fn strip_line_suffix(locator: &Value) -> Result<String, String> {
    if kind(locator) != Kind::Str {
        return Err(format!(
            "TypeError: expected string or bytes-like object, got '{}'",
            type_name(locator)
        ));
    }
    let raw = decoded_str(locator).unwrap_or_default();
    let chars: Vec<char> = raw.chars().collect();
    for start in 0..chars.len() {
        if chars[start] != ':' {
            continue;
        }
        let mut end = start + 1;
        while end < chars.len() && is_py_digit(chars[end]) {
            end += 1;
        }
        if end == start + 1 {
            continue;
        }
        let at_end = end == chars.len() || (end + 1 == chars.len() && chars[end] == '\n');
        let at_paren = end + 1 < chars.len() && chars[end] == ' ' && chars[end + 1] == '(';
        if at_end || at_paren {
            let mut out = String::new();
            for (index, ch) in chars.iter().enumerate() {
                if index >= start && index < end {
                    continue;
                }
                out.push(*ch);
            }
            return Ok(out);
        }
    }
    Ok(raw)
}

fn guess_statements(inv: &Value) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for cat in section_items(inv, "data_categories")? {
        let evidence = match attr_get(&cat, "evidence")? {
            None => Vec::new(),
            Some(value) => iterate(&value)?,
        };
        for entry in evidence {
            let confirmed = attr_get(&entry, "confirmed_by")?.unwrap_or(Value::Null);
            if truthy(&confirmed) {
                continue;
            }
            let confidence = attr_get(&entry, "confidence")?.unwrap_or(Value::Null);
            if py_eq(&confidence, &text("high")) {
                continue;
            }
            let locator = subscript(&entry, "locator")?;
            let stripped = strip_line_suffix(&locator)?;
            let locator_text = decoded_str(&locator).unwrap_or_default();
            let cat_id = subscript(&cat, "id")?;
            let statement = format!("{stripped}: {}", py_str(&cat_id));
            map_set_string(&mut out, statement, locator_text);
        }
    }
    Ok(out)
}

fn listed(value: &Value) -> Result<bool, String> {
    if kind(value) != Kind::Dict {
        return Ok(false);
    }
    py_contains_value(value, &text("confirm"))
}

fn pick(
    value: &Value,
    statements: &[(String, String)],
    where_: &str,
    mut notes: Option<&mut Vec<String>>,
) -> Result<(Vec<Value>, Vec<Value>), String> {
    let mut picked: Vec<(String, Vec<Value>)> = Vec::new();
    for part in ["confirm", "reject"] {
        let raw = attr_get(value, part)?.unwrap_or(Value::Null);
        let given_value = if truthy(&raw) { raw } else { empty_list() };
        if kind(&given_value) != Kind::List {
            return Err(format!(
                "evidex.scope.models.AnswerError: {where_}: {part} must be a list of statements"
            ));
        }
        let given = sequence(&given_value).unwrap_or_default();
        let mut chosen: Vec<Value> = Vec::new();
        let mut stale: Vec<String> = Vec::new();
        for entry in given {
            let rendered = py_str(&entry);
            if let Some(mapped) = map_lookup_string(statements, &rendered) {
                let mapped_value = text(mapped);
                if !contains(&chosen, &mapped_value) {
                    chosen.push(mapped_value);
                }
            } else {
                stale.push(rendered);
            }
        }
        if !stale.is_empty()
            && let Some(list) = notes.as_deref_mut()
        {
            for entry in stale {
                list.push(format!(
                    concat!(
                        "{}: not used, because the tool no longer finds exactly this ",
                        "(it is gone, or what was found changed): {}"
                    ),
                    where_, entry
                ));
            }
        }
        picked.push((part.to_string(), chosen));
    }
    let mut confirm: Vec<Value> = Vec::new();
    let mut reject: Vec<Value> = Vec::new();
    for (name, values) in picked {
        if name == "confirm" {
            confirm = values;
        } else {
            reject = values;
        }
    }
    let mut both: Vec<String> = Vec::new();
    for value in &confirm {
        if contains(&reject, value) {
            let rendered = py_str(value);
            if !both.contains(&rendered) {
                both.push(rendered);
            }
        }
    }
    if !both.is_empty() {
        let sorted = sort_strings(&both);
        return Err(format!(
            "evidex.scope.models.AnswerError: {where_}: confirmed and rejected at once: {}",
            format_strings(&sorted)
        ));
    }
    Ok((confirm, reject))
}

fn note_short_form(notes: Option<&mut Vec<String>>, answers_path: &str, qid: &str) {
    if let Some(list) = notes {
        list.push(format!(concat!(
            "{}#{}: not used, because it is in the short form (none, or reject ",
            "only), which would also confirm anything found after it was written. List what you ",
            "confirm instead: {}: {{confirm: [...], reject: [...]}} (answers-needed.yaml ",
            "lists the statements)"
        ),
        answers_path, qid, qid));
    }
}

fn short_reject(value: &Value) -> Result<Vec<Value>, String> {
    if is_none_like(value) {
        return Ok(Vec::new());
    }
    let object = if truthy(value) {
        value.clone()
    } else {
        empty_dict()
    };
    let raw = attr_get(&object, "reject")?.unwrap_or(Value::Array(Vec::new()));
    py_set_from(&raw)
}

fn confirm_findings(
    inv: &mut Value,
    reject: &[Value],
    who: &str,
    prov: &Value,
    only: Option<&[Value]>,
) -> Result<(), String> {
    let lines = findings_to_confirm(inv)?;
    let mut known: Vec<Value> = Vec::new();
    for line in lines {
        let key = match line.find(": ") {
            Some(index) => line[..index].to_string(),
            None => line,
        };
        let key_value = text(&key);
        if !contains(&known, &key_value) {
            known.push(key_value);
        }
    }
    let mut unknown: Vec<Value> = Vec::new();
    for entry in reject {
        if !contains(&known, entry) && !contains(&unknown, entry) {
            unknown.push(entry.clone());
        }
    }
    if !unknown.is_empty() {
        let sorted = py_sorted(&unknown)?;
        return Err(format!(
            "evidex.scope.models.AnswerError: confirm_findings: unknown items {}",
            format_list_values(&sorted)
        ));
    }
    let stores = section_items(inv, "stores")?;
    let mut kept_stores = Vec::new();
    for mut store in stores {
        let id = subscript(&store, "id")?;
        let store_key = text(&format!("store:{}", py_str(&id)));
        if contains(reject, &store_key) {
            let holds = attr_get(&store, "holds_personal_data")?.unwrap_or(Value::Null);
            let answered = if kind(&holds) != Kind::None {
                true
            } else {
                let confirmed_value = attr_get(&store, "confirmed")?.unwrap_or(Value::Null);
                let confirmed = if truthy(&confirmed_value) {
                    confirmed_value
                } else {
                    empty_dict()
                };
                let by = attr_get(&confirmed, "confirmed_by")?.unwrap_or(Value::Null);
                truthy(&by)
            };
            let prov_value = attr_get(&store, "provenance")?.unwrap_or(Value::Null);
            let provenance = if truthy(&prov_value) {
                prov_value
            } else {
                empty_dict()
            };
            let source = attr_get(&provenance, "source")?.unwrap_or(Value::Null);
            let is_iac = py_eq(&source, &text("iac"));
            if is_iac && !answered {
                let categories = section_items(inv, "data_categories")?;
                let mut new_categories = Vec::new();
                for mut cat in categories {
                    let stores_raw = match attr_get(&cat, "stores")? {
                        None => Value::Array(Vec::new()),
                        Some(value) => value,
                    };
                    let remaining: Vec<Value> = iterate(&stores_raw)?
                        .into_iter()
                        .filter(|entry| !py_eq(entry, &id))
                        .collect();
                    dict_set(&mut cat, "stores", Value::Array(remaining))?;
                    new_categories.push(cat);
                }
                dict_set(inv, "data_categories", Value::Array(new_categories))?;
                continue;
            }
            let found_fields = match dict_pop(&mut store, "found_fields")? {
                Some(value) => value,
                None => empty_dict(),
            };
            for key in iterate(&found_fields)? {
                dict_pop_value(&mut store, &key)?;
            }
        } else {
            let found = attr_get(&store, "found_fields")?.unwrap_or(Value::Null);
            if truthy(&found) {
                let confirmed_value = attr_get(&store, "confirmed")?.unwrap_or(Value::Null);
                let confirmed = if truthy(&confirmed_value) {
                    confirmed_value
                } else {
                    empty_dict()
                };
                let by = attr_get(&confirmed, "confirmed_by")?.unwrap_or(Value::Null);
                let allowed = match only {
                    None => true,
                    Some(set) => contains(set, &store_key),
                };
                if !truthy(&by) && allowed {
                    dict_set(&mut store, "confirmed", prov.clone())?;
                }
            }
        }
        kept_stores.push(store);
    }
    dict_set(inv, "stores", Value::Array(kept_stores))?;
    for (section, prefix) in [
        ("flows", "flow"),
        ("automated_decisions", "decision"),
        ("deletion_jobs", "job"),
        ("collection_points", "form"),
    ] {
        let items = section_items(inv, section)?;
        let mut kept = Vec::new();
        for mut item in items {
            let id = subscript(&item, "id")?;
            let item_key = text(&format!("{prefix}:{}", py_str(&id)));
            if contains(reject, &item_key) && unconfirmed(&item)? {
                continue;
            }
            let allowed = match only {
                None => true,
                Some(set) => contains(set, &item_key),
            };
            if unconfirmed(&item)? && allowed {
                let provenance = subscript(&item, "provenance")?;
                if kind(&provenance) != Kind::Dict {
                    return Err(format!(
                        "TypeError: '{}' object is not a mapping",
                        type_name(&provenance)
                    ));
                }
                let mut pairs = dict_pairs(&provenance).unwrap_or_default();
                pairs_set(&mut pairs, text("confirmed_by"), text(who))?;
                dict_set(&mut item, "provenance", encode_dict_pairs(pairs)?)?;
            }
            kept.push(item);
        }
        if py_contains_value(inv, &text(section))? {
            dict_set(inv, section, Value::Array(kept))?;
        }
    }
    Ok(())
}

fn confirm_categories(
    inv: &mut Value,
    reject: &[Value],
    who: &str,
    only: Option<&[Value]>,
) -> Result<(), String> {
    let categories = section_items(inv, "data_categories")?;
    let mut known: Vec<Value> = Vec::new();
    for cat in &categories {
        let evidence = match attr_get(cat, "evidence")? {
            None => Vec::new(),
            Some(value) => iterate(&value)?,
        };
        for entry in evidence {
            let locator = subscript(&entry, "locator")?;
            hash_check(&locator)?;
            if !contains(&known, &locator) {
                known.push(locator);
            }
        }
    }
    let mut unknown: Vec<Value> = Vec::new();
    for entry in reject {
        if !contains(&known, entry) && !contains(&unknown, entry) {
            unknown.push(entry.clone());
        }
    }
    if !unknown.is_empty() {
        let sorted = py_sorted(&unknown)?;
        return Err(format!(
            "evidex.scope.models.AnswerError: confirm_categories: unknown locators {}",
            format_list_values(&sorted)
        ));
    }
    let mut kept = Vec::new();
    for cat in categories {
        let evidence = match attr_get(&cat, "evidence")? {
            None => Vec::new(),
            Some(value) => iterate(&value)?,
        };
        let mut kept_evidence = Vec::new();
        for entry in evidence {
            let locator = subscript(&entry, "locator")?;
            if contains(reject, &locator) {
                continue;
            }
            let confirm_this = match only {
                None => true,
                Some(set) => contains(set, &locator),
            };
            if confirm_this {
                let existing = attr_get(&entry, "confirmed_by")?.unwrap_or(Value::Null);
                let confirmed_by = if truthy(&existing) {
                    existing
                } else {
                    text(who)
                };
                if kind(&entry) != Kind::Dict {
                    return Err(format!(
                        "TypeError: '{}' object is not a mapping",
                        type_name(&entry)
                    ));
                }
                let mut pairs = dict_pairs(&entry).unwrap_or_default();
                pairs_set(&mut pairs, text("confirmed_by"), confirmed_by)?;
                kept_evidence.push(encode_dict_pairs(pairs)?);
            } else {
                kept_evidence.push(entry);
            }
        }
        if !kept_evidence.is_empty() {
            if kind(&cat) != Kind::Dict {
                return Err(format!(
                    "TypeError: '{}' object is not a mapping",
                    type_name(&cat)
                ));
            }
            let mut pairs = dict_pairs(&cat).unwrap_or_default();
            pairs_set(&mut pairs, text("evidence"), Value::Array(kept_evidence))?;
            kept.push(encode_dict_pairs(pairs)?);
        }
    }
    dict_set(inv, "data_categories", Value::Array(kept))?;
    Ok(())
}

fn qid_eq(qid: &Value, name: &str) -> bool {
    py_eq(qid, &text(name))
}

fn attr_startswith_error(qid: &Value) -> String {
    format!(
        "AttributeError: '{}' object has no attribute 'startswith'",
        type_name(qid)
    )
}

fn mapping_error(value: &Value) -> String {
    format!("TypeError: '{}' object is not a mapping", type_name(value))
}

fn apply_answers_core(
    inv: &Value,
    answers_doc: &Value,
    answers_path: &str,
    listed_only: bool,
    mut notes: Option<&mut Vec<String>>,
) -> Result<Value, String> {
    let by_raw = attr_get(answers_doc, "answered_by")?.unwrap_or(Value::Null);
    let by = py_strip(&if truthy(&by_raw) {
        py_str(&by_raw)
    } else {
        String::new()
    });
    let on_raw = attr_get(answers_doc, "answered_on")?.unwrap_or(Value::Null);
    let on = py_strip(&if truthy(&on_raw) {
        py_str(&on_raw)
    } else {
        String::new()
    });
    if by.is_empty() || on.is_empty() {
        return Err(
            "evidex.scope.models.AnswerError: the answers file needs answered_by and answered_on"
                .to_string(),
        );
    }
    let who = format!("{by} ({on})");
    let mut out = inv.clone();
    dict_setdefault(&mut out, "organisation", empty_dict())?;
    dict_setdefault(&mut out, "coverage", empty_dict())?;
    let coverage_value = attr_get(&out, "coverage")?.unwrap_or(Value::Null);
    let answered_raw = match attr_get(&coverage_value, "answered")? {
        Some(value) => value,
        None => empty_list(),
    };
    let mut answered = py_set_from(&answered_raw)?;
    let mut stores_map = id_index_map(&out, "stores")?;

    let answers_value = match attr_get(answers_doc, "answers")? {
        Some(value) if truthy(&value) => value,
        _ => empty_dict(),
    };
    if kind(&answers_value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&answers_value)
        ));
    }
    let answer_pairs = dict_pairs(&answers_value).unwrap_or_default();

    for (qid, value) in answer_pairs {
        let qid_str = py_str(&qid);
        let prov = make_prov(&qid_str, answers_path, &who);
        let cats_map = id_index_map(&out, "data_categories")?;
        let qid_text_opt = if kind(&qid) == Kind::Str {
            Some(decoded_str(&qid).unwrap_or_default())
        } else {
            None
        };
        let mut skipped = false;
        let where_ = format!("{answers_path}#{qid_str}");

        if qid_eq(&qid, "org.establishments") {
            let mut built = Vec::new();
            for entry in iterate(&value)? {
                let country = subscript(&entry, "country")?;
                let role = attr_get(&entry, "role")?.unwrap_or(Value::Null);
                let mut pairs = vec![(text("country"), country)];
                if truthy(&role) {
                    pairs.push((text("role"), role));
                }
                built.push(encode_dict_pairs(pairs)?);
            }
            org_set(&mut out, "establishments", Value::Array(built))?;
        } else if qid_eq(&qid, "org.role") {
            org_set(&mut out, "role", value.clone())?;
        } else if qid_eq(&qid, "org.offers_to") {
            let offers = if is_none_like(&value) {
                empty_list()
            } else {
                Value::Array(iterate(&value)?)
            };
            org_set(&mut out, "offers_to", offers)?;
        } else if qid_eq(&qid, "org.headcount_band") {
            org_set(&mut out, "headcount_band", text(&py_str(&value)))?;
        } else if qid_eq(&qid, "org.dpo_appointed") {
            if kind(&value) == Kind::Dict {
                let appointed = attr_get(&value, "appointed")?.unwrap_or(Value::Null);
                org_set(&mut out, "dpo_appointed", Value::Bool(truthy(&appointed)))?;
                let contact = attr_get(&value, "contact")?.unwrap_or(Value::Null);
                if truthy(&contact) {
                    let actual = subscript(&value, "contact")?;
                    org_set(&mut out, "dpo_contact", text(&py_str(&actual)))?;
                }
            } else {
                org_set(&mut out, "dpo_appointed", Value::Bool(truthy(&value)))?;
            }
        } else if qid_eq(&qid, "data_subjects") {
            dict_set(&mut out, "data_subjects", Value::Array(iterate(&value)?))?;
        } else if qid_eq(&qid, "purposes") {
            dict_set(&mut out, "purposes", Value::Array(iterate(&value)?))?;
        } else if qid_eq(&qid, "retention") {
            let periods = if truthy(&value) {
                value.clone()
            } else {
                empty_dict()
            };
            if kind(&periods) != Kind::Dict {
                return Err(format!(
                    "AttributeError: '{}' object has no attribute 'items'",
                    type_name(&periods)
                ));
            }
            for (cid, period) in dict_pairs(&periods).unwrap_or_default() {
                let Some(cat_index) = lookup_index(&cats_map, &cid)? else {
                    return Err(format!(
                        "evidex.scope.models.AnswerError: retention: no data category {} in the inventory",
                        py_repr(&cid)
                    ));
                };
                let mut retention_pairs = if kind(&period) == Kind::Dict {
                    let mut pairs = Vec::new();
                    for (key, raw) in dict_pairs(&period).unwrap_or_default() {
                        pairs.push((key, text(&py_str(&raw))));
                    }
                    pairs
                } else {
                    vec![(text("period"), text(&py_str(&period)))]
                };
                pairs_set(
                    &mut retention_pairs,
                    text("provenance"),
                    make_prov(&format!("retention.{}", py_str(&cid)), answers_path, &who),
                )?;
                let retention_value = encode_dict_pairs(retention_pairs)?;
                let mut cat = section_get(&out, "data_categories", cat_index)?;
                dict_set(&mut cat, "retention", retention_value)?;
                section_set(&mut out, "data_categories", cat_index, cat)?;
            }
        } else if qid_text_opt.is_none() {
            return Err(attr_startswith_error(&qid));
        } else if let Some(rest) = qid_text_opt
            .as_deref()
            .and_then(|text| text.strip_prefix("store."))
        {
            let wanted = text(rest);
            let Some(store_index) = lookup_index(&stores_map, &wanted)? else {
                return Err(format!(
                    "evidex.scope.models.AnswerError: {qid_str}: no such store in the inventory"
                ));
            };
            let mut store = section_get(&out, "stores", store_index)?;
            let found_value = attr_get(&store, "found_fields")?.unwrap_or(Value::Null);
            let mut found = if truthy(&found_value) {
                found_value
            } else {
                empty_dict()
            };
            for key in [
                "type",
                "region",
                "country",
                "encryption_at_rest",
                "ttl_days",
                "public",
                "holds_personal_data",
            ] {
                if py_contains_value(&value, &text(key))? {
                    let actual = subscript(&value, key)?;
                    dict_set(&mut store, key, actual)?;
                    dict_pop(&mut found, key)?;
                }
            }
            let kinds_value = match attr_get(&value, "data_categories")? {
                Some(raw) if truthy(&raw) => raw,
                _ => empty_list(),
            };
            let kinds = iterate(&kinds_value)?;
            let mut unknown = Vec::new();
            for cid in &kinds {
                if lookup_index(&cats_map, cid)?.is_none() {
                    unknown.push(cid.clone());
                }
            }
            if !unknown.is_empty() {
                return Err(format!(
                    "evidex.scope.models.AnswerError: {qid_str}: no data category {} in the inventory",
                    format_list_values(&unknown)
                ));
            }
            for cid in &kinds {
                let Some(cat_index) = lookup_index(&cats_map, cid)? else {
                    return Err(format!(
                        "evidex.scope.models.AnswerError: {qid_str}: no data category {} in the inventory",
                        format_list_values(&unknown)
                    ));
                };
                let mut cat = section_get(&out, "data_categories", cat_index)?;
                dict_setdefault(&mut cat, "stores", empty_list())?;
                let stores_value = attr_get(&cat, "stores")?.unwrap_or(Value::Null);
                let store_id = subscript(&store, "id")?;
                if !py_contains_value(&stores_value, &store_id)? {
                    let mut new_stores = stores_value;
                    list_append(&mut new_stores, store_id)?;
                    dict_set(&mut cat, "stores", new_stores)?;
                }
                section_set(&mut out, "data_categories", cat_index, cat)?;
            }
            if !kinds.is_empty() && !py_contains_value(&value, &text("holds_personal_data"))? {
                dict_set(&mut store, "holds_personal_data", Value::Bool(true))?;
            }
            if truthy(&found) {
                dict_set(&mut store, "found_fields", found)?;
            } else {
                dict_pop(&mut store, "found_fields")?;
                dict_set(&mut store, "confirmed", prov.clone())?;
            }
            section_set(&mut out, "stores", store_index, store)?;
        } else if qid_eq(&qid, "other_stores") {
            let items = if is_none_like(&value) {
                Vec::new()
            } else {
                iterate(&value)?
            };
            for item in items {
                let id_raw = attr_get(&item, "id")?.unwrap_or(Value::Null);
                let sid = if truthy(&id_raw) {
                    py_str(&id_raw)
                } else {
                    String::new()
                };
                let sid_value = text(&sid);
                let exists = lookup_index(&stores_map, &sid_value)?.is_some();
                if sid.is_empty() || exists {
                    return Err(format!(
                        "evidex.scope.models.AnswerError: other_stores: each store needs a new id, got {}",
                        py_repr(&sid_value)
                    ));
                }
                let kinds_value = match attr_get(&item, "data_categories")? {
                    Some(raw) if truthy(&raw) => raw,
                    _ => empty_list(),
                };
                let kinds = iterate(&kinds_value)?;
                let mut unknown = Vec::new();
                for cid in &kinds {
                    if lookup_index(&cats_map, cid)?.is_none() {
                        unknown.push(cid.clone());
                    }
                }
                if !unknown.is_empty() {
                    return Err(format!(
                        "evidex.scope.models.AnswerError: other_stores/{sid}: no data category {} in the inventory",
                        format_list_values(&unknown)
                    ));
                }
                let mut pairs = vec![(text("id"), text(&sid))];
                let type_raw = attr_get(&item, "type")?.unwrap_or(Value::Null);
                let type_text = if truthy(&type_raw) {
                    py_str(&type_raw)
                } else {
                    "other".to_string()
                };
                pairs.push((text("type"), text(&type_text)));
                for key in [
                    "region",
                    "country",
                    "encryption_at_rest",
                    "ttl_days",
                    "public",
                ] {
                    if py_contains_value(&item, &text(key))? {
                        let actual = subscript(&item, key)?;
                        pairs.push((text(key), actual));
                    }
                }
                let mut store = encode_dict_pairs(pairs)?;
                dict_set(&mut store, "provenance", prov.clone())?;
                dict_set(&mut store, "confirmed", prov.clone())?;
                let new_index = section_items(&out, "stores")?.len();
                dict_list_append(&mut out, "stores", store)?;
                stores_map.push((text(&sid), new_index));
                for cid in &kinds {
                    let Some(cat_index) = lookup_index(&cats_map, cid)? else {
                        return Err(format!(
                            "evidex.scope.models.AnswerError: other_stores/{sid}: no data category {} in the inventory",
                            format_list_values(&unknown)
                        ));
                    };
                    let mut cat = section_get(&out, "data_categories", cat_index)?;
                    dict_setdefault(&mut cat, "stores", empty_list())?;
                    let stores_value = attr_get(&cat, "stores")?.unwrap_or(Value::Null);
                    let mut new_stores = stores_value;
                    list_append(&mut new_stores, text(&sid))?;
                    dict_set(&mut cat, "stores", new_stores)?;
                    section_set(&mut out, "data_categories", cat_index, cat)?;
                }
            }
        } else if qid_eq(&qid, "recipients") {
            dict_setdefault(&mut out, "flows", empty_list())?;
            let items = if is_none_like(&value) {
                Vec::new()
            } else {
                iterate(&value)?
            };
            for item in items {
                if kind(&item) != Kind::Dict {
                    return Err(mapping_error(&item));
                }
                let mut pairs = vec![(text("from"), text("app"))];
                for (key, actual) in dict_pairs(&item).unwrap_or_default() {
                    pairs_set(&mut pairs, key, actual)?;
                }
                pairs_set(&mut pairs, text("provenance"), prov.clone())?;
                let flow = encode_dict_pairs(pairs)?;
                dict_list_append(&mut out, "flows", flow)?;
            }
        } else if let Some(rest) = qid_text_opt
            .as_deref()
            .and_then(|text| text.strip_prefix("flow."))
        {
            let flows = section_items(&out, "flows")?;
            let suffix = text(rest);
            let mut found_index = None;
            for (index, flow) in flows.iter().enumerate() {
                let id = subscript(flow, "id")?;
                if py_eq(&id, &suffix) {
                    found_index = Some(index);
                    break;
                }
            }
            let Some(flow_index) = found_index else {
                return Err(format!(
                    "evidex.scope.models.AnswerError: {qid_str}: no such flow in the inventory"
                ));
            };
            let categories_value = match attr_get(&value, "data_categories")? {
                Some(raw) if truthy(&raw) => raw,
                _ => empty_list(),
            };
            let categories = iterate(&categories_value)?;
            let mut unknown = Vec::new();
            for cid in &categories {
                if lookup_index(&cats_map, cid)?.is_none() {
                    unknown.push(cid.clone());
                }
            }
            if !unknown.is_empty() {
                return Err(format!(
                    "evidex.scope.models.AnswerError: {qid_str}: no data category {} in the inventory",
                    format_list_values(&unknown)
                ));
            }
            let mut flow = flows
                .get(flow_index)
                .cloned()
                .ok_or_else(|| "IndexError: list index out of range".to_string())?;
            for key in [
                "vendor",
                "destination_country",
                "mechanism",
                "derogation_claimed",
                "data_categories",
            ] {
                if py_contains_value(&value, &text(key))? {
                    let actual = subscript(&value, key)?;
                    dict_set(&mut flow, key, actual)?;
                }
            }
            section_set(&mut out, "flows", flow_index, flow)?;
        } else if let Some(rest) = qid_text_opt
            .as_deref()
            .and_then(|text| text.strip_prefix("decision."))
        {
            let decisions = section_items(&out, "automated_decisions")?;
            let suffix = text(rest);
            let mut found_index = None;
            for (index, decision) in decisions.iter().enumerate() {
                let id = subscript(decision, "id")?;
                if py_eq(&id, &suffix) {
                    found_index = Some(index);
                    break;
                }
            }
            let Some(decision_index) = found_index else {
                return Err(format!(
                    "evidex.scope.models.AnswerError: {qid_str}: no such decision in the inventory"
                ));
            };
            let mut decision = decisions
                .get(decision_index)
                .cloned()
                .ok_or_else(|| "IndexError: list index out of range".to_string())?;
            for key in [
                "significant_effect",
                "contest_channel",
                "exception_claimed",
                "human_review_step",
                "inputs",
                "output",
            ] {
                if py_contains_value(&value, &text(key))? {
                    let actual = subscript(&value, key)?;
                    dict_set(&mut decision, key, actual)?;
                }
            }
            section_set(&mut out, "automated_decisions", decision_index, decision)?;
        } else if qid_eq(&qid, "confirm_findings") {
            if listed(&value)? {
                let statements = finding_statements(&out)?;
                let (confirm, reject) = pick(&value, &statements, &where_, notes.as_deref_mut())?;
                confirm_findings(&mut out, &reject, &who, &prov, Some(&confirm))?;
            } else if listed_only {
                note_short_form(notes.as_deref_mut(), answers_path, &qid_str);
                skipped = true;
            } else {
                let reject = short_reject(&value)?;
                confirm_findings(&mut out, &reject, &who, &prov, None)?;
            }
            if !skipped {
                stores_map = id_index_map(&out, "stores")?;
            }
        } else if qid_eq(&qid, "automated_decisions") {
            dict_setdefault(&mut out, "automated_decisions", empty_list())?;
            let items = if is_none_like(&value) {
                Vec::new()
            } else {
                iterate(&value)?
            };
            for item in items {
                if kind(&item) != Kind::Dict {
                    return Err(mapping_error(&item));
                }
                let mut pairs = dict_pairs(&item).unwrap_or_default();
                pairs_set(&mut pairs, text("provenance"), prov.clone())?;
                let decision = encode_dict_pairs(pairs)?;
                dict_list_append(&mut out, "automated_decisions", decision)?;
            }
        } else if qid_eq(&qid, "notice") {
            if !is_none_like(&value) {
                let items_raw = attr_get(&value, "items_present")?.unwrap_or(Value::Null);
                let items_value = if truthy(&items_raw) {
                    items_raw
                } else {
                    empty_list()
                };
                let present = py_set_from(&items_value)?;
                let mut unknown = Vec::new();
                for item in present {
                    let mut known = false;
                    for notice_id in NOTICE_ITEMS {
                        if py_eq(&item, &text(notice_id)) {
                            known = true;
                            break;
                        }
                    }
                    if !known {
                        unknown.push(item);
                    }
                }
                if !unknown.is_empty() {
                    let sorted = py_sorted(&unknown)?;
                    return Err(format!(
                        "evidex.scope.models.AnswerError: notice: unknown items {}",
                        format_list_values(&sorted)
                    ));
                }
                let path_raw = attr_get(&value, "path_or_url")?.unwrap_or(Value::Null);
                let path_text = if truthy(&path_raw) {
                    py_str(&path_raw)
                } else {
                    "not given".to_string()
                };
                let mut pairs = vec![
                    (text("kind"), text("notice")),
                    (text("path_or_url"), text(&path_text)),
                ];
                for key in ["shown_before_submit", "already_informed"] {
                    if py_contains_value(&value, &text(key))? {
                        let actual = subscript(&value, key)?;
                        pairs_set(&mut pairs, text(key), actual)?;
                    }
                }
                if py_contains_value(&value, &text("items_present"))? {
                    let raw = subscript(&value, "items_present")?;
                    let selected = if truthy(&raw) { raw } else { empty_list() };
                    pairs_set(
                        &mut pairs,
                        text("items_present"),
                        Value::Array(iterate(&selected)?),
                    )?;
                }
                pairs_set(&mut pairs, text("provenance"), prov.clone())?;
                let document = encode_dict_pairs(pairs)?;
                dict_list_append(&mut out, "documents", document)?;
            }
        } else if qid_eq(&qid, "confirm_categories") {
            if listed(&value)? {
                let statements = guess_statements(&out)?;
                let (confirm, reject) = pick(&value, &statements, &where_, notes.as_deref_mut())?;
                confirm_categories(&mut out, &reject, &who, Some(&confirm))?;
            } else if listed_only {
                note_short_form(notes.as_deref_mut(), answers_path, &qid_str);
                skipped = true;
            } else {
                let reject = short_reject(&value)?;
                confirm_categories(&mut out, &reject, &who, None)?;
            }
        } else {
            return Err(format!(
                "evidex.scope.models.AnswerError: {qid_str}: unknown question id"
            ));
        }

        if skipped {
            continue;
        }
        let mut org = attr_get(&out, "organisation")?.unwrap_or(Value::Null);
        let answered_doc =
            encode_dict_pairs(vec![(text("by"), text(&by)), (text("on"), text(&on))])?;
        dict_setdefault(&mut org, "answered", answered_doc)?;
        dict_set(&mut out, "organisation", org)?;
        set_add(&mut answered, qid.clone())?;
    }

    let organisation = attr_get(&out, "organisation")?;
    match organisation {
        Some(value) => {
            if !truthy(&value) {
                dict_pop(&mut out, "organisation")?;
            }
        }
        None => return Err("KeyError: 'organisation'".to_string()),
    }
    let mut coverage = subscript(&out, "coverage")?;
    let sorted = py_sorted(&answered)?;
    dict_set(&mut coverage, "answered", Value::Array(sorted))?;
    dict_set(&mut out, "coverage", coverage)?;
    Ok(out)
}

/// Port of `apply_answers` (`src/evidex/scope/answers.py:32`).
///
/// The original copies the inventory (`copy.deepcopy`) and leaves the argument unchanged;
/// this port leaves `inv` untouched as well and returns the changed copy.
pub fn apply_answers(
    inv: &mut Value,
    answers_doc: Value,
    answers_path: String,
    listed_only: bool,
    notes: Option<Vec<String>>,
) -> Result<Value, String> {
    let mut local_notes = notes;
    apply_answers_core(
        inv,
        &answers_doc,
        &answers_path,
        listed_only,
        local_notes.as_mut(),
    )
}

fn error_class(error: &str) -> &str {
    match error.split_once(':') {
        Some((class, _)) => class.trim(),
        None => error,
    }
}

fn is_caught(error: &str) -> bool {
    matches!(
        error_class(error),
        "TypeError"
            | "AttributeError"
            | "KeyError"
            | "ValueError"
            | "ValidationFailed"
            | "evidex.scope.models.AnswerError"
    )
}

/// Port of `apply_answers_carefully` (`src/evidex/scope/answers.py:231`).
pub fn apply_answers_carefully(
    inv: Value,
    answers_doc: Value,
    answers_path: String,
    notes: &mut Vec<String>,
) -> Result<Value, String> {
    if kind(&answers_doc) != Kind::Dict {
        return Err(
            "evidex.scope.models.AnswerError: the answers file must be a mapping with answered_by, answered_on and answers"
                .to_string(),
        );
    }
    let by_raw = attr_get(&answers_doc, "answered_by")?.unwrap_or(Value::Null);
    let by = py_strip(&if truthy(&by_raw) {
        py_str(&by_raw)
    } else {
        String::new()
    });
    let on_raw = attr_get(&answers_doc, "answered_on")?.unwrap_or(Value::Null);
    let on = py_strip(&if truthy(&on_raw) {
        py_str(&on_raw)
    } else {
        String::new()
    });
    if by.is_empty() || on.is_empty() {
        return Err(
            "evidex.scope.models.AnswerError: the answers file needs answered_by and answered_on"
                .to_string(),
        );
    }
    let answers_value = match attr_get(&answers_doc, "answers")? {
        Some(value) if truthy(&value) => value,
        _ => empty_dict(),
    };
    if kind(&answers_value) != Kind::Dict {
        return Err(
            "evidex.scope.models.AnswerError: answers must be a mapping of question ids to answers"
                .to_string(),
        );
    }
    let answers_pairs = dict_pairs(&answers_value).unwrap_or_default();
    let mut current = inv;
    for (qid, value) in answers_pairs {
        let mut one_pairs = dict_pairs(&answers_doc).unwrap_or_default();
        let inner = encode_dict_pairs(vec![(qid.clone(), value)])?;
        pairs_set(&mut one_pairs, text("answers"), inner)?;
        let one = encode_dict_pairs(one_pairs)?;
        let outcome = {
            let note_ref: Option<&mut Vec<String>> = Some(&mut *notes);
            apply_answers_core(&current, &one, &answers_path, true, note_ref)
        };
        match outcome {
            Ok(got) => match validate_inventory_rs(&got) {
                Ok(()) => current = got,
                Err(error) if is_caught(&error) => {
                    let why = "the answer is not shaped like the question's example";
                    notes.push(format!("{answers_path}#{}: not used: {why}", py_str(&qid)));
                }
                Err(error) => return Err(error),
            },
            Err(error) if is_caught(&error) => {
                let why = if error_class(&error) == "evidex.scope.models.AnswerError" {
                    error
                        .split_once(':')
                        .map(|(_, rest)| rest.trim_start().to_string())
                        .unwrap_or(error)
                } else {
                    "the answer is not shaped like the question's example".to_string()
                };
                notes.push(format!("{answers_path}#{}: not used: {why}", py_str(&qid)));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(current)
}

fn schema_type_matches(schema_type: &str, value: &Value) -> bool {
    match schema_type {
        "object" => kind(value) == Kind::Dict,
        "array" => kind(value) == Kind::List,
        "string" => kind(value) == Kind::Str,
        "boolean" => kind(value) == Kind::Bool,
        "null" => kind(value) == Kind::None,
        "integer" => match kind(value) {
            Kind::Int => true,
            Kind::Float => {
                float_value(value).is_some_and(|number| number.is_finite() && number.fract() == 0.0)
            }
            _ => false,
        },
        "number" => matches!(kind(value), Kind::Int | Kind::Float),
        _ => true,
    }
}

fn json_number_eq(left: &Value, right: &Value) -> bool {
    match (kind(left), kind(right)) {
        (Kind::Int, Kind::Int) => int_text(left) == int_text(right),
        (Kind::Float, Kind::Float) => float_value(left) == float_value(right),
        (Kind::Int, Kind::Float) => match (int_text(left), float_value(right)) {
            (Some(digits), Some(number)) => {
                !number.is_nan() && int_float_cmp(&digits, number) == Ordering::Equal
            }
            _ => false,
        },
        (Kind::Float, Kind::Int) => match (float_value(left), int_text(right)) {
            (Some(number), Some(digits)) => {
                !number.is_nan() && int_float_cmp(&digits, number) == Ordering::Equal
            }
            _ => false,
        },
        _ => false,
    }
}

fn json_eq(left: &Value, right: &Value) -> bool {
    match (kind(left), kind(right)) {
        (Kind::None, Kind::None) => true,
        (Kind::Bool, Kind::Bool) => left == right,
        (Kind::Int | Kind::Float, Kind::Int | Kind::Float) => json_number_eq(left, right),
        (Kind::Str, Kind::Str) => decoded_str(left) == decoded_str(right),
        (Kind::List, Kind::List) => {
            let x = sequence(left).unwrap_or_default();
            let y = sequence(right).unwrap_or_default();
            x.len() == y.len() && x.iter().zip(&y).all(|(a, b)| json_eq(a, b))
        }
        (Kind::Dict, Kind::Dict) => {
            let x = dict_pairs(left).unwrap_or_default();
            let y = dict_pairs(right).unwrap_or_default();
            x.len() == y.len()
                && x.iter().all(|(key, value)| {
                    y.iter().any(|(other_key, other_value)| {
                        json_eq(key, other_key) && json_eq(value, other_value)
                    })
                })
        }
        _ => false,
    }
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    let candidate = value.strip_suffix('\n').unwrap_or(value);
    match pattern {
        "^[A-Z]{2}$" => {
            let chars: Vec<char> = candidate.chars().collect();
            chars.len() == 2 && chars.iter().all(|ch| ch.is_ascii_uppercase())
        }
        "^[a-z0-9][a-z0-9_.-]*$" => {
            let mut chars = candidate.chars();
            let Some(first) = chars.next() else {
                return false;
            };
            let first_ok = first.is_ascii_lowercase() || first.is_ascii_digit();
            first_ok
                && chars.all(|ch| {
                    ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '.' | '-')
                })
        }
        _ => true,
    }
}

fn schema_valid(schema: &Value, instance: &Value, common: &Value) -> bool {
    if let Some(Value::String(reference)) = schema.get("$ref") {
        if let Some((_, name)) = reference.split_once("#/$defs/")
            && let Some(target) = common.get("$defs").and_then(|defs| defs.get(name))
        {
            return schema_valid(target, instance, common);
        }
        return true;
    }
    let Some(object) = schema.as_object() else {
        return true;
    };
    if let Some(kind_schema) = object.get("type") {
        let allowed: Vec<&str> = match kind_schema {
            Value::String(name) => vec![name.as_str()],
            Value::Array(names) => names.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !allowed
            .iter()
            .any(|name| schema_type_matches(name, instance))
        {
            return false;
        }
    }
    if let Some(Value::Array(options)) = object.get("enum")
        && !options.iter().any(|option| json_eq(instance, option))
    {
        return false;
    }
    if kind(instance) == Kind::Str {
        let raw = decoded_str(instance).unwrap_or_default();
        if let Some(minimum) = object.get("minLength").and_then(Value::as_u64)
            && (raw.chars().count() as u64) < minimum
        {
            return false;
        }
        if let Some(Value::String(pattern)) = object.get("pattern")
            && !pattern_matches(pattern, &raw)
        {
            return false;
        }
    }
    if matches!(kind(instance), Kind::Int | Kind::Float)
        && let Some(minimum) = object.get("minimum").and_then(Value::as_f64)
    {
        let actual = match kind(instance) {
            Kind::Int => int_text(instance)
                .and_then(|digits| digits.parse::<f64>().ok())
                .unwrap_or(f64::NAN),
            _ => float_value(instance).unwrap_or(f64::NAN),
        };
        if actual < minimum {
            return false;
        }
    }
    if let Some(not_schema) = object.get("not")
        && schema_valid(not_schema, instance, common)
    {
        return false;
    }
    if kind(instance) == Kind::Dict {
        let pairs = dict_pairs(instance).unwrap_or_default();
        if let Some(Value::Array(required)) = object.get("required") {
            for needed in required.iter().filter_map(Value::as_str) {
                let found = pairs.iter().any(|(key, _)| {
                    kind(key) == Kind::Str && decoded_str(key).as_deref() == Some(needed)
                });
                if !found {
                    return false;
                }
            }
        }
        let properties = object.get("properties").and_then(Value::as_object);
        for (key, value) in &pairs {
            let name = if kind(key) == Kind::Str {
                Some(decoded_str(key).unwrap_or_default())
            } else {
                None
            };
            let mut matched = false;
            if let (Some(properties), Some(name)) = (properties, &name)
                && let Some(property_schema) = properties.get(name)
            {
                matched = true;
                if !schema_valid(property_schema, value, common) {
                    return false;
                }
            }
            if !matched {
                match object.get("additionalProperties") {
                    Some(Value::Bool(false)) => return false,
                    Some(Value::Bool(true)) | None => {}
                    Some(extra) if extra.is_object() && !schema_valid(extra, value, common) => {
                        return false;
                    }
                    _ => {}
                }
            }
        }
    }
    if kind(instance) == Kind::List
        && let Some(items_schema) = object.get("items")
        && items_schema.is_object()
    {
        for item in sequence(instance).unwrap_or_default() {
            if !schema_valid(items_schema, &item, common) {
                return false;
            }
        }
    }
    true
}

const REFERENCE_SECTIONS: [&str; 6] = [
    "data_subjects",
    "data_categories",
    "stores",
    "flows",
    "purposes",
    "automated_decisions",
];

fn ref_items(inv: &Value, key: &str) -> Result<Vec<Value>, String> {
    match attr_get(inv, key)?.filter(truthy) {
        Some(value) => iterate(&value),
        None => Ok(Vec::new()),
    }
}

fn ref_id_set(items: &[Value]) -> Result<Vec<Value>, String> {
    let mut ids: Vec<Value> = Vec::new();
    for item in items {
        let id = subscript(item, "id")?;
        hash_check(&id)?;
        if !contains(&ids, &id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn reference_errors(inv: &Value) -> Result<Vec<String>, String> {
    let mut errors = Vec::new();
    for section in REFERENCE_SECTIONS {
        let mut seen: Vec<Value> = Vec::new();
        for item in ref_items(inv, section)? {
            let id = attr_get(&item, "id")?.unwrap_or(Value::Null);
            if contains(&seen, &id) {
                let raw = subscript(&item, "id")?;
                errors.push(format!("{section}: duplicate id {}", py_repr(&raw)));
            }
            if !contains(&seen, &id) {
                seen.push(id);
            }
        }
    }
    let stores = ref_id_set(&ref_items(inv, "stores")?)?;
    let categories = ref_id_set(&ref_items(inv, "data_categories")?)?;
    for category in ref_items(inv, "data_categories")? {
        for store_id in ref_items(&category, "stores")? {
            hash_check(&store_id)?;
            if !contains(&stores, &store_id) {
                errors.push(format!(
                    "data_categories/{}: unknown store {}",
                    py_str(&subscript(&category, "id")?),
                    py_repr(&store_id)
                ));
            }
        }
    }
    for flow in ref_items(inv, "flows")? {
        for category_id in ref_items(&flow, "data_categories")? {
            hash_check(&category_id)?;
            if !contains(&categories, &category_id) {
                errors.push(format!(
                    "flows/{}: unknown data category {}",
                    py_str(&subscript(&flow, "id")?),
                    py_repr(&category_id)
                ));
            }
        }
    }
    for purpose in ref_items(inv, "purposes")? {
        for category_id in ref_items(&purpose, "data_categories")? {
            hash_check(&category_id)?;
            if !contains(&categories, &category_id) {
                errors.push(format!(
                    "purposes/{}: unknown data category {}",
                    py_str(&subscript(&purpose, "id")?),
                    py_repr(&category_id)
                ));
            }
        }
    }
    Ok(errors)
}

fn validate_inventory_rs(inv: &Value) -> Result<(), String> {
    if !schema_valid(&INVENTORY_SCHEMA, inv, &COMMON_SCHEMA) {
        return Err("ValidationFailed: inventory: schema".to_string());
    }
    let errors = reference_errors(inv)?;
    if !errors.is_empty() {
        return Err("ValidationFailed: inventory: references".to_string());
    }
    Ok(())
}
