//! The Rust port of `src/evidex/crosswalk.py`.
//!
//! `load_crosswalk` stays in Python: it calls `_records.read_record_file` and `_records.known`,
//! whose PyYAML decision is pending. The exported helpers take rust-anything's tagged JSON
//! values and reproduce Python's dict/list/string semantics, regex (`\d` is Unicode decimal),
//! and error classes over them.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use pycompat::{
    Kind, decoded_str, dict_pairs, iterate, kind, py_eq, py_repr, py_str, sequence, subscript,
    truthy, type_name,
};
use serde_json::{Map, Value};

const REVERSE: [(&str, &str); 8] = [
    ("equivalent", "equivalent"),
    ("related", "related"),
    ("intersects", "intersects"),
    ("subset", "superset"),
    ("superset", "subset"),
    ("stricter", "less_strict"),
    ("less_strict", "stricter"),
    ("no_counterpart", "no_counterpart"),
];

const PLAIN: [(&str, &str); 8] = [
    ("equivalent", "says the same as"),
    ("related", "is related to"),
    ("intersects", "overlaps with"),
    ("subset", "covers part of what is in"),
    ("superset", "covers all of, and more than,"),
    ("stricter", "asks more than"),
    ("less_strict", "asks less than"),
    ("no_counterpart", "has no counterpart in"),
];

// Every Unicode general category Nd code point range, as Python's `re` uses for `\d`.
const ND_RANGES: &[(u32, u32)] = &[
    (0x30, 0x39),
    (0x660, 0x669),
    (0x6f0, 0x6f9),
    (0x7c0, 0x7c9),
    (0x966, 0x96f),
    (0x9e6, 0x9ef),
    (0xa66, 0xa6f),
    (0xae6, 0xaef),
    (0xb66, 0xb6f),
    (0xbe6, 0xbef),
    (0xc66, 0xc6f),
    (0xce6, 0xcef),
    (0xd66, 0xd6f),
    (0xde6, 0xdef),
    (0xe50, 0xe59),
    (0xed0, 0xed9),
    (0xf20, 0xf29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17e0, 0x17e9),
    (0x1810, 0x1819),
    (0x1946, 0x194f),
    (0x19d0, 0x19d9),
    (0x1a80, 0x1a89),
    (0x1a90, 0x1a99),
    (0x1b50, 0x1b59),
    (0x1bb0, 0x1bb9),
    (0x1c40, 0x1c49),
    (0x1c50, 0x1c59),
    (0xa620, 0xa629),
    (0xa8d0, 0xa8d9),
    (0xa900, 0xa909),
    (0xa9d0, 0xa9d9),
    (0xa9f0, 0xa9f9),
    (0xaa50, 0xaa59),
    (0xabf0, 0xabf9),
    (0xff10, 0xff19),
    (0x104a0, 0x104a9),
    (0x10d30, 0x10d39),
    (0x10d40, 0x10d49),
    (0x11066, 0x1106f),
    (0x110f0, 0x110f9),
    (0x11136, 0x1113f),
    (0x111d0, 0x111d9),
    (0x112f0, 0x112f9),
    (0x11450, 0x11459),
    (0x114d0, 0x114d9),
    (0x11650, 0x11659),
    (0x116c0, 0x116c9),
    (0x116d0, 0x116e3),
    (0x11730, 0x11739),
    (0x118e0, 0x118e9),
    (0x11950, 0x11959),
    (0x11bf0, 0x11bf9),
    (0x11c50, 0x11c59),
    (0x11d50, 0x11d59),
    (0x11da0, 0x11da9),
    (0x11f50, 0x11f59),
    (0x16130, 0x16139),
    (0x16a60, 0x16a69),
    (0x16ac0, 0x16ac9),
    (0x16b50, 0x16b59),
    (0x16d70, 0x16d79),
    (0x1ccf0, 0x1ccf9),
    (0x1d7ce, 0x1d7ff),
    (0x1e140, 0x1e149),
    (0x1e2f0, 0x1e2f9),
    (0x1e4f0, 0x1e4f9),
    (0x1e5f1, 0x1e5fa),
    (0x1e950, 0x1e959),
    (0x1fbf0, 0x1fbf9),
];

fn digit_value(c: char) -> Option<u32> {
    let code = c as u32;
    ND_RANGES
        .iter()
        .find(|(low, high)| (*low..=*high).contains(&code))
        .map(|(low, _)| (code - low) % 10)
}

fn is_py_digit(c: char) -> bool {
    digit_value(c).is_some()
}

/// Python's default `str.strip()`: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(text: &str) -> &str {
    text.trim_matches(py_space)
}

fn normalize_digits(text: &str) -> Option<String> {
    let mut out = String::new();
    for c in text.chars() {
        out.push(char::from(b'0' + digit_value(c)? as u8));
    }
    let trimmed = out.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

fn parse_range(part: &str) -> Option<(String, String)> {
    let mut first_end = 0;
    for (i, c) in part.char_indices() {
        if is_py_digit(c) {
            first_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if first_end == 0 {
        return None;
    }
    let first = &part[..first_end];
    let rest = part[first_end..].trim_start_matches(py_space);
    let rest = rest.strip_prefix('-')?;
    let rest = rest.trim_start_matches(py_space);
    if rest.is_empty() {
        return None;
    }
    let mut second_end = 0;
    for (i, c) in rest.char_indices() {
        if is_py_digit(c) {
            second_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if second_end != rest.len() {
        return None;
    }
    Some((
        normalize_digits(first)?,
        normalize_digits(&rest[..second_end])?,
    ))
}

/// Match `^(\d+)([A-Za-z]?)(\(.+\))*$` on the stripped reference; group 3 is only a shape check.
fn article_ref(text: &str) -> Option<String> {
    let stripped = py_strip(text);
    let mut digits_end = 0;
    for (i, c) in stripped.char_indices() {
        if is_py_digit(c) {
            digits_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if digits_end == 0 {
        return None;
    }
    let mut pos = digits_end;
    if stripped[pos..]
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        pos += 1;
    }
    let tail = &stripped[pos..];
    if !tail.is_empty()
        && !(tail.starts_with('(')
            && tail.ends_with(')')
            && tail.chars().count() >= 3
            && !tail.contains('\n'))
    {
        return None;
    }
    Some(stripped[..pos].to_string())
}

/// Port of `article_base` (`src/evidex/crosswalk.py:96`).
pub fn article_base(r#ref: String) -> Result<String, String> {
    article_ref(&r#ref).ok_or_else(|| format!("ValueError: {}", r#ref))
}

fn article_base_value(value: &Value) -> Result<String, String> {
    match kind(value) {
        Kind::Str => {
            let text = decoded_str(value).unwrap_or_default();
            article_ref(&text).ok_or_else(|| format!("ValueError: {}", py_str(value)))
        }
        Kind::Bytes => {
            Err("TypeError: cannot use a string pattern on a bytes-like object".to_string())
        }
        _ => Err(format!(
            "AttributeError: '{}' object has no attribute 'strip'",
            type_name(value)
        )),
    }
}

fn decimal_cmp(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn canonical_ascii_number(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

struct Wanted {
    literals: Vec<String>,
    ranges: Vec<(String, String)>,
}

impl Wanted {
    fn from_article(article: &Value) -> Wanted {
        let text = py_str(article);
        let mut wanted = Wanted {
            literals: Vec::new(),
            ranges: Vec::new(),
        };
        for raw in text.split(',') {
            let part = py_strip(raw);
            if part.is_empty() {
                continue;
            }
            if let Some((low, high)) = parse_range(part) {
                if decimal_cmp(&low, &high) != Ordering::Greater {
                    wanted.ranges.push((low, high));
                }
            } else if let Some(base) = article_ref(part) {
                wanted.literals.push(base);
            }
        }
        wanted
    }

    fn matches(&self, base: &str) -> bool {
        if self.literals.iter().any(|known| known == base) {
            return true;
        }
        if !canonical_ascii_number(base) {
            return false;
        }
        self.ranges.iter().any(|(low, high)| {
            decimal_cmp(low, base) != Ordering::Greater
                && decimal_cmp(base, high) != Ordering::Greater
        })
    }
}

fn mapping_pairs(value: &Value) -> Result<Vec<(Value, Value)>, String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "TypeError: '{}' object is not a mapping",
            type_name(value)
        ));
    }
    Ok(dict_pairs(value).unwrap_or_default())
}

fn dict_value(pairs: Vec<(Value, Value)>) -> Value {
    if pairs.iter().all(|(key, _)| kind(key) == Kind::Str) {
        let mut map = Map::new();
        for (key, value) in pairs {
            map.insert(decoded_str(&key).unwrap_or_default(), value);
        }
        Value::Object(map)
    } else {
        let entries: Vec<Value> = pairs
            .into_iter()
            .map(|(key, value)| Value::Array(vec![key, value]))
            .collect();
        let mut map = Map::new();
        map.insert("$dict".to_string(), Value::Array(entries));
        Value::Object(map)
    }
}

fn dict_set(pairs: &mut Vec<(Value, Value)>, key: &str, value: Value) {
    let wanted = Value::String(key.to_string());
    for (existing, slot) in pairs.iter_mut() {
        if kind(existing) == Kind::Str && py_eq(existing, &wanted) {
            *slot = value;
            return;
        }
    }
    pairs.push((wanted, value));
}

fn unhashable_type(value: &Value) -> Option<String> {
    match kind(value) {
        Kind::List => Some("list".to_string()),
        Kind::Dict => Some("dict".to_string()),
        Kind::Set => Some("set".to_string()),
        Kind::Tuple => sequence(value)
            .unwrap_or_default()
            .iter()
            .find_map(unhashable_type),
        _ => None,
    }
}

fn map_lookup(table: &[(&str, &str)], key: &Value) -> Result<String, String> {
    if kind(key) == Kind::Str {
        let text = decoded_str(key).unwrap_or_default();
        if let Some((_, value)) = table.iter().find(|(name, _)| *name == text) {
            return Ok((*value).to_string());
        }
    } else if let Some(name) = unhashable_type(key) {
        return Err(format!("TypeError: unhashable type: '{name}'"));
    }
    Err(format!("KeyError: {}", py_repr(key)))
}

fn py_len(value: &Value) -> Result<usize, String> {
    match kind(value) {
        Kind::List | Kind::Tuple | Kind::Set => {
            Ok(sequence(value).map(|items| items.len()).unwrap_or(0))
        }
        Kind::Dict => Ok(dict_pairs(value).map(|pairs| pairs.len()).unwrap_or(0)),
        Kind::Str => Ok(decoded_str(value)
            .map(|text| text.chars().count())
            .unwrap_or(0)),
        Kind::Bytes => Ok(pycompat::decoded_bytes(value)
            .map(|bytes| bytes.len())
            .unwrap_or(0)),
        _ => Err(format!(
            "TypeError: object of type '{}' has no len()",
            type_name(value)
        )),
    }
}

/// Port of `reverse` (`src/evidex/crosswalk.py:170`).
pub fn reverse(cw: Value) -> Result<Value, String> {
    let from = subscript(&cw, "to")?;
    let to = subscript(&cw, "from")?;
    let links = subscript(&cw, "links")?;
    let mut reversed_links = Vec::new();
    for link in iterate(&links)? {
        let mut pairs = mapping_pairs(&link)?;
        let new_from = subscript(&link, "to")?;
        let new_to = subscript(&link, "from")?;
        let relationship = subscript(&link, "relationship")?;
        let turned = map_lookup(&REVERSE, &relationship)?;
        dict_set(&mut pairs, "from", new_from);
        dict_set(&mut pairs, "to", new_to);
        dict_set(&mut pairs, "relationship", Value::String(turned));
        reversed_links.push(dict_value(pairs));
    }
    let pairs = vec![
        (Value::String("from".to_string()), from),
        (Value::String("to".to_string()), to),
        (
            Value::String("links".to_string()),
            Value::Array(reversed_links),
        ),
    ];
    Ok(dict_value(pairs))
}

fn counterparts_value(cw: &Value, article: &Value) -> Result<Vec<Value>, String> {
    let wanted = Wanted::from_article(article);
    let links = subscript(cw, "links")?;
    let mut found = Vec::new();
    for link in iterate(&links)? {
        let from = subscript(&link, "from")?;
        if truthy(&from) && wanted.matches(&article_base_value(&from)?) {
            found.push(link);
        }
    }
    Ok(found)
}

/// Port of `counterparts` (`src/evidex/crosswalk.py:182`).
pub fn counterparts(cw: Value, article: String) -> Result<Vec<Value>, String> {
    counterparts_value(&cw, &Value::String(article))
}

struct SummaryCounts {
    links: usize,
    reviewed: usize,
    not_reviewed: usize,
    no_counterpart: usize,
}

fn summary_counts(cw: &Value) -> Result<SummaryCounts, String> {
    let links = subscript(cw, "links")?;
    let total = py_len(&links)?;
    let items = iterate(&links)?;
    let mut reviewed = 0;
    let mut not_reviewed = 0;
    for item in &items {
        let by = subscript(item, "reviewed_by")?;
        if truthy(&by) {
            reviewed += 1;
        } else {
            not_reviewed += 1;
        }
    }
    let mut no_counterpart = 0;
    let expected = Value::String("no_counterpart".to_string());
    for item in &items {
        let relationship = subscript(item, "relationship")?;
        if py_eq(&relationship, &expected) {
            no_counterpart += 1;
        }
    }
    Ok(SummaryCounts {
        links: total,
        reviewed,
        not_reviewed,
        no_counterpart,
    })
}

/// Port of `summary` (`src/evidex/crosswalk.py:203`).
pub fn summary(cw: Value) -> Result<Value, String> {
    let counts = summary_counts(&cw)?;
    let mut map = Map::new();
    map.insert("links".to_string(), Value::from(counts.links));
    map.insert("reviewed".to_string(), Value::from(counts.reviewed));
    map.insert("not_reviewed".to_string(), Value::from(counts.not_reviewed));
    map.insert(
        "no_counterpart".to_string(),
        Value::from(counts.no_counterpart),
    );
    Ok(Value::Object(map))
}

fn line_value(cw: &Value, link: &Value) -> Result<String, String> {
    let from = subscript(link, "from")?;
    let a = if truthy(&from) {
        let law = subscript(&subscript(cw, "from")?, "law")?;
        Some(format!("{} Art {}", py_str(&law), py_str(&from)))
    } else {
        None
    };
    let to = subscript(link, "to")?;
    let b = if truthy(&to) {
        let law = subscript(&subscript(cw, "to")?, "law")?;
        Some(format!("{} Art {}", py_str(&law), py_str(&to)))
    } else {
        None
    };
    let relationship = subscript(link, "relationship")?;
    let expected = Value::String("no_counterpart".to_string());
    let head = if py_eq(&relationship, &expected) {
        if let Some(a_text) = a {
            let law = subscript(&subscript(cw, "to")?, "law")?;
            format!("{a_text} has no counterpart in {}", py_str(&law))
        } else {
            let law = subscript(&subscript(cw, "from")?, "law")?;
            format!(
                "{} has no counterpart in {}",
                b.as_deref().unwrap_or("None"),
                py_str(&law)
            )
        }
    } else {
        let word = map_lookup(&PLAIN, &relationship)?;
        format!(
            "{} {} {}",
            a.as_deref().unwrap_or("None"),
            word,
            b.as_deref().unwrap_or("None")
        )
    };
    let by = subscript(link, "reviewed_by")?;
    let seal = if truthy(&by) {
        let on = subscript(link, "reviewed_on")?;
        format!("reviewed by {} on {}", py_str(&by), py_str(&on))
    } else {
        "NOT reviewed by a lawyer".to_string()
    };
    let confidence = subscript(link, "confidence")?;
    Ok(format!(
        "{head} (confidence {}; {seal})",
        py_str(&confidence)
    ))
}

/// Port of `line` (`src/evidex/crosswalk.py:213`).
pub fn line(cw: Value, link: Value) -> Result<String, String> {
    line_value(&cw, &link)
}

fn is_object_wrapper(map: &Map<String, Value>) -> bool {
    map.len() == 1 && map.get("$object").is_some_and(Value::is_object)
}

fn is_dict_marker(map: &Map<String, Value>) -> bool {
    map.len() == 1 && map.contains_key("$dict")
}

/// A mutable Python dict entry, for plain maps, `$object` wrappers and `$dict` pair lists.
fn dict_entry_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    let Value::Object(map) = value else {
        return None;
    };
    if is_dict_marker(map) {
        let wanted = Value::String(key.to_string());
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            for pair in pairs.iter_mut() {
                if let Value::Array(kv) = pair
                    && kv.len() == 2
                    && py_eq(&kv[0], &wanted)
                {
                    return Some(&mut kv[1]);
                }
            }
        }
        return None;
    }
    if is_object_wrapper(map) {
        return match map.get_mut("$object") {
            Some(Value::Object(inner)) => inner.get_mut(key),
            _ => None,
        };
    }
    map.get_mut(key)
}

/// `value[key] = item` on a Python dict; false when `value` is not a dict.
fn dict_set_mut(value: &mut Value, key: &str, item: Value) -> bool {
    let Value::Object(map) = value else {
        return false;
    };
    if is_dict_marker(map) {
        let wanted = Value::String(key.to_string());
        if let Some(Value::Array(pairs)) = map.get_mut("$dict") {
            for pair in pairs.iter_mut() {
                if let Value::Array(kv) = pair
                    && kv.len() == 2
                    && py_eq(&kv[0], &wanted)
                {
                    kv[1] = item;
                    return true;
                }
            }
            pairs.push(Value::Array(vec![wanted, item]));
        }
        return true;
    }
    if is_object_wrapper(map)
        && let Some(Value::Object(inner)) = map.get_mut("$object")
    {
        inner.insert(key.to_string(), item);
        return true;
    }
    map.insert(key.to_string(), item);
    true
}

fn subscript_mut<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Value, String> {
    if kind(value) != Kind::Dict {
        return Err(match kind(value) {
            Kind::Str => "TypeError: string indices must be integers, not 'str'".to_string(),
            Kind::List => "TypeError: list indices must be integers or slices, not str".to_string(),
            Kind::Tuple => {
                "TypeError: tuple indices must be integers or slices, not str".to_string()
            }
            Kind::Bytes => {
                "TypeError: byte indices must be integers or slices, not str".to_string()
            }
            _ => format!(
                "TypeError: '{}' object is not subscriptable",
                type_name(value)
            ),
        });
    }
    dict_entry_mut(value, key).ok_or_else(|| format!("KeyError: '{key}'"))
}

fn setdefault_list_mut<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Value, String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'setdefault'",
            type_name(value)
        ));
    }
    if dict_entry_mut(value, key).is_none() {
        dict_set_mut(value, key, Value::Array(Vec::new()));
    }
    dict_entry_mut(value, key).ok_or_else(|| format!("KeyError: '{key}'"))
}

fn apply_finding(finding: &mut Value, cw: &Value) -> Result<(), String> {
    let law = subscript(finding, "law")?;
    let from_side = subscript(cw, "from")?;
    let cw_law = subscript(&from_side, "law")?;
    if !py_eq(&law, &cw_law) {
        return Ok(());
    }
    let article = subscript(finding, "article")?;
    let found = counterparts_value(cw, &article)?;
    if found.is_empty() {
        return Ok(());
    }
    let slot = setdefault_list_mut(finding, "counterparts")?;
    if kind(slot) != Kind::List {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'extend'",
            type_name(slot)
        ));
    }
    let Value::Array(items) = slot else {
        return Err("AttributeError: object has no attribute 'extend'".to_string());
    };
    for link in found {
        let law = subscript(&subscript(cw, "to")?, "law")?;
        let article = subscript(&link, "to")?;
        let relationship = subscript(&link, "relationship")?;
        let confidence = subscript(&link, "confidence")?;
        let by = subscript(&link, "reviewed_by")?;
        let reviewed = Value::Bool(truthy(&by));
        let text = line_value(cw, &link)?;
        let mut map = Map::new();
        map.insert("law".to_string(), law);
        map.insert("article".to_string(), article);
        map.insert("relationship".to_string(), relationship);
        map.insert("confidence".to_string(), confidence);
        map.insert("reviewed".to_string(), reviewed);
        map.insert("text".to_string(), Value::String(text));
        items.push(Value::Object(map));
    }
    Ok(())
}

/// Port of `apply_crosswalk` (`src/evidex/crosswalk.py:232`).
///
/// The original changes `report` in place: this port takes it by `&mut` and must leave it as
/// the original does.
pub fn apply_crosswalk(report: &mut Value, cw: Value) -> Result<Value, String> {
    {
        let findings = subscript_mut(report, "findings")?;
        match findings {
            Value::Array(items) => {
                for finding in items.iter_mut() {
                    apply_finding(finding, &cw)?;
                }
            }
            Value::Object(map) if map.len() == 1 && map.contains_key("$tuple") => {
                if let Some(Value::Array(items)) = map.get_mut("$tuple") {
                    for finding in items.iter_mut() {
                        apply_finding(finding, &cw)?;
                    }
                }
            }
            _ => {
                for mut finding in iterate(&findings.clone())? {
                    apply_finding(&mut finding, &cw)?;
                }
            }
        }
    }
    let counts = summary_counts(&cw)?;
    let crosswalks = setdefault_list_mut(report, "crosswalks")?;
    if kind(crosswalks) != Kind::List {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'append'",
            type_name(crosswalks)
        ));
    }
    let from_law = subscript(&subscript(&cw, "from")?, "law")?;
    let to_law = subscript(&subscript(&cw, "to")?, "law")?;
    let mut map = Map::new();
    map.insert("from".to_string(), from_law);
    map.insert("to".to_string(), to_law);
    map.insert("links".to_string(), Value::from(counts.links));
    map.insert("reviewed".to_string(), Value::from(counts.reviewed));
    map.insert("not_reviewed".to_string(), Value::from(counts.not_reviewed));
    map.insert(
        "no_counterpart".to_string(),
        Value::from(counts.no_counterpart),
    );
    map.insert(
        "note".to_string(),
        Value::String(format!(
            "{} of {} link(s) were checked by a lawyer. A link not reviewed is a lead, not a legal opinion. Counterparts never change a result.",
            counts.reviewed, counts.links
        )),
    );
    if let Value::Array(items) = crosswalks {
        items.push(Value::Object(map));
    }
    Ok(report.clone())
}
