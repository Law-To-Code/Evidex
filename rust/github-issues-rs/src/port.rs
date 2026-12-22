//! The Rust port of `src/evidex/github_issues.py`.
//!
//! `allowed_hosts` stays in Python until urllib.parse's `_checknetloc` and
//! `_check_bracketed_host` validation is ported.

#![forbid(unsafe_code)]

use std::cmp::Ordering::{self, Equal, Greater, Less};
use std::fmt::Write as _;

use num_bigint::BigInt;
use num_traits::FromPrimitive;
use serde_json::{Value, json};
use unicode_general_category::{GeneralCategory, get_general_category};

const MANAGED: &str = "overdue";
const NON_DICT: &str = concat!(
    "$tuple $set $bytes $path $int $num $float $date $datetime $time $undefined ",
    "$utf16 $codepoints $range $fraction $timedelta $complex $decimal $uuid $repr $cycle $numpy"
);

/// Port of `check_repo` (`src/evidex/github_issues.py:37`).
pub fn check_repo(repo: String) -> Result<String, String> {
    if !repo_shape(&repo) || repo.contains("..") {
        return Err(format!(
            "evidex.github_issues.SyncError: {} is not a repository name; use owner/name",
            py_repr_str(&repo)
        ));
    }
    Ok(repo)
}

fn repo_shape(repo: &str) -> bool {
    // Python's `$` also matches just before one trailing newline.
    let trimmed = repo.strip_suffix('\n').unwrap_or(repo);
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let is_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    !owner.is_empty() && !name.is_empty() && owner.chars().all(is_char) && name.chars().all(is_char)
}

/// Port of `plan_actions` (`src/evidex/github_issues.py:82`).
pub fn plan_actions(payloads: Value, existing: Value) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for p in iter_items(&payloads)? {
        let epairs = dict_pairs(&existing).ok_or_else(|| attr_error("get"))?;
        let id = subscript(&p, "id")?;
        if let Some(kind) = unhashable(&id) {
            return Err(format!("TypeError: unhashable type: '{kind}'"));
        }
        let found = epairs
            .iter()
            .find(|(k, _)| py_eq(k, &id))
            .map(|(_, v)| v.clone());
        let Some(issue) = found.filter(|v| !is_none(v)) else {
            if py_eq(&subscript(&p, "state")?, &json!("open")) {
                out.push(json!({"action": "create", "id": id, "number": null, "payload": p}));
            }
            continue;
        };
        let ipairs = dict_pairs(&issue).ok_or_else(|| attr_error("get"))?;
        let get = |k: &str| get_field(&ipairs, k).unwrap_or(Value::Null);
        let labels = get_field(&ipairs, "labels").unwrap_or_else(|| Value::Array(vec![]));
        let mut have: Vec<Value> = Vec::new();
        for lbl in iter_items(&labels)? {
            have.push(if dict_pairs(&lbl).is_some() {
                subscript(&lbl, "name")?
            } else {
                Value::String(py_str(&lbl))
            });
        }
        sort_py(&mut have)?;
        let plabels = subscript(&p, "labels")?;
        let first = label_first(&plabels)?;
        let mut want = py_set(&have)?;
        want = set_diff(&want, &[json!(MANAGED)]);
        want = set_diff(&want, &[first]);
        want = set_union(&want, &py_set(&iter_items(&plabels)?)?);
        sort_py(&mut want)?;

        let mut same = py_eq(&get("title"), &subscript(&p, "title")?);
        if same {
            let body = get("body");
            same = py_eq(
                &if truthy(&body) { body } else { json!("") },
                &subscript(&p, "body")?,
            );
        }
        if same {
            same = py_eq(&get("state"), &subscript(&p, "state")?);
        }
        if same && list_eq(&want, &have) {
            continue;
        }
        let pstate = subscript(&p, "state")?;
        let action = match (
            !py_eq(&get("state"), &pstate),
            py_eq(&pstate, &json!("closed")),
        ) {
            (false, _) => "update",
            (true, true) => "close",
            (true, false) => "reopen",
        };
        let num = subscript(&issue, "number")?;
        out.push(json!({"action": action, "id": id, "number": num, "payload": p, "labels": want}));
    }
    Ok(out)
}

fn marker<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get(name))
}

fn is_none(v: &Value) -> bool {
    v.is_null() || marker(v, "$undefined").is_some()
}

fn is_instance(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == 2 && o.contains_key("$object") && o.contains_key("attrs"))
}

fn map_pairs(o: &serde_json::Map<String, Value>) -> Vec<(Value, Value)> {
    o.iter()
        .map(|(k, x)| (Value::String(k.clone()), x.clone()))
        .collect()
}

fn dict_pairs(v: &Value) -> Option<Vec<(Value, Value)>> {
    let o = v.as_object()?;
    if is_instance(v) {
        return None;
    }
    if o.len() == 1 {
        let (k, inner) = o.iter().next()?;
        if k == "$dict" {
            return inner
                .as_array()?
                .iter()
                .map(|p| {
                    let a = p.as_array()?;
                    (a.len() == 2).then(|| (a[0].clone(), a[1].clone()))
                })
                .collect();
        }
        if k == "$object" && inner.is_object() {
            return Some(map_pairs(inner.as_object()?));
        }
        if NON_DICT.split(' ').any(|m| m == k) {
            return None;
        }
    }
    Some(map_pairs(o))
}

fn seq_parts(v: &Value) -> Option<(u8, Vec<Value>)> {
    v.as_array()
        .map(|a| (0, a.clone()))
        .or_else(|| match marker(v, "$tuple") {
            Some(Value::Array(a)) => Some((1, a.clone())),
            _ => marker(v, "$set")
                .and_then(Value::as_array)
                .map(|a| (2, a.clone())),
        })
}

enum Num {
    Int(String),
    Float(f64),
}

fn number(v: &Value) -> Option<Num> {
    match v {
        Value::Bool(b) => Some(Num::Int(if *b { "1" } else { "0" }.into())),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(Num::Int(n.to_string())),
        Value::Number(n) => n.as_f64().map(Num::Float),
        Value::Object(_) => {
            if let Some(Value::String(s)) = marker(v, "$int") {
                let digits = s.strip_prefix('-').unwrap_or(s);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                return s.parse::<BigInt>().ok().map(|n| Num::Int(n.to_string()));
            }
            let s = marker(v, "$num")
                .or_else(|| marker(v, "$float"))?
                .as_str()?;
            Some(Num::Float(match s {
                "NaN" => f64::NAN,
                "Infinity" => f64::INFINITY,
                "-Infinity" => f64::NEG_INFINITY,
                "-0" => -0.0,
                x => x.parse().ok()?,
            }))
        }
        _ => None,
    }
}

fn int_float_cmp(digits: &str, f: f64) -> Option<Ordering> {
    let n: BigInt = digits.parse().ok()?;
    if f.is_nan() {
        return None;
    }
    if f.is_infinite() {
        return Some(if f < 0.0 { Greater } else { Less });
    }
    let trunc = BigInt::from_f64(f.trunc())?;
    let ord = n.cmp(&trunc);
    Some(if ord != Equal || f.fract() == 0.0 {
        ord
    } else if f > 0.0 {
        Less
    } else {
        Greater
    })
}

fn list_eq(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| py_eq(x, y))
}

fn py_eq(a: &Value, b: &Value) -> bool {
    if is_none(a) || is_none(b) {
        return is_none(a) && is_none(b);
    }
    if let (Some(x), Some(y)) = (number(a), number(b)) {
        return match (x, y) {
            (Num::Int(x), Num::Int(y)) => x == y,
            (Num::Int(x), Num::Float(y)) => int_float_cmp(&x, y) == Some(Equal),
            (Num::Float(x), Num::Int(y)) => int_float_cmp(&y, x) == Some(Equal),
            (Num::Float(x), Num::Float(y)) => x == y,
        };
    }
    if let (Some(x), Some(y)) = (a.as_str(), b.as_str()) {
        return x == y;
    }
    if let (Some(pa), Some(pb)) = (dict_pairs(a), dict_pairs(b)) {
        return pa.len() == pb.len()
            && pa
                .iter()
                .all(|(k, v)| pb.iter().any(|(k2, v2)| py_eq(k, k2) && py_eq(v, v2)));
    }
    if let (Some((ka, x)), Some((kb, y))) = (seq_parts(a), seq_parts(b)) {
        let same = ka == kb && x.len() == y.len();
        return same
            && if ka == 2 {
                x.iter().all(|p| y.iter().any(|q| py_eq(p, q)))
            } else {
                list_eq(&x, &y)
            };
    }
    a == b
}

fn truthy(v: &Value) -> bool {
    match (v, number(v)) {
        (Value::Null, _) => false,
        (_, Some(Num::Int(s))) => s != "0",
        (_, Some(Num::Float(f))) => f != 0.0,
        (Value::String(s), None) => !s.is_empty(),
        (Value::Array(a), None) => !a.is_empty(),
        (_, None) => match dict_pairs(v) {
            Some(p) => !p.is_empty(),
            None => match seq_parts(v) {
                Some((_, items)) => !items.is_empty(),
                None => !is_none(v),
            },
        },
    }
}

fn get_field(pairs: &[(Value, Value)], key: &str) -> Option<Value> {
    let k0 = Value::String(key.to_string());
    pairs
        .iter()
        .find(|(k, _)| py_eq(k, &k0))
        .map(|(_, v)| v.clone())
}

fn subscript(v: &Value, key: &str) -> Result<Value, String> {
    match dict_pairs(v) {
        Some(pairs) => get_field(&pairs, key).ok_or_else(|| format!("KeyError: '{key}'")),
        None => Err("TypeError: not subscriptable".into()),
    }
}

fn iter_items(v: &Value) -> Result<Vec<Value>, String> {
    if let Some((_, items)) = seq_parts(v) {
        return Ok(items);
    }
    if let Some(pairs) = dict_pairs(v) {
        return Ok(pairs.into_iter().map(|(k, _)| k).collect());
    }
    v.as_str()
        .map(|s| s.chars().map(|c| Value::String(c.to_string())).collect())
        .ok_or_else(|| "TypeError: not iterable".into())
}

fn unhashable(v: &Value) -> Option<String> {
    if is_instance(v) {
        return Some("object".into());
    }
    if let Some((kind, items)) = seq_parts(v) {
        return match kind {
            0 => Some("list".into()),
            2 => Some("set".into()),
            _ => items.iter().find_map(unhashable),
        };
    }
    dict_pairs(v).map(|_| "dict".into())
}

fn py_cmp(a: &Value, b: &Value) -> Result<Ordering, String> {
    if let (Some(x), Some(y)) = (a.as_str(), b.as_str()) {
        return Ok(x.cmp(y));
    }
    if let (Some(x), Some(y)) = (number(a), number(b)) {
        return Ok(match (x, y) {
            (Num::Int(x), Num::Int(y)) => x
                .parse::<BigInt>()
                .ok()
                .and_then(|x| y.parse::<BigInt>().ok().map(|y| x.cmp(&y)))
                .unwrap_or(Equal),
            (Num::Int(x), Num::Float(y)) => int_float_cmp(&x, y).unwrap_or(Equal),
            (Num::Float(x), Num::Int(y)) => int_float_cmp(&y, x).unwrap_or(Equal).reverse(),
            (Num::Float(x), Num::Float(y)) => x.partial_cmp(&y).unwrap_or(Equal),
        });
    }
    Err("TypeError: not comparable".into())
}

fn sort_py(items: &mut [Value]) -> Result<(), String> {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && py_cmp(&items[j - 1], &items[j])? == Greater {
            items.swap(j - 1, j);
            j -= 1;
        }
    }
    Ok(())
}

fn py_set(items: &[Value]) -> Result<Vec<Value>, String> {
    let mut out: Vec<Value> = Vec::new();
    for item in items {
        if let Some(kind) = unhashable(item) {
            return Err(format!("TypeError: unhashable type: '{kind}'"));
        }
        if !out.iter().any(|x| py_eq(x, item)) {
            out.push(item.clone());
        }
    }
    Ok(out)
}

fn set_diff(a: &[Value], b: &[Value]) -> Vec<Value> {
    a.iter()
        .filter(|x| !b.iter().any(|y| py_eq(x, y)))
        .cloned()
        .collect()
}

fn set_union(a: &[Value], b: &[Value]) -> Vec<Value> {
    let mut out = a.to_vec();
    for item in b {
        if !out.iter().any(|x| py_eq(x, item)) {
            out.push(item.clone());
        }
    }
    out
}

fn label_first(v: &Value) -> Result<Value, &'static str> {
    match seq_parts(v) {
        Some((2, _)) => Err("TypeError: set is not subscriptable"),
        Some((_, items)) => items.into_iter().next().ok_or("IndexError: out of range"),
        None => match v.as_str() {
            Some(s) => s
                .chars()
                .next()
                .map(|c| Value::String(c.to_string()))
                .ok_or("IndexError: out of range"),
            None => match dict_pairs(v) {
                Some(pairs) => pairs
                    .into_iter()
                    .find(|(k, _)| py_eq(k, &Value::from(0)))
                    .map(|(_, v)| v)
                    .ok_or("KeyError: 0"),
                None => Err("TypeError: object is not subscriptable"),
            },
        },
    }
}

fn attr_error(attr: &str) -> String {
    format!("AttributeError: no attribute '{attr}'")
}

fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::String(s) => s.clone(),
        _ => match number(v) {
            Some(Num::Int(s)) => s,
            Some(Num::Float(f)) => py_float(f),
            None => {
                if is_none(v) {
                    "None".into()
                } else {
                    v.to_string()
                }
            }
        },
    }
}

fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x.is_sign_negative() { "-inf" } else { "inf" }.into();
    }
    let negative = x.is_sign_negative();
    let abs = x.abs();
    let repr = format!("{abs:e}");
    let (coeff, exp_text) = repr.split_once('e').unwrap_or((&repr, "0"));
    let exp10: i32 = exp_text.parse().unwrap_or(0);
    let mut digits: Vec<u8> = coeff.bytes().filter(u8::is_ascii_digit).collect();
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    if abs == 0.0 {
        return if negative { "-0.0" } else { "0.0" }.into();
    }
    let digits = String::from_utf8(digits).unwrap_or_default();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if !(-4..16).contains(&exp10) {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let sign = if exp10 < 0 { '-' } else { '+' };
        let _ = write!(out, "e{sign}{:02}", exp10.unsigned_abs());
    } else {
        let decpt = exp10 + 1;
        if decpt <= 0 {
            out.push_str("0.");
            for _ in 0..(-decpt) {
                out.push('0');
            }
            out.push_str(&digits);
        } else if decpt as usize >= digits.len() {
            out.push_str(&digits);
            for _ in 0..(decpt as usize - digits.len()) {
                out.push('0');
            }
            out.push_str(".0");
        } else {
            let at = decpt as usize;
            out.push_str(&digits[..at]);
            out.push('.');
            out.push_str(&digits[at..]);
        }
    }
    out
}

fn is_printable(c: char) -> bool {
    // 1.1.0 discriminants: Control 2, Format 8, LineSeparator 11, ParagraphSeparator 22,
    // PrivateUse 23, SpaceSeparator 24, Surrogate 26, Unassigned 28.
    const MASK: u32 =
        (1 << 2) | (1 << 8) | (1 << 11) | (1 << 22) | (1 << 23) | (1 << 24) | (1 << 26) | (1 << 28);
    c == ' ' || MASK & (1 << (get_general_category(c) as u8)) == 0
}

fn escape_code(out: &mut String, p: u32) {
    let _ = match p {
        0..=0xff => write!(out, "\\x{p:02x}"),
        0x100..=0xffff => write!(out, "\\u{p:04x}"),
        _ => write!(out, "\\U{p:08x}"),
    };
}

fn py_repr_str(text: &str) -> String {
    let quote = match text.contains('\'') && !text.contains('"') {
        true => '"',
        false => '\'',
    };
    let mut out = String::from(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => out.extend(['\\', c]),
            c if !is_printable(c) => escape_code(&mut out, c as u32),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}
