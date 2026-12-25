//! Crosswalks between laws mirroring src/evidex/crosswalk.py.

use std::collections::HashSet;
use std::path::Path;

use serde_json::{Map, Value};
use yaml_rs::py::{decimal_digit_value, py_repr_str, py_strip};

use crate::records::{
    Error, Result, date, items, known, read_record_file, record_error, text, value_py_str,
};

pub const FMT_KEY: &str = "evidex_crosswalk";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "from", "to", "links", "notes"];
pub const SIDE_KEYS: &[&str] = &["law", "instrument", "articles", "source"];
pub const LINK_KEYS: &[&str] = &[
    "from",
    "to",
    "relationship",
    "confidence",
    "note",
    "reviewed_by",
    "reviewed_on",
];
pub const CONFIDENCE: &[&str] = &["high", "medium", "low"];

pub fn reverse_relationship(rel: &str) -> Option<&'static str> {
    match rel {
        "equivalent" => Some("equivalent"),
        "related" => Some("related"),
        "intersects" => Some("intersects"),
        "subset" => Some("superset"),
        "superset" => Some("subset"),
        "stricter" => Some("less_strict"),
        "less_strict" => Some("stricter"),
        "no_counterpart" => Some("no_counterpart"),
        _ => None,
    }
}

pub const RELATIONSHIPS: &[&str] = &[
    "equivalent",
    "related",
    "intersects",
    "subset",
    "superset",
    "stricter",
    "less_strict",
    "no_counterpart",
];

fn plain_wording(rel: &str) -> &'static str {
    match rel {
        "equivalent" => "says the same as",
        "related" => "is related to",
        "intersects" => "overlaps with",
        "subset" => "covers part of what is in",
        "superset" => "covers all of, and more than,",
        "stricter" => "asks more than",
        "less_strict" => "asks less than",
        _ => "has no counterpart in",
    }
}

fn is_law_id(law: &str) -> bool {
    let b = law.as_bytes();
    if b.len() < 4 {
        return false;
    }
    b[0].is_ascii_lowercase()
        && b[1].is_ascii_lowercase()
        && b[2] == b'-'
        && b[3..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Match PyYAML's _ARTICLE regex: Unicode decimal digits, optional ASCII letter, zero or
/// more (...) groups.
fn article_parts(ref_: &str) -> Option<(String, String)> {
    let chars: Vec<char> = ref_.chars().collect();
    let mut i = 0usize;
    while i < chars.len() && decimal_digit_value(chars[i]).is_some() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let digits: String = chars[..i].iter().collect();
    let mut letter = String::new();
    if i < chars.len() && chars[i].is_ascii_alphabetic() {
        letter.push(chars[i]);
        i += 1;
    }
    let rest: String = chars[i..].iter().collect();
    if !rest.is_empty() {
        if !(rest.starts_with('(') && rest.ends_with(')') && rest.chars().count() >= 3) {
            return None;
        }
        if rest.contains('\n') {
            return None;
        }
    }
    Some((digits, letter))
}

pub fn article_base(ref_: &str) -> Option<String> {
    let trimmed = py_strip(ref_);
    article_parts(trimmed).map(|(digits, letter)| format!("{digits}{letter}"))
}

fn decimal_digits(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let mut digits = String::new();
    for c in text.chars() {
        let value = decimal_digit_value(c)?;
        digits.push(char::from_digit(value, 10)?);
    }
    let trimmed = digits.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

fn decimal_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn decimal_inc(value: &str) -> String {
    let mut digits: Vec<u8> = value.bytes().map(|b| b - b'0').collect();
    let mut i = digits.len();
    while i > 0 {
        i -= 1;
        if digits[i] < 9 {
            digits[i] += 1;
            return digits.iter().map(|d| char::from(b'0' + d)).collect();
        }
        digits[i] = 0;
    }
    let mut out = String::from("1");
    out.extend(digits.iter().map(|d| char::from(b'0' + d)));
    out
}

fn decimal_sub(high: &str, low: &str) -> String {
    let h: Vec<i32> = high.bytes().map(|b| i32::from(b - b'0')).collect();
    let l: Vec<i32> = low.bytes().map(|b| i32::from(b - b'0')).collect();
    let mut out: Vec<i32> = Vec::with_capacity(h.len());
    let mut borrow = 0i32;
    for i in 0..h.len() {
        let lv = if i < l.len() { l[l.len() - 1 - i] } else { 0 };
        let mut d = h[h.len() - 1 - i] - lv - borrow;
        if d < 0 {
            d += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(d);
    }
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out.iter()
        .rev()
        .map(|d| char::from(b'0' + *d as u8))
        .collect()
}

fn range_values(low: &str, high: &str) -> Option<Vec<String>> {
    if decimal_cmp(low, high) == std::cmp::Ordering::Greater {
        return None;
    }
    if low == high {
        return Some(vec![low.to_string()]);
    }
    let diff = decimal_sub(high, low);
    let limit: usize = diff.parse().ok()?;
    if limit > 2000 {
        return None;
    }
    let mut out = Vec::with_capacity(limit + 1);
    let mut cur = low.to_string();
    for _ in 0..=limit {
        out.push(cur.clone());
        cur = decimal_inc(&cur);
    }
    Some(out)
}

fn parse_range(part: &str) -> Option<(String, String)> {
    let mut pieces = part.split('-');
    let left = pieces.next()?;
    let right = pieces.next()?;
    if pieces.next().is_some() {
        return None;
    }
    let low_text = py_strip(left);
    let high_text = py_strip(right);
    let low = decimal_digits(low_text)?;
    let high = decimal_digits(high_text)?;
    Some((low, high))
}

fn catalogue(spec: Option<&Value>, where_: &str) -> Result<HashSet<String>> {
    let raw_parts: Vec<String> = match spec {
        Some(Value::Array(items)) => items.iter().map(value_py_str).collect(),
        other => {
            let truthy = other.is_some_and(yaml_rs::py::is_truthy);
            let s = if truthy {
                value_py_str(other.unwrap())
            } else {
                String::new()
            };
            s.split(',').map(str::to_string).collect()
        }
    };
    let mut out: HashSet<String> = HashSet::new();
    for raw in raw_parts {
        let part = py_strip(&raw).to_string();
        if part.is_empty() {
            continue;
        }
        if let Some((low, high)) = parse_range(&part) {
            let Some(values) = range_values(&low, &high) else {
                return record_error(format!(
                    "{where_}: articles: {} is not a usable range",
                    py_repr_str(&part)
                ));
            };
            out.extend(values);
        } else if article_parts(&part).is_some() && !part.contains('(') {
            out.insert(part);
        } else {
            return record_error(format!(
                "{where_}: articles: {} is not an article id or a range",
                py_repr_str(&part)
            ));
        }
    }
    if out.is_empty() {
        return record_error(format!(
            "{where_}: articles: list every article id of the law, e.g. \"1-99\""
        ));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Side {
    pub law: String,
    pub raw: Map<String, Value>,
    pub articles: HashSet<String>,
}

#[derive(Clone, Debug)]
pub struct Link {
    pub from: Option<String>,
    pub to: Option<String>,
    pub relationship: String,
    pub confidence: String,
    pub note: Option<String>,
    pub reviewed_by: Option<String>,
    pub reviewed_on: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Crosswalk {
    pub from: Side,
    pub to: Side,
    pub links: Vec<Link>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub links: usize,
    pub reviewed: usize,
    pub not_reviewed: usize,
    pub no_counterpart: usize,
}

fn side(doc: &Map<String, Value>, key: &str, where_: &str) -> Result<Side> {
    let raw = doc
        .get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| Error::record(format!("{where_}: {key}: give law and articles")))?;
    let side_where = format!("{where_}: {key}");
    known(raw, SIDE_KEYS, &side_where)?;
    let law = text(raw, "law", &side_where, true)?.unwrap();
    if !is_law_id(&law) {
        return record_error(format!(
            "{where_}: {key}.law: {} is not a pack id like eu-gdpr",
            py_repr_str(&law)
        ));
    }
    let articles = catalogue(raw.get("articles"), &side_where)?;
    let mut out = raw.clone();
    out.insert("law".into(), Value::String(law.clone()));
    Ok(Side {
        law,
        raw: out,
        articles,
    })
}

pub fn load_crosswalk(path: &Path) -> Result<Crosswalk> {
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_)?;
    let src = side(&doc, "from", &where_)?;
    let dst = side(&doc, "to", &where_)?;
    if src.law == dst.law {
        return record_error(format!("{where_}: from and to are the same law"));
    }
    let mut links: Vec<Link> = Vec::new();
    let mut seen: HashSet<(Option<String>, Option<String>, String)> = HashSet::new();
    for (n, raw) in items(&doc, "links", &where_)?.iter().enumerate() {
        let w = format!("{where_}: links[{n}]");
        known(raw, LINK_KEYS, &w)?;
        let rel_value = raw.get("relationship");
        let rel = match rel_value.and_then(Value::as_str) {
            Some(r) if RELATIONSHIPS.contains(&r) => r.to_string(),
            _ => {
                return record_error(format!(
                    "{w}: relationship: use one of {}",
                    RELATIONSHIPS.join(", ")
                ));
            }
        };
        let conf = match raw.get("confidence").and_then(Value::as_str) {
            Some(c) if CONFIDENCE.contains(&c) => c.to_string(),
            _ => {
                return record_error(format!("{w}: confidence: use high, medium or low"));
            }
        };
        let a = text(raw, "from", &w, false)?;
        let b = text(raw, "to", &w, false)?;
        if rel == "no_counterpart" {
            if a.is_none() == b.is_none() {
                return record_error(format!(
                    "{w}: a no_counterpart link names one side only, from or to"
                ));
            }
        } else if a.is_none() || b.is_none() {
            return record_error(format!(
                "{w}: name both articles, or use relationship no_counterpart"
            ));
        }
        for (r, sd, name) in [(&a, &src, "from"), (&b, &dst, "to")] {
            let Some(r) = r else { continue };
            let Some(base) = article_base(r) else {
                return record_error(format!(
                    "{w}: {name}: {} is not an article reference like 5(1)(e)",
                    py_repr_str(r)
                ));
            };
            if !sd.articles.contains(&base) {
                return record_error(format!(
                    "{w}: {name}: article {base} does not exist in {}",
                    sd.law
                ));
            }
        }
        let by = text(raw, "reviewed_by", &w, false)?;
        let on = date(raw, "reviewed_on", &w, false)?;
        if by.is_some() != on.is_some() {
            return record_error(format!(
                "{w}: give reviewed_by and reviewed_on together, or neither"
            ));
        }
        let key = (a.clone(), b.clone(), rel.clone());
        if !seen.insert(key) {
            return record_error(format!("{w}: this link is listed twice"));
        }
        links.push(Link {
            from: a,
            to: b,
            relationship: rel,
            confidence: conf,
            note: text(raw, "note", &w, false)?,
            reviewed_by: by,
            reviewed_on: on.map(|d| d.isoformat()),
        });
    }
    Ok(Crosswalk {
        from: src,
        to: dst,
        links,
    })
}

pub fn reverse(cw: &Crosswalk) -> Crosswalk {
    Crosswalk {
        from: cw.to.clone(),
        to: cw.from.clone(),
        links: cw
            .links
            .iter()
            .map(|l| Link {
                from: l.to.clone(),
                to: l.from.clone(),
                relationship: reverse_relationship(&l.relationship)
                    .unwrap_or("no_counterpart")
                    .to_string(),
                confidence: l.confidence.clone(),
                note: l.note.clone(),
                reviewed_by: l.reviewed_by.clone(),
                reviewed_on: l.reviewed_on.clone(),
            })
            .collect(),
    }
}

fn bases(article: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in article.split(',') {
        let part = py_strip(part);
        if part.is_empty() {
            continue;
        }
        if let Some((low, high)) = parse_range(part) {
            if let Some(values) = range_values(&low, &high) {
                out.extend(values);
            }
        } else if let Some(base) = article_base(part) {
            out.push(base);
        }
    }
    out
}

pub fn counterparts(cw: &Crosswalk, article: &str) -> Vec<Link> {
    let wanted: HashSet<String> = bases(article).into_iter().collect();
    cw.links
        .iter()
        .filter(|link| {
            link.from
                .as_deref()
                .and_then(article_base)
                .is_some_and(|base| wanted.contains(&base))
        })
        .cloned()
        .collect()
}

pub fn summary(cw: &Crosswalk) -> Summary {
    let links = cw.links.len();
    let reviewed = cw.links.iter().filter(|l| l.reviewed_by.is_some()).count();
    Summary {
        links,
        reviewed,
        not_reviewed: links - reviewed,
        no_counterpart: cw
            .links
            .iter()
            .filter(|l| l.relationship == "no_counterpart")
            .count(),
    }
}

pub fn line(cw: &Crosswalk, link: &Link) -> String {
    let a = link
        .from
        .as_ref()
        .map(|f| format!("{} Art {f}", cw.from.law));
    let b = link.to.as_ref().map(|t| format!("{} Art {t}", cw.to.law));
    let head = if link.relationship == "no_counterpart" {
        if let Some(a) = &a {
            format!("{a} has no counterpart in {}", cw.to.law)
        } else {
            format!(
                "{} has no counterpart in {}",
                b.unwrap_or_default(),
                cw.from.law
            )
        }
    } else {
        format!(
            "{} {} {}",
            a.unwrap_or_default(),
            plain_wording(&link.relationship),
            b.unwrap_or_default()
        )
    };
    let seal = if let Some(by) = &link.reviewed_by {
        format!(
            "reviewed by {by} on {}",
            link.reviewed_on.as_deref().unwrap_or("")
        )
    } else {
        "NOT reviewed by a lawyer".to_string()
    };
    format!("{head} (confidence {}; {seal})", link.confidence)
}

pub fn apply_crosswalk(report: &mut Value, cw: &Crosswalk) {
    let Some(findings) = report.get_mut("findings").and_then(Value::as_array_mut) else {
        return;
    };
    for f in findings.iter_mut() {
        let law = f.get("law").and_then(Value::as_str).unwrap_or("");
        if law != cw.from.law {
            continue;
        }
        let article = f.get("article").and_then(Value::as_str).unwrap_or("");
        let found = counterparts(cw, article);
        if found.is_empty() {
            continue;
        }
        let obj = f.as_object_mut().unwrap();
        let entry = obj
            .entry("counterparts")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(items) = entry {
            for link in found {
                let mut c = Map::new();
                c.insert("law".into(), Value::String(cw.to.law.clone()));
                c.insert(
                    "article".into(),
                    link.to.clone().map(Value::String).unwrap_or(Value::Null),
                );
                c.insert(
                    "relationship".into(),
                    Value::String(link.relationship.clone()),
                );
                c.insert("confidence".into(), Value::String(link.confidence.clone()));
                c.insert("reviewed".into(), Value::Bool(link.reviewed_by.is_some()));
                c.insert("text".into(), Value::String(line_entry(cw, &link)));
                items.push(Value::Object(c));
            }
        }
    }
    let s = summary(cw);
    let note = format!(
        "{} of {} link(s) were checked by a lawyer. A link not reviewed is a lead, not a legal opinion. Counterparts never change a result.",
        s.reviewed, s.links
    );
    let obj = report.as_object_mut().unwrap();
    let entry = obj
        .entry("crosswalks")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(items) = entry {
        let mut c = Map::new();
        c.insert("from".into(), Value::String(cw.from.law.clone()));
        c.insert("to".into(), Value::String(cw.to.law.clone()));
        c.insert("links".into(), Value::from(s.links));
        c.insert("reviewed".into(), Value::from(s.reviewed));
        c.insert("not_reviewed".into(), Value::from(s.not_reviewed));
        c.insert("no_counterpart".into(), Value::from(s.no_counterpart));
        c.insert("note".into(), Value::String(note));
        items.push(Value::Object(c));
    }
}

fn line_entry(cw: &Crosswalk, link: &Link) -> String {
    line(cw, link)
}
