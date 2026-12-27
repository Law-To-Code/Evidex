//! Checked explanations, mirroring `src/evidex/explain.py`.

use std::collections::BTreeMap;
use std::path::Path;

use record_files_rs::records::{Error as RecordError, items, known, read_record_file, text};
use serde_json::{Map, Value, json};
use unicode_normalization::UnicodeNormalization;

pub const FORMAT_KEY: &str = "evidex_explanation";
pub const FORMAT: i64 = 1;
pub const KEYS: &[&str] = &[
    FORMAT_KEY,
    "rule",
    "language",
    "written_by",
    "prompt_sha256",
    "claims",
    "note",
];
pub const CLAIM_KEYS: &[&str] = &["text", "cites"];
pub const CITE_KEYS: &[&str] = &["ref", "quote"];
pub const MIN_QUOTE_CHARS: usize = 12;

const ABBREV: &[&str] = &[
    "art", "arts", "e.g", "i.e", "no", "nos", "para", "paras", "p", "pp", "cf", "etc", "vs", "ch",
    "sec",
];

fn is_sentence_end(c: char) -> bool {
    matches!(
        c,
        '.' | '!'
            | '?'
            | '\u{0964}'
            | '\u{17d4}'
            | '\u{17d5}'
            | '\u{3002}'
            | '\u{061f}'
            | '\u{1362}'
    )
}

pub fn normalise(s: &str) -> String {
    let mut cleaned = String::with_capacity(s.len());
    for c in s.nfc() {
        if matches!(c, '\u{200b}' | '\u{2060}' | '\u{feff}') {
            continue;
        }
        cleaned.push(c);
    }
    let mut out = String::with_capacity(cleaned.len());
    let mut in_space = false;
    for c in cleaned.chars() {
        if c.is_whitespace() {
            if !out.is_empty() && !in_space {
                in_space = true;
            }
        } else {
            if in_space {
                out.push(' ');
                in_space = false;
            }
            out.push(c);
        }
    }
    out
}

pub fn sentence_count(s: &str) -> usize {
    let s = normalise(s);
    if s.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let ch = s[idx..].chars().next().unwrap_or(' ');
        if !is_sentence_end(ch) {
            idx += ch.len_utf8();
            continue;
        }
        let m_start = idx;
        let mut m_end = idx + ch.len_utf8();
        while m_end < bytes.len() {
            let next = s[m_end..].chars().next().unwrap_or(' ');
            if is_sentence_end(next) {
                m_end += next.len_utf8();
            } else {
                break;
            }
        }
        idx = m_end;
        let mark = &s[m_start..m_end];
        let rest = &s[m_end..];
        if mark.chars().all(|c| c == '.') {
            let prefix = &s[start..m_start];
            let before = if !prefix.is_empty() {
                prefix.split(' ').next_back().unwrap_or("").to_lowercase()
            } else {
                String::new()
            };
            let before_digit = before.chars().next_back().is_some_and(char::is_numeric);
            let rest_digit = rest.chars().next().is_some_and(char::is_numeric);
            let trimmed_before = before.trim_end_matches('.');
            if (before_digit && rest_digit) || ABBREV.contains(&trimmed_before) {
                continue;
            }
            if !rest.is_empty() && !rest.starts_with(' ') {
                continue;
            }
        }
        if !rest.trim().is_empty() {
            count += 1;
            start = m_end;
        } else {
            break;
        }
    }
    count + 1
}

fn no_space_script(ch: char) -> bool {
    let o = u32::from(ch);
    (0x0E00..=0x0EFF).contains(&o)
        || (0x1000..=0x109F).contains(&o)
        || (0x1780..=0x17FF).contains(&o)
        || (0x19E0..=0x19FF).contains(&o)
        || (0x3040..=0x30FF).contains(&o)
        || (0x3400..=0x9FFF).contains(&o)
}

fn cuts_a_word(outside: char, inside: char) -> bool {
    outside.is_alphanumeric()
        && inside.is_alphanumeric()
        && !(no_space_script(outside) || no_space_script(inside))
}

pub fn whole_words(quote: &str, source: &str) -> bool {
    let Some(first) = quote.chars().next() else {
        return false;
    };
    let Some(last) = quote.chars().next_back() else {
        return false;
    };
    let mut from = 0usize;
    while let Some(rel) = source[from..].find(quote) {
        let at = from + rel;
        let end = at + quote.len();
        let before = source[..at].chars().next_back();
        let after = source[end..].chars().next();
        let bad_before = before.is_some_and(|b| cuts_a_word(b, first));
        let bad_after = after.is_some_and(|a| cuts_a_word(a, last));
        if !bad_before && !bad_after {
            return true;
        }
        let step = source[at..].chars().next().map_or(1, char::len_utf8);
        from = at + step;
    }
    false
}

pub fn source_quotes(rule: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(c) = rule.get("citation").and_then(Value::as_object) else {
        return out;
    };
    if let Some(quote) = c.get("quote").and_then(Value::as_str)
        && !quote.is_empty()
    {
        let article = c
            .get("article")
            .map(yaml_rs::py::py_str)
            .unwrap_or_default();
        out.insert(article.clone(), quote.to_string());
        if let Some(clause) = c.get("clause").map(yaml_rs::py::py_str)
            && !clause.is_empty()
        {
            let key = match clause.split_once('(') {
                Some((head, rest)) => format!("{article}({head})({rest}"),
                None => format!("{article}({clause})"),
            };
            out.insert(key, quote.to_string());
        }
    }
    if let Some(quotes) = c.get("quotes").and_then(Value::as_array) {
        for q in quotes {
            if let (Some(r), Some(t)) = (
                q.get("ref").map(yaml_rs::py::py_str),
                q.get("text").and_then(Value::as_str),
            ) {
                out.insert(r, t.to_string());
            }
        }
    }
    out
}

fn is_valid_lang_tag(lang: &str) -> bool {
    let mut parts = lang.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn map_err(e: RecordError) -> String {
    match e {
        RecordError::Record(m) => m,
        RecordError::Fallback => "invalid explanation file".to_string(),
    }
}

pub fn read_explanation(path: &Path) -> Result<Value, String> {
    let doc = read_record_file(path, FORMAT_KEY, FORMAT).map_err(map_err)?;
    let where_ = path.to_string_lossy().into_owned();
    known(&doc, KEYS, &where_).map_err(map_err)?;
    text(&doc, "rule", &where_, true).map_err(map_err)?;
    let lang = text(&doc, "language", &where_, true)
        .map_err(map_err)?
        .unwrap_or_default();
    if !is_valid_lang_tag(&lang) {
        return Err(format!(
            "{where_}: language: {} is not a language tag such as en, vi or km",
            yaml_rs::py::py_repr_str(&lang)
        ));
    }
    text(&doc, "written_by", &where_, true).map_err(map_err)?;
    let claims = items(&doc, "claims", &where_).map_err(map_err)?;
    if claims.is_empty() {
        return Err(format!("{where_}: claims: give at least one claim"));
    }
    for (n, claim) in claims.iter().enumerate() {
        let w = format!("{where_}: claims[{n}]");
        known(claim, CLAIM_KEYS, &w).map_err(map_err)?;
        match claim.get("text").and_then(Value::as_str) {
            Some(t) if !t.trim().is_empty() => {}
            _ => return Err(format!("{w}: text: give the sentence as text")),
        }
        let cites = items(claim, "cites", &w).map_err(map_err)?;
        for (m, cite) in cites.iter().enumerate() {
            let cw = format!("{w}: cites[{m}]");
            known(cite, CITE_KEYS, &cw).map_err(map_err)?;
            text(cite, "ref", &cw, true).map_err(map_err)?;
            match cite.get("quote").and_then(Value::as_str) {
                Some(q) if !q.trim().is_empty() => {}
                _ => return Err(format!("{cw}: quote: give the quoted words as text")),
            }
        }
    }
    Ok(Value::Object(doc))
}

pub fn problems(doc: &Value, pack: &Value) -> Vec<String> {
    let rule_id = doc.get("rule").and_then(Value::as_str).unwrap_or("");
    let pack_id = pack
        .get("pack")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(rule) = pack
        .get("rules")
        .and_then(Value::as_array)
        .and_then(|rules| {
            rules
                .iter()
                .find(|r| r.get("id").and_then(Value::as_str) == Some(rule_id))
        })
    else {
        return vec![format!("rule {rule_id} is not in the rule pack {pack_id}")];
    };
    let sources: BTreeMap<String, String> = source_quotes(rule)
        .into_iter()
        .map(|(k, v)| (k, normalise(&v)))
        .collect();
    if sources.is_empty() {
        return vec![format!(
            "rule {rule_id} quotes no text of the law, so nothing can be cited"
        )];
    }
    let mut out = Vec::new();
    let claims = doc
        .get("claims")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for (n, claim) in claims.iter().enumerate() {
        let where_ = format!("claims[{n}]");
        let text = claim.get("text").and_then(Value::as_str).unwrap_or("");
        let found = sentence_count(text);
        if found != 1 {
            out.push(format!(
                "{where_}: must be one sentence; it reads as {found}. Split it into separate claims."
            ));
        }
        let cites = claim
            .get("cites")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if cites.is_empty() {
            out.push(format!(
                "{where_}: cites nothing; every sentence must cite the law's text"
            ));
        }
        for (m, cite) in cites.iter().enumerate() {
            let cw = format!("{where_}.cites[{m}]");
            let r = cite
                .get("ref")
                .map(yaml_rs::py::py_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            let quote = normalise(cite.get("quote").and_then(Value::as_str).unwrap_or(""));
            let Some(src) = sources.get(&r) else {
                let keys: Vec<&str> = sources.keys().map(String::as_str).collect();
                out.push(format!(
                    "{cw}: the pack has no quote for {}; it has {}",
                    yaml_rs::py::py_repr_str(&r),
                    keys.join(", ")
                ));
                continue;
            };
            if quote.contains("[...]") || quote.contains('\u{2026}') || quote.contains("...") {
                out.push(format!(
                    "{cw}: a cited quote may not leave words out ([...] or ...); cite each part"
                ));
                continue;
            }
            if !src.contains(&quote) {
                out.push(format!(
                    "{cw}: these words are not in the pack's quote of {r}, word for word"
                ));
                continue;
            }
            if !whole_words(&quote, src) {
                out.push(format!(
                    "{cw}: the quote starts or ends inside a word of the pack's quote of {r} (for example 'lawful' inside 'unlawful'); quote whole words"
                ));
                continue;
            }
            let nospaces = quote.chars().filter(|c| *c != ' ').count();
            if nospaces < MIN_QUOTE_CHARS && &quote != src {
                out.push(format!(
                    "{cw}: too short to show what the claim rests on; quote at least {MIN_QUOTE_CHARS} characters, or the whole of {r}"
                ));
            }
        }
    }
    out
}

pub fn check_file(path: &Path, pack: &Value) -> Result<Value, String> {
    let doc = read_explanation(path)?;
    let found = problems(&doc, pack);
    if !found.is_empty() {
        return Err(format!(
            "{}: refused:\n  - {}",
            path.display(),
            found.join("\n  - ")
        ));
    }
    let claims: Vec<Value> = doc
        .get("claims")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|c| {
                    let cites: Vec<Value> = c
                        .get("cites")
                        .and_then(Value::as_array)
                        .map(|cs| {
                            cs.iter()
                                .map(|x| {
                                    json!({
                                        "ref": yaml_rs::py::py_str(x.get("ref").unwrap_or(&Value::Null)),
                                        "quote": normalise(x.get("quote").and_then(Value::as_str).unwrap_or("")),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({
                        "text": normalise(c.get("text").and_then(Value::as_str).unwrap_or("")),
                        "cites": cites,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "rule_id": doc.get("rule").cloned().unwrap_or(Value::Null),
        "language": doc.get("language").cloned().unwrap_or(Value::Null),
        "written_by": yaml_rs::py::py_str(doc.get("written_by").unwrap_or(&Value::Null)),
        "claims": claims,
    }))
}

pub fn apply_explanations(report: &mut Value, checked: &[Value]) -> Result<(), String> {
    let findings = report
        .get_mut("findings")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "report has no findings".to_string())?;
    for e in checked {
        let rid = e.get("rule_id").and_then(Value::as_str).unwrap_or("");
        let Some(row) = findings
            .iter_mut()
            .rfind(|f| f.get("rule_id").and_then(Value::as_str) == Some(rid))
        else {
            return Err(format!(
                "explanation for {rid}: no row in this report has that rule"
            ));
        };
        let mut entry = Map::new();
        if let Some(obj) = e.as_object() {
            for (k, v) in obj {
                if k != "rule_id" {
                    entry.insert(k.clone(), v.clone());
                }
            }
        }
        let Some(row_obj) = row.as_object_mut() else {
            return Err("report finding is not an object".to_string());
        };
        let list = row_obj
            .entry("explanations".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = list.as_array_mut() {
            arr.push(Value::Object(entry));
        }
    }
    Ok(())
}
