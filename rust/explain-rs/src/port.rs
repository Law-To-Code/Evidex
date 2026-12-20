//! The Rust port of `src/evidex/explain.py`.
//!
//! `read_explanation` and `check_file` stay in Python: they call `_records.read_record_file`
//! (PyYAML decision pending). The text checks follow CPython 3.14 (Unicode 16.0):
//! `unicode-normalization` 0.1.24 and `unicode-general-category` 1.1.0 are Unicode 16.0.0,
//! and `py_isdigit`/`py_lower` pin the two character rules where Rust's std tables differ.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, decoded_str, dict_pairs, iterate, kind, py_eq, py_repr, py_str, sequence,
    subscript, truthy, type_name,
};
use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

const MIN_QUOTE_CHARS: usize = 12;
const ENDS: &[char] = &[
    '.', '!', '?', '\u{0964}', '\u{17d4}', '\u{17d5}', '\u{3002}', '\u{061f}', '\u{1362}',
];
const ABBREV: &[&str] = &[
    "art", "arts", "e.g", "i.e", "no", "nos", "para", "paras", "p", "pp", "cf", "etc", "vs", "ch",
    "sec",
];

/// Python's `\s` / `str.isspace()`: Unicode White_Space plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// `unicodedata.normalize("NFC", s).translate(_DROP)`, `\s+` -> one space, `.strip()`.
fn normalise_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.nfc() {
        match c {
            '\u{200b}' | '\u{2060}' | '\u{feff}' => {}
            _ if py_space(c) => {
                if !space {
                    out.push(' ');
                    space = true;
                }
            }
            _ => {
                out.push(c);
                space = false;
            }
        }
    }
    out.trim_matches(' ').to_string()
}

/// Port of `normalise` (`src/evidex/explain.py:73`).
pub fn normalise(s: String) -> Result<String, String> {
    Ok(normalise_str(&s))
}

/// `str.isdigit()`: digits that are not Decimal (`Nd`) include superscripts and Ethiopic.
fn py_isdigit(c: char) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0x0030, 0x0039),
        (0x00B2, 0x00B3),
        (0x00B9, 0x00B9),
        (0x0660, 0x0669),
        (0x06F0, 0x06F9),
        (0x07C0, 0x07C9),
        (0x0966, 0x096F),
        (0x09E6, 0x09EF),
        (0x0A66, 0x0A6F),
        (0x0AE6, 0x0AEF),
        (0x0B66, 0x0B6F),
        (0x0BE6, 0x0BEF),
        (0x0C66, 0x0C6F),
        (0x0CE6, 0x0CEF),
        (0x0D66, 0x0D6F),
        (0x0DE6, 0x0DEF),
        (0x0E50, 0x0E59),
        (0x0ED0, 0x0ED9),
        (0x0F20, 0x0F29),
        (0x1040, 0x1049),
        (0x1090, 0x1099),
        (0x1369, 0x1371),
        (0x17E0, 0x17E9),
        (0x1810, 0x1819),
        (0x1946, 0x194F),
        (0x19D0, 0x19DA),
        (0x1A80, 0x1A89),
        (0x1A90, 0x1A99),
        (0x1B50, 0x1B59),
        (0x1BB0, 0x1BB9),
        (0x1C40, 0x1C49),
        (0x1C50, 0x1C59),
        (0x2070, 0x2070),
        (0x2074, 0x2079),
        (0x2080, 0x2089),
        (0x2460, 0x2468),
        (0x2474, 0x247C),
        (0x2488, 0x2490),
        (0x24EA, 0x24EA),
        (0x24F5, 0x24FD),
        (0x24FF, 0x24FF),
        (0x2776, 0x277E),
        (0x2780, 0x2788),
        (0x278A, 0x2792),
        (0xA620, 0xA629),
        (0xA8D0, 0xA8D9),
        (0xA900, 0xA909),
        (0xA9D0, 0xA9D9),
        (0xA9F0, 0xA9F9),
        (0xAA50, 0xAA59),
        (0xABF0, 0xABF9),
        (0xFF10, 0xFF19),
        (0x104A0, 0x104A9),
        (0x10A40, 0x10A43),
        (0x10D30, 0x10D39),
        (0x10D40, 0x10D49),
        (0x10E60, 0x10E68),
        (0x11052, 0x1105A),
        (0x11066, 0x1106F),
        (0x110F0, 0x110F9),
        (0x11136, 0x1113F),
        (0x111D0, 0x111D9),
        (0x112F0, 0x112F9),
        (0x11450, 0x11459),
        (0x114D0, 0x114D9),
        (0x11650, 0x11659),
        (0x116C0, 0x116C9),
        (0x116D0, 0x116E3),
        (0x11730, 0x11739),
        (0x118E0, 0x118E9),
        (0x11950, 0x11959),
        (0x11BF0, 0x11BF9),
        (0x11C50, 0x11C59),
        (0x11D50, 0x11D59),
        (0x11DA0, 0x11DA9),
        (0x11F50, 0x11F59),
        (0x16130, 0x16139),
        (0x16A60, 0x16A69),
        (0x16AC0, 0x16AC9),
        (0x16B50, 0x16B59),
        (0x16D70, 0x16D79),
        (0x1CCF0, 0x1CCF9),
        (0x1D7CE, 0x1D7FF),
        (0x1E140, 0x1E149),
        (0x1E2F0, 0x1E2F9),
        (0x1E4F0, 0x1E4F9),
        (0x1E5F1, 0x1E5FA),
        (0x1E950, 0x1E959),
        (0x1F100, 0x1F10A),
        (0x1FBF0, 0x1FBF9),
    ];
    let o = c as u32;
    RANGES.iter().any(|&(lo, hi)| (lo..=hi).contains(&o))
}

/// `str.isalnum()`: general categories L* and N* (not the Alphabetic property: combining
/// marks with Other_Alphabetic are not alphanumeric to Python).
fn py_isalnum(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}

/// `str.lower()`: Rust's tables map 48 code points Unicode 17 added; Python 16 leaves them.
fn py_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let o = c as u32;
        if matches!(
            o,
            0xA7CE | 0xA7D2 | 0xA7D4 | 0xA7DD | 0xA7E2 | 0xAB6C | 0xAB6D | 0x16EA0
                ..=0x16EB8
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

fn is_end(c: char) -> bool {
    ENDS.contains(&c)
}

fn count_sentences(s: &str) -> i64 {
    if s.is_empty() {
        return 0;
    }
    let chars: Vec<char> = s.chars().collect();
    let mut count: i64 = 0;
    let mut start = 0usize;
    let mut at = 0usize;
    while at < chars.len() {
        if !is_end(chars[at]) {
            at += 1;
            continue;
        }
        let mark_start = at;
        while at < chars.len() && is_end(chars[at]) {
            at += 1;
        }
        let end = at;
        let rest = &chars[end..];
        if chars[mark_start..end].iter().all(|&c| c == '.') {
            let prefix = &chars[start..mark_start];
            let last = prefix.split(|&c| c == ' ').next_back().unwrap_or(&[]);
            let before = if prefix.is_empty() {
                String::new()
            } else {
                py_lower(&last.iter().collect::<String>())
            };
            let digit_pair = before.chars().next_back().is_some_and(py_isdigit)
                && rest.first().copied().is_some_and(py_isdigit);
            if digit_pair || ABBREV.contains(&before.trim_end_matches('.')) {
                continue;
            }
            if !rest.is_empty() && rest[0] != ' ' {
                continue;
            }
        }
        if rest.iter().any(|&c| !py_space(c)) {
            count += 1;
            start = end;
        } else {
            break;
        }
    }
    count + 1
}

/// Port of `sentence_count` (`src/evidex/explain.py:78`).
pub fn sentence_count(s: String) -> Result<i64, String> {
    Ok(count_sentences(&normalise_str(&s)))
}

fn no_space_script(ch: char) -> bool {
    let o = ch as u32;
    (0x0E00..=0x0EFF).contains(&o)
        || (0x1000..=0x109F).contains(&o)
        || (0x1780..=0x17FF).contains(&o)
        || (0x19E0..=0x19FF).contains(&o)
        || (0x3040..=0x30FF).contains(&o)
        || (0x3400..=0x9FFF).contains(&o)
}

fn cuts_a_word(outside: char, inside: char) -> bool {
    py_isalnum(outside)
        && py_isalnum(inside)
        && !(no_space_script(outside) || no_space_script(inside))
}

/// Port of `whole_words` (`src/evidex/explain.py:121`).
pub fn whole_words(quote: String, source: String) -> Result<bool, String> {
    if quote.is_empty() {
        if source.is_empty() {
            return Ok(true);
        }
        return Err("IndexError: string index out of range".to_string());
    }
    let first = quote.chars().next().unwrap_or('\0');
    let last = quote.chars().next_back().unwrap_or('\0');
    let mut at = source.find(&quote);
    while let Some(pos) = at {
        let end = pos + quote.len();
        let before = source[..pos].chars().next_back();
        let after = source[end..].chars().next();
        let cuts = before.is_some_and(|b| cuts_a_word(b, first))
            || after.is_some_and(|a| cuts_a_word(a, last));
        if !cuts {
            return Ok(true);
        }
        let step = source[pos..].chars().next().map_or(1, |c| c.len_utf8());
        let next = pos + step;
        at = source[next..].find(&quote).map(|offset| next + offset);
    }
    Ok(false)
}

fn marker_shaped(map: &Map<String, Value>) -> bool {
    match map.len() {
        1 => map.keys().all(|k| pycompat::MARKERS.contains(&k.as_str())),
        2 => {
            (map.contains_key("$object") && map.contains_key("attrs"))
                || (map.contains_key("$repr") && map.contains_key("text"))
        }
        _ => false,
    }
}

/// A plain Python dict crosses under `$object` when its only key looks like a marker.
fn object_value(map: Map<String, Value>) -> Value {
    if marker_shaped(&map) {
        let mut wrapper = Map::new();
        wrapper.insert("$object".to_string(), Value::Object(map));
        Value::Object(wrapper)
    } else {
        Value::Object(map)
    }
}

fn python_dict(pairs: Vec<(Value, Value)>) -> Value {
    if pairs.iter().all(|(k, _)| kind(k) == Kind::Str) {
        let mut map = Map::new();
        for (k, v) in pairs {
            if let Some(key) = decoded_str(&k) {
                map.insert(key, v);
            }
        }
        object_value(map)
    } else {
        let items: Vec<Value> = pairs
            .into_iter()
            .map(|(k, v)| Value::Array(vec![k, v]))
            .collect();
        let mut map = Map::new();
        map.insert("$dict".to_string(), Value::Array(items));
        Value::Object(map)
    }
}

/// Port of `source_quotes` (`src/evidex/explain.py:134`).
pub fn source_quotes(rule: Value) -> Result<Value, String> {
    let c = match attr_get(&rule, "citation")?.filter(truthy) {
        Some(value) => value,
        None => Value::Object(Map::new()),
    };
    let mut out = Map::new();
    if let Some(quote) = attr_get(&c, "quote")?.filter(truthy) {
        let article = subscript(&c, "article")?;
        out.insert(py_str(&article), quote.clone());
        if let Some(clause) = attr_get(&c, "clause")?.filter(truthy) {
            let clause = py_str(&clause);
            let (head, rest) = clause.split_once('(').unwrap_or((&clause, ""));
            let suffix = if rest.is_empty() {
                String::new()
            } else {
                format!("({rest}")
            };
            out.insert(format!("{}({head}){suffix}", py_str(&article)), quote);
        }
    }
    if let Some(quotes) = attr_get(&c, "quotes")?.filter(truthy) {
        for q in iterate(&quotes)? {
            let r = subscript(&q, "ref")?;
            let text = subscript(&q, "text")?;
            out.insert(py_str(&r), text);
        }
    }
    Ok(object_value(out))
}

fn normalise_value(value: &Value) -> Result<String, String> {
    match kind(value) {
        Kind::Str => Ok(normalise_str(&decoded_str(value).unwrap_or_default())),
        _ => Err(format!(
            "TypeError: normalize() argument 2 must be str, not {}",
            type_name(value)
        )),
    }
}

/// Port of `problems` (`src/evidex/explain.py:176`).
pub fn problems(doc: Value, pack: Value) -> Result<Vec<String>, String> {
    let rules = subscript(&pack, "rules")?;
    let mut matched: Option<Value> = None;
    for candidate in iterate(&rules)? {
        let id = subscript(&candidate, "id")?;
        let wanted = subscript(&doc, "rule")?;
        if py_eq(&id, &wanted) {
            matched = Some(candidate);
            break;
        }
    }
    let Some(rule) = matched else {
        let wanted = subscript(&doc, "rule")?;
        let meta = subscript(&pack, "pack")?;
        let pack_id = subscript(&meta, "id")?;
        return Ok(vec![format!(
            "rule {} is not in the rule pack {}",
            py_str(&wanted),
            py_str(&pack_id)
        )]);
    };
    let mut sources: Vec<(String, String)> = Vec::new();
    for (key, value) in dict_pairs(&source_quotes(rule)?).unwrap_or_default() {
        let name = decoded_str(&key).unwrap_or_else(|| py_str(&key));
        let text = normalise_value(&value)?;
        if let Some(slot) = sources.iter_mut().find(|(known, _)| known == &name) {
            slot.1 = text;
        } else {
            sources.push((name, text));
        }
    }
    if sources.is_empty() {
        let wanted = subscript(&doc, "rule")?;
        return Ok(vec![format!(
            "rule {} quotes no text of the law, so nothing can be cited",
            py_str(&wanted)
        )]);
    }
    let mut out: Vec<String> = Vec::new();
    let claims = subscript(&doc, "claims")?;
    for (n, claim) in iterate(&claims)?.into_iter().enumerate() {
        let where_ = format!("claims[{n}]");
        let text = subscript(&claim, "text")?;
        let found = count_sentences(&normalise_value(&text)?);
        if found != 1 {
            out.push(format!(
                "{where_}: must be one sentence; it reads as {found}. Split it into separate claims."
            ));
        }
        let cites = match attr_get(&claim, "cites")?.filter(truthy) {
            Some(value) => iterate(&value)?,
            None => Vec::new(),
        };
        if cites.is_empty() {
            out.push(format!(
                "{where_}: cites nothing; every sentence must cite the law's text"
            ));
        }
        for (m, cite) in cites.iter().enumerate() {
            let cw = format!("{where_}.cites[{m}]");
            let ref_value = subscript(cite, "ref")?;
            let ref_text = py_strip(&py_str(&ref_value)).to_string();
            let quote_value = subscript(cite, "quote")?;
            let quote = normalise_value(&quote_value)?;
            let Some((_, source)) = sources.iter().find(|(known, _)| known == &ref_text) else {
                let mut names: Vec<&str> = sources.iter().map(|(k, _)| k.as_str()).collect();
                names.sort_unstable();
                out.push(format!(
                    "{cw}: the pack has no quote for {}; it has {}",
                    py_repr(&Value::String(ref_text)),
                    names.join(", ")
                ));
                continue;
            };
            if quote.contains("[...]") || quote.contains('\u{2026}') || quote.contains("...") {
                out.push(format!(
                    "{cw}: a cited quote may not leave words out ([...] or ...); cite each part"
                ));
                continue;
            }
            if !source.contains(&quote) {
                out.push(format!(
                    "{cw}: these words are not in the pack's quote of {ref_text}, word for word"
                ));
                continue;
            }
            if !whole_words(quote.clone(), source.clone())? {
                out.push(format!(
                    "{cw}: the quote starts or ends inside a word of the pack's quote of {ref_text} (for example 'lawful' inside 'unlawful'); quote whole words"
                ));
                continue;
            }
            if quote.replace(' ', "").chars().count() < MIN_QUOTE_CHARS && quote != *source {
                out.push(format!(
                    "{cw}: too short to show what the claim rests on; quote at least {MIN_QUOTE_CHARS} characters, or the whole of {ref_text}"
                ));
            }
        }
    }
    Ok(out)
}

fn hash_check(value: &Value, context: &str) -> Result<(), String> {
    let name = match kind(value) {
        Kind::List => "list",
        Kind::Dict => "dict",
        Kind::Set => "set",
        Kind::Tuple => {
            for item in sequence(value).unwrap_or_default() {
                hash_check(&item, context)?;
            }
            return Ok(());
        }
        _ => return Ok(()),
    };
    Err(format!(
        "TypeError: cannot use '{}' as a {context} (unhashable type: '{name}')",
        type_name(value)
    ))
}

fn entry_pairs(value: &Value) -> Result<Vec<(Value, Value)>, String> {
    if kind(value) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(value)
        ));
    }
    Ok(dict_pairs(value).unwrap_or_default())
}

fn append_map(map: &mut Map<String, Value>, entry: Value) -> Result<(), String> {
    match map.get_mut("explanations") {
        Some(Value::Array(list)) => {
            list.push(entry);
            Ok(())
        }
        Some(other) => Err(format!(
            "AttributeError: '{}' object has no attribute 'append'",
            type_name(other)
        )),
        None => {
            map.insert("explanations".to_string(), Value::Array(vec![entry]));
            Ok(())
        }
    }
}

/// `row.setdefault("explanations", []).append(entry)` on a Python dict.
fn append_entry(row: &mut Value, entry: Value) -> Result<(), String> {
    if kind(row) != Kind::Dict {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'setdefault'",
            type_name(row)
        ));
    }
    let Value::Object(map) = row else {
        return Ok(());
    };
    if map.len() == 1
        && let Some(Value::Array(pairs)) = map.get_mut("$dict")
    {
        let key = Value::String("explanations".to_string());
        for pair in pairs.iter_mut() {
            if let Value::Array(kv) = pair
                && kv.len() == 2
                && py_eq(&kv[0], &key)
            {
                return match &mut kv[1] {
                    Value::Array(list) => {
                        list.push(entry);
                        Ok(())
                    }
                    other => Err(format!(
                        "AttributeError: '{}' object has no attribute 'append'",
                        type_name(other)
                    )),
                };
            }
        }
        pairs.push(Value::Array(vec![key, Value::Array(vec![entry])]));
        return Ok(());
    }
    append_map(map, entry)
}

fn set_findings(report: &mut Value, original: &Value, findings: Vec<Value>) -> Result<(), String> {
    let replacement = match original {
        Value::Array(_) => Value::Array(findings),
        Value::Object(map) if map.len() == 1 && map.contains_key("$tuple") => {
            let mut marker = Map::new();
            marker.insert("$tuple".to_string(), Value::Array(findings));
            Value::Object(marker)
        }
        other => other.clone(),
    };
    let Value::Object(map) = report else {
        return Ok(());
    };
    if map.len() == 1
        && let Some(Value::Array(pairs)) = map.get_mut("$dict")
    {
        let key = Value::String("findings".to_string());
        for pair in pairs.iter_mut() {
            if let Value::Array(kv) = pair
                && kv.len() == 2
                && py_eq(&kv[0], &key)
            {
                kv[1] = replacement;
                return Ok(());
            }
        }
        return Ok(());
    }
    if map.contains_key("findings") {
        map.insert("findings".to_string(), replacement);
    }
    Ok(())
}

/// Port of `apply_explanations` (`src/evidex/explain.py:240`).
pub fn apply_explanations(report: &mut Value, checked: Value) -> Result<Value, String> {
    let findings_value = subscript(report, "findings")?;
    let mut findings = iterate(&findings_value)?;
    let mut rows: Vec<(Value, usize)> = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        let rule_id = subscript(finding, "rule_id")?;
        hash_check(&rule_id, "dict key")?;
        match rows.iter_mut().find(|(key, _)| py_eq(key, &rule_id)) {
            Some(slot) => slot.1 = index,
            None => rows.push((rule_id, index)),
        }
    }
    for item in iterate(&checked)? {
        let rule_id = subscript(&item, "rule_id")?;
        hash_check(&rule_id, "dict key")?;
        let index = rows
            .iter()
            .find(|(key, _)| py_eq(key, &rule_id))
            .map(|(_, index)| *index);
        let Some(index) = index else {
            return Err(format!(
                "evidex._records.RecordError: explanation for {}: no row in this report has that rule",
                py_str(&rule_id)
            ));
        };
        let rule_key = Value::String("rule_id".to_string());
        let kept: Vec<(Value, Value)> = entry_pairs(&item)?
            .into_iter()
            .filter(|(k, _)| !py_eq(k, &rule_key))
            .collect();
        append_entry(&mut findings[index], python_dict(kept))?;
        set_findings(report, &findings_value, findings.clone())?;
    }
    set_findings(report, &findings_value, findings)?;
    Ok(report.clone())
}
