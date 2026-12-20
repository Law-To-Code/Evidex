//! The Rust port of `src/evidex/packs/regime.py`.
//!
//! Citations and the regime block are untyped dictionaries; the port works over
//! rust-anything's tagged JSON values with Python's item access and string rules.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, decoded_str, dict_get, iterate, kind, py_eq, py_str, sequence, subscript,
    truthy,
};
use serde_json::{Map, Value};
use unicode_general_category::{GeneralCategory, get_general_category};

const FACTS: &[(&str, &str)] = &[
    ("jurisdiction", "Where it applies"),
    ("applicability_thresholds", "Size or volume thresholds"),
    ("regulator", "Regulator"),
    ("subject_rights", "People's rights"),
    (
        "breach_notification.to_regulator",
        "Breach notice to the regulator",
    ),
    (
        "breach_notification.to_people",
        "Breach notice to the people affected",
    ),
    ("dpo", "Data protection officer"),
    ("impact_assessment", "Impact assessment"),
    ("records_of_processing", "Records of processing"),
    ("local_representative", "Local representative"),
    ("fines", "Fines"),
];

fn right_name(text: &str) -> Option<&'static str> {
    match text {
        "informed" => Some("to be informed"),
        "access" => Some("access"),
        "rectification" => Some("correction"),
        "erasure" => Some("erasure"),
        "restriction" => Some("restriction"),
        "portability" => Some("portability"),
        "objection" => Some("to object"),
        "automated_decision" => Some("about automated decisions"),
        "withdraw_consent" => Some("to withdraw consent"),
        "complaint" => Some("to complain to the regulator"),
        _ => None,
    }
}

fn status_word(text: &str) -> Option<&'static str> {
    match text {
        "official_text" => Some("checked against the official text"),
        "unofficial_translation" => Some("checked against an unofficial translation"),
        "text_extraction" => Some("compared by a computer, not yet by a person"),
        "unverified" => Some("not yet checked by a lawyer"),
        _ => None,
    }
}

fn tuple2(label: String, text: String) -> Value {
    let mut map = Map::new();
    map.insert(
        "$tuple".to_string(),
        Value::Array(vec![Value::String(label), Value::String(text)]),
    );
    Value::Object(map)
}

fn is_py_digit(ch: char) -> bool {
    get_general_category(ch) == GeneralCategory::DecimalNumber
}

/// Python's `hash()` failure for a dict key or set member that cannot be hashed.
fn hash_check(value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => Err(format!(
            "TypeError: unhashable type: '{}'",
            pycompat::type_name(value)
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

/// `re.match(r"^(\d+)(\(.+)$", clause)`: `\d` is any Unicode decimal digit, `.` does
/// not match a newline, and `$` also matches just before one trailing newline.
fn nested_clause(clause: &str) -> Option<(&str, &str)> {
    let mut end = 0;
    for (index, ch) in clause.char_indices() {
        if is_py_digit(ch) {
            end = index + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let group = &clause[end..];
    let body = group.strip_prefix('(')?;
    let matched = body.strip_suffix('\n').unwrap_or(body);
    if matched.is_empty() || matched.contains('\n') {
        return None;
    }
    Some((&clause[..end], &group[..1 + matched.len()]))
}

/// Port of `article_ref` (`src/evidex/packs/regime.py:49`).
pub fn article_ref(citation: Value) -> Result<String, String> {
    let article = py_str(&subscript(&citation, "article")?);
    let where_ = format!("Art {article}");
    let Some(clause) = attr_get(&citation, "clause")? else {
        return Ok(where_);
    };
    if !truthy(&clause) {
        return Ok(where_);
    }
    if kind(&clause) != Kind::Str {
        return Err("TypeError: expected string or bytes-like object".to_string());
    }
    let clause_text = decoded_str(&clause).unwrap_or_default();
    if let Some((digits, group)) = nested_clause(&clause_text) {
        return Ok(format!("{where_}({digits}){group}"));
    }
    Ok(format!("{where_}({clause_text})"))
}

/// Port of `cite` (`src/evidex/packs/regime.py:61`).
pub fn cite(citation: Value) -> Result<String, String> {
    let reference = article_ref(citation.clone())?;
    let verified = subscript(&citation, "verified")?;
    hash_check(&verified)?;
    let word = if kind(&verified) == Kind::Str {
        let text = decoded_str(&verified).unwrap_or_default();
        status_word(&text).map(str::to_string).unwrap_or(text)
    } else {
        py_str(&verified)
    };
    Ok(format!("{reference}, {word}"))
}

fn get_path(regime: &Value, key: &str) -> Option<Value> {
    let mut value = regime.clone();
    for part in key.split('.') {
        if kind(&value) != Kind::Dict {
            return None;
        }
        value = dict_get(&value, part)?;
    }
    Some(value)
}

fn fact_pairs(regime: Option<&Value>) -> Result<Vec<(String, String)>, String> {
    let Some(regime) = regime else {
        return Ok(Vec::new());
    };
    if !truthy(regime) {
        return Ok(Vec::new());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, label) in FACTS {
        let Some(value) = get_path(regime, key) else {
            continue;
        };
        if kind(&value) == Kind::None {
            continue;
        }
        if *key == "jurisdiction" {
            out.push(((*label).to_string(), py_str(&value)));
        } else if *key == "subject_rights" {
            let rights = iterate(&value)?;
            let mut parts: Vec<String> = Vec::with_capacity(rights.len());
            for right in &rights {
                let raw = subscript(right, "right")?;
                hash_check(&raw)?;
                let name = if kind(&raw) == Kind::Str {
                    let text = decoded_str(&raw).unwrap_or_default();
                    right_name(&text).map(str::to_string).unwrap_or(text)
                } else {
                    py_str(&raw)
                };
                let citation = subscript(right, "citation")?;
                parts.push(format!("{name} ({})", article_ref(citation)?));
            }
            let mut statuses: Vec<Value> = Vec::new();
            for right in &rights {
                let citation = subscript(right, "citation")?;
                let verified = subscript(&citation, "verified")?;
                hash_check(&verified)?;
                if !statuses.iter().any(|seen| py_eq(seen, &verified)) {
                    statuses.push(verified);
                }
            }
            let note = if statuses.len() == 1 {
                let status = &statuses[0];
                if kind(status) == Kind::Str {
                    let text = decoded_str(status).unwrap_or_default();
                    status_word(&text).unwrap_or("").to_string()
                } else {
                    String::new()
                }
            } else {
                "citations checked to different levels".to_string()
            };
            out.push((
                (*label).to_string(),
                format!("{}; {note}", parts.join(", ")),
            ));
        } else {
            let summary = subscript(&value, "summary")?;
            let citation = subscript(&value, "citation")?;
            let citing = cite(citation)?;
            out.push((
                (*label).to_string(),
                format!("{} ({citing})", py_str(&summary)),
            ));
        }
    }
    Ok(out)
}

/// Port of `fact_lines` (`src/evidex/packs/regime.py:75`).
pub fn fact_lines(regime: Option<Value>) -> Result<Vec<Value>, String> {
    Ok(fact_pairs(regime.as_ref())?
        .into_iter()
        .map(|(label, text)| tuple2(label, text))
        .collect())
}

/// Port of `regime_summary` (`src/evidex/packs/regime.py:102`).
pub fn regime_summary(pack: Value) -> Result<Option<Value>, String> {
    Ok(attr_get(&pack, "regime")?.filter(|value| kind(value) != Kind::None))
}

fn pack_id(pack: &Value) -> Result<Value, String> {
    subscript(&subscript(pack, "pack")?, "id")
}

fn pack_id_text(pack: &Value) -> Result<String, String> {
    Ok(py_str(&pack_id(pack)?))
}

/// Port of `compare_text` (`src/evidex/packs/regime.py:107`).
pub fn compare_text(packs: Value) -> Result<String, String> {
    let packs = iterate(&packs)?;
    let mut lines: Vec<String> = vec![
        "Facts about each law, from the rule packs. These are summaries, not quotes and not legal advice."
            .to_string(),
    ];
    let mut missing: Vec<Value> = Vec::new();
    for pack in &packs {
        let regime = attr_get(pack, "regime")?;
        if !regime.as_ref().is_some_and(truthy) {
            missing.push(pack_id(pack)?);
        }
    }
    for (_key, label) in FACTS {
        let mut rows: Vec<String> = Vec::new();
        for pack in &packs {
            let regime = attr_get(pack, "regime")?;
            let pairs = fact_pairs(regime.as_ref())?;
            let mut found: Option<String> = None;
            for (name, text) in pairs {
                if name == *label {
                    found = Some(text);
                }
            }
            if let Some(text) = found {
                let id = pack_id_text(pack)?;
                rows.push(format!("  {id}: {text}"));
            } else if regime.as_ref().is_some_and(truthy) {
                let id = pack_id_text(pack)?;
                rows.push(format!("  {id}: not recorded in the pack"));
            }
        }
        if !rows.is_empty() {
            lines.push(String::new());
            lines.push((*label).to_string());
            lines.extend(rows);
        }
    }
    if !missing.is_empty() {
        let mut ids: Vec<String> = Vec::with_capacity(missing.len());
        for (index, id) in missing.iter().enumerate() {
            if kind(id) != Kind::Str {
                return Err(format!(
                    "TypeError: sequence item {index}: expected str instance, {} found",
                    pycompat::type_name(id)
                ));
            }
            ids.push(decoded_str(id).unwrap_or_default());
        }
        lines.push(String::new());
        lines.push(format!("No facts recorded for: {}", ids.join(", ")));
    }
    Ok(format!("{}\n", lines.join("\n")))
}
