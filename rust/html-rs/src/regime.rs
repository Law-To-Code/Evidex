//! Pure-Rust subset of `src/evidex/packs/regime.py` needed by `render_html`.

use std::collections::BTreeSet;

use serde_json::Value;

pub const FACTS: &[(&str, &str)] = &[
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

fn right_name(key: &str) -> &str {
    match key {
        "informed" => "to be informed",
        "access" => "access",
        "rectification" => "correction",
        "erasure" => "erasure",
        "restriction" => "restriction",
        "portability" => "portability",
        "objection" => "to object",
        "automated_decision" => "about automated decisions",
        "withdraw_consent" => "to withdraw consent",
        "complaint" => "to complain to the regulator",
        other => other,
    }
}

fn status_word(status: &str) -> Option<&'static str> {
    match status {
        "official_text" => Some("checked against the official text"),
        "unofficial_translation" => Some("checked against an unofficial translation"),
        "text_extraction" => Some("compared by a computer, not yet by a person"),
        "unverified" => Some("not yet checked by a lawyer"),
        _ => None,
    }
}

fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Mirror `evidex.packs.regime.article_ref`: match `^(\d+)(\(.+)$` (Unicode Nd digits, trailing `\n` allowed).
pub fn article_ref(citation: &Value) -> Result<String, String> {
    let article = citation
        .get("article")
        .ok_or_else(|| "citation missing 'article'".to_string())?;
    let base = format!("Art {}", py_str(article));
    let clause_val = citation.get("clause");
    let Some(clause_val) = clause_val.filter(|v| !v.is_null()) else {
        return Ok(base);
    };
    let Some(clause) = clause_val.as_str() else {
        return Err("citation 'clause' must be a string or null".to_string());
    };
    if clause.is_empty() {
        return Ok(base);
    }
    use unicode_general_category::{GeneralCategory, get_general_category};
    let trimmed = clause.strip_suffix('\n').unwrap_or(clause);
    let digit_end = trimmed
        .char_indices()
        .take_while(|(_, c)| get_general_category(*c) == GeneralCategory::DecimalNumber)
        .last()
        .map_or(0, |(i, c)| i + c.len_utf8());
    if digit_end > 0
        && trimmed[digit_end..].starts_with('(')
        && trimmed[digit_end..].len() > 1
        && !trimmed.contains('\n')
    {
        Ok(format!(
            "{base}({}){}",
            &trimmed[..digit_end],
            &trimmed[digit_end..]
        ))
    } else {
        Ok(format!("{base}({clause})"))
    }
}

pub fn cite(citation: &Value) -> Result<String, String> {
    let verified = citation
        .get("verified")
        .and_then(Value::as_str)
        .ok_or_else(|| "citation missing 'verified'".to_string())?;
    let status = status_word(verified).unwrap_or(verified);
    Ok(format!("{}, {status}", article_ref(citation)?))
}

fn get_dotted<'a>(regime: &'a Value, key: &str) -> Option<&'a Value> {
    let mut cur = regime;
    for part in key.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

/// Mirror `evidex.packs.regime.fact_lines`.
pub fn fact_lines(regime: &Value) -> Result<Vec<(String, String)>, String> {
    let Some(obj) = regime.as_object() else {
        return Ok(Vec::new());
    };
    if obj.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for &(key, label) in FACTS {
        let Some(value) = get_dotted(regime, key) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        if key == "jurisdiction" {
            out.push((label.to_string(), py_str(value)));
        } else if key == "subject_rights" {
            let items = value
                .as_array()
                .ok_or_else(|| "subject_rights must be an array".to_string())?;
            let mut rights = Vec::with_capacity(items.len());
            let mut statuses: BTreeSet<&str> = BTreeSet::new();
            for r in items {
                let rkey = r
                    .get("right")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "subject_rights item missing 'right'".to_string())?;
                let cit = r
                    .get("citation")
                    .ok_or_else(|| "subject_rights item missing 'citation'".to_string())?;
                let ver = cit
                    .get("verified")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "citation missing 'verified'".to_string())?;
                statuses.insert(ver);
                rights.push(format!("{} ({})", right_name(rkey), article_ref(cit)?));
            }
            let note = if statuses.len() == 1 {
                let only = *statuses.iter().next().unwrap_or(&"");
                status_word(only).unwrap_or("")
            } else {
                "citations checked to different levels"
            };
            out.push((label.to_string(), format!("{}; {note}", rights.join(", "))));
        } else {
            let summary = value
                .get("summary")
                .ok_or_else(|| format!("{key}: missing 'summary'"))?;
            let cit = value
                .get("citation")
                .ok_or_else(|| format!("{key}: missing 'citation'"))?;
            out.push((
                label.to_string(),
                format!("{} ({})", py_str(summary), cite(cit)?),
            ));
        }
    }
    Ok(out)
}
