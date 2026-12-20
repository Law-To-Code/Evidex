//! The Rust port of `src/evidex/run_report.py`.
//!
//! `summary_markdown` builds the short Markdown summary page from a run's summary dict, its
//! open questions and an optional report diff. `answers_template` stays in Python: it calls
//! `dump_yaml` (the PyYAML decision is pending) and `evidex.scope` statement helpers.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, class_name, contains, decoded_bytes, decoded_str, dict_pairs, int_text,
    iterate, kind, py_float, py_str, subscript, truthy, type_name,
};
use serde_json::{Map, Value};

/// Python's `str.title()` for one character; differs from uppercase for the titlecase forms.
fn py_titlecase(c: char) -> String {
    let cp = c as u32;
    match cp {
        0xDF => "Ss".to_string(),
        0x587 => "Եւ".to_string(),
        0x1C4..=0x1C6 => 'ǅ'.to_string(),
        0x1C7..=0x1C9 => 'ǈ'.to_string(),
        0x1CA..=0x1CC => 'ǋ'.to_string(),
        0x1F1..=0x1F3 => 'ǲ'.to_string(),
        0x10D0..=0x10FA | 0x10FD..=0x10FF => c.to_string(),
        0x1F80..=0x1F87 | 0x1F90..=0x1F97 | 0x1FA0..=0x1FA7 => {
            char::from_u32(cp + 8).unwrap_or(c).to_string()
        }
        0x1F88..=0x1F8F | 0x1F98..=0x1F9F | 0x1FA8..=0x1FAF => c.to_string(),
        0x1FB2 => "\u{1FBA}\u{345}".to_string(),
        0x1FB3 | 0x1FBC => 'ᾼ'.to_string(),
        0x1FB4 => "\u{386}\u{345}".to_string(),
        0x1FB7 => "\u{391}\u{342}\u{345}".to_string(),
        0x1FC2 => "\u{1FCA}\u{345}".to_string(),
        0x1FC3 | 0x1FCC => 'ῌ'.to_string(),
        0x1FC4 => "\u{389}\u{345}".to_string(),
        0x1FC7 => "\u{397}\u{342}\u{345}".to_string(),
        0x1FF2 => "\u{1FFA}\u{345}".to_string(),
        0x1FF3 | 0x1FFC => 'ῼ'.to_string(),
        0x1FF4 => "\u{38F}\u{345}".to_string(),
        0x1FF7 => "\u{3A9}\u{342}\u{345}".to_string(),
        0xFB00 => "Ff".to_string(),
        0xFB01 => "Fi".to_string(),
        0xFB02 => "Fl".to_string(),
        0xFB03 => "Ffi".to_string(),
        0xFB04 => "Ffl".to_string(),
        0xFB05 | 0xFB06 => "St".to_string(),
        0xFB13 => "Մն".to_string(),
        0xFB14 => "Մե".to_string(),
        0xFB15 => "Մի".to_string(),
        0xFB16 => "Վն".to_string(),
        0xFB17 => "Մխ".to_string(),
        _ => c.to_uppercase().collect(),
    }
}

/// Python's `str.capitalize()`.
fn py_capitalize(text: &str) -> String {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = py_titlecase(first);
    for ch in chars {
        out.extend(ch.to_lowercase());
    }
    out
}

fn capitalize(value: &Value) -> Result<String, String> {
    if kind(value) == Kind::Str {
        Ok(py_capitalize(&decoded_str(value).unwrap_or_default()))
    } else {
        Err(format!(
            "AttributeError: '{}' object has no attribute 'capitalize'",
            type_name(value)
        ))
    }
}

/// `md_escape` from `evidex.report.diff`: safe inside a Markdown table cell or line.
fn md_escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '|' | '#') {
            out.push('\\');
        }
        if ch == '\n' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn md_escape(value: &Value) -> String {
    md_escape_text(&py_str(value))
}

/// `value.items()` on a Python dict.
fn dict_items(value: &Value) -> Result<Vec<(Value, Value)>, String> {
    if kind(value) == Kind::Dict {
        dict_pairs(value).ok_or_else(|| "TypeError: object is not a mapping".to_string())
    } else {
        Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(value)
        ))
    }
}

/// `len(value)` on the sized Python types.
fn py_len(value: &Value) -> Result<usize, String> {
    match kind(value) {
        Kind::List | Kind::Tuple | Kind::Set => Ok(sequence_len(value)),
        Kind::Dict => Ok(dict_pairs(value).map_or(0, |pairs| pairs.len())),
        Kind::Str => Ok(decoded_str(value).unwrap_or_default().chars().count()),
        Kind::Bytes => Ok(decoded_bytes(value).map_or(0, |bytes| bytes.len())),
        _ => Err(format!(
            "TypeError: object of type '{}' has no len()",
            type_name(value)
        )),
    }
}

fn sequence_len(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.len(),
        Value::Object(map) => match pycompat::single_marker(map) {
            Some(("$tuple" | "$set", inner)) => inner.as_array().map_or(0, Vec::len),
            _ => 0,
        },
        _ => 0,
    }
}

/// `separator.join(value)` where the items must already be `str`.
fn join_strings(value: &Value, separator: &str) -> Result<String, String> {
    let items = iterate(value)?;
    let mut out = String::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push_str(separator);
        }
        if kind(item) == Kind::Str {
            out.push_str(&decoded_str(item).unwrap_or_default());
        } else {
            return Err(format!(
                "TypeError: sequence item {index}: expected str instance, {} found",
                type_name(item)
            ));
        }
    }
    Ok(out)
}

fn instance_attrs(value: &Value) -> Option<&Map<String, Value>> {
    let Value::Object(map) = value else {
        return None;
    };
    if map.len() == 2 && map.contains_key("$object") && map.contains_key("attrs") {
        return match map.get("attrs") {
            Some(Value::Object(attrs)) => Some(attrs),
            _ => None,
        };
    }
    if map.len() == 1
        && let Some(Value::Object(inner)) = map.get("$object")
        && inner.len() == 2
        && inner.contains_key("$object")
        && inner.contains_key("attrs")
    {
        return match inner.get("attrs") {
            Some(Value::Object(attrs)) => Some(attrs),
            _ => None,
        };
    }
    None
}

fn object_name(value: &Value) -> String {
    if let Some(name) = class_name(value) {
        return name;
    }
    if let Value::Object(map) = value
        && map.len() == 1
        && let Some(Value::Object(inner)) = map.get("$object")
        && let Some(Value::String(name)) = inner.get("$object")
    {
        return name.clone();
    }
    type_name(value)
}

/// `q.<name>` for a `Question` instance carried as a `$object` + `attrs` marker.
fn question_field(question: &Value, name: &str) -> Result<Value, String> {
    if let Some(attrs) = instance_attrs(question) {
        if let Some(value) = attrs.get(name) {
            return Ok(value.clone());
        }
        return Err(format!(
            "AttributeError: '{}' object has no attribute '{name}'",
            object_name(question)
        ));
    }
    Err(format!(
        "AttributeError: '{}' object has no attribute '{name}'",
        type_name(question)
    ))
}

/// `has_changes` from `evidex.report.diff`.
fn has_changes(diff: &Value) -> Result<bool, String> {
    if truthy(&subscript(diff, "findings")?) {
        return Ok(true);
    }
    if truthy(&subscript(diff, "scope_changes")?) {
        return Ok(true);
    }
    if truthy(&subscript(diff, "coverage")?) {
        return Ok(true);
    }
    for pack in iterate(&subscript(diff, "packs")?)? {
        if truthy(&subscript(&pack, "changes")?) {
            return Ok(true);
        }
    }
    Ok(false)
}

enum Sum {
    Int(i128),
    Float(f64),
}

impl Sum {
    fn add_int(&mut self, digits: &str) -> Result<(), String> {
        let value: i128 = digits
            .parse()
            .map_err(|_| "OverflowError: int too large to convert".to_string())?;
        match self {
            Sum::Int(total) => {
                *total = total
                    .checked_add(value)
                    .ok_or_else(|| "OverflowError: int too large to convert".to_string())?;
            }
            Sum::Float(total) => *total += value as f64,
        }
        Ok(())
    }

    fn add_float(&mut self, value: f64) {
        match self {
            Sum::Int(total) => {
                let start = *total as f64;
                *self = Sum::Float(start + value);
            }
            Sum::Float(total) => *total += value,
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Sum::Int(value) => *value != 0,
            Sum::Float(value) => *value != 0.0,
        }
    }

    fn text(&self) -> String {
        match self {
            Sum::Int(value) => value.to_string(),
            Sum::Float(value) => py_float(*value),
        }
    }
}

fn add_value(total: &mut Sum, value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::Bool => total.add_int(if matches!(value, Value::Bool(true)) {
            "1"
        } else {
            "0"
        }),
        Kind::Int => {
            let digits = int_text(value).unwrap_or_else(|| "0".to_string());
            total.add_int(&digits)
        }
        Kind::Float => {
            if let Some(x) = pycompat::float_value(value) {
                total.add_float(x);
            }
            Ok(())
        }
        _ => Err(format!(
            "TypeError: unsupported operand type(s) for +: 'int' and '{}'",
            type_name(value)
        )),
    }
}

/// `headline` from `evidex.report.diff`, used for the "Compared with the last run" line.
fn headline(diff: &Value) -> Result<String, String> {
    let counts = subscript(diff, "counts")?;
    if !has_changes(diff)? {
        return Ok("No changes between the two reports.".to_string());
    }
    let new_failure = subscript(&counts, "new_failure")?;
    let no_longer_failed = subscript(&counts, "no_longer_failed")?;
    let new_review = subscript(&counts, "new_review")?;
    let mut parts = vec![
        format!("{} rule(s) now fail", py_str(&new_failure)),
        format!("{} no longer fail", py_str(&no_longer_failed)),
        format!("{} now need review", py_str(&new_review)),
    ];
    let mut rest = Sum::Int(0);
    for (key, value) in dict_items(&counts)? {
        if kind(&key) == Kind::Str {
            let name = decoded_str(&key).unwrap_or_default();
            if matches!(
                name.as_str(),
                "new_failure" | "no_longer_failed" | "new_review"
            ) {
                continue;
            }
        }
        add_value(&mut rest, &value)?;
    }
    if rest.truthy() {
        parts.push(format!("{} other change(s)", rest.text()));
    }
    Ok(format!("{}.", parts.join(", ")))
}

/// Port of `summary_markdown` (`src/evidex/run_report.py:53`).
pub fn summary_markdown(
    summary: serde_json::Value,
    open_qs: serde_json::Value,
    diff: Option<serde_json::Value>,
) -> Result<String, String> {
    let system = subscript(&summary, "system")?;
    let system_name = subscript(&system, "name")?;
    let mut title = format!("## Evidex run: {}", md_escape(&system_name));
    if let Some(version) = attr_get(&system, "version")?.filter(truthy) {
        title.push(' ');
        title.push_str(&md_escape(&version));
    }

    let status_text = capitalize(&subscript(&summary, "status_text")?)?;
    let status = subscript(&summary, "status")?;
    let started_at = subscript(&summary, "started_at")?;
    let law_date = subscript(&summary, "law_date")?;
    let mut lines = vec![
        title,
        String::new(),
        format!(
            "**{}** (exit {}). Run started {}; law checked as on {}.",
            md_escape_text(&status_text),
            py_str(&status),
            md_escape(&started_at),
            md_escape(&law_date)
        ),
        String::new(),
        "| Law | Failed | Need review | Passed | Do not apply |".to_string(),
        "|---|---|---|---|---|".to_string(),
    ];

    let summary_by_law = subscript(&summary, "summary_by_law")?;
    for (law, counts) in dict_items(&summary_by_law)? {
        let failed = subscript(&counts, "failed")?;
        let needs_review = subscript(&counts, "needs_review")?;
        let passed = subscript(&counts, "passed")?;
        let not_applicable = subscript(&counts, "not_applicable")?;
        lines.push(format!(
            "| {} | {} | {} | {} | {} |",
            md_escape(&law),
            py_str(&failed),
            py_str(&needs_review),
            py_str(&passed),
            py_str(&not_applicable)
        ));
    }
    lines.push(String::new());

    if truthy(&subscript(&summary, "worse")?) {
        let why = subscript(&summary, "worse_because")?;
        lines.push(format!("- **Worse:** {}.", md_escape(&why)));
    }
    if let Some(diff) = &diff {
        let word = headline(diff)?;
        lines.push(format!(
            "- **Compared with the last run:** {} The details are in diff.md.",
            md_escape_text(&word)
        ));
    } else if truthy(&subscript(&summary, "baseline_note")?) {
        let note = subscript(&summary, "baseline_note")?;
        lines.push(format!(
            "- **Compared with the last run:** {}.",
            md_escape(&note)
        ));
    }

    let bundle = subscript(&summary, "bundle")?;
    let files = subscript(&bundle, "files")?;
    let mut bundle_line = format!("- **Evidence bundle:** {} files hashed, ", py_str(&files));
    if truthy(&subscript(&bundle, "signed")?) {
        let public_key = subscript(&bundle, "public_key")?;
        bundle_line.push_str(&format!("signed with key {}.", md_escape(&public_key)));
    } else {
        bundle_line.push_str("not signed.");
    }
    lines.push(bundle_line);

    let skipped = subscript(&summary, "live_sources_skipped")?;
    if truthy(&skipped) {
        let joined = join_strings(&skipped, "; ")?;
        lines.push(format!(
            "- **Live sources not read in this run:** {}.",
            md_escape_text(&joined)
        ));
    }

    if truthy(&open_qs) {
        let new_questions = iterate(&subscript(&summary, "new_open_questions")?)?;
        let count = py_len(&open_qs)?;
        let questions = iterate(&open_qs)?;
        lines.push(String::new());
        lines.push(format!("### {count} question(s) a person needs to answer"));
        lines.push(String::new());
        lines.push(
            concat!(
                "Rules that rest on these go to review until a person answers them. Fill in ",
                "answers-needed.yaml from this run and add it to the run settings."
            )
            .to_string(),
        );
        lines.push(String::new());
        for question in &questions {
            let id = question_field(question, "id")?;
            let text = question_field(question, "text")?;
            let mark = if diff.is_some() && contains(&new_questions, &id) {
                " (new)"
            } else {
                ""
            };
            lines.push(format!(
                "- {}{}: {}",
                md_escape(&id),
                mark,
                md_escape(&text)
            ));
        }
    }

    if let Some(notes) = attr_get(&summary, "acceptance_notes")?.filter(truthy) {
        lines.push(String::new());
        lines.push("### Accepted risks to look at".to_string());
        lines.push(String::new());
        for note in iterate(&notes)? {
            lines.push(format!("- {}", md_escape(&note)));
        }
    }
    let not_used = subscript(&summary, "answers_not_used")?;
    if truthy(&not_used) {
        lines.push(String::new());
        lines.push("### Saved answers not used".to_string());
        lines.push(String::new());
        for note in iterate(&not_used)? {
            lines.push(format!("- {}", md_escape(&note)));
        }
    }

    lines.push(String::new());
    lines.push(
        concat!(
            "Evidence for a person to review, not legal advice. Read report.html for the findings and ",
            "what this run could not see."
        )
        .to_string(),
    );
    Ok(format!("{}\n", lines.join("\n")))
}
