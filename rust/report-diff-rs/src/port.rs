//! The Rust port of `src/evidex/report/diff.py`.
//!
//! `diff_reports` stays in Python: it calls `evidex.core.check_question`, which loads
//! `checks.yaml` through `evidex._files.load_yaml` (PyYAML/data decision pending). The four
//! exports here work on the diff dictionary and reproduce Python dict/list/string semantics
//! through the shared `pycompat` helpers.

#![forbid(unsafe_code)]

use pycompat::{
    Kind, attr_get, decoded_str, dict_pairs, int_text, iterate, kind, py_eq, py_repr, py_repr_str,
    py_str, subscript, truthy, type_name,
};
use serde_json::Value;

const SECTIONS: [(&str, &str); 8] = [
    ("new_failure", "Now failing"),
    ("new_review", "Now need a person to review"),
    ("no_longer_failed", "No longer failing"),
    ("review_settled", "No longer need review"),
    ("result_changed", "Result changed"),
    ("new_rule", "New rules"),
    (
        "gone",
        "Gone from the new report (result unknown, not fixed)",
    ),
    ("details_changed", "Same result, different details"),
];

fn hash_check(value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::List | Kind::Dict | Kind::Set => Err(format!(
            "TypeError: unhashable type: '{}'",
            type_name(value)
        )),
        Kind::Tuple => pycompat::sequence(value)
            .unwrap_or_default()
            .iter()
            .try_for_each(hash_check),
        _ => Ok(()),
    }
}

fn words(value: &Value) -> Result<String, String> {
    hash_check(value)?;
    if kind(value) == Kind::None {
        return Ok("not in the report".to_string());
    }
    if let Some(s) = decoded_str(value) {
        return match s.as_str() {
            "passed" => Ok("passed".to_string()),
            "failed" => Ok("failed".to_string()),
            "needs_review" => Ok("needs review".to_string()),
            "not_applicable" => Ok("does not apply".to_string()),
            _ => Err(format!("KeyError: {}", py_repr_str(&s))),
        };
    }
    Err(format!("KeyError: {}", py_repr(value)))
}

fn join_str(items: &[Value], separator: &str) -> Result<String, String> {
    let mut out = String::new();
    for (index, item) in items.iter().enumerate() {
        let Some(s) = decoded_str(item) else {
            return Err(format!(
                "TypeError: sequence item {index}: expected str instance, {} found",
                type_name(item)
            ));
        };
        if index > 0 {
            out.push_str(separator);
        }
        out.push_str(&s);
    }
    Ok(out)
}

fn row_line(c: &Value) -> Result<String, String> {
    let old_result = subscript(c, "old_result")?;
    let new_result = subscript(c, "new_result")?;
    let mut move_ = format!("{} -> {}", words(&old_result)?, words(&new_result)?);
    if py_eq(
        &subscript(c, "change")?,
        &Value::String("details_changed".to_string()),
    ) {
        move_ = words(&subscript(c, "new_result")?)?;
    }
    Ok(format!(
        "{} (Art {}): {}",
        py_str(&subscript(c, "rule_id")?),
        py_str(&subscript(c, "article")?),
        move_
    ))
}

fn row_extra(c: &Value) -> Result<Vec<String>, String> {
    let mut lines: Vec<String> = Vec::new();
    let details = iterate(&subscript(c, "details")?)?;
    let mut said_parts = Vec::with_capacity(details.len());
    for d in &details {
        let Some(s) = decoded_str(d) else {
            return Err(format!(
                "TypeError: sequence item: expected str instance, {} found",
                type_name(d)
            ));
        };
        said_parts.push(s);
    }
    let said = said_parts.join(" ");
    let change = subscript(c, "change")?;
    let is_failure =
        decoded_str(&change).is_some_and(|v| v == "new_failure" || v == "result_changed");
    if is_failure
        && let Some(gap) = attr_get(c, "gap")?
        && truthy(&gap)
    {
        let Some(gap_s) = decoded_str(&gap) else {
            return Err(format!(
                "TypeError: 'in <string>' requires string as left operand, not {}",
                type_name(&gap)
            ));
        };
        if !said.contains(&gap_s) {
            lines.push(format!("What is wrong: {}", py_str(&gap)));
        }
    }
    let old_gap = attr_get(c, "old_gap")?;
    if let Some(ref gap) = old_gap
        && truthy(gap)
    {
        lines.push(format!("Was wrong: {}", py_str(gap)));
    }
    if decoded_str(&change).as_deref() == Some("new_review")
        && let Some(question) = attr_get(c, "review_question")?
        && truthy(&question)
    {
        let Some(question_s) = decoded_str(&question) else {
            return Err(format!(
                "TypeError: 'in <string>' requires string as left operand, not {}",
                type_name(&question)
            ));
        };
        if !said.contains(&question_s) {
            lines.push(format!("Question for a lawyer: {}", py_str(&question)));
        }
    }
    if let Some(reason) = attr_get(c, "why_gone")?
        && truthy(&reason)
    {
        lines.push(format!("Why: {}", py_str(&reason)));
    }
    let old_gap_value = old_gap.unwrap_or(Value::Null);
    let has_old_gap = truthy(&old_gap_value);
    let suffix = format!("(was {})", py_repr(&old_gap_value));
    for d in &details {
        let Some(s) = decoded_str(d) else {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'endswith'",
                type_name(d)
            ));
        };
        if has_old_gap && s.ends_with(&suffix) {
            continue;
        }
        lines.push(s);
    }
    Ok(lines)
}

fn counts_text(c: &Value) -> Result<String, String> {
    if !truthy(c) {
        return Ok("not checked".to_string());
    }
    Ok(format!(
        "{} / {} / {} / {}",
        py_str(&subscript(c, "failed")?),
        py_str(&subscript(c, "needs_review")?),
        py_str(&subscript(c, "passed")?),
        py_str(&subscript(c, "not_applicable")?)
    ))
}

enum Sum {
    I(i128),
    F(f64),
}

const OVERFLOW: &str = "OverflowError: integer too large";

fn add_count(total: &mut Sum, value: &Value) -> Result<(), String> {
    match kind(value) {
        Kind::Float => {
            let x = pycompat::float_value(value).unwrap_or(f64::NAN);
            match total {
                Sum::I(n) => *total = Sum::F(*n as f64 + x),
                Sum::F(n) => *n += x,
            }
            Ok(())
        }
        Kind::Int | Kind::Bool => {
            let digits = int_text(value).unwrap_or_else(|| (truthy(value) as u8).to_string());
            let n: i128 = digits.parse().map_err(|_| OVERFLOW.to_string())?;
            match total {
                Sum::I(a) => *a = a.checked_add(n).ok_or_else(|| OVERFLOW.to_string())?,
                Sum::F(a) => *a += n as f64,
            }
            Ok(())
        }
        _ => Err(format!(
            "TypeError: unsupported operand type(s) for +: '{}' and '{}'",
            ["int", "float"][usize::from(matches!(total, Sum::F(_)))],
            type_name(value)
        )),
    }
}

fn headline(diff: &Value) -> Result<String, String> {
    let counts = subscript(diff, "counts")?;
    if !has_changes_ref(diff)? {
        return Ok("No changes between the two reports.".to_string());
    }
    let mut parts = vec![
        format!(
            "{} rule(s) now fail",
            py_str(&subscript(&counts, "new_failure")?)
        ),
        format!(
            "{} no longer fail",
            py_str(&subscript(&counts, "no_longer_failed")?)
        ),
        format!(
            "{} now need review",
            py_str(&subscript(&counts, "new_review")?)
        ),
    ];
    let mut rest = Sum::I(0);
    let pairs = dict_pairs(&counts).ok_or_else(|| {
        format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&counts)
        )
    })?;
    for (key, value) in pairs {
        if decoded_str(&key)
            .is_some_and(|k| k == "new_failure" || k == "no_longer_failed" || k == "new_review")
        {
            continue;
        }
        add_count(&mut rest, &value)?;
    }
    let rest_text = match &rest {
        Sum::I(n) if *n != 0 => n.to_string(),
        Sum::F(x) if *x != 0.0 => pycompat::py_float(*x),
        _ => String::new(),
    };
    if !rest_text.is_empty() {
        parts.push(format!("{rest_text} other change(s)"));
    }
    Ok(parts.join(", ") + ".")
}

fn side_name(side: &Value) -> Result<Value, String> {
    let system = subscript(side, "system")?;
    Ok(attr_get(&system, "name")?.unwrap_or_else(|| Value::String("system".to_string())))
}

fn md_str(value: &str) -> String {
    let mut out = value.to_string();
    for ch in ['\\', '`', '*', '_', '[', ']', '<', '|', '#'] {
        out = out.replace(ch, &format!("\\{ch}"));
    }
    out.replace('\n', " ")
}

fn md_value(value: &Value) -> String {
    md_str(&py_str(value))
}

fn gt_zero(value: &Value) -> Result<bool, String> {
    match kind(value) {
        Kind::Int => {
            Ok(int_text(value).is_some_and(|s| !s.starts_with('-') && s.chars().any(|c| c != '0')))
        }
        Kind::Bool => Ok(truthy(value)),
        Kind::Float => Ok(pycompat::float_value(value).unwrap_or(f64::NAN) > 0.0),
        _ => Err(format!(
            "TypeError: '>' not supported between instances of '{}' and 'int'",
            type_name(value)
        )),
    }
}

/// Port of `has_changes` (`src/evidex/report/diff.py:320`).
pub fn has_changes(diff: Value) -> Result<bool, String> {
    has_changes_ref(&diff)
}

fn has_changes_ref(diff: &Value) -> Result<bool, String> {
    if truthy(&subscript(diff, "findings")?) {
        return Ok(true);
    }
    if truthy(&subscript(diff, "scope_changes")?) {
        return Ok(true);
    }
    if truthy(&subscript(diff, "coverage")?) {
        return Ok(true);
    }
    for p in iterate(&subscript(diff, "packs")?)? {
        if truthy(&subscript(&p, "changes")?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Port of `should_fail` (`src/evidex/report/diff.py:329`).
pub fn should_fail(diff: Value, fail_on: Option<String>) -> Result<bool, String> {
    let Some(condition) = fail_on else {
        return Ok(false);
    };
    match condition.as_str() {
        "new-failures" => {
            let counts = subscript(&diff, "counts")?;
            gt_zero(&subscript(&counts, "new_failure")?)
        }
        "worse" => gt_zero(&subscript(&diff, "worse")?),
        "any-change" => has_changes_ref(&diff),
        other => Err(format!(
            "ValueError: unknown --fail-on value {}; use one of {}",
            py_repr_str(other),
            ["new-failures", "worse", "any-change"].join(", ")
        )),
    }
}

/// Port of `to_text` (`src/evidex/report/diff.py:393`).
pub fn to_text(diff: Value) -> Result<String, String> {
    let old = subscript(&diff, "old")?;
    let new = subscript(&diff, "new")?;
    let first = format!(
        "Comparing {} on {} (old) with {} on {} (new).",
        py_str(&side_name(&old)?),
        py_str(&subscript(&old, "date")?),
        py_str(&side_name(&new)?),
        py_str(&subscript(&new, "date")?)
    );
    let mut lines: Vec<String> = vec![first, headline(&diff)?];
    lines.push(
        if truthy(&subscript(&diff, "same_inventory")?) {
            "Inventory: the same in both runs."
        } else {
            "Inventory: changed between the runs."
        }
        .to_string(),
    );
    for note in iterate(&subscript(&diff, "notes")?)? {
        lines.push(format!("note: {}", py_str(&note)));
    }
    for p in iterate(&subscript(&diff, "packs")?)? {
        let changes = subscript(&p, "changes")?;
        if truthy(&changes) {
            let id = subscript(&p, "id")?;
            let joined = join_str(&iterate(&subscript(&p, "changes")?)?, "; ")?;
            lines.push(format!("Law {}: {}", py_str(&id), joined));
        }
    }
    for s in iterate(&subscript(&diff, "scope_changes")?)? {
        lines.push(format!(
            "Law {} applies: {} -> {} ({})",
            py_str(&subscript(&s, "pack")?),
            py_str(&subscript(&s, "old")?),
            py_str(&subscript(&s, "new")?),
            py_str(&subscript(&s, "reason")?)
        ));
    }
    let findings = iterate(&subscript(&diff, "findings")?)?;
    for (kind, title) in SECTIONS {
        let mut rows: Vec<&Value> = Vec::new();
        for c in &findings {
            if decoded_str(&subscript(c, "change")?).as_deref() == Some(kind) {
                rows.push(c);
            }
        }
        if rows.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("{title}:"));
        for c in rows {
            lines.push(format!("  {}", row_line(c)?));
            for x in row_extra(c)? {
                lines.push(format!("      {x}"));
            }
        }
    }
    let cov = subscript(&diff, "coverage")?;
    if truthy(&cov) {
        lines.push(String::new());
        lines.push("What the runs could not see:".to_string());
        for (key, label) in [
            ("not_seen", "not looked at"),
            ("checks_not_run", "check not run"),
            ("open_questions", "open question"),
        ] {
            let sub = match attr_get(&cov, key)? {
                Some(v) if truthy(&v) => v,
                _ => Value::Object(serde_json::Map::new()),
            };
            for x in iterate(&attr_get(&sub, "added")?.unwrap_or(Value::Array(Vec::new())))? {
                lines.push(format!("  + {label}: {}", py_str(&x)));
            }
            for x in iterate(&attr_get(&sub, "removed")?.unwrap_or(Value::Array(Vec::new())))? {
                lines.push(format!("  - {label}: {}", py_str(&x)));
            }
        }
        if let Some(spots) = attr_get(&cov, "blind_spots")? {
            for r in iterate(&spots)? {
                lines.push(format!(
                    "  {}: {}",
                    py_str(&subscript(&r, "name")?),
                    py_str(&subscript(&r, "change")?)
                ));
                for (key, prefix) in [("added", "+"), ("removed", "-")] {
                    for x in iterate(&attr_get(&r, key)?.unwrap_or(Value::Array(Vec::new())))? {
                        lines.push(format!("    {prefix} cannot see: {}", py_str(&x)));
                    }
                }
            }
        }
    }
    lines.push(String::new());
    lines.push("Counts by law (failed / needs review / passed / does not apply):".to_string());
    let summary = subscript(&diff, "summary_by_law")?;
    let pairs = dict_pairs(&summary).ok_or_else(|| {
        format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&summary)
        )
    })?;
    for (law, s) in pairs {
        let old_t = counts_text(&subscript(&s, "old")?)?;
        let new_t = counts_text(&subscript(&s, "new")?)?;
        lines.push(format!("  {}: {old_t} -> {new_t}", py_str(&law)));
    }
    lines.push(format!(
        "Rules with no change: {}.",
        py_str(&subscript(&diff, "unchanged_rules")?)
    ));
    Ok(lines.join("\n") + "\n")
}

/// Port of `to_markdown` (`src/evidex/report/diff.py:461`).
pub fn to_markdown(diff: Value) -> Result<String, String> {
    let old = subscript(&diff, "old")?;
    let new = subscript(&diff, "new")?;
    let mut lines = vec![
        "## Evidex: what changed".to_string(),
        String::new(),
        format!(
            "{} on {} (old) compared with {} on {} (new). **{}**",
            md_value(&side_name(&old)?),
            md_value(&subscript(&old, "date")?),
            md_value(&side_name(&new)?),
            md_value(&subscript(&new, "date")?),
            md_str(&headline(&diff)?)
        ),
        String::new(),
        format!(
            "Inventory: {}",
            if truthy(&subscript(&diff, "same_inventory")?) {
                "the same in both runs."
            } else {
                "changed between the runs."
            }
        ),
    ];
    for note in iterate(&subscript(&diff, "notes")?)? {
        lines.push(format!("> **Note:** {}", md_value(&note)));
    }
    for p in iterate(&subscript(&diff, "packs")?)? {
        let changes = subscript(&p, "changes")?;
        if truthy(&changes) {
            let id = subscript(&p, "id")?;
            let joined = join_str(&iterate(&subscript(&p, "changes")?)?, "; ")?;
            lines.push(format!("- Law `{}`: {}", md_value(&id), md_str(&joined)));
        }
    }
    for s in iterate(&subscript(&diff, "scope_changes")?)? {
        lines.push(format!(
            "- Law `{}` applies: {} → {}",
            md_value(&subscript(&s, "pack")?),
            md_value(&subscript(&s, "old")?),
            md_value(&subscript(&s, "new")?)
        ));
    }
    let findings = iterate(&subscript(&diff, "findings")?)?;
    for (kind, title) in SECTIONS {
        let mut rows: Vec<&Value> = Vec::new();
        for c in &findings {
            if decoded_str(&subscript(c, "change")?).as_deref() == Some(kind) {
                rows.push(c);
            }
        }
        if rows.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("### {title}"));
        lines.push(String::new());
        for c in rows {
            lines.push(format!("- {}", md_str(&row_line(c)?)));
            for x in row_extra(c)? {
                lines.push(format!("  - {}", md_str(&x)));
            }
        }
    }
    let cov = subscript(&diff, "coverage")?;
    if truthy(&cov) {
        lines.push(String::new());
        lines.push("### What the runs could not see".to_string());
        lines.push(String::new());
        let pairs = dict_pairs(&cov).ok_or_else(|| {
            format!(
                "AttributeError: '{}' object has no attribute 'items'",
                type_name(&cov)
            )
        })?;
        for (key, cov_value) in pairs {
            if decoded_str(&key).as_deref() == Some("blind_spots") {
                for r in iterate(&cov_value)? {
                    lines.push(format!(
                        "- {}: {}",
                        md_value(&subscript(&r, "name")?),
                        md_value(&subscript(&r, "change")?)
                    ));
                }
                continue;
            }
            for x in iterate(&subscript(&cov_value, "added")?)? {
                lines.push(format!("- added ({}): {}", md_value(&key), md_value(&x)));
            }
            for x in iterate(&subscript(&cov_value, "removed")?)? {
                lines.push(format!("- removed ({}): {}", md_value(&key), md_value(&x)));
            }
        }
    }
    lines.push(String::new());
    lines.push("| Law | Old | New |".to_string());
    lines.push("|---|---|---|".to_string());
    let summary = subscript(&diff, "summary_by_law")?;
    let pairs = dict_pairs(&summary).ok_or_else(|| {
        format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(&summary)
        )
    })?;
    for (law, s) in pairs {
        lines.push(format!(
            "| {} | {} | {} |",
            md_value(&law),
            counts_text(&subscript(&s, "old")?)?,
            counts_text(&subscript(&s, "new")?)?
        ));
    }
    lines.push(String::new());
    lines.push(
        "Counts are failed / needs review / passed / does not apply. This is evidence for a person to review, not legal advice."
            .to_string(),
    );
    Ok(lines.join("\n") + "\n")
}
