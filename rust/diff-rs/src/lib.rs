#![forbid(unsafe_code)]
//! Pure-Rust report diff mirroring `src/evidex/report/diff.py`.
//!
//! Uses `core-data-rs::check_question` (previously blocked in `report-diff-rs`) and
//! `serde_json` (`preserve_order`) so JSON, text, and Markdown outputs match Python.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{Map, Number, Value};

pub const DIFF_VERSION: i64 = 1;
pub const FAIL_ON: &[&str] = &["new-failures", "worse", "any-change"];

const CHANGE_KEYS: &[&str] = &[
    "new_failure",
    "no_longer_failed",
    "new_review",
    "review_settled",
    "result_changed",
    "details_changed",
    "new_rule",
    "gone",
];

const SECTIONS: &[(&str, &str)] = &[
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

fn rank(result: Option<&str>) -> i32 {
    match result {
        Some("failed") => 2,
        Some("needs_review") => 1,
        _ => 0,
    }
}

fn result_word(result: Option<&str>) -> &'static str {
    match result {
        Some("passed") => "passed",
        Some("failed") => "failed",
        Some("needs_review") => "needs review",
        Some("not_applicable") => "does not apply",
        None => "not in the report",
        Some(_) => "unknown",
    }
}

fn answer_word(code: &str) -> &str {
    match code {
        "found" => "Yes",
        "missing" => "No",
        "unclear" => "Not sure",
        "not_run" => "Not checked in this version",
        other => other,
    }
}

fn is_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

/// Format a JSON value using Python's `!r` representation for strings/primitives used in diff prose.
fn py_is_printable(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    use unicode_general_category::{GeneralCategory, get_general_category};
    !matches!(
        get_general_category(ch),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::SpaceSeparator
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    )
}

fn py_repr_str(s: &str) -> String {
    let use_double = s.contains('\'') && !s.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if !py_is_printable(c) => {
                let code = c as u32;
                if code <= 0xff {
                    let _ = write!(out, "\\x{code:02x}");
                } else if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn py_repr(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(Value::String(s)) => py_repr_str(s),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

fn py_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

fn opt_str_val(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

fn req_obj<'a>(v: &'a Value, ctx: &str) -> Result<&'a Map<String, Value>, String> {
    v.as_object()
        .ok_or_else(|| format!("{ctx}: expected JSON object"))
}

fn req_field<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a Value, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing field '{key}'"))
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a str, String> {
    req_field(obj, key, ctx)?
        .as_str()
        .ok_or_else(|| format!("{ctx}: field '{key}' must be a string"))
}

struct RunSide {
    date: String,
    tool_version: String,
    inventory_hash: String,
    system: Map<String, Value>,
    packs: BTreeMap<String, PackSide>,
}

struct PackSide {
    version_of_text: String,
    sign_off_status: String,
    currency_status: Option<String>,
}

impl PackSide {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "version_of_text".to_string(),
            Value::String(self.version_of_text.clone()),
        );
        m.insert(
            "sign_off_status".to_string(),
            Value::String(self.sign_off_status.clone()),
        );
        m.insert(
            "currency_status".to_string(),
            self.currency_status
                .as_deref()
                .map_or(Value::Null, |s| Value::String(s.to_string())),
        );
        Value::Object(m)
    }
}

fn run_side(report: &Map<String, Value>) -> Result<RunSide, String> {
    let run = req_obj(req_field(report, "run", "report")?, "run")?;
    let date = req_str(run, "date", "run")?.to_string();
    let tool_version = req_str(run, "tool_version", "run")?.to_string();
    let inventory_hash = req_str(run, "inventory_hash", "run")?.to_string();
    let system = report
        .get("system")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let packs_arr = req_field(run, "packs", "run")?
        .as_array()
        .ok_or_else(|| "run: 'packs' must be an array".to_string())?;
    let mut packs = BTreeMap::new();
    for p_val in packs_arr {
        let p = req_obj(p_val, "pack")?;
        let id = req_str(p, "id", "pack")?.to_string();
        let currency_status = p
            .get("currency")
            .and_then(Value::as_object)
            .and_then(|c| c.get("status"))
            .and_then(Value::as_str)
            .map(str::to_string);
        packs.insert(
            id,
            PackSide {
                version_of_text: req_str(p, "version_of_text", "pack")?.to_string(),
                sign_off_status: req_str(p, "sign_off_status", "pack")?.to_string(),
                currency_status,
            },
        );
    }
    Ok(RunSide {
        date,
        tool_version,
        inventory_hash,
        system,
        packs,
    })
}

fn evidence_key(e: &Map<String, Value>) -> Result<String, String> {
    let locator = req_str(e, "locator", "evidence")?;
    if let Some(fid) = e.get("fact_id").and_then(Value::as_str)
        && !fid.is_empty()
    {
        Ok(format!("{fid} ({locator})"))
    } else {
        Ok(locator.to_string())
    }
}

fn finding_details(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (key, label) in [
        ("gap", "What is wrong or missing"),
        ("review_question", "Question for a lawyer"),
        ("not_applicable_reason", "Why it does not apply"),
    ] {
        let a = old.get(key).filter(|v| !v.is_null());
        let b = new.get(key).filter(|v| !v.is_null());
        if a != b {
            if is_truthy(a) && is_truthy(b) {
                out.push(format!(
                    "{label} changed: was {}, now {}",
                    py_repr(a),
                    py_repr(b)
                ));
            } else if is_truthy(b) {
                out.push(format!("{label}: {}", py_repr(b)));
            } else {
                out.push(format!("{label} no longer given (was {})", py_repr(a)));
            }
        }
    }
    fn opt_non_null<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
        m.get(k).filter(|v| !v.is_null())
    }
    if opt_non_null(old, "article") != opt_non_null(new, "article") {
        out.push(format!(
            "Article changed: was {}, now {}",
            py_str(opt_non_null(old, "article")),
            py_str(opt_non_null(new, "article"))
        ));
    }
    if opt_non_null(old, "citation_status") != opt_non_null(new, "citation_status") {
        out.push(format!(
            "Quote check changed: was {}, now {}",
            py_str(opt_non_null(old, "citation_status")),
            py_str(opt_non_null(new, "citation_status"))
        ));
    }
    if opt_non_null(old, "pack_signed_off") != opt_non_null(new, "pack_signed_off") {
        let state = if is_truthy(opt_non_null(new, "pack_signed_off")) {
            "signed off by a lawyer"
        } else {
            "not signed off"
        };
        out.push(format!("Rule is now {state}"));
    }
    let acc_a = old
        .get("accepted_risk")
        .and_then(Value::as_object)
        .and_then(|o| o.get("status"))
        .and_then(Value::as_str);
    let acc_b = new
        .get("accepted_risk")
        .and_then(Value::as_object)
        .and_then(|o| o.get("status"))
        .and_then(Value::as_str);
    if acc_a != acc_b {
        fn fmt_acc(s: Option<&str>) -> &str {
            match s {
                None => "none",
                Some("lapsed") => "lapsed (facts changed)",
                Some(other) => other,
            }
        }
        out.push(format!(
            "Accepted risk: was {}, now {}",
            fmt_acc(acc_a),
            fmt_acc(acc_b)
        ));
    }

    let mut old_ev: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    if let Some(ev_val) = old.get("evidence") {
        let arr = ev_val
            .as_array()
            .ok_or_else(|| "finding: 'evidence' must be an array".to_string())?;
        for item in arr {
            let obj = req_obj(item, "evidence")?;
            old_ev.insert(evidence_key(obj)?, obj);
        }
    }
    let mut new_ev: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    if let Some(ev_val) = new.get("evidence") {
        let arr = ev_val
            .as_array()
            .ok_or_else(|| "finding: 'evidence' must be an array".to_string())?;
        for item in arr {
            let obj = req_obj(item, "evidence")?;
            new_ev.insert(evidence_key(obj)?, obj);
        }
    }
    for k in new_ev.keys() {
        if !old_ev.contains_key(k) {
            out.push(format!("New evidence: {k}"));
        }
    }
    for k in old_ev.keys() {
        if !new_ev.contains_key(k) {
            out.push(format!("Evidence no longer used: {k}"));
        }
    }
    for (k, ev_o) in &old_ev {
        if let Some(ev_n) = new_ev.get(k) {
            let a = opt_non_null(ev_o, "confirmed_by");
            let b = opt_non_null(ev_n, "confirmed_by");
            if a != b {
                if is_truthy(b) && !is_truthy(a) {
                    out.push(format!("Now confirmed by {}: {k}", py_str(b)));
                } else if is_truthy(a) && !is_truthy(b) {
                    out.push(format!(
                        "No longer confirmed by a person (was {}): {k}",
                        py_str(a)
                    ));
                } else {
                    out.push(format!(
                        "Confirmed by {} (was {}): {k}",
                        py_str(b),
                        py_str(a)
                    ));
                }
            } else if opt_non_null(ev_o, "excerpt") != opt_non_null(ev_n, "excerpt") {
                out.push(format!("Evidence text changed: {k}"));
            }
        }
    }

    let mut old_checks: BTreeMap<String, String> = BTreeMap::new();
    if let Some(chk_val) = old.get("checks") {
        let arr = chk_val
            .as_array()
            .ok_or_else(|| "finding: 'checks' must be an array".to_string())?;
        for c in arr {
            let obj = req_obj(c, "check")?;
            old_checks.insert(
                req_str(obj, "id", "check")?.to_string(),
                req_str(obj, "outcome", "check")?.to_string(),
            );
        }
    }
    let mut new_checks: BTreeMap<String, String> = BTreeMap::new();
    if let Some(chk_val) = new.get("checks") {
        let arr = chk_val
            .as_array()
            .ok_or_else(|| "finding: 'checks' must be an array".to_string())?;
        for c in arr {
            let obj = req_obj(c, "check")?;
            new_checks.insert(
                req_str(obj, "id", "check")?.to_string(),
                req_str(obj, "outcome", "check")?.to_string(),
            );
        }
    }
    let all_cids: BTreeSet<&String> = old_checks.keys().chain(new_checks.keys()).collect();
    for cid in all_cids {
        let a = old_checks.get(cid).map(String::as_str);
        let b = new_checks.get(cid).map(String::as_str);
        if a != b {
            let was = a.filter(|s| !s.is_empty()).map_or("not asked", answer_word);
            let now = b.filter(|s| !s.is_empty()).map_or("not asked", answer_word);
            out.push(format!(
                "{} Was: {was}. Now: {now}.",
                core_data_rs::check_question(cid)
            ));
        }
    }
    Ok(out)
}

fn direction(old: Option<&str>, new: Option<&str>) -> &'static str {
    let Some(n) = new else {
        return "unknown";
    };
    let before = rank(old);
    let after = rank(Some(n));
    match after.cmp(&before) {
        std::cmp::Ordering::Greater => "worse",
        std::cmp::Ordering::Less => "better",
        std::cmp::Ordering::Equal => "same",
    }
}

fn change_kind(old: Option<&str>, new: Option<&str>) -> &'static str {
    match (old, new) {
        (None, Some("failed")) => "new_failure",
        (None, Some("needs_review")) => "new_review",
        (None, _) => "new_rule",
        (_, None) => "gone",
        (Some(o), Some(n)) if o == n => "details_changed",
        (_, Some("failed")) => "new_failure",
        (Some("failed"), _) => "no_longer_failed",
        (_, Some("needs_review")) => "new_review",
        (Some("needs_review"), _) => "review_settled",
        _ => "result_changed",
    }
}

fn coverage_diff(old: &Map<String, Value>, new: &Map<String, Value>) -> Result<Value, String> {
    let mut out = Map::new();
    for key in ["not_seen", "checks_not_run", "open_questions"] {
        let set_of = |cov: &Map<String, Value>| -> BTreeSet<String> {
            cov.get(key)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let a = set_of(old);
        let b = set_of(new);
        if a != b {
            let added: Vec<Value> = b.difference(&a).cloned().map(Value::String).collect();
            let removed: Vec<Value> = a.difference(&b).cloned().map(Value::String).collect();
            let mut m = Map::new();
            m.insert("added".to_string(), Value::Array(added));
            m.insert("removed".to_string(), Value::Array(removed));
            out.insert(key.to_string(), Value::Object(m));
        }
    }

    let spots_of =
        |cov: &Map<String, Value>| -> Result<BTreeMap<String, (String, BTreeSet<String>)>, String> {
            let mut map = BTreeMap::new();
            if let Some(arr) = cov.get("blind_spots").and_then(Value::as_array) {
                for item in arr {
                    let s = req_obj(item, "blind_spot")?;
                    let reader = req_str(s, "reader", "blind_spot")?.to_string();
                    let name = req_str(s, "name", "blind_spot")?.to_string();
                    let cannot: BTreeSet<String> = req_field(s, "cannot_see", "blind_spot")?
                        .as_array()
                        .ok_or_else(|| "blind_spot: 'cannot_see' must be an array".to_string())?
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect();
                    map.insert(reader, (name, cannot));
                }
            }
            Ok(map)
        };
    let sa = spots_of(old)?;
    let sb = spots_of(new)?;
    let all_readers: BTreeSet<&String> = sa.keys().chain(sb.keys()).collect();
    let mut readers = Vec::new();
    for reader in all_readers {
        match (sa.get(reader), sb.get(reader)) {
            (None, Some((name, _))) => {
                let mut m = Map::new();
                m.insert("reader".to_string(), Value::String(reader.clone()));
                m.insert("name".to_string(), Value::String(name.clone()));
                m.insert(
                    "change".to_string(),
                    Value::String("reader ran only in the new run".to_string()),
                );
                readers.push(Value::Object(m));
            }
            (Some((name, _)), None) => {
                let mut m = Map::new();
                m.insert("reader".to_string(), Value::String(reader.clone()));
                m.insert("name".to_string(), Value::String(name.clone()));
                m.insert(
                    "change".to_string(),
                    Value::String("reader did not run in the new run".to_string()),
                );
                readers.push(Value::Object(m));
            }
            (Some((_, ca)), Some((name, cb))) if ca != cb => {
                let mut m = Map::new();
                m.insert("reader".to_string(), Value::String(reader.clone()));
                m.insert("name".to_string(), Value::String(name.clone()));
                m.insert(
                    "change".to_string(),
                    Value::String("what it cannot see changed".to_string()),
                );
                m.insert(
                    "added".to_string(),
                    Value::Array(cb.difference(ca).cloned().map(Value::String).collect()),
                );
                m.insert(
                    "removed".to_string(),
                    Value::Array(ca.difference(cb).cloned().map(Value::String).collect()),
                );
                readers.push(Value::Object(m));
            }
            _ => {}
        }
    }
    if !readers.is_empty() {
        out.insert("blind_spots".to_string(), Value::Array(readers));
    }
    Ok(Value::Object(out))
}

fn side_summary(side: &RunSide) -> Value {
    let mut m = Map::new();
    m.insert("date".to_string(), Value::String(side.date.clone()));
    m.insert(
        "tool_version".to_string(),
        Value::String(side.tool_version.clone()),
    );
    m.insert(
        "inventory_hash".to_string(),
        Value::String(side.inventory_hash.clone()),
    );
    m.insert("system".to_string(), Value::Object(side.system.clone()));
    Value::Object(m)
}

/// Compare two validated Evidex JSON reports (`old`, then `new`).
pub fn diff_reports(old_val: &Value, new_val: &Value) -> Result<Value, String> {
    let old = req_obj(old_val, "old report")?;
    let new = req_obj(new_val, "new report")?;
    let a = run_side(old)?;
    let b = run_side(new)?;
    let mut notes: Vec<String> = Vec::new();

    let all_pids: BTreeSet<&String> = a.packs.keys().chain(b.packs.keys()).collect();
    let mut packs_out = Vec::new();
    for pid in all_pids {
        let pa = a.packs.get(pid);
        let pb = b.packs.get(pid);
        let mut p_changes = Vec::new();
        match (pa, pb) {
            (None, Some(_)) => {
                p_changes.push("law checked only in the new run".to_string());
            }
            (Some(_), None) => {
                p_changes.push("law not checked in the new run".to_string());
                notes.push(format!(
                    "{pid} was not checked in the new run, so its rules are listed as gone, not as fixed."
                ));
            }
            (Some(pa), Some(pb)) => {
                if pa.version_of_text != pb.version_of_text {
                    p_changes.push("different text of the law".to_string());
                    notes.push(format!(
                        "The two runs used different texts of {pid}: old {}, new {}. A row may have changed because the law or its rules changed, not the system.",
                        py_repr_str(&pa.version_of_text),
                        py_repr_str(&pb.version_of_text)
                    ));
                }
                if pa.sign_off_status != pb.sign_off_status {
                    p_changes.push(format!(
                        "sign-off: {} -> {}",
                        pa.sign_off_status, pb.sign_off_status
                    ));
                }
                if pa.currency_status != pb.currency_status {
                    fn cur_label(s: Option<&str>) -> &str {
                        s.filter(|v| !v.is_empty()).unwrap_or("not recorded")
                    }
                    p_changes.push(format!(
                        "pack up to date: {} -> {}",
                        cur_label(pa.currency_status.as_deref()),
                        cur_label(pb.currency_status.as_deref())
                    ));
                }
            }
            (None, None) => {}
        }
        let mut entry = Map::new();
        entry.insert("id".to_string(), Value::String(pid.clone()));
        entry.insert("old".to_string(), pa.map_or(Value::Null, PackSide::to_json));
        entry.insert("new".to_string(), pb.map_or(Value::Null, PackSide::to_json));
        entry.insert(
            "changes".to_string(),
            Value::Array(p_changes.into_iter().map(Value::String).collect()),
        );
        packs_out.push(Value::Object(entry));
    }

    if a.tool_version != b.tool_version {
        notes.push(format!(
            "The runs used different versions of Evidex ({} and {}). Some changes may come from the tool, not the system.",
            a.tool_version, b.tool_version
        ));
    }
    let name_a = a.system.get("name").and_then(Value::as_str);
    let name_b = b.system.get("name").and_then(Value::as_str);
    if name_a != name_b {
        notes.push(format!(
            "These reports are about different systems: {} and {}.",
            py_repr(a.system.get("name")),
            py_repr(b.system.get("name"))
        ));
    }
    if a.date > b.date {
        notes.push(format!(
            "The old report ({}) is dated after the new one ({}). Check that the files are in the right order: old first, then new.",
            a.date, b.date
        ));
    }

    let mut old_scope: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for s_val in req_field(old, "scope_decisions", "old report")?
        .as_array()
        .ok_or_else(|| "old report: 'scope_decisions' must be an array".to_string())?
    {
        let s = req_obj(s_val, "scope_decision")?;
        old_scope.insert(req_str(s, "pack", "scope_decision")?.to_string(), s);
    }
    let mut new_scope: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for s_val in req_field(new, "scope_decisions", "new report")?
        .as_array()
        .ok_or_else(|| "new report: 'scope_decisions' must be an array".to_string())?
    {
        let s = req_obj(s_val, "scope_decision")?;
        new_scope.insert(req_str(s, "pack", "scope_decision")?.to_string(), s);
    }
    let mut scope_changes = Vec::new();
    for (pid, so) in &old_scope {
        if let Some(sn) = new_scope.get(pid)
            && so.get("applies") != sn.get("applies")
        {
            let mut m = Map::new();
            m.insert("pack".to_string(), Value::String(pid.clone()));
            m.insert(
                "old".to_string(),
                so.get("applies").cloned().unwrap_or(Value::Null),
            );
            m.insert(
                "new".to_string(),
                sn.get("applies").cloned().unwrap_or(Value::Null),
            );
            m.insert(
                "reason".to_string(),
                sn.get("reason").cloned().unwrap_or(Value::Null),
            );
            scope_changes.push(Value::Object(m));
        }
    }

    let mut old_rows: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for f_val in req_field(old, "findings", "old report")?
        .as_array()
        .ok_or_else(|| "old report: 'findings' must be an array".to_string())?
    {
        let f = req_obj(f_val, "finding")?;
        old_rows.insert(req_str(f, "rule_id", "finding")?.to_string(), f);
    }
    let mut new_rows: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    for f_val in req_field(new, "findings", "new report")?
        .as_array()
        .ok_or_else(|| "new report: 'findings' must be an array".to_string())?
    {
        let f = req_obj(f_val, "finding")?;
        new_rows.insert(req_str(f, "rule_id", "finding")?.to_string(), f);
    }
    if let Some(renames_val) = new.get("renamed_rules")
        && !renames_val.is_null()
    {
        let renames = renames_val
            .as_array()
            .ok_or_else(|| "new report: 'renamed_rules' must be an array".to_string())?;
        for r_val in renames {
            let r = req_obj(r_val, "renamed_rule")?;
            let old_id = req_str(r, "from", "renamed_rule")?;
            let new_id = req_str(r, "to", "renamed_rule")?;
            if old_rows.contains_key(old_id)
                && !new_rows.contains_key(old_id)
                && new_rows.contains_key(new_id)
                && !old_rows.contains_key(new_id)
                && let Some(row) = old_rows.remove(old_id)
            {
                let r_date = req_str(r, "date", "renamed_rule")?;
                old_rows.insert(new_id.to_string(), row);
                notes.push(format!(
                    "Rule {old_id} was renamed to {new_id} on {r_date}; the two rows are compared as one rule."
                ));
            }
        }
    }

    let all_rids: BTreeSet<String> = old_rows.keys().chain(new_rows.keys()).cloned().collect();
    let mut changes: Vec<Value> = Vec::new();
    let mut unchanged: u64 = 0;
    let mut counts: BTreeMap<&str, u64> = CHANGE_KEYS.iter().map(|&k| (k, 0)).collect();
    let mut worse_count: u64 = 0;

    for rid in all_rids {
        let fo = old_rows.get(&rid).copied();
        let fn_row = new_rows.get(&rid).copied();
        let ro = fo.and_then(|f| opt_str_val(f.get("result")));
        let rn = fn_row.and_then(|f| opt_str_val(f.get("result")));
        let details = match (fo, fn_row) {
            (Some(fo), Some(fn_row)) => finding_details(fo, fn_row)?,
            _ => Vec::new(),
        };
        if fo.is_some() && fn_row.is_some() && ro == rn && details.is_empty() {
            unchanged += 1;
            continue;
        }
        let row = fn_row
            .or(fo)
            .ok_or_else(|| "internal error: missing row".to_string())?;
        let ck = change_kind(ro, rn);
        let dir = direction(ro, rn);
        if let Some(c) = counts.get_mut(ck) {
            *c += 1;
        }
        if dir == "worse" {
            worse_count += 1;
        }

        let mut item = Map::new();
        item.insert("rule_id".to_string(), Value::String(rid.clone()));
        item.insert(
            "law".to_string(),
            row.get("law").cloned().unwrap_or(Value::Null),
        );
        item.insert(
            "article".to_string(),
            row.get("article").cloned().unwrap_or(Value::Null),
        );
        item.insert(
            "core_obligation".to_string(),
            row.get("core_obligation").cloned().unwrap_or(Value::Null),
        );
        item.insert("change".to_string(), Value::String(ck.to_string()));
        item.insert("direction".to_string(), Value::String(dir.to_string()));
        item.insert(
            "old_result".to_string(),
            ro.map_or(Value::Null, |s| Value::String(s.to_string())),
        );
        item.insert(
            "new_result".to_string(),
            rn.map_or(Value::Null, |s| Value::String(s.to_string())),
        );
        item.insert(
            "details".to_string(),
            Value::Array(details.into_iter().map(Value::String).collect()),
        );
        if let Some(fn_row) = fn_row
            && is_truthy(fn_row.get("gap"))
        {
            item.insert(
                "gap".to_string(),
                fn_row.get("gap").cloned().unwrap_or(Value::Null),
            );
        }
        if let Some(fo) = fo
            && is_truthy(fo.get("gap"))
            && ro == Some("failed")
            && rn != Some("failed")
        {
            item.insert(
                "old_gap".to_string(),
                fo.get("gap").cloned().unwrap_or(Value::Null),
            );
        }
        if let Some(fn_row) = fn_row
            && is_truthy(fn_row.get("review_question"))
            && rn == Some("needs_review")
        {
            item.insert(
                "review_question".to_string(),
                fn_row
                    .get("review_question")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        if rn.is_none() {
            let prefix = rid.split('/').next().unwrap_or(&rid);
            let why = if b.packs.contains_key(prefix) {
                "the rule is no longer in the rule pack"
            } else {
                "the law was not checked"
            };
            item.insert("why_gone".to_string(), Value::String(why.to_string()));
        }
        changes.push(Value::Object(item));
    }

    let same_inv = a.inventory_hash == b.inventory_hash;
    if !changes.is_empty() && same_inv {
        notes.push(
            "The inventory is the same in both runs, so every change comes from the rule pack, the tool or the run date, not from the system."
                .to_string(),
        );
    }

    let cov_old = req_obj(req_field(old, "coverage", "old report")?, "coverage")?;
    let cov_new = req_obj(req_field(new, "coverage", "new report")?, "coverage")?;
    let coverage = coverage_diff(cov_old, cov_new)?;

    let sum_old = req_obj(
        req_field(old, "summary_by_law", "old report")?,
        "summary_by_law",
    )?;
    let sum_new = req_obj(
        req_field(new, "summary_by_law", "new report")?,
        "summary_by_law",
    )?;
    let all_laws: BTreeSet<&String> = sum_old.keys().chain(sum_new.keys()).collect();
    let mut summary = Map::new();
    for law in all_laws {
        let mut pair = Map::new();
        pair.insert(
            "old".to_string(),
            sum_old.get(law).cloned().unwrap_or(Value::Null),
        );
        pair.insert(
            "new".to_string(),
            sum_new.get(law).cloned().unwrap_or(Value::Null),
        );
        summary.insert(law.clone(), Value::Object(pair));
    }

    let mut counts_map = Map::new();
    for &k in CHANGE_KEYS {
        counts_map.insert(k.to_string(), Value::Number(Number::from(counts[k])));
    }

    let mut out = Map::new();
    out.insert(
        "diff_version".to_string(),
        Value::Number(Number::from(DIFF_VERSION)),
    );
    out.insert("old".to_string(), side_summary(&a));
    out.insert("new".to_string(), side_summary(&b));
    out.insert("same_inventory".to_string(), Value::Bool(same_inv));
    out.insert(
        "notes".to_string(),
        Value::Array(notes.into_iter().map(Value::String).collect()),
    );
    out.insert("packs".to_string(), Value::Array(packs_out));
    out.insert("scope_changes".to_string(), Value::Array(scope_changes));
    out.insert("findings".to_string(), Value::Array(changes));
    out.insert(
        "unchanged_rules".to_string(),
        Value::Number(Number::from(unchanged)),
    );
    out.insert("counts".to_string(), Value::Object(counts_map));
    out.insert(
        "worse".to_string(),
        Value::Number(Number::from(worse_count)),
    );
    out.insert("coverage".to_string(), coverage);
    out.insert("summary_by_law".to_string(), Value::Object(summary));
    Ok(Value::Object(out))
}

pub fn has_changes(diff: &Value) -> bool {
    let Some(d) = diff.as_object() else {
        return false;
    };
    is_truthy(d.get("findings"))
        || is_truthy(d.get("scope_changes"))
        || is_truthy(d.get("coverage"))
        || d.get("packs")
            .and_then(Value::as_array)
            .is_some_and(|ps| ps.iter().any(|p| is_truthy(p.get("changes"))))
}

pub fn should_fail(diff: &Value, fail_on: Option<&str>) -> Result<bool, String> {
    let Some(mode) = fail_on else {
        return Ok(false);
    };
    let get_count = |path: &str| {
        diff.get("counts")
            .and_then(|c| c.get(path))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    match mode {
        "new-failures" => Ok(get_count("new_failure") > 0),
        "worse" => Ok(diff.get("worse").and_then(Value::as_u64).unwrap_or(0) > 0),
        "any-change" => Ok(has_changes(diff)),
        other => Err(format!(
            "unknown --fail-on value {}; use one of {}",
            py_repr_str(other),
            FAIL_ON.join(", ")
        )),
    }
}

pub fn headline(diff: &Value) -> String {
    if !has_changes(diff) {
        return "No changes between the two reports.".to_string();
    }
    let counts = diff.get("counts").and_then(Value::as_object);
    let get = |k: &str| {
        counts
            .and_then(|c| c.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let mut parts = vec![
        format!("{} rule(s) now fail", get("new_failure")),
        format!("{} no longer fail", get("no_longer_failed")),
        format!("{} now need review", get("new_review")),
    ];
    let rest: u64 = counts
        .map(|c| {
            c.iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "new_failure" | "no_longer_failed" | "new_review"
                    )
                })
                .filter_map(|(_, v)| v.as_u64())
                .sum()
        })
        .unwrap_or(0);
    if rest > 0 {
        parts.push(format!("{rest} other change(s)"));
    }
    format!("{}.", parts.join(", "))
}

fn row_line(c: &Map<String, Value>) -> String {
    let old_r = opt_str_val(c.get("old_result"));
    let new_r = opt_str_val(c.get("new_result"));
    let mv = if opt_str_val(c.get("change")) == Some("details_changed") {
        result_word(new_r).to_string()
    } else {
        format!("{} -> {}", result_word(old_r), result_word(new_r))
    };
    format!(
        "{} (Art {}): {mv}",
        py_str(c.get("rule_id")),
        py_str(c.get("article"))
    )
}

fn row_extra(c: &Map<String, Value>) -> Vec<String> {
    let mut lines = Vec::new();
    let details: Vec<&str> = c
        .get("details")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let said = details.join(" ");
    let change = opt_str_val(c.get("change")).unwrap_or("");
    if matches!(change, "new_failure" | "result_changed")
        && let Some(gap) = opt_str_val(c.get("gap")).filter(|s| !s.is_empty())
        && !said.contains(gap)
    {
        lines.push(format!("What is wrong: {gap}"));
    }
    let old_gap = opt_str_val(c.get("old_gap")).filter(|s| !s.is_empty());
    if let Some(og) = old_gap {
        lines.push(format!("Was wrong: {og}"));
    }
    if change == "new_review"
        && let Some(rq) = opt_str_val(c.get("review_question")).filter(|s| !s.is_empty())
        && !said.contains(rq)
    {
        lines.push(format!("Question for a lawyer: {rq}"));
    }
    if let Some(why) = opt_str_val(c.get("why_gone")).filter(|s| !s.is_empty()) {
        lines.push(format!("Why: {why}"));
    }
    let suffix = old_gap.map(|og| format!("(was {})", py_repr_str(og)));
    for d in details {
        if let Some(ref sfx) = suffix
            && d.ends_with(sfx)
        {
            continue;
        }
        lines.push(d.to_string());
    }
    lines
}

fn format_counts(c: Option<&Value>) -> String {
    let Some(obj) = c.and_then(Value::as_object).filter(|m| !m.is_empty()) else {
        return "not checked".to_string();
    };
    let g = |k: &str| obj.get(k).and_then(Value::as_i64).unwrap_or(0);
    format!(
        "{} / {} / {} / {}",
        g("failed"),
        g("needs_review"),
        g("passed"),
        g("not_applicable")
    )
}

fn system_name(side: &Value) -> String {
    match side.get("system").and_then(|s| s.get("name")) {
        None => "system".to_string(),
        Some(v) => py_str(Some(v)),
    }
}

pub fn to_text(diff: &Value) -> String {
    let o = &diff["old"];
    let n = &diff["new"];
    let mut lines = vec![
        format!(
            "Comparing {} on {} (old) with {} on {} (new).",
            system_name(o),
            py_str(o.get("date")),
            system_name(n),
            py_str(n.get("date"))
        ),
        headline(diff),
        if is_truthy(diff.get("same_inventory")) {
            "Inventory: the same in both runs.".to_string()
        } else {
            "Inventory: changed between the runs.".to_string()
        },
    ];
    if let Some(notes) = diff.get("notes").and_then(Value::as_array) {
        for note in notes {
            lines.push(format!("note: {}", py_str(Some(note))));
        }
    }
    if let Some(packs) = diff.get("packs").and_then(Value::as_array) {
        for p in packs {
            if let Some(ch) = p.get("changes").and_then(Value::as_array)
                && !ch.is_empty()
            {
                let joined: Vec<String> = ch.iter().map(|v| py_str(Some(v))).collect();
                lines.push(format!(
                    "Law {}: {}",
                    py_str(p.get("id")),
                    joined.join("; ")
                ));
            }
        }
    }
    if let Some(scopes) = diff.get("scope_changes").and_then(Value::as_array) {
        for s in scopes {
            lines.push(format!(
                "Law {} applies: {} -> {} ({})",
                py_str(s.get("pack")),
                py_str(s.get("old")),
                py_str(s.get("new")),
                py_str(s.get("reason"))
            ));
        }
    }
    let findings = diff.get("findings").and_then(Value::as_array);
    for &(kind, title) in SECTIONS {
        let rows: Vec<&Map<String, Value>> = findings
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|c| opt_str_val(c.get("change")) == Some(kind))
            .collect();
        if rows.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("{title}:"));
        for c in rows {
            lines.push(format!("  {}", row_line(c)));
            for x in row_extra(c) {
                lines.push(format!("      {x}"));
            }
        }
    }
    if let Some(cov) = diff.get("coverage").and_then(Value::as_object)
        && !cov.is_empty()
    {
        lines.push(String::new());
        lines.push("What the runs could not see:".to_string());
        for (key, label) in [
            ("not_seen", "not looked at"),
            ("checks_not_run", "check not run"),
            ("open_questions", "open question"),
        ] {
            if let Some(sub) = cov.get(key).and_then(Value::as_object) {
                if let Some(added) = sub.get("added").and_then(Value::as_array) {
                    for x in added {
                        lines.push(format!("  + {label}: {}", py_str(Some(x))));
                    }
                }
                if let Some(removed) = sub.get("removed").and_then(Value::as_array) {
                    for x in removed {
                        lines.push(format!("  - {label}: {}", py_str(Some(x))));
                    }
                }
            }
        }
        if let Some(readers) = cov.get("blind_spots").and_then(Value::as_array) {
            for r in readers {
                lines.push(format!(
                    "  {}: {}",
                    py_str(r.get("name")),
                    py_str(r.get("change"))
                ));
                if let Some(added) = r.get("added").and_then(Value::as_array) {
                    for x in added {
                        lines.push(format!("    + cannot see: {}", py_str(Some(x))));
                    }
                }
                if let Some(removed) = r.get("removed").and_then(Value::as_array) {
                    for x in removed {
                        lines.push(format!("    - cannot see: {}", py_str(Some(x))));
                    }
                }
            }
        }
    }
    lines.push(String::new());
    lines.push("Counts by law (failed / needs review / passed / does not apply):".to_string());
    if let Some(summary) = diff.get("summary_by_law").and_then(Value::as_object) {
        for (law, s) in summary {
            lines.push(format!(
                "  {law}: {} -> {}",
                format_counts(s.get("old")),
                format_counts(s.get("new"))
            ));
        }
    }
    lines.push(format!(
        "Rules with no change: {}.",
        diff.get("unchanged_rules")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    ));
    format!("{}\n", lines.join("\n"))
}

pub fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' => {
                out.push('\\');
                out.push(ch);
            }
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn code_md(text: &str) -> String {
    let s = text.replace(['\r', '\n'], " ");
    if s.is_empty() {
        return String::new();
    }
    let mut longest = 0usize;
    let mut run = 0usize;
    for ch in s.chars() {
        if ch == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with(['`', ' ']) || s.ends_with(['`', ' ']) {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{s}{pad}{fence}")
}

pub fn to_markdown(diff: &Value) -> String {
    let o = &diff["old"];
    let n = &diff["new"];
    let mut lines = vec![
        "## Evidex: what changed".to_string(),
        String::new(),
        format!(
            "{} on {} (old) compared with {} on {} (new). **{}**",
            md_escape(&system_name(o)),
            md_escape(&py_str(o.get("date"))),
            md_escape(&system_name(n)),
            md_escape(&py_str(n.get("date"))),
            md_escape(&headline(diff))
        ),
        String::new(),
        format!(
            "Inventory: {}",
            if is_truthy(diff.get("same_inventory")) {
                "the same in both runs."
            } else {
                "changed between the runs."
            }
        ),
    ];
    if let Some(notes) = diff.get("notes").and_then(Value::as_array) {
        for note in notes {
            lines.push(format!("> **Note:** {}", md_escape(&py_str(Some(note)))));
        }
    }
    if let Some(packs) = diff.get("packs").and_then(Value::as_array) {
        for p in packs {
            if let Some(ch) = p.get("changes").and_then(Value::as_array)
                && !ch.is_empty()
            {
                let joined: Vec<String> = ch.iter().map(|v| py_str(Some(v))).collect();
                lines.push(format!(
                    "- Law {}: {}",
                    code_md(&py_str(p.get("id"))),
                    md_escape(&joined.join("; "))
                ));
            }
        }
    }
    if let Some(scopes) = diff.get("scope_changes").and_then(Value::as_array) {
        for s in scopes {
            lines.push(format!(
                "- Law {} applies: {} → {}",
                code_md(&py_str(s.get("pack"))),
                md_escape(&py_str(s.get("old"))),
                md_escape(&py_str(s.get("new")))
            ));
        }
    }
    let findings = diff.get("findings").and_then(Value::as_array);
    for &(kind, title) in SECTIONS {
        let rows: Vec<&Map<String, Value>> = findings
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .filter(|c| opt_str_val(c.get("change")) == Some(kind))
            .collect();
        if rows.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("### {title}"));
        lines.push(String::new());
        for c in rows {
            lines.push(format!("- {}", md_escape(&row_line(c))));
            for x in row_extra(c) {
                lines.push(format!("  - {}", md_escape(&x)));
            }
        }
    }
    if let Some(cov) = diff.get("coverage").and_then(Value::as_object)
        && !cov.is_empty()
    {
        lines.push(String::new());
        lines.push("### What the runs could not see".to_string());
        lines.push(String::new());
        for (key, val) in cov {
            if key == "blind_spots" {
                if let Some(readers) = val.as_array() {
                    for r in readers {
                        lines.push(format!(
                            "- {}: {}",
                            md_escape(&py_str(r.get("name"))),
                            md_escape(&py_str(r.get("change")))
                        ));
                    }
                }
                continue;
            }
            if let Some(added) = val.get("added").and_then(Value::as_array) {
                for x in added {
                    lines.push(format!(
                        "- added ({}): {}",
                        md_escape(key),
                        md_escape(&py_str(Some(x)))
                    ));
                }
            }
            if let Some(removed) = val.get("removed").and_then(Value::as_array) {
                for x in removed {
                    lines.push(format!(
                        "- removed ({}): {}",
                        md_escape(key),
                        md_escape(&py_str(Some(x)))
                    ));
                }
            }
        }
    }
    lines.push(String::new());
    lines.push("| Law | Old | New |".to_string());
    lines.push("|---|---|---|".to_string());
    if let Some(summary) = diff.get("summary_by_law").and_then(Value::as_object) {
        for (law, s) in summary {
            lines.push(format!(
                "| {} | {} | {} |",
                md_escape(law),
                format_counts(s.get("old")),
                format_counts(s.get("new"))
            ));
        }
    }
    lines.push(String::new());
    lines.push(
        "Counts are failed / needs review / passed / does not apply. This is evidence for a person to review, not legal advice."
            .to_string(),
    );
    format!("{}\n", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_report(date: &str, result: &str, outcome: &str) -> Value {
        json!({
            "run": {
                "date": date,
                "tool_version": "0.1.0.dev0",
                "inventory_hash": "sha256:aaa",
                "packs": [{"id": "eu-gdpr", "version_of_text": "2016", "sign_off_status": "not_signed_off"}]
            },
            "system": {"name": "HireFlow", "version": "1.0"},
            "scope_decisions": [{"pack": "eu-gdpr", "applies": "yes", "reason": "EU users"}],
            "findings": [{
                "rule_id": "eu-gdpr/A32",
                "law": "eu-gdpr",
                "article": "32",
                "core_obligation": "security",
                "citation_status": "official_text",
                "pack_signed_off": false,
                "result": result,
                "gap": if result == "failed" { json!("No deletion") } else { json!(null) },
                "evidence": [{"locator": "app.py:1", "fact_id": "f1", "confirmed_by": "DPO"}],
                "checks": [{"id": "dsr.deletion_reaches_all_stores", "outcome": outcome}]
            }],
            "coverage": {"not_seen": [], "blind_spots": []},
            "summary_by_law": {"eu-gdpr": {"failed": if result == "failed" { 1 } else { 0 }, "needs_review": 0, "passed": if result == "passed" { 1 } else { 0 }, "not_applicable": 0}}
        })
    }

    #[test]
    fn detects_new_failure_and_uses_core_data_rs_check_question() {
        let old = sample_report("2026-12-01", "passed", "found");
        let new = sample_report("2026-12-25", "failed", "missing");
        let d = diff_reports(&old, &new).unwrap();
        assert_eq!(d["counts"]["new_failure"], 1);
        assert_eq!(d["worse"], 1);
        assert!(should_fail(&d, Some("new-failures")).unwrap());
        assert!(should_fail(&d, Some("worse")).unwrap());
        assert!(should_fail(&d, Some("any-change")).unwrap());
        assert!(!should_fail(&d, None).unwrap());
        assert!(should_fail(&d, Some("invalid")).is_err());
        let details = d["findings"][0]["details"].as_array().unwrap();
        let expected_q = core_data_rs::check_question("dsr.deletion_reaches_all_stores");
        assert!(
            details
                .iter()
                .any(|s| s.as_str().unwrap().starts_with(expected_q)
                    && s.as_str().unwrap().ends_with("Was: Yes. Now: No.")),
            "unexpected details: {details:?}"
        );
        assert!(to_text(&d).contains("Now failing:"));
        assert!(to_markdown(&d).contains("### Now failing"));
    }

    #[test]
    fn identical_reports_have_no_changes() {
        let r = sample_report("2026-12-25", "passed", "found");
        let d = diff_reports(&r, &r).unwrap();
        assert!(!has_changes(&d));
        assert_eq!(headline(&d), "No changes between the two reports.");
        assert!(!should_fail(&d, Some("any-change")).unwrap());
    }

    #[test]
    fn markdown_and_code_span_escaping() {
        assert_eq!(md_escape("a|b<c>\n*d*"), "a\\|b\\<c\\> \\*d\\*");
        assert_eq!(code_md("eu`gdpr"), "``eu`gdpr``");
        assert_eq!(code_md("`edge`"), "`` `edge` ``");
        assert_eq!(code_md(""), "");
    }

    #[test]
    fn py_repr_escapes_non_printable_unicode() {
        assert_eq!(py_repr_str("a\u{00a0}b"), "'a\\xa0b'");
        assert_eq!(py_repr_str("a\u{00ad}b"), "'a\\xadb'");
        assert_eq!(py_repr_str("a\u{200b}b"), "'a\\u200bb'");
        assert_eq!(py_repr_str("a\u{202e}b"), "'a\\u202eb'");
        assert_eq!(py_repr_str("a\u{feff}b"), "'a\\ufeffb'");
        assert_eq!(py_repr_str("it's"), "\"it's\"");
        assert_eq!(py_repr_str("it's \"ok\""), "'it\\'s \"ok\"'");
    }

    #[test]
    fn handles_missing_vs_null_unused_rename_and_empty_fields() {
        let mut old = sample_report("2026-12-01", "passed", "found");
        old["findings"][0]
            .as_object_mut()
            .unwrap()
            .remove("article");
        old["findings"][0]
            .as_object_mut()
            .unwrap()
            .remove("citation_status");
        old["findings"][0]
            .as_object_mut()
            .unwrap()
            .remove("pack_signed_off");
        old["run"]["packs"][0]["currency"] = json!({"status": ""});
        old["system"]["name"] = Value::Null;
        old["summary_by_law"]["eu-gdpr"] = json!({});

        let mut new = sample_report("2026-12-02", "passed", "found");
        new["findings"][0]["article"] = Value::Null;
        new["findings"][0]["citation_status"] = Value::Null;
        new["findings"][0]["pack_signed_off"] = Value::Null;
        new["findings"][0]["evidence"][0]["excerpt"] = Value::Null;
        new["run"]["packs"][0]["currency"] = json!({"status": "current"});
        new["renamed_rules"] = json!([{"from": "eu-gdpr/UNUSED", "to": "eu-gdpr/OTHER"}]);
        new["system"]["name"] = Value::Null;
        new["summary_by_law"]["eu-gdpr"] = json!({});

        let d = diff_reports(&old, &new).unwrap();
        assert!(d["findings"].as_array().unwrap().is_empty());
        assert_eq!(
            d["packs"][0]["changes"][0],
            "pack up to date: not recorded -> current"
        );
        let text = to_text(&d);
        assert!(text.contains("Comparing None on 2026-12-01 (old) with None on 2026-12-02 (new)."));
        assert!(text.contains("eu-gdpr: not checked -> not checked"));

        // Invalid null evidence/checks or non-array renamed_rules error cleanly.
        let mut bad_ev = sample_report("2026-12-01", "passed", "found");
        bad_ev["findings"][0]["evidence"] = Value::Null;
        assert!(diff_reports(&bad_ev, &sample_report("2026-12-02", "passed", "found")).is_err());

        let mut bad_renames = sample_report("2026-12-02", "passed", "found");
        bad_renames["renamed_rules"] = json!("oops");
        assert!(
            diff_reports(
                &sample_report("2026-12-01", "passed", "found"),
                &bad_renames
            )
            .is_err()
        );
    }
}
