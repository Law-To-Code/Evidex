//! Rule-pack loading, currency, law status, and regime comparison,
//! mirroring `src/evidex/packs/{__init__,currency,law_status,regime}.py`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use record_files_rs::date::{Date, parse_date_iso};
use serde_json::{Map, Value, json};
use validation_rs::pack::{PackOutcome, validate_pack_path};
use yaml_rs::load_document;

pub const DEFAULT_MAX_SOURCE_AGE_DAYS: i64 = 180;
pub const ENDS_SOON_DAYS: i64 = 90;

pub const OUT_OF_DATE: &str = "out_of_date";
pub const NOTICE: &str = "notice";
pub const CURRENT: &str = "current";

pub const DRAFT_REASON: &str = "This pack is built on a draft law, which may change before it is adopted, so nothing can pass against it. Read this row as where the system stands against the draft text.";

pub const REGIME_FACTS: &[(&str, &str)] = &[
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

pub fn right_name(key: &str) -> &str {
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

pub fn status_words(verified: &str) -> &str {
    match verified {
        "official_text" => "checked against the official text",
        "unofficial_translation" => "checked against an unofficial translation",
        "text_extraction" => "compared by a computer, not yet by a person",
        "unverified" => "not yet checked by a lawyer",
        other => other,
    }
}

pub fn load_pack(path: &Path) -> Result<Value, String> {
    match validate_pack_path(path) {
        PackOutcome::Valid => load_document(path).map_err(|e| e.to_string()),
        PackOutcome::Problems(errors) => {
            let mut msg = format!("rule pack: {} problem(s)", errors.len());
            for err in errors {
                msg.push_str("\n  - ");
                msg.push_str(&err);
            }
            Err(msg)
        }
        PackOutcome::Fallback => {
            Err("rule pack: could not be validated against the rule-pack schema".to_string())
        }
    }
}

pub fn is_signed_off(pack: &Value) -> bool {
    pack.get("pack")
        .and_then(|p| p.get("sign_off"))
        .is_some_and(|v| !v.is_null())
}

pub fn rego_path(pack: &Value, pack_path: &Path) -> Result<Option<PathBuf>, String> {
    let name = match pack
        .get("pack")
        .and_then(|p| p.get("rego"))
        .and_then(Value::as_str)
    {
        Some(n) if !n.is_empty() => n,
        _ => return Ok(None),
    };
    let np = Path::new(name);
    if np.file_name().and_then(|f| f.to_str()) != Some(name) || name == "." || name == ".." {
        return Err(format!(
            "pack.rego must be a file name in the pack's folder, got {}",
            yaml_rs::py::py_repr_str(name)
        ));
    }
    Ok(Some(
        pack_path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(name),
    ))
}

fn parse_day(v: Option<&Value>) -> Option<Date> {
    match v {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => parse_date_iso(s),
        Some(other) => {
            let s = yaml_rs::py::py_str(other);
            if s.is_empty() {
                None
            } else {
                parse_date_iso(&s)
            }
        }
    }
}

fn days_between(a: Date, b: Date) -> i64 {
    // a - b in days
    let ta = time::Date::from_calendar_date(
        a.year,
        time::Month::try_from(a.month as u8).unwrap_or(time::Month::January),
        a.day as u8,
    );
    let tb = time::Date::from_calendar_date(
        b.year,
        time::Month::try_from(b.month as u8).unwrap_or(time::Month::January),
        b.day as u8,
    );
    match (ta, tb) {
        (Ok(da), Ok(db)) => (da - db).whole_days(),
        _ => 0,
    }
}

pub fn newest_retrieval(pack: &Value) -> Option<Date> {
    pack.get("pack")
        .and_then(|p| p.get("sources"))
        .and_then(Value::as_array)?
        .iter()
        .filter_map(|s| parse_day(s.get("retrieved_on")))
        .max()
}

pub fn max_source_age(pack: &Value, override_days: Option<i64>) -> i64 {
    if let Some(d) = override_days {
        return d;
    }
    match pack
        .get("pack")
        .and_then(|p| p.get("review_every_days"))
        .and_then(Value::as_i64)
    {
        Some(d) if d != 0 => d,
        _ => DEFAULT_MAX_SOURCE_AGE_DAYS,
    }
}

fn warn(level: &str, code: &str, message: String) -> Value {
    json!({
        "level": level,
        "code": code,
        "message": message,
    })
}

pub fn pack_currency(pack: &Value, on: Date, max_age_days: Option<i64>, others: &[Value]) -> Value {
    let meta = pack.get("pack").and_then(Value::as_object);
    let pid = meta
        .and_then(|m| m.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let limit = max_source_age(pack, max_age_days);
    let mut warnings: Vec<Value> = Vec::new();

    let newest = newest_retrieval(pack);
    match newest {
        None => warnings.push(warn(
            OUT_OF_DATE,
            "source_date_unknown",
            format!(
                "No source of {pid} says when it was read, so nobody can tell how old the copy of the law is."
            ),
        )),
        Some(n) => {
            let age = days_between(on, n);
            let plural = if limit == 1 { "" } else { "s" };
            if age > limit {
                warnings.push(warn(
                    OUT_OF_DATE,
                    "source_old",
                    format!(
                        "The law text in {pid} was last read on {}, {age} days before {}, which is more than the {limit} day{plural} allowed. Check the law for changes and read its sources again.",
                        n.isoformat(),
                        on.isoformat()
                    ),
                ));
            }
        }
    }

    if let Some(end) = parse_day(meta.and_then(|m| m.get("effective_to"))) {
        let days_left = days_between(end, on);
        if days_left < 0 {
            warnings.push(warn(
                OUT_OF_DATE,
                "no_longer_in_force",
                format!(
                    "{pid} stopped applying on {}. Use the pack for the version in force.",
                    end.isoformat()
                ),
            ));
        } else if days_left <= ENDS_SOON_DAYS {
            warnings.push(warn(
                NOTICE,
                "ends_soon",
                format!(
                    "{pid} stops applying on {}, in {days_left} days. A newer pack will be needed from then.",
                    end.isoformat()
                ),
            ));
        }
    }

    if let Some(changes) = meta
        .and_then(|m| m.get("known_changes"))
        .and_then(Value::as_array)
    {
        for change in changes {
            let when = parse_day(change.get("effective_from"));
            let what = change.get("summary").and_then(Value::as_str).unwrap_or("");
            let status = change.get("status").and_then(Value::as_str).unwrap_or("");
            if status == "adopted" {
                if let Some(w) = when
                    && w <= on
                {
                    warnings.push(warn(
                        OUT_OF_DATE,
                        "change_in_force",
                        format!(
                            "A change to the law has applied since {} and {pid} does not include it yet: {what}",
                            w.isoformat()
                        ),
                    ));
                } else {
                    let since =
                        when.map_or_else(String::new, |w| format!(" from {}", w.isoformat()));
                    warnings.push(warn(
                        NOTICE,
                        "change_coming",
                        format!("A change to the law is adopted and applies{since}: {what}"),
                    ));
                }
            } else {
                let note = parse_day(change.get("checked_on")).map_or_else(String::new, |c| {
                    format!(" (status last checked {})", c.isoformat())
                });
                warnings.push(warn(
                    NOTICE,
                    "change_proposed",
                    format!("A change to the law is proposed, not law yet{note}: {what}"),
                ));
            }
        }
    }

    let mine = parse_day(meta.and_then(|m| m.get("effective_from")));
    for other in others {
        let om = other.get("pack").and_then(Value::as_object);
        if om.and_then(|m| m.get("id")).and_then(Value::as_str) != Some(pid) {
            continue;
        }
        let Some(start) = parse_day(om.and_then(|m| m.get("effective_from"))) else {
            continue;
        };
        if let Some(m) = mine
            && start <= m
        {
            continue;
        }
        let (level, code, verb) = if start <= on {
            (OUT_OF_DATE, "newer_version_in_force", "has applied since")
        } else {
            (NOTICE, "newer_version", "applies from")
        };
        let vot = om
            .and_then(|m| m.get("version_of_text"))
            .and_then(Value::as_str)
            .unwrap_or("version not named");
        warnings.push(warn(
            level,
            code,
            format!(
                "A newer version of {pid} {verb} {} ({vot}).",
                start.isoformat()
            ),
        ));
    }

    let has_out = warnings
        .iter()
        .any(|w| w.get("level").and_then(Value::as_str) == Some(OUT_OF_DATE));
    let status = if has_out {
        OUT_OF_DATE
    } else if !warnings.is_empty() {
        NOTICE
    } else {
        CURRENT
    };

    json!({
        "status": status,
        "checked_on": on.isoformat(),
        "newest_source_read_on": newest.map(|d| Value::String(d.isoformat())).unwrap_or(Value::Null),
        "max_source_age_days": limit,
        "warnings": warnings,
    })
}

pub fn other_versions(pack_path: &Path) -> Vec<Value> {
    let parent = match pack_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mine = fs::canonicalize(pack_path).ok();
    let mut entries: Vec<PathBuf> = fs::read_dir(parent)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("yaml"))
        .collect();
    entries.sort();
    let mut found = Vec::new();
    for candidate in entries {
        if mine
            .as_ref()
            .is_some_and(|m| fs::canonicalize(&candidate).ok().as_ref() == Some(m))
        {
            continue;
        }
        if let Ok(p) = load_pack(&candidate) {
            found.push(p);
        }
    }
    found
}

pub fn summary_line(pack_id: &str, currency: &Value) -> String {
    let status = currency.get("status").and_then(Value::as_str).unwrap_or("");
    if status == CURRENT {
        let read = currency
            .get("newest_source_read_on")
            .and_then(Value::as_str)
            .unwrap_or("None");
        let days = currency
            .get("max_source_age_days")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        return format!(
            "{pack_id}: current (law text read on {read}; check again within {days} days)"
        );
    }
    let word = if status == OUT_OF_DATE {
        "OUT OF DATE"
    } else {
        "note"
    };
    let msgs: Vec<&str> = currency
        .get("warnings")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|w| w.get("message").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    format!("{pack_id}: {word}: {}", msgs.join(" "))
}

pub fn is_draft(pack: &Value) -> bool {
    pack.get("pack")
        .and_then(|p| p.get("law_status"))
        .and_then(|ls| ls.get("status"))
        .and_then(Value::as_str)
        == Some("draft")
}

pub fn law_status(pack: &Value, on: Date) -> Value {
    let raw = match pack
        .get("pack")
        .and_then(|p| p.get("law_status"))
        .and_then(Value::as_object)
    {
        Some(m) => m,
        None => {
            return json!({
                "status": "not_recorded",
                "plain": "The pack does not say whether its law is a draft or in force; it is read as in force.",
            });
        }
    };
    let mut status = raw
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let adopted = parse_day(raw.get("adopted_on"));
    let applies = parse_day(raw.get("applies_from"));
    let repealed = parse_day(raw.get("repealed_on"));

    let mut out = Map::new();
    out.insert("status".into(), Value::String(status.clone()));
    if let Some(d) = adopted {
        out.insert("adopted_on".into(), Value::String(d.isoformat()));
    }
    if let Some(d) = applies {
        out.insert("applies_from".into(), Value::String(d.isoformat()));
    }
    if let Some(d) = repealed {
        out.insert("repealed_on".into(), Value::String(d.isoformat()));
    }

    let plain = if status == "draft" {
        "A draft law, not adopted yet. Nothing can pass against a draft; failures are against the draft text.".to_string()
    } else if let Some(r) = repealed
        && r <= on
    {
        status = "repealed".to_string();
        out.insert("status".into(), Value::String(status));
        format!("Repealed on {}.", r.isoformat())
    } else if let Some(a) = applies
        && on < a
    {
        let on_part = adopted.map_or_else(String::new, |d| format!(" on {}", d.isoformat()));
        let mut s = format!(
            "Adopted{on_part}, but it applies only from {}. The results show where the system stands before then.",
            a.isoformat()
        );
        if let Some(r) = repealed {
            s.push_str(&format!(" It is repealed from {}.", r.isoformat()));
        }
        s
    } else if let Some(r) = repealed {
        if status == "repealed" {
            out.insert("status".into(), Value::String("in_force".to_string()));
        }
        format!("Still applies, but it is repealed from {}.", r.isoformat())
    } else if status == "repealed" {
        "Repealed.".to_string()
    } else {
        let since = applies.map_or_else(String::new, |a| format!(" since {}", a.isoformat()));
        let mut s = format!("In force and applying{since}.");
        if status == "enacted" {
            s.push_str(" The pack still calls it enacted; check that the pack is up to date.");
        }
        s
    };

    out.insert("plain".into(), Value::String(plain));
    Value::Object(out)
}

pub fn article_ref(citation: &Value) -> String {
    let art = citation
        .get("article")
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    let where_ = format!("Art {art}");
    let clause = citation
        .get("clause")
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    if clause.is_empty() {
        return where_;
    }
    let digits_len = clause.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len > 0 && clause.as_bytes().get(digits_len) == Some(&b'(') {
        let head = &clause[..digits_len];
        let rest = &clause[digits_len..];
        format!("{where_}({head}){rest}")
    } else {
        format!("{where_}({clause})")
    }
}

pub fn cite(citation: &Value) -> String {
    let v = citation
        .get("verified")
        .and_then(Value::as_str)
        .unwrap_or("");
    format!("{}, {}", article_ref(citation), status_words(v))
}

fn get_dotted<'a>(mut value: &'a Value, key: &str) -> Option<&'a Value> {
    for part in key.split('.') {
        value = value.as_object()?.get(part)?;
    }
    if value.is_null() { None } else { Some(value) }
}

pub fn fact_lines(regime: Option<&Value>) -> Vec<(String, String)> {
    let Some(reg) = regime.filter(|v| v.is_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(key, label) in REGIME_FACTS {
        let Some(value) = get_dotted(reg, key) else {
            continue;
        };
        if key == "jurisdiction" {
            out.push((label.to_string(), yaml_rs::py::py_str(value)));
        } else if key == "subject_rights" {
            let arr = value.as_array().map(Vec::as_slice).unwrap_or(&[]);
            let mut parts = Vec::with_capacity(arr.len());
            let mut statuses = BTreeSet::new();
            for r in arr {
                let rk = r.get("right").and_then(Value::as_str).unwrap_or("");
                let cit = r.get("citation").unwrap_or(&Value::Null);
                let v = cit.get("verified").and_then(Value::as_str).unwrap_or("");
                statuses.insert(v.to_string());
                parts.push(format!("{} ({})", right_name(rk), article_ref(cit)));
            }
            let note = if statuses.len() == 1 {
                match statuses.iter().next().map(String::as_str) {
                    Some("official_text") => "checked against the official text",
                    Some("unofficial_translation") => "checked against an unofficial translation",
                    Some("text_extraction") => "compared by a computer, not yet by a person",
                    Some("unverified") => "not yet checked by a lawyer",
                    _ => "",
                }
            } else {
                "citations checked to different levels"
            };
            out.push((label.to_string(), format!("{}; {note}", parts.join(", "))));
        } else {
            let summary = value.get("summary").and_then(Value::as_str).unwrap_or("");
            let cit = value.get("citation").unwrap_or(&Value::Null);
            out.push((label.to_string(), format!("{summary} ({})", cite(cit))));
        }
    }
    out
}

pub fn regime_summary(pack: &Value) -> Option<Value> {
    let r = pack.get("regime")?;
    if r.is_null() || !yaml_rs::py::is_truthy(r) {
        None
    } else {
        Some(r.clone())
    }
}

pub fn compare_text(packs: &[Value]) -> String {
    let mut lines = vec![
        "Facts about each law, from the rule packs. These are summaries, not quotes and not legal advice.".to_string(),
    ];
    let missing: Vec<&str> = packs
        .iter()
        .filter(|p| regime_summary(p).is_none())
        .filter_map(|p| {
            p.get("pack")
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
        })
        .collect();
    for &(_key, label) in REGIME_FACTS {
        let mut rows = Vec::new();
        for p in packs {
            let pid = p
                .get("pack")
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let reg = regime_summary(p);
            if let Some(reg) = reg {
                let facts = fact_lines(Some(&reg));
                if let Some((_, text)) = facts.iter().find(|(l, _)| l == label) {
                    rows.push(format!("  {pid}: {text}"));
                } else {
                    rows.push(format!("  {pid}: not recorded in the pack"));
                }
            }
        }
        if !rows.is_empty() {
            lines.push(String::new());
            lines.push(label.to_string());
            lines.extend(rows);
        }
    }
    if !missing.is_empty() {
        lines.push(String::new());
        lines.push(format!("No facts recorded for: {}", missing.join(", ")));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}
