//! Breach clock mirroring src/evidex/breach_clock.py.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value};

use crate::canon::sha256_of;
use crate::date::{Date, Moment, parse_date_iso, parse_moment, round2};
use crate::records::{
    Result, fallback, items, known, normalize_path, read_record_file, record_error, text,
    value_py_str,
};

pub const FMT_KEY: &str = "evidex_incident";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "id", "title", "events", "readiness", "notes"];
pub const EVENT_KEYS: &[&str] = &["kind", "at", "by", "confirmed_by", "note"];
pub const KINDS: &[&str] = &[
    "detected",
    "aware",
    "contained",
    "notified_regulator",
    "notified_people",
    "decided_no_notice",
];
pub const READINESS_KEYS: &[&str] = &["contact", "runbook", "last_tested", "test_every_days"];
pub const NOTE: &str = "A measurement of hours between recorded events, not legal advice. Whether a notice is needed, and whether a later one is justified, is for a lawyer to decide.";

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: String,
    pub at: Option<Moment>,
    pub confirmed_by: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Incident {
    pub id: String,
    pub title: Value,
    pub events: Vec<Event>,
    pub readiness: Option<Map<String, Value>>,
    pub path: String,
}

fn raw_at_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "none".to_string(),
        Some(v) => value_py_str(v).trim().to_lowercase(),
    }
}

pub fn load_incident(path: &Path) -> Result<Incident> {
    let path_buf = normalize_path(path);
    let path = path_buf.as_path();
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_)?;
    let id = text(&doc, "id", &where_, true)?.unwrap();
    let mut events = Vec::new();
    for (idx, e) in items(&doc, "events", &where_)?.iter().enumerate() {
        let n = idx + 1;
        let at_ = format!("{where_}: events[{n}]");
        known(e, EVENT_KEYS, &at_)?;
        let kind = e
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !KINDS.contains(&kind.as_str()) {
            return record_error(format!("{at_}: kind: use one of {}", KINDS.join(", ")));
        }
        let raw = raw_at_text(e.get("at"));
        let when = if matches!(raw.as_str(), "unknown" | "none" | "") {
            None
        } else {
            let text_at = match e.get("at") {
                None | Some(Value::Null) => String::new(),
                Some(v) => value_py_str(v),
            };
            let Some((moment, offset)) = parse_moment(&text_at) else {
                return fallback();
            };
            if offset.is_none() {
                return fallback();
            }
            Some(moment)
        };
        let _by = text(e, "by", &at_, false)?;
        let confirmed_by = text(e, "confirmed_by", &at_, false)?;
        let _note = text(e, "note", &at_, false)?;
        events.push(Event {
            kind,
            at: when,
            confirmed_by,
        });
    }
    if let Some(readiness) = doc.get("readiness")
        && !readiness.is_null()
        && !readiness.is_object()
    {
        return record_error(format!(
            "{where_}: readiness: give contact, runbook and last_tested"
        ));
    }
    let readiness = match doc.get("readiness").and_then(Value::as_object) {
        Some(r) if !r.is_empty() => {
            known(r, READINESS_KEYS, &format!("{where_}: readiness"))?;
            if let Some(every) = r.get("test_every_days")
                && !every.is_null()
            {
                let valid = match every {
                    Value::Number(n) if !n.is_f64() => {
                        n.as_i64().is_some_and(|v| v >= 1) || n.as_u64().is_some_and(|v| v >= 1)
                    }
                    Value::Number(_) => false,
                    _ => false,
                };
                if !valid {
                    return record_error(format!(
                        "{where_}: readiness: test_every_days: give a whole number of days, 1 or more"
                    ));
                }
            }
            Some(r.clone())
        }
        _ => None,
    };
    Ok(Incident {
        id,
        title: doc.get("title").cloned().unwrap_or(Value::Null),
        events,
        readiness,
        path: where_,
    })
}

pub fn clock_definition(pack: &Value, to: &str) -> Option<Value> {
    let regime = pack.get("regime").and_then(Value::as_object);
    let fact = regime
        .and_then(|r| r.get("breach_notification"))
        .and_then(Value::as_object)
        .and_then(|b| b.get(&format!("to_{to}")))
        .and_then(Value::as_object);
    let fact = fact?;
    if fact.is_empty() {
        return None;
    }
    let mut out = Map::new();
    out.insert(
        "pack".into(),
        pack.get("pack")
            .and_then(|p| p.get("id"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "version_of_text".into(),
        pack.get("pack")
            .and_then(|p| p.get("version_of_text"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert("notice_to".into(), Value::String(to.to_string()));
    let start = fact
        .get("clock_starts")
        .filter(|v| crate::records::is_truthy_pub(v))
        .cloned()
        .unwrap_or_else(|| Value::String("aware".into()));
    out.insert("start_event".into(), start);
    out.insert(
        "stop_event".into(),
        Value::String(
            if to == "regulator" {
                "notified_regulator"
            } else {
                "notified_people"
            }
            .into(),
        ),
    );
    for key in ["deadline_hours", "required", "citation"] {
        out.insert(key.into(), fact.get(key).cloned().unwrap_or(Value::Null));
    }
    Some(Value::Object(out))
}

fn hours_between(a: Moment, b: Moment) -> f64 {
    let diff = (b.instant_micros() - a.instant_micros()) as f64;
    round2(diff / 3_600_000_000.0)
}

pub fn run_clock(incident: &Incident, definition: &Value, as_of: Moment) -> Result<Value> {
    let mut out = Map::new();
    let get = |k: &str| definition.get(k).cloned().unwrap_or(Value::Null);
    out.insert("pack".into(), get("pack"));
    out.insert("notice_to".into(), get("notice_to"));
    out.insert("deadline_hours".into(), get("deadline_hours"));
    let sha = sha256_of(definition);
    out.insert("clock_definition_sha256".into(), Value::String(sha));
    out.insert("start_event".into(), get("start_event"));
    out.insert("stop_event".into(), get("stop_event"));
    let mut problems: Vec<Value> = Vec::new();
    out.insert("problems".into(), Value::Array(Vec::new()));
    let start_kind = definition
        .get("start_event")
        .and_then(Value::as_str)
        .unwrap_or("");
    let stop_kind = definition
        .get("stop_event")
        .and_then(Value::as_str)
        .unwrap_or("");
    let notice_to = definition
        .get("notice_to")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pack_id = definition.get("pack").and_then(Value::as_str).unwrap_or("");
    let starts: Vec<&Event> = incident
        .events
        .iter()
        .filter(|e| e.kind == start_kind)
        .collect();
    let stops: Vec<&Event> = incident
        .events
        .iter()
        .filter(|e| e.kind == stop_kind)
        .collect();
    let deadline_val = definition
        .get("deadline_hours")
        .cloned()
        .unwrap_or(Value::Null);
    if deadline_val.is_null() {
        out.insert("state".into(), Value::String("source_incomplete".into()));
        problems.push(Value::String(format!(
            "The pack {pack_id} records no deadline in hours for notice to the {notice_to}, so there is nothing to count against."
        )));
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    if starts.is_empty() {
        out.insert("state".into(), Value::String("source_incomplete".into()));
        problems.push(Value::String(format!(
            "The incident file has no {start_kind} event, so the clock has no start."
        )));
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    let mut unresolved: Vec<&Event> = starts.to_vec();
    unresolved.extend(stops.iter().copied());
    let unresolved: Vec<&Event> = unresolved.into_iter().filter(|e| e.at.is_none()).collect();
    if !unresolved.is_empty() {
        out.insert("state".into(), Value::String("events_unresolved".into()));
        for e in unresolved {
            problems.push(Value::String(format!(
                "The {} event has no time yet (at: unknown).",
                e.kind
            )));
        }
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    for group in [&starts, &stops] {
        let times: BTreeSet<Moment> = group.iter().filter_map(|e| e.at).collect();
        if times.len() > 1 {
            out.insert("state".into(), Value::String("events_unresolved".into()));
            let joined = times
                .iter()
                .map(|t| t.isoformat())
                .collect::<Vec<_>>()
                .join(", ");
            problems.push(Value::String(format!(
                "The {} event is recorded {} times with different times ({}); a person must say which holds.",
                group[0].kind,
                group.len(),
                joined
            )));
            out.insert("problems".into(), Value::Array(problems));
            return Ok(Value::Object(out));
        }
    }
    let start = starts[0];
    let start_at = start.at.unwrap();
    if start.confirmed_by.is_none() {
        out.insert("state".into(), Value::String("source_incomplete".into()));
        problems.push(Value::String(format!(
            "Nobody is recorded as confirming the {} time (confirmed_by), so the start of the clock is not confirmed.",
            start.kind
        )));
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    if start_kind == "aware" {
        let detected: Vec<Moment> = incident
            .events
            .iter()
            .filter(|e| e.kind == "detected" && e.at.is_some())
            .filter_map(|e| e.at)
            .collect();
        if let Some(min) = detected.iter().min()
            && *min > start_at
        {
            out.insert("state".into(), Value::String("events_reversed".into()));
            problems.push(Value::String(
                "The organisation is recorded as aware before the breach was first detected."
                    .into(),
            ));
            out.insert("problems".into(), Value::Array(problems));
            return Ok(Value::Object(out));
        }
    }
    let stop = stops.first().copied();
    if let Some(stop) = stop
        && stop.at.unwrap() < start_at
    {
        out.insert("state".into(), Value::String("events_reversed".into()));
        problems.push(Value::String(format!(
            "The {} event is before the {} event.",
            stop.kind, start.kind
        )));
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    if as_of < start_at && stop.is_none() {
        out.insert("state".into(), Value::String("events_reversed".into()));
        problems.push(Value::String(
            "The time asked about (--as-of) is before the clock starts.".into(),
        ));
        out.insert("problems".into(), Value::Array(problems));
        return Ok(Value::Object(out));
    }
    let deadline_hours = deadline_val.as_f64().unwrap_or(0.0);
    let Some(deadline) = start_at.add_seconds(deadline_hours * 3600.0) else {
        return fallback();
    };
    let end = stop.and_then(|s| s.at).unwrap_or(as_of);
    out.insert("state".into(), Value::String("computed".into()));
    out.insert("started_at".into(), Value::String(start_at.isoformat()));
    out.insert(
        "confirmed_by".into(),
        Value::String(start.confirmed_by.clone().unwrap_or_default()),
    );
    out.insert(
        "stopped_at".into(),
        stop.and_then(|s| s.at)
            .map(|m| Value::String(m.isoformat()))
            .unwrap_or(Value::Null),
    );
    out.insert("deadline_at".into(), Value::String(deadline.isoformat()));
    let elapsed = hours_between(start_at, end);
    out.insert("elapsed_hours".into(), Value::from(elapsed));
    if let Some(stop) = stop {
        let stop_at = stop.at.unwrap();
        let met = stop_at <= deadline;
        out.insert("met".into(), Value::Bool(met));
        out.insert(
            "summary".into(),
            Value::String(format!(
                "Notice to the {notice_to} {} hours after {}: {} the {} hours.",
                yaml_rs::py::py_float(hours_between(start_at, stop_at)),
                start.kind,
                if met { "within" } else { "after" },
                value_py_str(&deadline_val)
            )),
        );
    } else {
        out.insert("met".into(), Value::Null);
        let left = hours_between(as_of, deadline);
        out.insert("hours_left".into(), Value::from(left));
        let summary = if left >= 0.0 {
            format!(
                "No notice to the {notice_to} recorded yet; {} hours left.",
                yaml_rs::py::py_float(left)
            )
        } else {
            format!(
                "No notice to the {notice_to} recorded, and the {} hours passed {} hours ago.",
                value_py_str(&deadline_val),
                yaml_rs::py::py_float(-left)
            )
        };
        out.insert("summary".into(), Value::String(summary));
    }
    if incident
        .events
        .iter()
        .any(|e| e.kind == "decided_no_notice")
    {
        problems.push(Value::String(
            "A decision that no notice is needed is recorded; whether that holds is for a lawyer."
                .into(),
        ));
        out.insert("problems".into(), Value::Array(problems));
    }
    Ok(Value::Object(out))
}

fn readiness(incident: &Incident, on: Date) -> Option<Value> {
    let r = incident.readiness.as_ref()?;
    if r.is_empty() {
        return None;
    }
    let mut out = Map::new();
    let contact = r
        .get("contact")
        .filter(|v| crate::records::is_truthy_pub(v))
        .map(value_py_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    out.insert(
        "contact".into(),
        Value::String(
            if contact.is_empty() {
                "missing"
            } else {
                "found"
            }
            .into(),
        ),
    );
    let book = r
        .get("runbook")
        .filter(|v| crate::records::is_truthy_pub(v))
        .map(value_py_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let runbook_state = if book.is_empty() {
        "missing"
    } else {
        let base = Path::new(&incident.path);
        let base = if base.is_absolute() {
            base.parent().map(Path::to_path_buf).unwrap_or_default()
        } else {
            std::env::current_dir()
                .unwrap_or_default()
                .join(base)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()
        };
        if base.join(&book).is_file() {
            "found"
        } else {
            "unclear"
        }
    };
    out.insert("runbook".into(), Value::String(runbook_state.into()));
    let every = r
        .get("test_every_days")
        .filter(|v| crate::records::is_truthy_pub(v))
        .and_then(|v| v.as_i64().or_else(|| v.as_u64().map(|u| u as i64)))
        .unwrap_or(365);
    let last = r.get("last_tested");
    let tested_state = match last {
        None | Some(Value::Null) => "missing",
        Some(v) if !crate::records::is_truthy_pub(v) => "missing",
        Some(v) => match parse_date_iso(&value_py_str(v)) {
            None => "unclear",
            Some(day) => {
                let diff = on.days_since(day);
                if (0..=every).contains(&diff) {
                    "found"
                } else {
                    "unclear"
                }
            }
        },
    };
    out.insert("last_tested".into(), Value::String(tested_state.into()));
    out.insert(
        "note".into(),
        Value::String(format!(
            "found: present; missing: not recorded; unclear: named but not found next to the incident file, or not tested in the last {every} days."
        )),
    );
    Some(Value::Object(out))
}

pub fn breach_clock(incident: &Incident, packs: &[Value], as_of: Option<Moment>) -> Result<Value> {
    let as_of = as_of.unwrap_or_else(crate::date::now_utc_moment);
    let mut clocks = Vec::new();
    for p in packs {
        for to in ["regulator", "people"] {
            if let Some(def) = clock_definition(p, to) {
                clocks.push(run_clock(incident, &def, as_of)?);
            }
        }
    }
    let mut out = Map::new();
    out.insert(
        "format".into(),
        Value::String("evidex-breach-clock/1".into()),
    );
    out.insert("incident".into(), Value::String(incident.id.clone()));
    out.insert("title".into(), incident.title.clone());
    out.insert("as_of".into(), Value::String(as_of.isoformat()));
    out.insert("clocks".into(), Value::Array(clocks));
    out.insert(
        "readiness".into(),
        readiness(incident, as_of.date).unwrap_or(Value::Null),
    );
    out.insert("note".into(), Value::String(NOTE.into()));
    Ok(Value::Object(out))
}

pub fn to_text(result: &Value) -> String {
    let incident = result.get("incident").and_then(Value::as_str).unwrap_or("");
    let title = result.get("title").and_then(Value::as_str);
    let mut lines = vec![format!(
        "Breach clock for {incident}{}",
        title.map(|t| format!(": {t}")).unwrap_or_default()
    )];
    lines.push(format!(
        "As of {}. {}",
        result.get("as_of").and_then(Value::as_str).unwrap_or(""),
        result.get("note").and_then(Value::as_str).unwrap_or("")
    ));
    if let Some(clocks) = result.get("clocks").and_then(Value::as_array) {
        for c in clocks {
            let head = format!(
                "{}, notice to the {}",
                c.get("pack").and_then(Value::as_str).unwrap_or(""),
                c.get("notice_to").and_then(Value::as_str).unwrap_or("")
            );
            let state = c.get("state").and_then(Value::as_str).unwrap_or("");
            if state == "computed" {
                lines.push(format!(
                    "- {head}: {}",
                    c.get("summary").and_then(Value::as_str).unwrap_or("")
                ));
                if let Some(problems) = c.get("problems").and_then(Value::as_array) {
                    for p in problems {
                        lines.push(format!("  note: {}", p.as_str().unwrap_or("")));
                    }
                }
            } else {
                let problems = c
                    .get("problems")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|x| x.as_str().unwrap_or("").to_string())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                lines.push(format!("- {head}: {}. {problems}", state.replace('_', " ")));
            }
        }
    }
    if let Some(r) = result.get("readiness").and_then(Value::as_object) {
        lines.push(format!(
            "Readiness: contact {}, runbook {}, last tested {}.",
            r.get("contact").and_then(Value::as_str).unwrap_or(""),
            r.get("runbook").and_then(Value::as_str).unwrap_or(""),
            r.get("last_tested").and_then(Value::as_str).unwrap_or("")
        ));
    }
    lines.join("\n") + "\n"
}
