//! Periodic duties mirroring src/evidex/duties.py.

use serde_json::{Map, Value};

use crate::date::{Date, parse_date_iso, today};
use crate::records::{Result, date, items, known, read_record_file, record_error, text};

pub const FMT_KEY: &str = "evidex_duties";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "duties", "notes"];
pub const DUTY_KEYS: &[&str] = &[
    "id",
    "title",
    "every_days",
    "basis",
    "law",
    "article",
    "since",
    "owner",
    "done",
];
pub const ACT_KEYS: &[&str] = &["date", "by", "evidence", "note"];
pub const STATES: &[&str] = &["on_time", "gapped", "overdue", "unknown"];

fn words(state: &str) -> &'static str {
    match state {
        "on_time" => "on time",
        "gapped" => "not late now, but done late before",
        "overdue" => "overdue",
        _ => "unknown: no act that can be counted is logged",
    }
}

#[derive(Clone, Debug)]
pub struct Act {
    pub on: Date,
    pub by: Option<String>,
    pub evidence: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Duty {
    pub id: String,
    pub title: String,
    pub every_days: i64,
    pub basis: String,
    pub law: Option<String>,
    pub article: Option<String>,
    pub since: Option<Date>,
    pub owner: Option<String>,
    pub done: Vec<Act>,
}

#[derive(Clone, Debug)]
pub struct DutiesDoc {
    pub duties: Vec<Duty>,
    pub path: String,
}

pub fn load_duties(path: &std::path::Path) -> Result<DutiesDoc> {
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    known(&doc, TOP_KEYS, &where_)?;
    let mut out: Vec<Duty> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, d) in items(&doc, "duties", &where_)?.iter().enumerate() {
        let at = format!("{where_}: duties[{i}]");
        known(d, DUTY_KEYS, &at)?;
        let did = text(d, "id", &at, true)?.unwrap();
        if !seen.insert(did.clone()) {
            return record_error(format!("{at}: duty {did} is listed twice"));
        }
        let every_val = d.get("every_days");
        let every = match every_val {
            Some(Value::Number(n)) if n.is_f64() => {
                return record_error(format!(
                    "{at}: every_days: give a whole number of days, 1 or more"
                ));
            }
            Some(Value::Number(n)) if n.is_i64() => n.as_i64().unwrap(),
            Some(Value::Number(n)) if n.is_u64() => {
                let Some(value) = n.as_u64().filter(|u| *u <= i64::MAX as u64) else {
                    return Err(crate::records::Error::Fallback);
                };
                value as i64
            }
            Some(Value::Number(_)) => return Err(crate::records::Error::Fallback),
            _ => {
                return record_error(format!(
                    "{at}: every_days: give a whole number of days, 1 or more"
                ));
            }
        };
        if every < 1 {
            return record_error(format!(
                "{at}: every_days: give a whole number of days, 1 or more"
            ));
        }
        let mut acts: Vec<Act> = Vec::new();
        for (j, a) in items(d, "done", &at)?.iter().enumerate() {
            let aw = format!("{at}: done[{j}]");
            known(a, ACT_KEYS, &aw)?;
            let on = date(a, "date", &aw, true)?.unwrap();
            let by = text(a, "by", &aw, false)?;
            let evidence = text(a, "evidence", &aw, false)?;
            acts.push(Act { on, by, evidence });
        }
        acts.sort_by_key(|a| a.on);
        out.push(Duty {
            id: did,
            title: text(d, "title", &at, true)?.unwrap(),
            every_days: every,
            basis: text(d, "basis", &at, true)?.unwrap(),
            law: text(d, "law", &at, false)?,
            article: text(d, "article", &at, false)?,
            since: date(d, "since", &at, false)?,
            owner: text(d, "owner", &at, false)?,
            done: acts,
        });
    }
    if out.is_empty() {
        return record_error(format!("{where_}: duties: the file lists no duty"));
    }
    Ok(DutiesDoc {
        duties: out,
        path: where_,
    })
}

fn opt_string(value: &Option<String>) -> Value {
    match value {
        Some(s) => Value::String(s.clone()),
        None => Value::Null,
    }
}

#[allow(clippy::too_many_arguments)]
fn say(
    duty: &Duty,
    state: &str,
    last: Option<Date>,
    due: Option<Date>,
    longest: Option<i64>,
    no_person: usize,
    future: usize,
    on: Date,
) -> String {
    let mut out = format!("{}: {}", duty.title, words(state));
    if state == "overdue" && last.is_none() {
        let since = duty.since.unwrap_or(on);
        if let Some(due) = due {
            out.push_str(&format!(
                "; no act is logged since it started on {}, and the first was due by {} ({} days late)",
                since.isoformat(),
                due.isoformat(),
                on.days_since(due)
            ));
        }
    } else if state == "overdue" {
        let last = last.unwrap_or(on);
        if let Some(due) = due {
            out.push_str(&format!(
                "; last done {}, due again by {} ({} days late)",
                last.isoformat(),
                due.isoformat(),
                on.days_since(due)
            ));
        }
    } else if (state == "on_time" || state == "gapped")
        && let (Some(last), Some(due)) = (last, due)
    {
        out.push_str(&format!(
            "; last done {}, due again by {}",
            last.isoformat(),
            due.isoformat()
        ));
    }
    if state == "gapped" {
        out.push_str(&format!(
            "; the longest gap was {} days against a period of {}",
            longest.unwrap_or(0),
            duty.every_days
        ));
    }
    let mut left: Vec<String> = Vec::new();
    if no_person > 0 {
        left.push(format!("{no_person} with no person named"));
    }
    if future > 0 {
        left.push(format!("{future} dated after {}", on.isoformat()));
    }
    if !left.is_empty() {
        out.push_str(&format!(". Left out: {}", left.join(" and ")));
    }
    out.push('.');
    out
}

pub fn check_duty(duty: &Duty, on: Date) -> Result<Value> {
    let counted: Vec<&Act> = duty
        .done
        .iter()
        .filter(|a| a.by.is_some() && a.on <= on)
        .collect();
    let no_person = duty.done.iter().filter(|a| a.by.is_none()).count();
    let future = duty
        .done
        .iter()
        .filter(|a| a.by.is_some() && a.on > on)
        .count();
    let mut last: Option<Date> = None;
    let due: Option<Date>;
    let mut longest: Option<i64> = None;
    let state: &str;
    if counted.is_empty() {
        let initial_due = match duty.since {
            Some(since) => Some(
                since
                    .add_days(duty.every_days)
                    .ok_or(crate::records::Error::Fallback)?,
            ),
            None => None,
        };
        if initial_due.is_some_and(|d| on > d) {
            due = initial_due;
            state = "overdue";
        } else {
            due = None;
            state = "unknown";
        }
    } else {
        let days: Vec<Date> = counted.iter().map(|a| a.on).collect();
        let mut starts: Vec<Date> = Vec::new();
        if let Some(since) = duty.since
            && since < days[0]
        {
            starts.push(since);
        }
        starts.extend(days.iter().copied());
        let gaps: Vec<i64> = starts.windows(2).map(|w| w[1].days_since(w[0])).collect();
        let last_day = *days.last().unwrap();
        last = Some(last_day);
        due = Some(
            last_day
                .add_days(duty.every_days)
                .ok_or(crate::records::Error::Fallback)?,
        );
        longest = gaps.iter().copied().max();
        if due.is_some_and(|d| on > d) {
            state = "overdue";
        } else if gaps.iter().any(|g| *g > duty.every_days) {
            state = "gapped";
        } else {
            state = "on_time";
        }
    }
    let text = say(duty, state, last, due, longest, no_person, future, on);
    let mut row = Map::new();
    row.insert("id".into(), Value::String(duty.id.clone()));
    row.insert("title".into(), Value::String(duty.title.clone()));
    row.insert("every_days".into(), Value::from(duty.every_days));
    row.insert("basis".into(), Value::String(duty.basis.clone()));
    row.insert("law".into(), opt_string(&duty.law));
    row.insert("article".into(), opt_string(&duty.article));
    row.insert("owner".into(), opt_string(&duty.owner));
    row.insert("acts_counted".into(), Value::from(counted.len()));
    row.insert("left_out_no_person".into(), Value::from(no_person));
    row.insert("left_out_after_check_date".into(), Value::from(future));
    row.insert("checked_on".into(), Value::String(on.isoformat()));
    row.insert("state".into(), Value::String(state.to_string()));
    row.insert(
        "last_done".into(),
        last.map(|d| Value::String(d.isoformat()))
            .unwrap_or(Value::Null),
    );
    row.insert(
        "next_due".into(),
        due.map(|d| Value::String(d.isoformat()))
            .unwrap_or(Value::Null),
    );
    row.insert(
        "longest_gap_days".into(),
        longest.map(Value::from).unwrap_or(Value::Null),
    );
    row.insert("text".into(), Value::String(text));
    Ok(Value::Object(row))
}

pub fn check_duties(doc: &DutiesDoc, on: Option<Date>) -> Result<Vec<Value>> {
    let on = on.unwrap_or_else(today);
    doc.duties.iter().map(|d| check_duty(d, on)).collect()
}

pub fn apply_duties(report: &mut Value, doc: &DutiesDoc, on: Option<Date>) -> Result<()> {
    let when = match on {
        Some(d) => d,
        None => {
            let run_date = report
                .get("run")
                .and_then(|r| r.get("date"))
                .and_then(Value::as_str)
                .unwrap_or("");
            parse_date_iso(run_date).ok_or(crate::records::Error::Fallback)?
        }
    };
    let rows = check_duties(doc, Some(when))?;
    if let Some(obj) = report.as_object_mut() {
        obj.insert("periodic_duties".into(), Value::Array(rows));
    }
    Ok(())
}
