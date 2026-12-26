//! Fix-plan records mirroring src/evidex/plan.py.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use caseless::default_case_fold_str;
use serde_json::{Map, Value};
use yaml_rs::PathSegment;
use yaml_rs::py::{is_truthy, py_space};

use crate::acceptances::with_ids;
use crate::date::{Date, parse_date_iso};
use crate::records::{
    Error, Result, date, fallback, known, read_record_file, record_error, text, value_py_str,
    write_yaml, write_yaml_with_aliases,
};
use crate::renames::resolve;

pub const FMT_KEY: &str = "evidex_plan";
pub const FORMAT: i64 = 1;
pub const TOP_KEYS: &[&str] = &[FMT_KEY, "system", "updated_on", "updated_from", "items"];
pub const ITEM_KEYS: &[&str] = &[
    "id",
    "rule",
    "title",
    "state",
    "result",
    "owner",
    "reviewer",
    "due",
    "opened_on",
    "closed_on",
    "closed_by",
    "accepted_until",
    "history",
];
pub const STATES: &[&str] = &["open", "closed", "reopened"];
pub const OPEN_RESULTS: &[&str] = &["failed", "needs_review"];
pub const DONE_RESULTS: &[&str] = &["passed", "not_applicable"];
pub const MARKER: &str = "<!-- evidex-plan-item: {id} -->";

pub type AliasPath = Vec<PathSegment>;
pub type AliasGroup = Vec<AliasPath>;
pub type AliasGroups = Vec<AliasGroup>;

pub const CSV_COLUMNS: &[&str] = &[
    "id",
    "rule",
    "title",
    "state",
    "result",
    "owner",
    "reviewer",
    "due",
    "overdue",
    "accepted_until",
    "opened_on",
    "closed_on",
    "last_event",
];

pub const HEADER: &str = "# Fix plan kept by `evidex plan update`. Fill in owner, reviewer (a different person) and\n# due. Do not change state: an item closes only when a later run shows its rule passing.\n";

pub fn new_plan(system: &str) -> Value {
    let mut map = Map::new();
    map.insert(FMT_KEY.into(), Value::from(1));
    map.insert("system".into(), Value::String(system.to_string()));
    map.insert("updated_on".into(), Value::Null);
    map.insert("updated_from".into(), Value::Null);
    map.insert("items".into(), Value::Array(Vec::new()));
    Value::Object(map)
}

fn person_key(text: &str) -> String {
    let words: Vec<&str> = text
        .split(py_space)
        .filter(|part| !part.is_empty())
        .collect();
    default_case_fold_str(&words.join(" "))
}

pub fn same_person(a: Option<&str>, b: Option<&str>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    if a.is_empty() || b.is_empty() {
        return false;
    }
    person_key(a) == person_key(b)
}

/// Check a plan's shape and the rules a person must keep. Mutates `due` to its ISO string or null.
pub fn check_plan(doc: &mut Value, where_: &str) -> Result<()> {
    let Some(map) = doc.as_object_mut() else {
        return fallback();
    };
    known(map, TOP_KEYS, where_)?;
    let items_truthy = map.get("items").is_some_and(is_truthy);
    if !items_truthy {
        return Ok(());
    }
    let Some(arr) = map.get_mut("items").and_then(Value::as_array_mut) else {
        return record_error(format!("{where_}: items: give a list of entries"));
    };
    if !arr.iter().all(Value::is_object) {
        return record_error(format!("{where_}: items: give a list of entries"));
    }
    let mut seen: HashSet<String> = HashSet::new();
    for (idx, entry) in arr.iter_mut().enumerate() {
        let n = idx + 1;
        let at = format!("{where_}: items[{n}]");
        let item = entry.as_object_mut().ok_or(Error::Fallback)?;
        known(item, ITEM_KEYS, &at)?;
        let iid = text(item, "id", &at, true)?.ok_or(Error::Fallback)?;
        if !seen.insert(iid.clone()) {
            return record_error(format!("{at}: id {iid} is listed twice"));
        }
        text(item, "rule", &at, true)?;
        let state_ok =
            matches!(item.get("state"), Some(Value::String(s)) if STATES.contains(&s.as_str()));
        if !state_ok {
            return record_error(format!("{at}: state: must be one of {}", STATES.join(", ")));
        }
        let owner = text(item, "owner", &at, false)?;
        let reviewer = text(item, "reviewer", &at, false)?;
        if same_person(owner.as_deref(), reviewer.as_deref()) {
            return record_error(format!(
                "{at}: the reviewer ({}) is the owner; a fix is checked by someone other than the person who made it",
                reviewer.unwrap_or_default()
            ));
        }
        let due = date(item, "due", &at, false)?;
        let due_value = match due {
            Some(d) => Value::String(d.isoformat()),
            None => Value::Null,
        };
        item.insert("due".into(), due_value);
        let history_ok = match item.get("history") {
            Some(v) if is_truthy(v) => v.is_array(),
            _ => true,
        };
        if !history_ok {
            return record_error(format!("{at}: history: must be a list"));
        }
    }
    Ok(())
}

pub fn load_plan(path: &Path) -> Result<Value> {
    let where_ = path.to_string_lossy().into_owned();
    let doc = read_record_file(path, FMT_KEY, FORMAT)?;
    let mut value = Value::Object(doc);
    check_plan(&mut value, &where_)?;
    Ok(value)
}

fn title(f: &Map<String, Value>) -> Result<String> {
    let core = f
        .get("core_obligation")
        .and_then(Value::as_str)
        .ok_or(Error::Fallback)?;
    let topic = core_data_rs::obligation_type(core)
        .map(|t| t.name)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| core.replace('_', " "));
    let law = f.get("law").ok_or(Error::Fallback)?;
    let article = f.get("article").ok_or(Error::Fallback)?;
    Ok(format!(
        "{} {}: {topic}",
        value_py_str(law),
        value_py_str(article)
    ))
}

fn note(item: &mut Map<String, Value>, on: &str, event: &str) -> Result<()> {
    if !item.contains_key("history") {
        item.insert("history".into(), Value::Array(Vec::new()));
    }
    let Some(Value::Array(hist)) = item.get_mut("history") else {
        return fallback();
    };
    if let Some(last) = hist.last() {
        let last_obj = last.as_object().ok_or(Error::Fallback)?;
        if matches!(last_obj.get("event"), Some(Value::String(s)) if s == event) {
            return Ok(());
        }
    }
    let mut entry = Map::new();
    entry.insert("on".into(), Value::String(on.to_string()));
    entry.insert("event".into(), Value::String(event.to_string()));
    hist.push(Value::Object(entry));
    Ok(())
}

fn follow_renames(
    plan: &mut Value,
    report: &Value,
    rows: &Map<String, Value>,
    on: &str,
    changes: &mut Vec<String>,
) -> Result<()> {
    let mut new_ids: HashMap<String, String> = HashMap::new();
    for f in rows.values() {
        let rule = f
            .get("rule_id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        let fid = f
            .get("finding_id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        new_ids.insert(rule, fid);
    }
    let items = plan
        .get_mut("items")
        .and_then(Value::as_array_mut)
        .ok_or(Error::Fallback)?;
    let mut taken: HashSet<String> = HashSet::new();
    for item in items.iter() {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?;
        taken.insert(id.to_string());
    }
    for item_val in items.iter_mut() {
        let item = item_val.as_object_mut().ok_or(Error::Fallback)?;
        let old_id = item
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        if rows.contains_key(&old_id) {
            continue;
        }
        let rule = item
            .get("rule")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        let (rid, entry) = resolve(report, &rule);
        let Some(entry) = entry else {
            continue;
        };
        let fid = new_ids.get(&rid).cloned().ok_or(Error::Fallback)?;
        if taken.contains(&fid) {
            let event = format!("rule {rule} was renamed to {rid}, which already has its own item");
            note(item, on, &event)?;
            continue;
        }
        let entry_obj = entry.as_object().ok_or(Error::Fallback)?;
        let from = entry_obj.get("from").ok_or(Error::Fallback)?;
        let from_str = value_py_str(from);
        let date_val = entry_obj.get("date").ok_or(Error::Fallback)?;
        let date_str = value_py_str(date_val);
        taken.remove(&old_id);
        taken.insert(fid.clone());
        item.insert("id".into(), Value::String(fid.clone()));
        item.insert("rule".into(), Value::String(rid.clone()));
        let event = format!("rule {from_str} was renamed to {rid} on {date_str}; item moved to it");
        note(item, on, &event)?;
        changes.push(format!(
            "{old_id} {from_str}: now {fid} {rid} (rule renamed)"
        ));
    }
    Ok(())
}

fn accepted_from(finding: &Map<String, Value>) -> Result<Option<&Map<String, Value>>> {
    match finding.get("accepted_risk") {
        Some(v) if is_truthy(v) => Ok(Some(v.as_object().ok_or(Error::Fallback)?)),
        _ => Ok(None),
    }
}

pub fn update_plan(plan: &mut Value, report: &mut Value) -> Result<Vec<String>> {
    let (changes, _) = update_plan_with_aliases(plan, report)?;
    Ok(changes)
}

pub fn update_plan_with_aliases(
    plan: &mut Value,
    report: &mut Value,
) -> Result<(Vec<String>, AliasGroups)> {
    with_ids(report)?;
    let on = report
        .get("run")
        .and_then(|r| r.get("date"))
        .and_then(Value::as_str)
        .ok_or(Error::Fallback)?
        .to_string();
    if let Some(last) = plan.get("updated_on")
        && is_truthy(last)
    {
        let last_str = value_py_str(last);
        if last_str > on {
            return record_error(format!(
                "the plan was last updated from a report of {last_str}, and this report is of {on}; update a plan only with newer reports, so it never goes back in time"
            ));
        }
    }
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    let mut rows: Map<String, Value> = Map::new();
    for f in findings {
        let fid = f
            .get("finding_id")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        rows.insert(fid, f.clone());
    }
    let mut changes: Vec<String> = Vec::new();
    let mut closed_by_paths: Vec<Vec<PathSegment>> = Vec::new();
    follow_renames(plan, report, &rows, &on, &mut changes)?;
    let inventory_hash = report
        .get("run")
        .and_then(|r| r.get("inventory_hash"))
        .cloned()
        .ok_or(Error::Fallback)?;
    let mut stamp = Map::new();
    stamp.insert("report_date".into(), Value::String(on.clone()));
    stamp.insert("inventory_hash".into(), inventory_hash);
    let stamp = Value::Object(stamp);

    let mut by_id: HashMap<String, usize> = HashMap::new();
    {
        let items = plan
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .ok_or(Error::Fallback)?;
        for (idx, item) in items.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or(Error::Fallback)?
                .to_string();
            by_id.insert(id, idx);
        }
        for (fid, f_val) in rows.iter() {
            let f = f_val.as_object().ok_or(Error::Fallback)?;
            let res = f
                .get("result")
                .and_then(Value::as_str)
                .ok_or(Error::Fallback)?
                .to_string();
            let rule = f
                .get("rule_id")
                .and_then(Value::as_str)
                .ok_or(Error::Fallback)?
                .to_string();
            let idx = match by_id.get(fid).copied() {
                Some(idx) => {
                    let item = items
                        .get_mut(idx)
                        .and_then(Value::as_object_mut)
                        .ok_or(Error::Fallback)?;
                    let state = item
                        .get("state")
                        .and_then(Value::as_str)
                        .ok_or(Error::Fallback)?
                        .to_string();
                    let was_val = item.get("result").cloned().unwrap_or(Value::Null);
                    item.insert("result".into(), Value::String(res.clone()));
                    item.insert("title".into(), Value::String(title(f)?));
                    let res_words = res.replace('_', " ");
                    if DONE_RESULTS.contains(&res.as_str()) {
                        if state != "closed" {
                            item.insert("state".into(), Value::String("closed".into()));
                            item.insert("closed_on".into(), Value::String(on.clone()));
                            item.insert("closed_by".into(), stamp.clone());
                            closed_by_paths.push(vec![
                                PathSegment::Key("items".into()),
                                PathSegment::Index(idx),
                                PathSegment::Key("closed_by".into()),
                            ]);
                            note(
                                item,
                                &on,
                                &format!("closed: the run of {on} shows it {res_words}"),
                            )?;
                            changes.push(format!("{fid} {rule}: closed ({res_words})"));
                        } else if !item.get("closed_by").is_some_and(is_truthy) {
                            item.insert("closed_on".into(), Value::String(on.clone()));
                            item.insert("closed_by".into(), stamp.clone());
                            closed_by_paths.push(vec![
                                PathSegment::Key("items".into()),
                                PathSegment::Index(idx),
                                PathSegment::Key("closed_by".into()),
                            ]);
                            note(
                                item,
                                &on,
                                &format!("closed: the run of {on} shows it {res_words}"),
                            )?;
                        }
                    } else if state == "closed" {
                        let hand = !item.get("closed_by").is_some_and(is_truthy);
                        item.insert("state".into(), Value::String("reopened".into()));
                        item.insert("closed_on".into(), Value::Null);
                        item.insert("closed_by".into(), Value::Null);
                        let why = if hand {
                            "it was closed by hand, and only a run that shows the rule passing closes an item"
                        } else {
                            "the problem is back"
                        };
                        note(
                            item,
                            &on,
                            &format!("reopened: {res_words} in the run of {on}; {why}"),
                        )?;
                        changes.push(format!("{fid} {rule}: reopened ({why})"));
                    } else if was_val != Value::String(res.clone()) {
                        let was_words = value_py_str(&was_val).replace('_', " ");
                        note(item, &on, &format!("now {res_words} (was {was_words})"))?;
                        changes.push(format!("{fid} {rule}: now {res_words}"));
                    }
                    idx
                }
                None => {
                    if !OPEN_RESULTS.contains(&res.as_str()) {
                        continue;
                    }
                    let res_words = res.replace('_', " ");
                    let mut item = Map::new();
                    item.insert("id".into(), Value::String(fid.clone()));
                    item.insert("rule".into(), Value::String(rule.clone()));
                    item.insert("title".into(), Value::String(title(f)?));
                    item.insert("state".into(), Value::String("open".into()));
                    item.insert("result".into(), Value::String(res.clone()));
                    item.insert("owner".into(), Value::Null);
                    item.insert("reviewer".into(), Value::Null);
                    item.insert("due".into(), Value::Null);
                    item.insert("opened_on".into(), Value::String(on.clone()));
                    item.insert("closed_on".into(), Value::Null);
                    item.insert("closed_by".into(), Value::Null);
                    let mut hist_entry = Map::new();
                    hist_entry.insert("on".into(), Value::String(on.clone()));
                    hist_entry.insert(
                        "event".into(),
                        Value::String(format!("opened: {res_words}")),
                    );
                    item.insert(
                        "history".into(),
                        Value::Array(vec![Value::Object(hist_entry)]),
                    );
                    items.push(Value::Object(item));
                    let new_idx = items.len() - 1;
                    by_id.insert(fid.clone(), new_idx);
                    changes.push(format!("{fid} {rule}: opened ({res_words})"));
                    new_idx
                }
            };
            let item = items
                .get_mut(idx)
                .and_then(Value::as_object_mut)
                .ok_or(Error::Fallback)?;
            if let Some(accepted) = accepted_from(f)? {
                if accepted.get("status").and_then(Value::as_str) == Some("accepted") {
                    let review_by = accepted.get("review_by").cloned().ok_or(Error::Fallback)?;
                    let current = item.get("accepted_until").cloned().unwrap_or(Value::Null);
                    if current != review_by {
                        item.insert("accepted_until".into(), review_by.clone());
                        let accepted_by = accepted
                            .get("accepted_by")
                            .map(value_py_str)
                            .ok_or(Error::Fallback)?;
                        let review_text = value_py_str(&review_by);
                        note(
                            item,
                            &on,
                            &format!("risk accepted by {accepted_by} until {review_text}"),
                        )?;
                    }
                } else if item.get("accepted_until").is_some_and(is_truthy) {
                    item.insert("accepted_until".into(), Value::Null);
                    note(item, &on, "the accepted risk no longer covers this item")?;
                }
            } else if item.get("accepted_until").is_some_and(is_truthy) {
                item.insert("accepted_until".into(), Value::Null);
                note(item, &on, "the accepted risk no longer covers this item")?;
            }
        }
        for item_val in items.iter_mut() {
            let item = item_val.as_object_mut().ok_or(Error::Fallback)?;
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or(Error::Fallback)?
                .to_string();
            if rows.contains_key(&id) {
                continue;
            }
            let state = item
                .get("state")
                .and_then(Value::as_str)
                .ok_or(Error::Fallback)?
                .to_string();
            if state == "closed" && !item.get("closed_by").is_some_and(is_truthy) {
                item.insert("state".into(), Value::String("reopened".into()));
                item.insert("closed_on".into(), Value::Null);
                note(
                    item,
                    &on,
                    "reopened: it was closed by hand, and only a run that shows the rule passing closes an item",
                )?;
                let rule = item.get("rule").map(value_py_str).unwrap_or_default();
                changes.push(format!("{id} {rule}: reopened (closed by hand)"));
            } else if state != "closed" {
                note(
                    item,
                    &on,
                    "not in the latest report; stays open until a run shows the rule passing",
                )?;
            }
        }
    }
    let Some(plan_obj) = plan.as_object_mut() else {
        return fallback();
    };
    plan_obj.insert("updated_on".into(), Value::String(on));
    plan_obj.insert("updated_from".into(), stamp);
    check_plan(plan, "fix plan")?;
    let mut aliases: AliasGroups = Vec::new();
    if !closed_by_paths.is_empty() {
        let mut group = vec![vec![PathSegment::Key("updated_from".into())]];
        group.extend(closed_by_paths);
        aliases.push(group);
    }
    Ok((changes, aliases))
}

pub fn is_open(item: &Value) -> bool {
    item.get("state").and_then(Value::as_str) != Some("closed")
}

pub fn overdue(item: &Value, on: Date) -> Result<bool> {
    if !is_open(item) {
        return Ok(false);
    }
    let due = match item.get("due") {
        Some(v) if is_truthy(v) => v,
        _ => return Ok(false),
    };
    let due_text = value_py_str(due);
    let parsed = parse_date_iso(&due_text).ok_or(Error::Fallback)?;
    Ok(parsed < on)
}

pub fn summary(plan: &Value, on: Date) -> Result<Map<String, Value>> {
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    let mut open_count = 0i64;
    let mut closed_count = 0i64;
    let mut overdue_count = 0i64;
    let mut no_owner = 0i64;
    let mut no_reviewer = 0i64;
    let mut no_due_date = 0i64;
    for item in items {
        if is_open(item) {
            open_count += 1;
            if overdue(item, on)? {
                overdue_count += 1;
            }
            if !item.get("owner").is_some_and(is_truthy) {
                no_owner += 1;
            }
            if !item.get("reviewer").is_some_and(is_truthy) {
                no_reviewer += 1;
            }
            if !item.get("due").is_some_and(is_truthy) {
                no_due_date += 1;
            }
        } else {
            closed_count += 1;
        }
    }
    let mut out = Map::new();
    out.insert("open".into(), Value::from(open_count));
    out.insert("closed".into(), Value::from(closed_count));
    out.insert("overdue".into(), Value::from(overdue_count));
    out.insert("no_owner".into(), Value::from(no_owner));
    out.insert("no_reviewer".into(), Value::from(no_reviewer));
    out.insert("no_due_date".into(), Value::from(no_due_date));
    Ok(out)
}

pub fn save_plan(plan: &Value, path: &Path) -> Result<()> {
    write_yaml(path, plan, HEADER)
}

pub fn save_plan_with_aliases(plan: &Value, path: &Path, aliases: &[AliasGroup]) -> Result<()> {
    write_yaml_with_aliases(path, plan, HEADER, aliases)
}

fn set_one_field(
    item: &mut Map<String, Value>,
    key: &str,
    value: Option<&str>,
    on: &str,
) -> Result<()> {
    let Some(value) = value else {
        return Ok(());
    };
    let normalized = if key == "due" {
        let d = parse_date_iso(value).ok_or(Error::Fallback)?;
        d.isoformat()
    } else {
        value.to_string()
    };
    let old = item.get(key).cloned().unwrap_or(Value::Null);
    let new_value = if normalized.is_empty() {
        Value::Null
    } else {
        Value::String(normalized.clone())
    };
    item.insert(key.to_string(), new_value.clone());
    if old != new_value {
        let shown = if normalized.is_empty() {
            "removed".to_string()
        } else {
            normalized
        };
        let mut event = format!("{key}: {shown}");
        if is_truthy(&old) {
            event.push_str(&format!(" (was {})", value_py_str(&old)));
        }
        note(item, on, &event)?;
    }
    Ok(())
}

pub fn set_fields(
    plan: &mut Value,
    item_id: &str,
    on: &str,
    owner: Option<&str>,
    reviewer: Option<&str>,
    due: Option<&str>,
) -> Result<Value> {
    let items = plan
        .get_mut("items")
        .and_then(Value::as_array_mut)
        .ok_or(Error::Fallback)?;
    let Some(idx) = items.iter().position(|item| {
        let Some(obj) = item.as_object() else {
            return false;
        };
        matches!(obj.get("id"), Some(Value::String(s)) if s == item_id)
            || matches!(obj.get("rule"), Some(Value::String(s)) if s == item_id)
    }) else {
        return record_error(format!(
            "the plan has no item {item_id}; use an id or rule from `evidex plan list`"
        ));
    };
    let item = items
        .get_mut(idx)
        .and_then(Value::as_object_mut)
        .ok_or(Error::Fallback)?;
    set_one_field(item, "owner", owner, on)?;
    set_one_field(item, "reviewer", reviewer, on)?;
    set_one_field(item, "due", due, on)?;
    check_plan(plan, "fix plan")?;
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    items.get(idx).cloned().ok_or(Error::Fallback)
}

fn cell(value: Option<&Value>) -> String {
    let s = match value {
        None | Some(Value::Null) => String::new(),
        Some(v) => value_py_str(v),
    };
    if let Some(first) = s.chars().next()
        && matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r')
    {
        return format!("'{s}");
    }
    s
}

fn csv_escape(field: &str) -> String {
    let needs_quotes = field
        .chars()
        .any(|c| c == ',' || c == '"' || c == '\n' || c == '\r');
    if !needs_quotes {
        return field.to_string();
    }
    let mut out = String::with_capacity(field.len() + 2);
    out.push('"');
    for c in field.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn write_csv_row(out: &mut String, fields: &[String]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(field));
    }
    out.push('\n');
}

pub fn to_csv(plan: &Value, on: Date) -> Result<String> {
    let mut out = String::new();
    let header: Vec<String> = CSV_COLUMNS.iter().map(|c| c.to_string()).collect();
    write_csv_row(&mut out, &header);
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    for item_val in items {
        let item = item_val.as_object().ok_or(Error::Fallback)?;
        let hist: &[Value] = match item.get("history") {
            Some(v) if is_truthy(v) => v.as_array().ok_or(Error::Fallback)?,
            _ => &[],
        };
        let last_event = if let Some(last) = hist.last() {
            let last = last.as_object().ok_or(Error::Fallback)?;
            let h_on = last.get("on").ok_or(Error::Fallback)?;
            let h_event = last.get("event").ok_or(Error::Fallback)?;
            format!("{}: {}", value_py_str(h_on), value_py_str(h_event))
        } else {
            String::new()
        };
        let overdue_text = if overdue(item_val, on)? {
            "yes".to_string()
        } else {
            String::new()
        };
        let mut fields: Vec<String> = Vec::with_capacity(CSV_COLUMNS.len());
        for column in CSV_COLUMNS {
            let field = match *column {
                "overdue" => cell(Some(&Value::String(overdue_text.clone()))),
                "last_event" => cell(Some(&Value::String(last_event.clone()))),
                other => cell(item.get(other)),
            };
            fields.push(field);
        }
        write_csv_row(&mut out, &fields);
    }
    Ok(out)
}

pub fn issue_payloads(plan: &Value, on: Date, label: &str) -> Result<Vec<Value>> {
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::Fallback)?;
    let mut out = Vec::with_capacity(items.len());
    for item_val in items {
        let item = item_val.as_object().ok_or(Error::Fallback)?;
        let id_val = item.get("id").ok_or(Error::Fallback)?;
        let id_text = value_py_str(id_val);
        let rule_val = item.get("rule").ok_or(Error::Fallback)?;
        let rule_text = value_py_str(rule_val);
        let state_val = item.get("state").ok_or(Error::Fallback)?;
        let state_text = value_py_str(state_val);
        let title_val = item.get("title").ok_or(Error::Fallback)?;
        let result_val = item.get("result").cloned().unwrap_or(Value::Null);
        let result_text = value_py_str(&result_val).replace('_', " ");
        let owner_text = match item.get("owner") {
            Some(v) if is_truthy(v) => value_py_str(v),
            _ => "not set".to_string(),
        };
        let reviewer_text = match item.get("reviewer") {
            Some(v) if is_truthy(v) => value_py_str(v),
            _ => "not set".to_string(),
        };
        let due_text = match item.get("due") {
            Some(v) if is_truthy(v) => value_py_str(v),
            _ => "not set".to_string(),
        };
        let is_overdue = overdue(item_val, on)?;
        let mut lines: Vec<String> = Vec::new();
        lines.push(MARKER.replace("{id}", &id_text));
        lines.push(format!("**Rule:** `{rule_text}`"));
        lines.push(format!(
            "**State in the fix plan:** {state_text}; last result: {result_text}"
        ));
        lines.push(format!(
            "**Owner:** {owner_text}; **reviewer:** {reviewer_text}"
        ));
        lines.push(format!(
            "**Due:** {due_text}{}",
            if is_overdue { " (overdue)" } else { "" }
        ));
        if let Some(v) = item.get("accepted_until")
            && is_truthy(v)
        {
            lines.push(format!("**Risk accepted until:** {}", value_py_str(v)));
        }
        lines.push(String::new());
        lines.push("History:".to_string());
        let hist: &[Value] = match item.get("history") {
            Some(v) if is_truthy(v) => v.as_array().ok_or(Error::Fallback)?,
            _ => &[],
        };
        for h_val in hist {
            let h = h_val.as_object().ok_or(Error::Fallback)?;
            let h_on = h.get("on").ok_or(Error::Fallback)?;
            let h_event = h.get("event").ok_or(Error::Fallback)?;
            lines.push(format!(
                "- {}: {}",
                value_py_str(h_on),
                value_py_str(h_event)
            ));
        }
        lines.push(String::new());
        lines.push(
            "Kept by Evidex from the fix plan. It closes when a later run shows the rule passing. Evidence for a person to review, not legal advice."
                .to_string(),
        );
        let mut labels = vec![Value::String(label.to_string())];
        if is_overdue {
            labels.push(Value::String("overdue".to_string()));
        }
        let mut payload = Map::new();
        payload.insert("id".into(), id_val.clone());
        payload.insert(
            "title".into(),
            Value::String(format!("[Evidex] {}", value_py_str(title_val))),
        );
        payload.insert("body".into(), Value::String(lines.join("\n")));
        payload.insert("labels".into(), Value::Array(labels));
        payload.insert(
            "state".into(),
            Value::String(
                if matches!(state_val, Value::String(s) if s == "closed") {
                    "closed"
                } else {
                    "open"
                }
                .to_string(),
            ),
        );
        out.push(Value::Object(payload));
    }
    Ok(out)
}
