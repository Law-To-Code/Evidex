//! Port of `src/evidex/scope/answers.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::model::{Error, Result};
use crate::questions::{finding_statements, findings_to_confirm, guess_statements, unconfirmed};
use yaml_rs::py::{is_truthy, py_repr, py_str, py_strip};

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Message(msg.into()))
}

fn py_str_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => py_str(v),
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}

fn is_none_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s == "none" || s == "None",
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        _ => false,
    }
}

fn py_list(value: &Value) -> Result<Vec<Value>> {
    match value {
        Value::Array(a) => Ok(a.clone()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        Value::Object(m) => Ok(m.keys().cloned().map(Value::String).collect()),
        Value::Null => Err(Error::Message("'NoneType' object is not iterable".into())),
        _ => Err(Error::Fallback),
    }
}

fn prov(qid: &str, answers_path: &str, by: &str) -> Value {
    let mut m = Map::new();
    m.insert("source".into(), Value::String("user_answer".into()));
    m.insert(
        "locator".into(),
        Value::String(format!("{answers_path}#{qid}")),
    );
    m.insert("collector".into(), Value::String("questionnaire".into()));
    m.insert("confidence".into(), Value::String("high".into()));
    m.insert("confirmed_by".into(), Value::String(by.to_string()));
    Value::Object(m)
}

fn obj_pairs(pairs: &[(&str, Value)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), v.clone());
    }
    Value::Object(m)
}

fn list_repr(items: &[String]) -> String {
    let arr = Value::Array(items.iter().cloned().map(Value::String).collect());
    py_repr(&arr)
}

fn answer_str(v: Option<&Value>) -> String {
    match v {
        Some(v) if is_truthy(v) => py_strip(&py_str_value(v)).to_string(),
        _ => String::new(),
    }
}

fn cat_ids(inv: &Value) -> BTreeSet<String> {
    inv.get("data_categories")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn find_cat_mut<'a>(inv: &'a mut Value, id: &str) -> Option<&'a mut Map<String, Value>> {
    let arr = inv.get_mut("data_categories")?.as_array_mut()?;
    for cat in arr.iter_mut().rev() {
        if cat.get("id").and_then(Value::as_str) == Some(id) {
            return cat.as_object_mut();
        }
    }
    None
}

fn ensure_cat_stores(cat: &mut Map<String, Value>) -> &mut Vec<Value> {
    if !cat.contains_key("stores") {
        cat.insert("stores".into(), Value::Array(Vec::new()));
    }
    cat.get_mut("stores").and_then(Value::as_array_mut).unwrap()
}

fn merge_provenance_confirmed(item: &mut Map<String, Value>, who: &str) {
    match item.get_mut("provenance").and_then(Value::as_object_mut) {
        Some(p) => {
            p.insert("confirmed_by".into(), Value::String(who.to_string()));
        }
        None => {
            let mut p = Map::new();
            p.insert("confirmed_by".into(), Value::String(who.to_string()));
            item.insert("provenance".into(), Value::Object(p));
        }
    }
}

struct PickResult {
    confirm: BTreeSet<String>,
    reject: BTreeSet<String>,
}

fn pick(
    value: &Map<String, Value>,
    statements: &[(String, String)],
    where_: &str,
    mut notes: Option<&mut Vec<String>>,
) -> Result<PickResult> {
    let lookup: BTreeMap<String, String> = statements.iter().cloned().collect();
    let mut picked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for part in ["confirm", "reject"] {
        let given_val = value.get(part).cloned().unwrap_or(Value::Null);
        let given: Vec<Value> = if is_truthy(&given_val) {
            match &given_val {
                Value::Array(a) => a.clone(),
                _ => {
                    return err(format!("{where_}: {part} must be a list of statements"));
                }
            }
        } else {
            Vec::new()
        };
        let mut chosen: BTreeSet<String> = BTreeSet::new();
        let mut stale: Vec<String> = Vec::new();
        for x in &given {
            let text = py_str_value(x);
            if let Some(key) = lookup.get(&text) {
                chosen.insert(key.clone());
            } else {
                stale.push(text);
            }
        }
        if !stale.is_empty()
            && let Some(notes) = notes.as_deref_mut()
        {
            for x in &stale {
                notes.push(format!(
                    "{where_}: not used, because the tool no longer finds exactly this (it is gone, or what was found changed): {x}"
                ));
            }
        }
        picked.insert(part, chosen);
    }
    let confirm = picked.remove("confirm").unwrap_or_default();
    let reject = picked.remove("reject").unwrap_or_default();
    let both: Vec<String> = confirm.intersection(&reject).cloned().collect();
    if !both.is_empty() {
        return err(format!(
            "{where_}: confirmed and rejected at once: {}",
            list_repr(&both)
        ));
    }
    Ok(PickResult { confirm, reject })
}

fn note_short_form(notes: Option<&mut Vec<String>>, answers_path: &str, qid: &str) {
    if let Some(notes) = notes {
        notes.push(format!(
            "{answers_path}#{qid}: not used, because it is in the short form (none, or reject only), which would also confirm anything found after it was written. List what you confirm instead: {qid}: {{confirm: [...], reject: [...]}} (answers-needed.yaml lists the statements)"
        ));
    }
}

fn confirm_findings(
    inv: &mut Value,
    reject: &BTreeSet<String>,
    who: &str,
    prov: &Value,
    only: Option<&BTreeSet<String>>,
) -> Result<()> {
    let known: BTreeSet<String> = findings_to_confirm(inv)
        .into_iter()
        .map(|line| {
            line.split_once(": ")
                .map(|(a, _)| a.to_string())
                .unwrap_or(line)
        })
        .collect();
    let unknown: Vec<String> = reject.difference(&known).cloned().collect();
    if !unknown.is_empty() {
        return err(format!(
            "confirm_findings: unknown items {}",
            list_repr(&unknown)
        ));
    }
    let mut kept_stores: Vec<Value> = Vec::new();
    let stores = inv
        .get("stores")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for st_val in &stores {
        let mut st = st_val.as_object().cloned().unwrap_or_default();
        let id = st
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let key = format!("store:{id}");
        if reject.contains(&key) {
            let holds_known = matches!(st.get("holds_personal_data"), Some(v) if !v.is_null());
            let confirmed = st
                .get("confirmed")
                .and_then(Value::as_object)
                .and_then(|c| c.get("confirmed_by"))
                .is_some_and(is_truthy);
            let answered = holds_known || confirmed;
            let source_iac = st
                .get("provenance")
                .and_then(|p| p.get("source"))
                .and_then(Value::as_str)
                == Some("iac");
            if source_iac && !answered {
                if let Some(cats) = inv.get_mut("data_categories").and_then(Value::as_array_mut) {
                    for cat in cats {
                        if let Some(cat_obj) = cat.as_object_mut() {
                            let filtered: Vec<Value> = cat_obj
                                .get("stores")
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter(|x| x.as_str() != Some(id.as_str()))
                                        .cloned()
                                        .collect()
                                })
                                .unwrap_or_default();
                            cat_obj.insert("stores".into(), Value::Array(filtered));
                        }
                    }
                }
                continue;
            }
            if let Some(Value::Object(found)) = st.remove("found_fields") {
                for field in found.keys() {
                    st.remove(field);
                }
            }
        } else {
            let has_found = st.get("found_fields").is_some_and(is_truthy);
            let confirmed = st
                .get("confirmed")
                .and_then(Value::as_object)
                .and_then(|c| c.get("confirmed_by"))
                .is_some_and(is_truthy);
            let wanted = only.is_none_or(|set| set.contains(&key));
            if has_found && !confirmed && wanted {
                st.insert("confirmed".into(), prov.clone());
            }
        }
        kept_stores.push(Value::Object(st));
    }
    if let Some(root) = inv.as_object_mut() {
        root.insert("stores".into(), Value::Array(kept_stores));
    }
    for (key, prefix) in [
        ("flows", "flow"),
        ("automated_decisions", "decision"),
        ("deletion_jobs", "job"),
        ("collection_points", "form"),
    ] {
        if !inv.as_object().is_some_and(|m| m.contains_key(key)) {
            continue;
        }
        let list = inv
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut items = Vec::new();
        for item_val in &list {
            let mut item = item_val.as_object().cloned().unwrap_or_default();
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let full = format!("{prefix}:{id}");
            let is_unconf = unconfirmed(&Value::Object(item.clone()));
            if reject.contains(&full) && is_unconf {
                continue;
            }
            if is_unconf && only.is_none_or(|set| set.contains(&full)) {
                merge_provenance_confirmed(&mut item, who);
            }
            items.push(Value::Object(item));
        }
        if let Some(root) = inv.as_object_mut() {
            root.insert(key.into(), Value::Array(items));
        }
    }
    Ok(())
}

fn confirm_categories(
    inv: &mut Value,
    reject: &BTreeSet<String>,
    who: &str,
    only: Option<&BTreeSet<String>>,
) -> Result<()> {
    let known: BTreeSet<String> = inv
        .get("data_categories")
        .and_then(Value::as_array)
        .map(|cats| {
            cats.iter()
                .filter_map(|c| c.get("evidence"))
                .filter_map(Value::as_array)
                .flat_map(|evs| evs.iter())
                .filter_map(|e| e.get("locator").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let unknown: Vec<String> = reject.difference(&known).cloned().collect();
    if !unknown.is_empty() {
        return err(format!(
            "confirm_categories: unknown locators {}",
            list_repr(&unknown)
        ));
    }
    let cats = inv
        .get("data_categories")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut kept = Vec::new();
    for cat_val in &cats {
        let mut cat = cat_val.as_object().cloned().unwrap_or_default();
        let evidence = cat
            .get("evidence")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut kept_ev = Vec::new();
        for ev_val in &evidence {
            let mut ev = ev_val.as_object().cloned().unwrap_or_default();
            let locator = ev
                .get("locator")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if reject.contains(&locator) {
                continue;
            }
            if only.is_none_or(|set| set.contains(&locator)) {
                let existing = ev.get("confirmed_by").is_some_and(is_truthy);
                if !existing {
                    ev.insert("confirmed_by".into(), Value::String(who.to_string()));
                }
            }
            kept_ev.push(Value::Object(ev));
        }
        if !kept_ev.is_empty() {
            cat.insert("evidence".into(), Value::Array(kept_ev));
            kept.push(Value::Object(cat));
        }
    }
    if let Some(root) = inv.as_object_mut() {
        root.insert("data_categories".into(), Value::Array(kept));
    }
    Ok(())
}

fn merge_item_with_prov(item: &Map<String, Value>, prov: &Value) -> Value {
    let mut m = item.clone();
    m.insert("provenance".into(), prov.clone());
    Value::Object(m)
}

fn apply_answers_inner(
    inv_in: &Value,
    answers_doc: &Value,
    answers_path: &str,
    listed_only: bool,
    mut notes: Option<&mut Vec<String>>,
) -> Result<Value> {
    let by = answer_str(get(answers_doc, "answered_by"));
    let on = answer_str(get(answers_doc, "answered_on"));
    if by.is_empty() || on.is_empty() {
        return err("the answers file needs answered_by and answered_on");
    }
    let who = format!("{by} ({on})");
    let mut inv = inv_in.clone();
    if !inv
        .as_object()
        .is_some_and(|m| m.contains_key("organisation"))
    {
        inv.as_object_mut()
            .unwrap()
            .insert("organisation".into(), Value::Object(Map::new()));
    }
    if !inv.as_object().is_some_and(|m| m.contains_key("coverage")) {
        inv.as_object_mut()
            .unwrap()
            .insert("coverage".into(), Value::Object(Map::new()));
    }
    let answered_init: Vec<String> = inv
        .get("coverage")
        .and_then(|c| get(c, "answered"))
        .and_then(Value::as_array)
        .map(|a| a.iter().map(py_str_value).collect())
        .unwrap_or_default();
    let mut answered: BTreeSet<String> = answered_init.into_iter().collect();
    let answers_val = get(answers_doc, "answers").cloned().unwrap_or(Value::Null);
    let answers_map = if is_truthy(&answers_val) {
        match &answers_val {
            Value::Object(m) => m.clone(),
            _ => return err("answers must be a mapping of question ids to answers"),
        }
    } else {
        Map::new()
    };

    for (qid, value) in &answers_map {
        let qid = qid.as_str();
        let p = prov(qid, answers_path, &who);
        if qid == "org.establishments" {
            let org = inv
                .get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap();
            let items = match value {
                Value::Array(a) => a.clone(),
                _ => return Err(Error::Fallback),
            };
            let mut out = Vec::new();
            for e in items {
                let em = e.as_object().cloned().unwrap_or_default();
                let country = em.get("country").cloned().unwrap_or(Value::Null);
                let mut entry = Map::new();
                entry.insert("country".into(), country);
                if em.get("role").is_some_and(is_truthy) {
                    entry.insert("role".into(), em.get("role").cloned().unwrap());
                }
                out.push(Value::Object(entry));
            }
            org.insert("establishments".into(), Value::Array(out));
        } else if qid == "org.role" {
            inv.get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("role".into(), value.clone());
        } else if qid == "org.offers_to" {
            let list = if is_none_value(value) {
                Vec::new()
            } else {
                py_list(value)?
            };
            inv.get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("offers_to".into(), Value::Array(list));
        } else if qid == "org.headcount_band" {
            inv.get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("headcount_band".into(), Value::String(py_str_value(value)));
        } else if qid == "org.dpo_appointed" {
            let org = inv
                .get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap();
            if let Value::Object(m) = value {
                let appointed = m.get("appointed").is_some_and(is_truthy);
                org.insert("dpo_appointed".into(), Value::Bool(appointed));
                if m.get("contact").is_some_and(is_truthy) {
                    org.insert(
                        "dpo_contact".into(),
                        Value::String(py_str_value(m.get("contact").unwrap())),
                    );
                }
            } else {
                org.insert("dpo_appointed".into(), Value::Bool(is_truthy(value)));
            }
        } else if qid == "data_subjects" {
            let list = py_list(value)?;
            inv.as_object_mut()
                .unwrap()
                .insert("data_subjects".into(), Value::Array(list));
        } else if qid == "purposes" {
            let list = py_list(value)?;
            inv.as_object_mut()
                .unwrap()
                .insert("purposes".into(), Value::Array(list));
        } else if qid == "retention" {
            let entries: Vec<(String, Value)> = if is_truthy(value) {
                match value {
                    Value::Object(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                    _ => return Err(Error::Fallback),
                }
            } else {
                Vec::new()
            };
            for (cid, period) in entries {
                let mut period_map = match &period {
                    Value::Object(m) => m.clone(),
                    _ => {
                        let mut m = Map::new();
                        m.insert("period".into(), Value::String(py_str_value(&period)));
                        m
                    }
                };
                let mut retention = Map::new();
                for (k, v) in std::mem::take(&mut period_map) {
                    retention.insert(k, Value::String(py_str_value(&v)));
                }
                let rp = prov(&format!("retention.{cid}"), answers_path, &who);
                retention.insert("provenance".into(), rp);
                if find_cat_mut(&mut inv, &cid).is_none() {
                    return err(format!(
                        "retention: no data category {} in the inventory",
                        py_repr(&Value::String(cid))
                    ));
                }
                find_cat_mut(&mut inv, &cid)
                    .unwrap()
                    .insert("retention".into(), Value::Object(retention));
            }
        } else if let Some(store_id) = qid.strip_prefix("store.") {
            let value_map = match value {
                Value::Object(m) => m.clone(),
                _ => return Err(Error::Fallback),
            };
            let sidx = {
                let stores = inv.get("stores").and_then(Value::as_array).ok_or_else(|| {
                    Error::Message(format!("{qid}: no such store in the inventory"))
                })?;
                stores
                    .iter()
                    .rposition(|s| s.get("id").and_then(Value::as_str) == Some(store_id))
                    .ok_or_else(|| {
                        Error::Message(format!("{qid}: no such store in the inventory"))
                    })?
            };
            let mut found: Map<String, Value> = inv
                .get("stores")
                .and_then(Value::as_array)
                .and_then(|a| a.get(sidx))
                .and_then(|s| s.get("found_fields"))
                .filter(|v| is_truthy(v))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let kinds: Vec<Value> = match value_map.get("data_categories") {
                Some(v) if is_truthy(v) => py_list(v)?,
                _ => Vec::new(),
            };
            let cats_now = cat_ids(&inv);
            let unknown: Vec<String> = kinds
                .iter()
                .map(py_str_value)
                .filter(|c| !cats_now.contains(c))
                .collect();
            if !unknown.is_empty() {
                return err(format!(
                    "{qid}: no data category {} in the inventory",
                    list_repr(&unknown)
                ));
            }
            let store_id_val = inv
                .get("stores")
                .and_then(Value::as_array)
                .and_then(|a| a.get(sidx))
                .and_then(|s| s.get("id"))
                .cloned()
                .unwrap_or_else(|| Value::String(store_id.to_string()));
            for cid_val in &kinds {
                let cid = py_str_value(cid_val);
                let cidx = inv
                    .get("data_categories")
                    .and_then(Value::as_array)
                    .and_then(|a| {
                        a.iter().rposition(|c| {
                            c.get("id").and_then(Value::as_str) == Some(cid.as_str())
                        })
                    });
                if let Some(cidx) = cidx {
                    let cat = inv
                        .get_mut("data_categories")
                        .and_then(Value::as_array_mut)
                        .and_then(|a| a.get_mut(cidx))
                        .and_then(Value::as_object_mut)
                        .unwrap();
                    ensure_cat_stores(cat).push(store_id_val.clone());
                }
            }
            let raw_found = inv
                .get_mut("stores")
                .and_then(Value::as_array_mut)
                .and_then(|a| a.get_mut(sidx))
                .and_then(Value::as_object_mut)
                .unwrap();
            for key in [
                "type",
                "region",
                "country",
                "encryption_at_rest",
                "ttl_days",
                "public",
                "holds_personal_data",
            ] {
                if let Some(v) = value_map.get(key) {
                    raw_found.insert(key.into(), v.clone());
                    found.remove(key);
                }
            }
            if !kinds.is_empty() && !value_map.contains_key("holds_personal_data") {
                raw_found.insert("holds_personal_data".into(), Value::Bool(true));
            }
            if !found.is_empty() {
                raw_found.insert("found_fields".into(), Value::Object(found));
            } else {
                raw_found.remove("found_fields");
                raw_found.insert("confirmed".into(), p.clone());
            }
        } else if qid == "other_stores" {
            let items: Vec<Value> = if is_none_value(value) {
                Vec::new()
            } else {
                py_list(value)?
            };
            for item in items {
                let im = match &item {
                    Value::Object(m) => m.clone(),
                    _ => return Err(Error::Fallback),
                };
                let sid = match im.get("id") {
                    Some(v) if is_truthy(v) => py_str_value(v),
                    _ => String::new(),
                };
                let existing: BTreeSet<String> = inv
                    .get("stores")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if sid.is_empty() || existing.contains(&sid) {
                    return err(format!(
                        "other_stores: each store needs a new id, got {}",
                        py_repr(&Value::String(sid))
                    ));
                }
                let kinds: Vec<Value> = match im.get("data_categories") {
                    Some(v) if is_truthy(v) => py_list(v)?,
                    _ => Vec::new(),
                };
                let cats_now = cat_ids(&inv);
                let unknown: Vec<String> = kinds
                    .iter()
                    .map(py_str_value)
                    .filter(|c| !cats_now.contains(c))
                    .collect();
                if !unknown.is_empty() {
                    return err(format!(
                        "other_stores/{sid}: no data category {} in the inventory",
                        list_repr(&unknown)
                    ));
                }
                let mut store = Map::new();
                store.insert("id".into(), Value::String(sid.clone()));
                let ty = match im.get("type") {
                    Some(v) if is_truthy(v) => py_str_value(v),
                    _ => "other".to_string(),
                };
                store.insert("type".into(), Value::String(ty));
                for key in [
                    "region",
                    "country",
                    "encryption_at_rest",
                    "ttl_days",
                    "public",
                ] {
                    if let Some(v) = im.get(key) {
                        store.insert(key.into(), v.clone());
                    }
                }
                store.insert("provenance".into(), p.clone());
                store.insert("confirmed".into(), p.clone());
                if !inv.as_object().unwrap().contains_key("stores") {
                    inv.as_object_mut()
                        .unwrap()
                        .insert("stores".into(), Value::Array(Vec::new()));
                }
                inv.get_mut("stores")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .push(Value::Object(store));
                for cid_val in &kinds {
                    let cid = py_str_value(cid_val);
                    if let Some(cat) = find_cat_mut(&mut inv, &cid) {
                        ensure_cat_stores(cat).push(Value::String(sid.clone()));
                    }
                }
            }
        } else if qid == "recipients" {
            let items: Vec<Value> = if is_none_value(value) {
                Vec::new()
            } else {
                py_list(value)?
            };
            if !inv.as_object().unwrap().contains_key("flows") {
                inv.as_object_mut()
                    .unwrap()
                    .insert("flows".into(), Value::Array(Vec::new()));
            }
            for item in items {
                let mut flow = Map::new();
                flow.insert("from".into(), Value::String("app".into()));
                if let Value::Object(m) = &item {
                    for (k, v) in m {
                        flow.insert(k.clone(), v.clone());
                    }
                } else {
                    return Err(Error::Fallback);
                }
                flow.insert("provenance".into(), p.clone());
                inv.get_mut("flows")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .push(Value::Object(flow));
            }
        } else if let Some(flow_id) = qid.strip_prefix("flow.") {
            let flows = inv
                .get("flows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let idx = flows
                .iter()
                .position(|f| f.get("id").and_then(Value::as_str) == Some(flow_id));
            let Some(idx) = idx else {
                return err(format!("{qid}: no such flow in the inventory"));
            };
            let value_map = match value {
                Value::Object(m) => m.clone(),
                _ => return Err(Error::Fallback),
            };
            let cats_now = cat_ids(&inv);
            let unknown: Vec<String> = match value_map.get("data_categories") {
                Some(v) if is_truthy(v) => py_list(v)?
                    .iter()
                    .map(py_str_value)
                    .filter(|c| !cats_now.contains(c))
                    .collect(),
                _ => Vec::new(),
            };
            if !unknown.is_empty() {
                return err(format!(
                    "{qid}: no data category {} in the inventory",
                    list_repr(&unknown)
                ));
            }
            let flows_mut = inv.get_mut("flows").and_then(Value::as_array_mut).unwrap();
            let flow = flows_mut[idx].as_object_mut().unwrap();
            for key in [
                "vendor",
                "destination_country",
                "mechanism",
                "derogation_claimed",
                "data_categories",
            ] {
                if let Some(v) = value_map.get(key) {
                    flow.insert(key.into(), v.clone());
                }
            }
        } else if let Some(dec_id) = qid.strip_prefix("decision.") {
            let decs = inv
                .get("automated_decisions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let idx = decs
                .iter()
                .position(|d| d.get("id").and_then(Value::as_str) == Some(dec_id));
            let Some(idx) = idx else {
                return err(format!("{qid}: no such decision in the inventory"));
            };
            let value_map = match value {
                Value::Object(m) => m.clone(),
                _ => return Err(Error::Fallback),
            };
            let decs_mut = inv
                .get_mut("automated_decisions")
                .and_then(Value::as_array_mut)
                .unwrap();
            let dec = decs_mut[idx].as_object_mut().unwrap();
            for key in [
                "significant_effect",
                "contest_channel",
                "exception_claimed",
                "human_review_step",
                "inputs",
                "output",
            ] {
                if let Some(v) = value_map.get(key) {
                    dec.insert(key.into(), v.clone());
                }
            }
        } else if qid == "confirm_findings" {
            let listed = value.as_object().is_some_and(|m| m.contains_key("confirm"));
            if listed {
                let statements = finding_statements(&inv);
                let where_ = format!("{answers_path}#{qid}");
                let picked = pick(
                    value.as_object().unwrap(),
                    &statements,
                    &where_,
                    notes.as_deref_mut(),
                )?;
                confirm_findings(&mut inv, &picked.reject, &who, &p, Some(&picked.confirm))?;
            } else if listed_only {
                note_short_form(notes.as_deref_mut(), answers_path, qid);
                continue;
            } else {
                let reject: BTreeSet<String> = if is_none_value(value) {
                    BTreeSet::new()
                } else {
                    match value.as_object().and_then(|m| m.get("reject")) {
                        Some(Value::Array(a)) => a.iter().map(py_str_value).collect(),
                        Some(Value::Null) | None => BTreeSet::new(),
                        _ => return Err(Error::Fallback),
                    }
                };
                confirm_findings(&mut inv, &reject, &who, &p, None)?;
            }
        } else if qid == "automated_decisions" {
            let items: Vec<Value> = if is_none_value(value) {
                Vec::new()
            } else {
                py_list(value)?
            };
            if !inv.as_object().unwrap().contains_key("automated_decisions") {
                inv.as_object_mut()
                    .unwrap()
                    .insert("automated_decisions".into(), Value::Array(Vec::new()));
            }
            for item in items {
                let m = match &item {
                    Value::Object(m) => m.clone(),
                    _ => return Err(Error::Fallback),
                };
                let entry = merge_item_with_prov(&m, &p);
                inv.get_mut("automated_decisions")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .push(entry);
            }
        } else if qid == "notice" {
            if !is_none_value(value) {
                let vm = match value {
                    Value::Object(m) => m.clone(),
                    _ => return Err(Error::Fallback),
                };
                let known: BTreeSet<&str> =
                    core_data_rs::NOTICE_ITEMS.iter().map(|i| i.id).collect();
                let mut unknown: BTreeSet<String> = BTreeSet::new();
                if let Some(items) = vm.get("items_present")
                    && is_truthy(items)
                {
                    for item in py_list(items)? {
                        let text = py_str_value(&item);
                        if !known.contains(text.as_str()) {
                            unknown.insert(text);
                        }
                    }
                }
                if !unknown.is_empty() {
                    let sorted: Vec<String> = unknown.into_iter().collect();
                    return err(format!("notice: unknown items {}", list_repr(&sorted)));
                }
                let mut doc = Map::new();
                doc.insert("kind".into(), Value::String("notice".into()));
                let path = match vm.get("path_or_url") {
                    Some(v) if is_truthy(v) => py_str_value(v),
                    _ => "not given".to_string(),
                };
                doc.insert("path_or_url".into(), Value::String(path));
                for key in ["shown_before_submit", "already_informed"] {
                    if let Some(v) = vm.get(key) {
                        doc.insert(key.into(), v.clone());
                    }
                }
                if let Some(items) = vm.get("items_present") {
                    let list = if is_truthy(items) {
                        py_list(items)?
                    } else {
                        Vec::new()
                    };
                    doc.insert("items_present".into(), Value::Array(list));
                }
                doc.insert("provenance".into(), p.clone());
                if !inv.as_object().unwrap().contains_key("documents") {
                    inv.as_object_mut()
                        .unwrap()
                        .insert("documents".into(), Value::Array(Vec::new()));
                }
                inv.get_mut("documents")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .push(Value::Object(doc));
            }
        } else if qid == "confirm_categories" {
            let listed = value.as_object().is_some_and(|m| m.contains_key("confirm"));
            if listed {
                let statements = guess_statements(&inv);
                let where_ = format!("{answers_path}#{qid}");
                let picked = pick(
                    value.as_object().unwrap(),
                    &statements,
                    &where_,
                    notes.as_deref_mut(),
                )?;
                confirm_categories(&mut inv, &picked.reject, &who, Some(&picked.confirm))?;
            } else if listed_only {
                note_short_form(notes.as_deref_mut(), answers_path, qid);
                continue;
            } else {
                let reject: BTreeSet<String> = if is_none_value(value) {
                    BTreeSet::new()
                } else {
                    match value.as_object().and_then(|m| m.get("reject")) {
                        Some(Value::Array(a)) => a.iter().map(py_str_value).collect(),
                        Some(Value::Null) | None => BTreeSet::new(),
                        _ => return Err(Error::Fallback),
                    }
                };
                confirm_categories(&mut inv, &reject, &who, None)?;
            }
        } else {
            return err(format!("{qid}: unknown question id"));
        }
        {
            let org = inv
                .get_mut("organisation")
                .unwrap()
                .as_object_mut()
                .unwrap();
            if !org.contains_key("answered") {
                org.insert(
                    "answered".into(),
                    obj_pairs(&[
                        ("by", Value::String(by.clone())),
                        ("on", Value::String(on.clone())),
                    ]),
                );
            }
        }
        answered.insert(qid.to_string());
    }
    let org_empty = inv
        .get("organisation")
        .and_then(Value::as_object)
        .is_some_and(|m| m.is_empty());
    if org_empty {
        inv.as_object_mut().unwrap().remove("organisation");
    }
    let answered_arr: Vec<Value> = answered.into_iter().map(Value::String).collect();
    if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
        cov.insert("answered".into(), Value::Array(answered_arr));
    } else if let Some(root) = inv.as_object_mut() {
        let mut cov = Map::new();
        cov.insert("answered".into(), Value::Array(answered_arr));
        root.insert("coverage".into(), Value::Object(cov));
    }
    Ok(inv)
}

pub fn apply_answers(
    inv: &Value,
    answers_doc: &Value,
    answers_path: &str,
    listed_only: bool,
    notes: Option<&mut Vec<String>>,
) -> Result<Value> {
    if !answers_doc.is_object() {
        return Err(Error::Fallback);
    }
    apply_answers_inner(inv, answers_doc, answers_path, listed_only, notes)
}

pub fn apply_answers_carefully(
    inv: &Value,
    answers_doc: &Value,
    answers_path: &str,
    notes: &mut Vec<String>,
) -> Result<Value> {
    let Some(doc_map) = answers_doc.as_object() else {
        return err("the answers file must be a mapping with answered_by, answered_on and answers");
    };
    let by = answer_str(doc_map.get("answered_by"));
    let on = answer_str(doc_map.get("answered_on"));
    if by.is_empty() || on.is_empty() {
        return err("the answers file needs answered_by and answered_on");
    }
    let answers_val = doc_map.get("answers").cloned().unwrap_or(Value::Null);
    let answers_map = if is_truthy(&answers_val) {
        match &answers_val {
            Value::Object(m) => m.clone(),
            _ => return err("answers must be a mapping of question ids to answers"),
        }
    } else {
        Map::new()
    };
    let mut current = inv.clone();
    for (qid, value) in &answers_map {
        let mut one_doc = doc_map.clone();
        let mut one_answers = Map::new();
        one_answers.insert(qid.clone(), value.clone());
        one_doc.insert("answers".into(), Value::Object(one_answers));
        let mut local_notes = notes.clone();
        let got = apply_answers_inner(
            &current,
            &Value::Object(one_doc),
            answers_path,
            true,
            Some(&mut local_notes),
        );
        match got {
            Ok(v) if validate_inventory_ok(&v) => {
                *notes = local_notes;
                current = v;
            }
            Ok(_) => {
                notes.push(format!(
                    "{answers_path}#{qid}: not used: the answer is not shaped like the question's example"
                ));
            }
            Err(Error::Message(msg)) => {
                notes.push(format!("{answers_path}#{qid}: not used: {msg}"));
            }
            Err(Error::Fallback) => {
                notes.push(format!(
                    "{answers_path}#{qid}: not used: the answer is not shaped like the question's example"
                ));
            }
            Err(Error::Live(msg)) => {
                notes.push(format!("{answers_path}#{qid}: not used: {msg}"));
            }
        }
    }
    Ok(current)
}

pub fn validate_inventory_ok(inv: &Value) -> bool {
    // Structural checks matching the bundled inventory schema's required pieces and references.
    if !inv.is_object() {
        return false;
    }
    let sys = get(inv, "system");
    if sys
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .is_none_or(|s| s.is_empty())
    {
        return false;
    }
    for key in ["data_categories", "stores"] {
        if !get(inv, key).is_some_and(Value::is_array) {
            return false;
        }
    }
    if let Some(org) = get(inv, "organisation")
        && !org.is_object()
    {
        return false;
    }
    let store_ids: BTreeSet<String> = get(inv, "stores")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut cat_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(cats) = get(inv, "data_categories").and_then(Value::as_array) {
        for c in cats {
            let Some(id) = c.get("id").and_then(Value::as_str) else {
                return false;
            };
            if !cat_ids.insert(id.to_string()) {
                return false;
            }
            if let Some(stores) = c.get("stores").and_then(Value::as_array) {
                for s in stores {
                    if let Some(sid) = s.as_str()
                        && !store_ids.contains(sid)
                    {
                        return false;
                    }
                }
            }
        }
    }
    for section in ["flows", "purposes"] {
        if let Some(items) = get(inv, section).and_then(Value::as_array) {
            for item in items {
                if let Some(cats) = item.get("data_categories").and_then(Value::as_array) {
                    for c in cats {
                        if let Some(cid) = c.as_str()
                            && !cat_ids.contains(cid)
                        {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn apply_answers_carefully_preserves_stale_and_short_form_notes() {
        let inv = json!({
            "system": {"name": "TestApp"},
            "data_categories": [],
            "stores": []
        });
        let answers = json!({
            "answered_by": "Dana Lee",
            "answered_on": "2026-12-26",
            "answers": {
                "confirm_findings": {
                    "confirm": ["store:gone does not exist anymore"],
                    "reject": []
                },
                "confirm_categories": "none"
            }
        });
        let mut notes = Vec::new();
        let _updated = apply_answers_carefully(&inv, &answers, "answers.yaml", &mut notes)
            .expect("apply_answers_carefully should succeed");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("answers.yaml#confirm_findings")
                    && n.contains("the tool no longer finds exactly this")),
            "expected stale-statement note, got: {notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("answers.yaml#confirm_categories") && n.contains("short form")),
            "expected short-form note, got: {notes:?}"
        );
    }
}
