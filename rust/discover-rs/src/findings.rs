//! Port of `src/evidex/discover/findings.py`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Map, Value};

use crate::build::NOT_SEEN_ALWAYS;
use crate::classify::by_name;
use crate::model::{Column, Findings};

pub const UNRESOLVED_CALL: &str = "an outside call whose address the reader could not work out";

const LIMIT_CODE_PYTHON: &str = "outside calls whose address is set only when the system runs (settings files, environment variables) or passes through more than four calls, code in languages other than Python, and network traffic (no traffic capture yet)";
const LIMIT_IAC: &str = "infrastructure outside the Terraform resources the reader knows (AWS S3 and RDS, Google Cloud Storage and Cloud SQL, Azure Storage), Terraform modules and state, and settings changed by hand";
const LIMIT_UI: &str = "pages built in the browser by JavaScript, consent boxes, and links worded in ways the reader does not recognise (templates are read, not rendered)";
const LIMIT_SITE: &str = "on the site that was checked: what scripts do in the browser (no script was run), what happens after someone accepts or refuses cookies, pages behind a login, and pages no link leads to";

fn limits(reader: &str) -> &'static [(usize, &'static str)] {
    match reader {
        "code-python" => &[(0, LIMIT_CODE_PYTHON)],
        "iac-terraform" => &[(1, LIMIT_IAC)],
        "ui-templates" => &[(2, LIMIT_UI)],
        "site-live" => &[(2, LIMIT_SITE)],
        _ => &[],
    }
}

pub fn prov(source: &str, locator: &str, collector: &str, confidence: &str) -> Value {
    let mut m = Map::new();
    m.insert("source".into(), Value::String(source.to_string()));
    m.insert("locator".into(), Value::String(locator.to_string()));
    m.insert("collector".into(), Value::String(collector.to_string()));
    m.insert("confidence".into(), Value::String(confidence.to_string()));
    m.insert("confirmed_by".into(), Value::Null);
    Value::Object(m)
}

/// Match `\((?:[A-Za-z0-9_]+\.)?([A-Za-z0-9_]+)\.[A-Za-z0-9_]+\)\s*$` with search() semantics.
fn table_in_locator(locator: &str) -> Option<String> {
    let chars: Vec<char> = locator.chars().collect();
    fn is_ident_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }
    let mut end = chars.len();
    while end > 0 && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    if end == 0 || chars[end - 1] != ')' {
        return None;
    }
    let close = end - 1;
    // Find a '(' such that chars[open+1..close] matches (?:ident\.)?(group)\.ident
    for open in 0..close {
        if chars[open] != '(' {
            continue;
        }
        let inner = &chars[open + 1..close];
        // Split on '.'
        let mut parts: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut ok = true;
        for &c in inner {
            if c == '.' {
                if cur.is_empty() {
                    ok = false;
                    break;
                }
                parts.push(std::mem::take(&mut cur));
            } else if is_ident_char(c) {
                cur.push(c);
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        if cur.is_empty() {
            continue;
        }
        parts.push(cur);
        let group = if parts.len() == 2 {
            if !parts[0].is_empty() && !parts[1].is_empty() {
                Some(parts[0].clone())
            } else {
                None
            }
        } else if parts.len() == 3 {
            if !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty() {
                Some(parts[1].clone())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(g) = group {
            return Some(g.to_lowercase());
        }
    }
    None
}

pub fn tables_by_category(inv: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let cats = inv
        .get("data_categories")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for cat in cats {
        let Some(cat_obj) = cat.as_object() else {
            continue;
        };
        let Some(evidence) = cat_obj.get("evidence").and_then(Value::as_array) else {
            continue;
        };
        for ev in evidence {
            let Some(ev_obj) = ev.as_object() else {
                continue;
            };
            let locator = ev_obj.get("locator").and_then(Value::as_str).unwrap_or("");
            if let Some(table) = table_in_locator(locator) {
                let source = ev_obj.get("source").and_then(Value::as_str);
                if matches!(source, Some("schema" | "code")) {
                    let id = cat_obj
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    out.entry(table).or_default().insert(id);
                }
            }
        }
    }
    out
}

fn categories(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        let last = name.rsplit('.').next().unwrap_or(name);
        for (cat, _) in by_name(&Column::new("payload", last, "", "", "", "", "")) {
            if !out.contains(&cat) {
                out.push(cat);
            }
        }
    }
    out
}

fn got_field(store: &Map<String, Value>, key: &str) -> bool {
    !matches!(store.get(key), None | Some(Value::Null))
}

pub fn add_findings(inv: &Value, found: &Findings) -> Value {
    let mut inv = inv.clone();
    {
        let root = inv.as_object_mut().expect("inventory object");
        if !root.contains_key("stores") {
            root.insert("stores".into(), Value::Array(Vec::new()));
        }
    }
    // stores lookup by id (last wins, like the Python dict comprehension)
    let mut store_index: HashMap<String, usize> = HashMap::new();
    if let Some(arr) = inv.get("stores").and_then(Value::as_array) {
        for (i, s) in arr.iter().enumerate() {
            if let Some(id) = s.get("id").and_then(Value::as_str) {
                store_index.insert(id.to_string(), i);
            }
        }
    }
    for f in &found.stores {
        let idx = if let Some(&i) = store_index.get(&f.id) {
            i
        } else {
            let mut store = Map::new();
            store.insert("id".into(), Value::String(f.id.clone()));
            store.insert("type".into(), Value::String(f.store_type.clone()));
            store.insert(
                "provenance".into(),
                prov("iac", &f.locator, "iac-terraform", &f.confidence),
            );
            store.insert("holds_personal_data".into(), Value::Null);
            let arr = inv.get_mut("stores").and_then(Value::as_array_mut).unwrap();
            let i = arr.len();
            arr.push(Value::Object(store));
            store_index.insert(f.id.clone(), i);
            i
        };
        let store = inv.get_mut("stores").and_then(Value::as_array_mut).unwrap()[idx]
            .as_object_mut()
            .unwrap();
        if !store.contains_key("found_fields") {
            store.insert("found_fields".into(), Value::Object(Map::new()));
        }
        let field_pairs: Vec<(&str, Option<Value>)> = vec![
            ("region", f.region.clone().map(Value::String)),
            ("country", f.country.clone().map(Value::String)),
            ("public", f.public.map(Value::Bool)),
            ("encryption_at_rest", f.encryption_at_rest.map(Value::Bool)),
            ("ttl_days", f.ttl_days.map(|d| Value::from(d))),
            ("erasure_lock", f.erasure_lock.clone()),
        ];
        for (key, value) in field_pairs {
            if let Some(value) = value {
                if !got_field(store, key) {
                    store.insert(key.to_string(), value);
                    let note = f
                        .notes
                        .get(key)
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| {
                            if key == "country" {
                                format!(
                                    "{}: country of region {}",
                                    f.locator,
                                    f.region.clone().unwrap_or_default()
                                )
                            } else {
                                f.locator.clone()
                            }
                        });
                    let ff = store
                        .get_mut("found_fields")
                        .and_then(Value::as_object_mut)
                        .unwrap();
                    ff.insert(key.to_string(), Value::String(note));
                }
            }
        }
        let empty = store
            .get("found_fields")
            .and_then(Value::as_object)
            .map(|m| m.is_empty())
            .unwrap_or(true);
        if empty {
            store.remove("found_fields");
        }
    }

    // flows
    {
        let root = inv.as_object_mut().unwrap();
        if !root.contains_key("flows") {
            root.insert("flows".into(), Value::Array(Vec::new()));
        }
    }
    let mut taken: HashSet<String> = inv
        .get("flows")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let existing_flow_count = inv
        .get("flows")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mut new_flows = Vec::new();
    for f in &found.flows {
        if taken.contains(&f.id) {
            continue;
        }
        let mut flow = Map::new();
        flow.insert("id".into(), Value::String(f.id.clone()));
        flow.insert("from".into(), Value::String("app".into()));
        flow.insert("to".into(), Value::String(f.host.clone()));
        flow.insert(
            "data_categories".into(),
            Value::Array(
                categories(&f.fields)
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
        flow.insert(
            "provenance".into(),
            prov(&f.source, &f.locator, &f.collector, &f.confidence),
        );
        taken.insert(f.id.clone());
        new_flows.push(Value::Object(flow));
    }
    if !new_flows.is_empty() || existing_flow_count > 0 {
        inv.get_mut("flows")
            .and_then(Value::as_array_mut)
            .unwrap()
            .extend(new_flows);
    }

    // automated_decisions
    {
        let root = inv.as_object_mut().unwrap();
        if !root.contains_key("automated_decisions") {
            root.insert("automated_decisions".into(), Value::Array(Vec::new()));
        }
    }
    let mut taken_dec: HashSet<String> = inv
        .get("automated_decisions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|d| d.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let existing_dec_count = inv
        .get("automated_decisions")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mut new_decs = Vec::new();
    for f in &found.decisions {
        if taken_dec.contains(&f.id) {
            continue;
        }
        taken_dec.insert(f.id.clone());
        let mut dec = Map::new();
        dec.insert("id".into(), Value::String(f.id.clone()));
        dec.insert("component".into(), Value::String(f.component.clone()));
        dec.insert(
            "inputs".into(),
            Value::Array(
                categories(std::slice::from_ref(&f.score))
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
        dec.insert("output".into(), Value::String(f.output.clone()));
        dec.insert(
            "human_review_step".into(),
            f.human_review_step.map(Value::Bool).unwrap_or(Value::Null),
        );
        dec.insert("contest_channel".into(), Value::Null);
        dec.insert("significant_effect".into(), Value::Null);
        dec.insert(
            "provenance".into(),
            prov("code", &f.locator, "code-python", &f.confidence),
        );
        new_decs.push(Value::Object(dec));
    }
    if !new_decs.is_empty() || existing_dec_count > 0 {
        inv.get_mut("automated_decisions")
            .and_then(Value::as_array_mut)
            .unwrap()
            .extend(new_decs);
    }

    let by_table = tables_by_category(&inv);
    if !found.deletions.is_empty() {
        if !inv.as_object().unwrap().contains_key("deletion_jobs") {
            inv.as_object_mut()
                .unwrap()
                .insert("deletion_jobs".into(), Value::Array(Vec::new()));
        }
        let arr = inv
            .get_mut("deletion_jobs")
            .and_then(Value::as_array_mut)
            .unwrap();
        for f in &found.deletions {
            let mut cats: BTreeSet<String> = BTreeSet::new();
            for t in &f.tables {
                if let Some(set) = by_table.get(t) {
                    cats.extend(set.iter().cloned());
                }
            }
            let mut job = Map::new();
            job.insert("id".into(), Value::String(f.id.clone()));
            job.insert(
                "deletes".into(),
                Value::Array(f.tables.iter().cloned().map(Value::String).collect()),
            );
            job.insert(
                "data_categories".into(),
                Value::Array(cats.into_iter().map(Value::String).collect()),
            );
            job.insert(
                "after_days".into(),
                f.after_days.map(Value::from).unwrap_or(Value::Null),
            );
            job.insert(
                "provenance".into(),
                prov("code", &f.locator, "code-python", &f.confidence),
            );
            arr.push(Value::Object(job));
        }
    }

    // forms
    let mut cat_index: HashMap<String, usize> = HashMap::new();
    if let Some(arr) = inv.get("data_categories").and_then(Value::as_array) {
        for (i, c) in arr.iter().enumerate() {
            if let Some(id) = c.get("id").and_then(Value::as_str) {
                cat_index.insert(id.to_string(), i);
            }
        }
    }
    let mut used: HashSet<String> = HashSet::new();
    if !found.forms.is_empty() {
        if !inv.as_object().unwrap().contains_key("collection_points") {
            inv.as_object_mut()
                .unwrap()
                .insert("collection_points".into(), Value::Array(Vec::new()));
        }
    }
    for f in &found.forms {
        let mut fid = f.id.clone();
        let mut n = 2;
        while used.contains(&fid) {
            fid = format!("{}_{}", f.id, n);
            n += 1;
        }
        used.insert(fid.clone());
        let seen = if f.notice_link.as_deref().is_some_and(|s| !s.is_empty()) {
            Value::Bool(true)
        } else if f.page_complete {
            Value::Bool(false)
        } else {
            Value::Null
        };
        let mut form_cats: Vec<String> = Vec::new();
        let path = f
            .locator
            .rsplit_once(':')
            .map(|(a, _)| a.to_string())
            .unwrap_or_else(|| f.locator.clone());
        for (name, line) in &f.fields {
            for (cat_id, conf) in by_name(&Column::new(&fid, name, "", "", "", "", "")) {
                let idx = if let Some(&i) = cat_index.get(&cat_id) {
                    i
                } else {
                    let mut cat = Map::new();
                    cat.insert("id".into(), Value::String(cat_id.clone()));
                    cat.insert("stores".into(), Value::Array(Vec::new()));
                    cat.insert("evidence".into(), Value::Array(Vec::new()));
                    let arr = inv
                        .get_mut("data_categories")
                        .and_then(Value::as_array_mut)
                        .unwrap();
                    let i = arr.len();
                    arr.push(Value::Object(cat));
                    cat_index.insert(cat_id.clone(), i);
                    i
                };
                let cat = inv
                    .get_mut("data_categories")
                    .and_then(Value::as_array_mut)
                    .unwrap()[idx]
                    .as_object_mut()
                    .unwrap();
                if !cat.contains_key("evidence") {
                    cat.insert("evidence".into(), Value::Array(Vec::new()));
                }
                cat.get_mut("evidence")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .push(prov(
                        "ui",
                        &format!("{path}:{line} (form {fid}.{name})"),
                        &f.collector,
                        &conf,
                    ));
                if !form_cats.contains(&cat_id) {
                    form_cats.push(cat_id);
                }
            }
        }
        let mut point = Map::new();
        point.insert("id".into(), Value::String(fid.clone()));
        point.insert("kind".into(), Value::String("web_form".into()));
        point.insert(
            "fields".into(),
            Value::Array(
                f.fields
                    .iter()
                    .map(|(n, _)| Value::String(n.clone()))
                    .collect(),
            ),
        );
        point.insert(
            "data_categories".into(),
            Value::Array(form_cats.into_iter().map(Value::String).collect()),
        );
        point.insert(
            "notice_link".into(),
            f.notice_link
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        point.insert("notice_link_seen".into(), seen);
        point.insert(
            "provenance".into(),
            prov("ui", &f.locator, &f.collector, &f.confidence),
        );
        inv.get_mut("collection_points")
            .and_then(Value::as_array_mut)
            .unwrap()
            .push(Value::Object(point));
    }
    // sort data_categories by id (stable, Python sorted key)
    if let Some(arr) = inv.get_mut("data_categories").and_then(Value::as_array_mut) {
        arr.sort_by(|a, b| {
            a.get("id")
                .and_then(Value::as_str)
                .cmp(&b.get("id").and_then(Value::as_str))
        });
    }

    // coverage
    if !inv.as_object().unwrap().contains_key("coverage") {
        inv.as_object_mut()
            .unwrap()
            .insert("coverage".into(), Value::Object(Map::new()));
    }
    let cov = inv
        .get_mut("coverage")
        .and_then(Value::as_object_mut)
        .unwrap();
    let mut collectors: BTreeSet<String> = cov
        .get("collectors_run")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    collectors.extend(found.readers_run.iter().cloned());
    cov.insert(
        "collectors_run".into(),
        Value::Array(collectors.into_iter().map(Value::String).collect()),
    );
    let mut not_seen: Vec<Value> = cov
        .get("not_seen")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for reader in &found.readers_run {
        for (idx, text) in limits(reader) {
            let old = NOT_SEEN_ALWAYS[*idx];
            let old_val = Value::String(old.to_string());
            if not_seen.iter().any(|v| v == &old_val) {
                for v in &mut not_seen {
                    if v == &old_val {
                        *v = Value::String((*text).to_string());
                    }
                }
            } else if !not_seen.iter().any(|v| v.as_str() == Some(*text)) {
                not_seen.push(Value::String((*text).to_string()));
            }
        }
    }
    not_seen.extend(found.not_seen.iter().map(|s| Value::String(s.clone())));
    not_seen.extend(
        found
            .unreadable
            .iter()
            .map(|u| Value::String(format!("a file a reader could not parse: {u}"))),
    );
    not_seen.extend(
        found
            .unresolved
            .iter()
            .map(|u| Value::String(format!("{UNRESOLVED_CALL}: {u}"))),
    );
    cov.insert("not_seen".into(), Value::Array(not_seen));
    let mut scans: Vec<Value> = cov
        .get("scans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    scans.extend(found.scans.iter().cloned());
    cov.insert("scans".into(), Value::Array(scans));
    let mut failures: Vec<Value> = cov
        .get("read_failures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    failures.extend(found.failures.iter().map(|f| f.to_value()));
    cov.insert("read_failures".into(), Value::Array(failures));

    let root = inv.as_object_mut().unwrap();
    for key in [
        "flows",
        "automated_decisions",
        "deletion_jobs",
        "collection_points",
    ] {
        let empty = match root.get(key) {
            None | Some(Value::Null) => true,
            Some(Value::Array(a)) => a.is_empty(),
            Some(Value::Bool(b)) => !*b,
            Some(Value::String(s)) => s.is_empty(),
            Some(Value::Object(m)) => m.is_empty(),
            _ => false,
        };
        if empty {
            root.remove(key);
        }
    }
    inv
}
