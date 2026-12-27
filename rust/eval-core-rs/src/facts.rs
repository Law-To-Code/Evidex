//! Fact building and law-neutral checks, mirroring `src/evidex/eval/facts.py`.

use std::collections::{BTreeMap, BTreeSet};

use core_data_rs::CHECKS;
use serde_json::{Map, Value, json};
use yaml_rs::py::{is_truthy, py_str, py_strip};

pub const FOUND: &str = "found";
pub const MISSING: &str = "missing";
pub const UNCLEAR: &str = "unclear";
pub const NOT_RUN: &str = "not_run";

const NONE_WORDS: &[&str] = &[
    "",
    "none",
    "none yet",
    "no",
    "nothing",
    "not yet",
    "not set",
    "unknown",
    "n/a",
    "na",
    "manual review only",
];

fn confirmed(prov: Option<&Value>) -> bool {
    prov.and_then(|p| p.get("confirmed_by"))
        .is_some_and(is_truthy)
}

fn confirmed_by(prov: Option<&Value>) -> Value {
    match prov.and_then(|p| p.get("confirmed_by")) {
        Some(v) if is_truthy(v) => v.clone(),
        _ => Value::Null,
    }
}

fn ev_entry(item: &Value, fact_id: Option<&str>, field: Option<&str>) -> Value {
    let base_loc = item
        .get("locator")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (loc, note) = match field
        .and_then(|f| item.get("field_locators").and_then(|m| m.get(f)))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(found) => match found.split_once(": ") {
            Some((l, n)) => (l.to_string(), Some(n.to_string())),
            None => (found.to_string(), None),
        },
        None => (base_loc, None),
    };
    let fid = fact_id.map(str::to_string).unwrap_or_else(|| {
        item.get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    });
    let mut out = Map::new();
    out.insert("locator".into(), Value::String(loc));
    out.insert("fact_id".into(), Value::String(fid));
    out.insert(
        "confirmed_by".into(),
        item.get("confirmed_by").cloned().unwrap_or(Value::Null),
    );
    if let Some(n) = note
        && !n.is_empty()
    {
        out.insert("note".into(), Value::String(n));
    }
    Value::Object(out)
}

fn result(outcome: &str, conf: bool, evidence: Vec<Value>, detail: Map<String, Value>) -> Value {
    json!({
        "outcome": outcome,
        "confirmed": conf,
        "evidence": evidence,
        "detail": Value::Object(detail),
    })
}

fn result_simple(outcome: &str) -> Value {
    result(outcome, false, Vec::new(), Map::new())
}

fn arr_slice(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn str_field(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

pub fn build_facts(inv: &Value) -> Value {
    let coverage = inv.get("coverage");
    let open_qs: BTreeSet<String> = arr_slice(coverage.and_then(|c| c.get("open_questions")))
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let answered: BTreeSet<String> = arr_slice(coverage.and_then(|c| c.get("answered")))
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let org = inv.get("organisation");
    let cats = arr_slice(inv.get("data_categories"));

    let mut store_ids_with_data: BTreeSet<String> = BTreeSet::new();
    for c in cats {
        for sid in arr_slice(c.get("stores")) {
            if let Some(s) = sid.as_str() {
                store_ids_with_data.insert(s.to_string());
            }
        }
    }

    let stores: Vec<Value> = arr_slice(inv.get("stores"))
        .iter()
        .map(|s| {
            let id = str_field(s, "id");
            let conf_val = s.get("confirmed");
            let prov_val = s.get("provenance");
            let locator = prov_val
                .filter(|p| is_truthy(p))
                .or_else(|| conf_val.filter(|c| is_truthy(c)))
                .and_then(|m| m.get("locator"))
                .cloned()
                .unwrap_or_else(|| Value::String(id.clone()));
            let holds = s
                .get("holds_personal_data")
                .cloned()
                .unwrap_or_else(|| Value::Bool(store_ids_with_data.contains(&id)));
            let conf = confirmed(conf_val) || confirmed(prov_val);
            let by = {
                let b1 = confirmed_by(conf_val);
                if is_truthy(&b1) {
                    b1
                } else {
                    confirmed_by(prov_val)
                }
            };
            json!({
                "id": id,
                "country": s.get("country").cloned().unwrap_or(Value::Null),
                "public": s.get("public").cloned().unwrap_or(Value::Null),
                "encryption_at_rest": s.get("encryption_at_rest").cloned().unwrap_or(Value::Null),
                "ttl_days": s.get("ttl_days").cloned().unwrap_or(Value::Null),
                "holds_personal_data": holds,
                "confirmed": conf,
                "locator": locator,
                "field_locators": s.get("found_fields").cloned().filter(is_truthy).unwrap_or_else(|| json!({})),
                "confirmed_by": by,
            })
        })
        .collect();

    let flows: Vec<Value> = arr_slice(inv.get("flows"))
        .iter()
        .map(|f| {
            let prov = f.get("provenance");
            json!({
                "id": str_field(f, "id"),
                "to": f.get("to").cloned().unwrap_or(Value::Null),
                "destination_country": f.get("destination_country").cloned().unwrap_or(Value::Null),
                "mechanism": f.get("mechanism").cloned().unwrap_or(Value::Null),
                "derogation_claimed": f.get("derogation_claimed").cloned().unwrap_or(Value::Null),
                "confirmed": confirmed(prov),
                "locator": prov.and_then(|p| p.get("locator")).cloned().unwrap_or(Value::Null),
                "confirmed_by": confirmed_by(prov),
            })
        })
        .collect();

    let decisions: Vec<Value> = arr_slice(inv.get("automated_decisions"))
        .iter()
        .map(|d| {
            let prov = d.get("provenance");
            json!({
                "id": str_field(d, "id"),
                "component": d.get("component").cloned().unwrap_or(Value::Null),
                "inputs": d.get("inputs").cloned().filter(is_truthy).unwrap_or_else(|| json!([])),
                "human_review_step": d.get("human_review_step").cloned().unwrap_or(Value::Null),
                "contest_channel": d.get("contest_channel").cloned().unwrap_or(Value::Null),
                "significant_effect": d.get("significant_effect").cloned().unwrap_or(Value::Null),
                "exception_claimed": d.get("exception_claimed").cloned().unwrap_or(Value::Null),
                "confirmed": confirmed(prov),
                "locator": prov.and_then(|p| p.get("locator")).cloned().unwrap_or(Value::Null),
                "confirmed_by": confirmed_by(prov),
            })
        })
        .collect();

    let jobs: Vec<Value> = arr_slice(inv.get("deletion_jobs"))
        .iter()
        .map(|j| {
            let prov = j.get("provenance");
            json!({
                "id": str_field(j, "id"),
                "categories": j.get("data_categories").cloned().filter(is_truthy).unwrap_or_else(|| json!([])),
                "confirmed": confirmed(prov),
                "locator": prov.and_then(|p| p.get("locator")).cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    let mut categories = Vec::with_capacity(cats.len());
    for c in cats {
        let cid = str_field(c, "id");
        let ret = c.get("retention").and_then(Value::as_object);
        let deleted_by = ret
            .and_then(|r| r.get("deleted_by"))
            .map(|v| py_strip(&py_str(v)).to_lowercase())
            .unwrap_or_default();
        let has_deleted_by_key = ret.is_some_and(|r| r.contains_key("deleted_by"));
        let by_job: Vec<&Value> = jobs
            .iter()
            .filter(|j| {
                arr_slice(j.get("categories"))
                    .iter()
                    .any(|x| x.as_str() == Some(cid.as_str()))
            })
            .collect();
        let raw_period = ret.and_then(|r| r.get("period"));
        let has_period = match raw_period {
            Some(Value::Bool(_)) => false,
            Some(v) => !NONE_WORDS.contains(&py_strip(&py_str(v)).to_lowercase().as_str()),
            None => false,
        };
        let deletion_named =
            ret.is_some() && has_deleted_by_key && !NONE_WORDS.contains(&deleted_by.as_str());
        let deletion_found: Vec<Value> = by_job
            .iter()
            .filter_map(|j| j.get("locator").cloned())
            .collect();
        let deletion_found_confirmed = !by_job.is_empty()
            && by_job
                .iter()
                .all(|j| j.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let deletion_absent = ret.is_some()
            && has_deleted_by_key
            && NONE_WORDS.contains(&deleted_by.as_str())
            && by_job.is_empty();
        let ret_prov = ret.and_then(|r| r.get("provenance"));
        let locator = ret_prov
            .and_then(|p| p.get("locator"))
            .filter(|v| is_truthy(v))
            .cloned()
            .or_else(|| {
                arr_slice(c.get("evidence"))
                    .first()
                    .and_then(|e| e.get("locator"))
                    .filter(|v| is_truthy(v))
                    .cloned()
            })
            .unwrap_or_else(|| Value::String(cid.clone()));

        let mut seen_stores = BTreeSet::new();
        let mut dedup_stores = Vec::new();
        for sid in arr_slice(c.get("stores")) {
            if let Some(s) = sid.as_str()
                && seen_stores.insert(s.to_string())
            {
                dedup_stores.push(Value::String(s.to_string()));
            }
        }
        categories.push(json!({
            "id": cid,
            "stores": dedup_stores,
            "has_period": has_period,
            "deletion_named": deletion_named,
            "deletion_found": deletion_found,
            "deletion_found_confirmed": deletion_found_confirmed,
            "deletion_absent": deletion_absent,
            "locator": locator,
            "confirmed": confirmed(ret_prov),
            "confirmed_by": confirmed_by(ret_prov),
        }));
    }

    let notices: Vec<&Value> = arr_slice(inv.get("documents"))
        .iter()
        .filter(|d| d.get("kind").and_then(Value::as_str) == Some("notice"))
        .collect();
    let notice = notices.first().map(|n| {
        let prov = n.get("provenance");
        json!({
            "locator": n.get("path_or_url").cloned().unwrap_or(Value::Null),
            "shown_before_submit": n.get("shown_before_submit").cloned().unwrap_or(Value::Null),
            "items_present": n.get("items_present").cloned().unwrap_or(Value::Null),
            "already_informed": n.get("already_informed").and_then(Value::as_bool) == Some(true),
            "confirmed": confirmed(prov),
            "confirmed_by": confirmed_by(prov),
        })
    });

    let forms: Vec<Value> = arr_slice(inv.get("collection_points"))
        .iter()
        .map(|f| {
            let prov = f.get("provenance");
            json!({
                "id": str_field(f, "id"),
                "link_seen": f.get("notice_link_seen").cloned().unwrap_or(Value::Null),
                "confirmed": confirmed(prov),
                "locator": prov.and_then(|p| p.get("locator")).cloned().unwrap_or(Value::Null),
                "confirmed_by": confirmed_by(prov),
            })
        })
        .collect();

    let bases: Vec<Value> = arr_slice(inv.get("purposes"))
        .iter()
        .map(|p| {
            let b = p
                .get("lawful_basis_claimed")
                .filter(|v| is_truthy(v))
                .map(|v| py_str(v).to_lowercase())
                .unwrap_or_default();
            Value::String(b)
        })
        .collect();

    let est_countries: Vec<Value> = arr_slice(org.and_then(|o| o.get("establishments")))
        .iter()
        .filter_map(|e| e.get("country").cloned())
        .collect();
    let establishments_known = !est_countries.is_empty();
    let subject_countries: BTreeSet<String> = arr_slice(inv.get("data_subjects"))
        .iter()
        .flat_map(|s| arr_slice(s.get("countries")))
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();

    json!({
        "open_questions": open_qs.into_iter().collect::<Vec<_>>(),
        "organisation": {
            "establishment_countries": est_countries,
            "establishments_known": establishments_known,
            "offers_to": org.and_then(|o| o.get("offers_to")).cloned().unwrap_or(Value::Null),
            "dpo_appointed": org.and_then(|o| o.get("dpo_appointed")).cloned().unwrap_or(Value::Null),
        },
        "subjects_known": !arr_slice(inv.get("data_subjects")).is_empty(),
        "subject_countries": subject_countries.into_iter().collect::<Vec<_>>(),
        "purposes_known": !arr_slice(inv.get("purposes")).is_empty(),
        "bases": bases,
        "categories": categories,
        "stores": stores,
        "flows": flows,
        "recipients_known": !arr_slice(inv.get("flows")).is_empty() || answered.contains("recipients"),
        "decisions": decisions,
        "decisions_known": !arr_slice(inv.get("automated_decisions")).is_empty() || answered.contains("automated_decisions"),
        "notice": notice,
        "notice_known": !notices.is_empty() || answered.contains("notice"),
        "forms": forms,
        "deletion_jobs": jobs,
    })
}

fn tri(
    values: &[Option<bool>],
    conf: bool,
    evidence: &[Value],
    detail: Map<String, Value>,
) -> Value {
    if values.contains(&Some(false)) {
        let ev: Vec<Value> = evidence
            .iter()
            .zip(values.iter())
            .filter(|&(_, v)| *v == Some(false))
            .map(|(e, _)| e.clone())
            .collect();
        return result(MISSING, conf, ev, detail);
    }
    if !values.is_empty() && values.iter().all(|v| *v == Some(true)) {
        return result(FOUND, conf, evidence.to_vec(), detail);
    }
    let ev: Vec<Value> = evidence
        .iter()
        .zip(values.iter())
        .filter(|&(_, v)| v.is_none())
        .map(|(e, _)| e.clone())
        .collect();
    result(UNCLEAR, false, ev, detail)
}

pub fn run_checks(
    facts: &Value,
    classes: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Value> {
    let mut out: BTreeMap<String, Value> = CHECKS
        .iter()
        .map(|c| (c.id.to_string(), result_simple(NOT_RUN)))
        .collect();

    let cats = arr_slice(facts.get("categories"));
    let stores = arr_slice(facts.get("stores"));
    let decisions = arr_slice(facts.get("decisions"));

    // retention
    if !cats.is_empty() {
        let lacking: Vec<Value> = cats
            .iter()
            .filter(|c| {
                !c.get("has_period")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .map(|c| json!(str_field(c, "id")))
            .collect();
        if lacking.is_empty() {
            let ev: Vec<Value> = cats
                .iter()
                .map(|c| ev_entry(c, Some(&format!("retention.{}", str_field(c, "id"))), None))
                .collect();
            let conf = cats
                .iter()
                .all(|c| c.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
            out.insert(
                "retention.period_documented".into(),
                result(FOUND, conf, ev, Map::new()),
            );
        } else {
            let ev: Vec<Value> = cats
                .iter()
                .filter(|c| {
                    !c.get("has_period")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
                .map(|c| ev_entry(c, Some(&format!("retention.{}", str_field(c, "id"))), None))
                .collect();
            let mut detail = Map::new();
            detail.insert("lacking".into(), Value::Array(lacking));
            out.insert(
                "retention.period_documented".into(),
                result(UNCLEAR, false, ev, detail),
            );
        }

        let absent: Vec<&Value> = cats
            .iter()
            .filter(|c| {
                c.get("deletion_absent")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .collect();
        let named: Vec<&Value> = cats
            .iter()
            .filter(|c| {
                c.get("deletion_named")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || !arr_slice(c.get("deletion_found")).is_empty()
            })
            .collect();
        if !absent.is_empty() {
            let ev: Vec<Value> = absent
                .iter()
                .map(|c| ev_entry(c, Some(&format!("retention.{}", str_field(c, "id"))), None))
                .collect();
            let conf = absent
                .iter()
                .any(|c| c.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
            let mut detail = Map::new();
            detail.insert(
                "lacking".into(),
                Value::Array(absent.iter().map(|c| json!(str_field(c, "id"))).collect()),
            );
            out.insert(
                "retention.deletion_job".into(),
                result(MISSING, conf, ev, detail),
            );
        } else if !named.is_empty() && named.len() == cats.len() {
            let mut ev: Vec<Value> = named
                .iter()
                .filter(|c| {
                    c.get("deletion_named")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
                .map(|c| ev_entry(c, Some(&format!("retention.{}", str_field(c, "id"))), None))
                .collect();
            for c in &named {
                let cid = str_field(c, "id");
                for loc in arr_slice(c.get("deletion_found")) {
                    ev.push(json!({ "locator": loc, "fact_id": format!("deletion.{cid}") }));
                }
            }
            let conf = named.iter().all(|c| {
                (c.get("deletion_named")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && c.get("confirmed").and_then(Value::as_bool).unwrap_or(false))
                    || c.get("deletion_found_confirmed")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
            });
            out.insert(
                "retention.deletion_job".into(),
                result(FOUND, conf, ev, Map::new()),
            );
        } else {
            let lacking: Vec<Value> = cats
                .iter()
                .filter(|c| !named.iter().any(|n| n.get("id") == c.get("id")))
                .map(|c| json!(str_field(c, "id")))
                .collect();
            let mut detail = Map::new();
            detail.insert("lacking".into(), Value::Array(lacking));
            out.insert(
                "retention.deletion_job".into(),
                result(UNCLEAR, false, Vec::new(), detail),
            );
        }

        // Cross-store deletion coverage
        let store_map: BTreeMap<String, &Value> =
            stores.iter().map(|s| (str_field(s, "id"), s)).collect();
        let pairs: Vec<(&Value, String)> = cats
            .iter()
            .flat_map(|c| {
                arr_slice(c.get("stores"))
                    .iter()
                    .filter_map(Value::as_str)
                    .map(move |sid| (c, sid.to_string()))
            })
            .collect();
        if !pairs.is_empty() {
            let mut covered_ev = Vec::new();
            let mut missing_pairs = Vec::new();
            let mut missing_ev = Vec::new();
            let mut missing_confirmed = false;
            let mut unclear_pairs = Vec::new();
            let mut unclear_ev = Vec::new();
            let mut seen_ev: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
            let mut all_conf = true;

            let mut add_ev = |bucket: &mut Vec<Value>, entry: Value| {
                let key = (
                    str_field(&entry, "fact_id"),
                    str_field(&entry, "locator"),
                    entry
                        .get("confirmed_by")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                );
                if seen_ev.insert(key) {
                    bucket.push(entry);
                }
            };

            for (c, sid) in pairs {
                let cid = str_field(c, "id");
                let Some(st) = store_map.get(&sid).copied() else {
                    unclear_pairs.push(format!("{cid}@{sid}"));
                    add_ev(
                        &mut unclear_ev,
                        ev_entry(c, Some(&format!("retention.{cid}")), None),
                    );
                    continue;
                };
                let has_ttl = st
                    .get("ttl_days")
                    .and_then(Value::as_i64)
                    .is_some_and(|t| t > 0);
                let single_store = arr_slice(c.get("stores")).len() == 1;
                let has_job = single_store && !arr_slice(c.get("deletion_found")).is_empty();
                let has_named = single_store
                    && c.get("deletion_named")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                if has_ttl || has_job || has_named {
                    let mut pair_conf = true;
                    if has_ttl {
                        add_ev(
                            &mut covered_ev,
                            ev_entry(st, Some(&format!("store.{sid}")), None),
                        );
                        pair_conf = pair_conf
                            && st
                                .get("confirmed")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                    }
                    if has_job {
                        for loc in arr_slice(c.get("deletion_found")) {
                            add_ev(
                                &mut covered_ev,
                                json!({ "locator": loc, "fact_id": format!("deletion.{cid}") }),
                            );
                        }
                        pair_conf = pair_conf
                            && c.get("deletion_found_confirmed")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                    }
                    if has_named {
                        add_ev(
                            &mut covered_ev,
                            ev_entry(c, Some(&format!("retention.{cid}")), None),
                        );
                        pair_conf = pair_conf
                            && c.get("confirmed").and_then(Value::as_bool).unwrap_or(false);
                    }
                    all_conf = all_conf && pair_conf;
                } else if c
                    .get("deletion_absent")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    missing_pairs.push(format!("{cid}@{sid}"));
                    add_ev(
                        &mut missing_ev,
                        ev_entry(c, Some(&format!("retention.{cid}")), None),
                    );
                    missing_confirmed = missing_confirmed
                        || c.get("confirmed").and_then(Value::as_bool).unwrap_or(false);
                } else {
                    unclear_pairs.push(format!("{cid}@{sid}"));
                    add_ev(
                        &mut unclear_ev,
                        ev_entry(c, Some(&format!("retention.{cid}")), None),
                    );
                }
            }
            if !missing_pairs.is_empty() {
                let mut ev = missing_ev;
                ev.extend(unclear_ev);
                let mut uncovered = missing_pairs;
                uncovered.extend(unclear_pairs);
                let mut detail = Map::new();
                detail.insert("uncovered".into(), json!(uncovered));
                out.insert(
                    "dsr.deletion_reaches_all_stores".into(),
                    result(MISSING, missing_confirmed, ev, detail),
                );
            } else if !unclear_pairs.is_empty() {
                let mut detail = Map::new();
                detail.insert("uncovered".into(), json!(unclear_pairs));
                out.insert(
                    "dsr.deletion_reaches_all_stores".into(),
                    result(UNCLEAR, false, unclear_ev, detail),
                );
            } else {
                out.insert(
                    "dsr.deletion_reaches_all_stores".into(),
                    result(FOUND, all_conf, covered_ev, Map::new()),
                );
            }
        }
    }

    // notice
    let n = facts.get("notice").filter(|v| !v.is_null());
    let notice_known = facts
        .get("notice_known")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let no_link: Vec<&Value> = arr_slice(facts.get("forms"))
        .iter()
        .filter(|f| f.get("link_seen").and_then(Value::as_bool) == Some(false))
        .collect();
    match n {
        None => {
            if notice_known {
                let mut d1 = Map::new();
                d1.insert("note".into(), Value::String("no notice".into()));
                out.insert(
                    "notice.shown_before_submit".into(),
                    result(MISSING, true, Vec::new(), d1),
                );
                let mut d2 = Map::new();
                d2.insert("items".into(), json!([]));
                out.insert(
                    "notice.items_present".into(),
                    result(MISSING, true, Vec::new(), d2),
                );
            } else {
                out.insert("notice.shown_before_submit".into(), result_simple(UNCLEAR));
                out.insert("notice.items_present".into(), result_simple(UNCLEAR));
            }
        }
        Some(n) => {
            let ev = vec![ev_entry(n, Some("notice"), None)];
            let conf = n.get("confirmed").and_then(Value::as_bool).unwrap_or(false);
            let sbs = n.get("shown_before_submit");
            let outcome = match sbs {
                None | Some(Value::Null) => UNCLEAR,
                Some(v) if is_truthy(v) => FOUND,
                Some(_) => MISSING,
            };
            out.insert(
                "notice.shown_before_submit".into(),
                result(outcome, conf, ev.clone(), Map::new()),
            );
            let items = n.get("items_present");
            if items.is_none_or(Value::is_null) {
                out.insert(
                    "notice.items_present".into(),
                    result(UNCLEAR, false, ev, Map::new()),
                );
            } else {
                let mut d = Map::new();
                d.insert("items".into(), items.cloned().unwrap_or(Value::Null));
                out.insert("notice.items_present".into(), result(FOUND, conf, ev, d));
            }
        }
    }
    if !no_link.is_empty() && !(n.is_none() && notice_known) {
        let conf = no_link
            .iter()
            .all(|f| f.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let ev: Vec<Value> = no_link.iter().map(|f| ev_entry(f, None, None)).collect();
        let mut d = Map::new();
        d.insert(
            "forms".into(),
            Value::Array(no_link.iter().map(|f| json!(str_field(f, "id"))).collect()),
        );
        out.insert(
            "notice.shown_before_submit".into(),
            result(MISSING, conf, ev, d),
        );
    }

    // automated decisions
    if !decisions.is_empty() {
        let ev: Vec<Value> = decisions.iter().map(|d| ev_entry(d, None, None)).collect();
        let conf = decisions
            .iter()
            .all(|d| d.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let solely: Vec<String> = decisions
            .iter()
            .filter(|d| d.get("human_review_step").and_then(Value::as_bool) == Some(false))
            .map(|d| str_field(d, "id"))
            .collect();
        let solely_set: BTreeSet<&str> = solely.iter().map(String::as_str).collect();
        let ev_solely: Vec<Value> = if !solely.is_empty() {
            ev.iter()
                .filter(|e| {
                    e.get("fact_id")
                        .and_then(Value::as_str)
                        .is_some_and(|fid| solely_set.contains(fid))
                })
                .cloned()
                .collect()
        } else {
            ev.clone()
        };
        let mut d_solely = Map::new();
        d_solely.insert("decisions".into(), json!(solely));
        out.insert(
            "adm.solely_automated_path".into(),
            result(
                if !solely.is_empty() { FOUND } else { MISSING },
                conf,
                ev_solely,
                d_solely,
            ),
        );
        let hr: Vec<Option<bool>> = decisions
            .iter()
            .map(|d| d.get("human_review_step").and_then(Value::as_bool))
            .collect();
        out.insert(
            "adm.human_review_step".into(),
            tri(&hr, conf, &ev, Map::new()),
        );
        let cc: Vec<Option<bool>> = decisions
            .iter()
            .map(|d| d.get("contest_channel").and_then(Value::as_bool))
            .collect();
        out.insert(
            "adm.contest_channel".into(),
            tri(&cc, conf, &ev, Map::new()),
        );

        let mut special: BTreeSet<&str> = BTreeSet::new();
        for key in ["special_categories", "criminal_data"] {
            if let Some(list) = classes.get(key) {
                for item in list {
                    special.insert(item.as_str());
                }
            }
        }
        let mut hits: BTreeSet<String> = BTreeSet::new();
        let mut using = Vec::new();
        for (e, d) in ev.iter().zip(decisions.iter()) {
            let mut matched = false;
            for inp in arr_slice(d.get("inputs")) {
                if let Some(s) = inp.as_str()
                    && special.contains(s)
                {
                    hits.insert(s.to_string());
                    matched = true;
                }
            }
            if matched {
                using.push(e.clone());
            }
        }
        let mut d_hits = Map::new();
        d_hits.insert("categories".into(), json!(hits.iter().collect::<Vec<_>>()));
        out.insert(
            "adm.special_category_inputs".into(),
            result(
                if !hits.is_empty() { FOUND } else { MISSING },
                conf,
                if !hits.is_empty() { using } else { ev },
                d_hits,
            ),
        );
    } else if facts
        .get("decisions_known")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.insert(
            "adm.solely_automated_path".into(),
            result(MISSING, true, Vec::new(), Map::new()),
        );
    }

    // security
    let held: Vec<&Value> = stores
        .iter()
        .filter(|s| s.get("holds_personal_data").and_then(Value::as_bool) == Some(true))
        .collect();
    if !held.is_empty() {
        let conf = held
            .iter()
            .all(|s| s.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let ev: Vec<Value> = held
            .iter()
            .map(|s| ev_entry(s, None, Some("public")))
            .collect();
        let public: Vec<String> = held
            .iter()
            .filter(|s| s.get("public").and_then(Value::as_bool) == Some(true))
            .map(|s| str_field(s, "id"))
            .collect();
        let pub_set: BTreeSet<&str> = public.iter().map(String::as_str).collect();
        if !public.is_empty() {
            let pub_ev: Vec<Value> = ev
                .iter()
                .filter(|e| {
                    e.get("fact_id")
                        .and_then(Value::as_str)
                        .is_some_and(|fid| pub_set.contains(fid))
                })
                .cloned()
                .collect();
            let mut d = Map::new();
            d.insert("stores".into(), json!(public));
            out.insert("sec.public_buckets".into(), result(FOUND, conf, pub_ev, d));
        } else if held
            .iter()
            .all(|s| s.get("public").and_then(Value::as_bool) == Some(false))
        {
            out.insert(
                "sec.public_buckets".into(),
                result(MISSING, conf, ev, Map::new()),
            );
        } else {
            let unk_ev: Vec<Value> = ev
                .iter()
                .zip(held.iter())
                .filter(|&(_, s)| s.get("public").is_none_or(Value::is_null))
                .map(|(e, _)| e.clone())
                .collect();
            out.insert(
                "sec.public_buckets".into(),
                result(UNCLEAR, false, unk_ev, Map::new()),
            );
        }
        let enc: Vec<Option<bool>> = held
            .iter()
            .map(|s| s.get("encryption_at_rest").and_then(Value::as_bool))
            .collect();
        let enc_ev: Vec<Value> = held
            .iter()
            .map(|s| ev_entry(s, None, Some("encryption_at_rest")))
            .collect();
        let lacking: Vec<Value> = held
            .iter()
            .filter(|s| s.get("encryption_at_rest").and_then(Value::as_bool) != Some(true))
            .map(|s| json!(str_field(s, "id")))
            .collect();
        let mut d_enc = Map::new();
        d_enc.insert("lacking".into(), Value::Array(lacking));
        out.insert(
            "sec.encryption_at_rest".into(),
            tri(&enc, conf, &enc_ev, d_enc),
        );
    }

    // transfers
    let located: Vec<&Value> = stores
        .iter()
        .filter(|s| s.get("country").is_some_and(is_truthy))
        .collect();
    if !located.is_empty() {
        let outcome = if located.len() == stores.len() {
            FOUND
        } else {
            UNCLEAR
        };
        let conf = located
            .iter()
            .all(|s| s.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let ev: Vec<Value> = located
            .iter()
            .map(|s| ev_entry(s, None, Some("country")))
            .collect();
        out.insert(
            "xfer.store_region".into(),
            result(outcome, conf, ev, Map::new()),
        );
    }
    let flows = arr_slice(facts.get("flows"));
    if !flows.is_empty() {
        let ev: Vec<Value> = flows.iter().map(|f| ev_entry(f, None, None)).collect();
        let conf = flows
            .iter()
            .all(|f| f.get("confirmed").and_then(Value::as_bool).unwrap_or(false));
        let vc: Vec<Option<bool>> = flows
            .iter()
            .map(|f| {
                f.get("destination_country")
                    .is_some_and(is_truthy)
                    .then_some(true)
            })
            .collect();
        out.insert(
            "xfer.vendor_country".into(),
            tri(&vc, conf, &ev, Map::new()),
        );
        let lacking: Vec<String> = flows
            .iter()
            .filter(|f| !f.get("mechanism").is_some_and(is_truthy))
            .map(|f| str_field(f, "id"))
            .collect();
        let lack_set: BTreeSet<&str> = lacking.iter().map(String::as_str).collect();
        let mech_ev = if !lacking.is_empty() {
            ev.iter()
                .filter(|e| {
                    e.get("fact_id")
                        .and_then(Value::as_str)
                        .is_some_and(|fid| lack_set.contains(fid))
                })
                .cloned()
                .collect()
        } else {
            ev
        };
        let mut d_lack = Map::new();
        d_lack.insert("lacking".into(), json!(lacking));
        out.insert(
            "xfer.mechanism_recorded".into(),
            result(
                if !lacking.is_empty() { MISSING } else { FOUND },
                conf,
                mech_ev,
                d_lack,
            ),
        );
    } else if facts
        .get("recipients_known")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out.insert(
            "xfer.vendor_country".into(),
            result(MISSING, true, Vec::new(), Map::new()),
        );
    }

    out
}
