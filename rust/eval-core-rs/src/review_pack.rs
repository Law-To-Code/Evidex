//! Offline review-pack builder, mirroring `src/evidex/review_pack.py`.

use std::collections::BTreeSet;
use std::path::Path;

use core_data_rs::{CHECKS, failure_modes_for};
use serde_json::{Map, Value, json};

use crate::evaluate::{blind_spots_for, inventory_hash};

pub const FORMAT: i64 = 1;

fn obj_or_empty(v: Option<&Value>) -> Map<String, Value> {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

fn arr_slice(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn safe_system(inv: &Value) -> Value {
    let sys = obj_or_empty(inv.get("system"));
    let mut out = Map::new();
    for key in ["name", "version", "scanned_at"] {
        if let Some(v) = sys.get(key)
            && !v.is_null()
        {
            out.insert(key.to_string(), v.clone());
        }
    }
    Value::Object(out)
}

fn truthy_loc(v: &Value) -> Option<String> {
    if !yaml_rs::py::is_truthy(v) {
        return None;
    }
    Some(match v {
        Value::String(s) => s.clone(),
        other => yaml_rs::py::py_str(other),
    })
}

fn collect_locators(inv: &Value) -> Vec<String> {
    let mut locs = Vec::new();
    for raw in arr_slice(inv.get("data_categories")) {
        for ev in arr_slice(raw.get("evidence")) {
            if let Some(loc) = ev.get("locator").and_then(truthy_loc) {
                locs.push(loc);
            }
        }
        if let Some(loc) = raw
            .get("retention")
            .and_then(|r| r.get("provenance"))
            .and_then(|p| p.get("locator"))
            .and_then(truthy_loc)
        {
            locs.push(loc);
        }
    }
    for key in [
        "stores",
        "flows",
        "automated_decisions",
        "deletion_jobs",
        "collection_points",
        "documents",
        "consents",
    ] {
        for raw in arr_slice(inv.get(key)) {
            for meta_key in ["provenance", "confirmed"] {
                if let Some(loc) = raw
                    .get(meta_key)
                    .and_then(|m| m.get("locator"))
                    .and_then(truthy_loc)
                {
                    locs.push(loc);
                }
            }
            if key == "stores"
                && let Some(ff) = raw.get("found_fields").and_then(Value::as_object)
            {
                for v in ff.values() {
                    if let Some(s) = truthy_loc(v) {
                        let loc = s.split_once(": ").map_or(s.as_str(), |(a, _)| a);
                        locs.push(loc.to_string());
                    }
                }
            }
        }
    }
    locs
}

fn redact_str(s: &str, label: &str, marker: &str) -> String {
    let mut lr = validation_rs::leak_lint::LeakReport::default();
    validation_rs::leak_lint::scan_text(label, s, &mut lr);
    if lr.is_clean() {
        s.to_string()
    } else {
        marker.to_string()
    }
}

const MAX_REDACT_DEPTH: usize = 64;

fn redact_value(val: &Value, label: &str, marker: &str) -> Value {
    redact_value_depth(val, label, marker, 0)
}

fn redact_value_depth(val: &Value, label: &str, marker: &str, depth: usize) -> Value {
    if depth >= MAX_REDACT_DEPTH {
        return json!(marker);
    }
    match val {
        Value::String(s) => json!(redact_str(s, label, marker)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|it| redact_value_depth(it, label, marker, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let rk = redact_str(k, label, marker);
                let rv = if let Value::String(vs) = v {
                    let raw_pair = format!("{k}: {vs}");
                    let qk = serde_json::to_string(k).unwrap_or_default();
                    let qv = serde_json::to_string(vs).unwrap_or_default();
                    let quoted_pair = format!("{qk}: {qv}");
                    let mut lr = validation_rs::leak_lint::LeakReport::default();
                    validation_rs::leak_lint::scan_text(label, &raw_pair, &mut lr);
                    if lr.is_clean() {
                        validation_rs::leak_lint::scan_text(label, &quoted_pair, &mut lr);
                    }
                    if !lr.is_clean() {
                        json!(marker)
                    } else {
                        json!(redact_str(vs, label, marker))
                    }
                } else {
                    redact_value_depth(v, label, marker, depth + 1)
                };
                out.insert(rk, rv);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn redact_field(val: Option<&Value>, label: &str) -> Value {
    match val {
        Some(v) => redact_value(v, label, "[redacted: possible secret or PII]"),
        None => Value::Null,
    }
}

fn inventory_summary(inv: &Value) -> Value {
    let data_categories: Vec<Value> = arr_slice(inv.get("data_categories"))
        .iter()
        .filter(|c| c.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|c| {
            let ret = c.get("retention");
            let conf = ret
                .and_then(|r| r.get("provenance"))
                .and_then(|p| p.get("confirmed_by"))
                .is_some_and(yaml_rs::py::is_truthy);
            json!({
                "id": c.get("id").cloned().unwrap_or(Value::Null),
                "stores": c.get("stores").and_then(Value::as_array).cloned().unwrap_or_default(),
                "retention_period": ret.and_then(|r| r.get("period")).cloned().unwrap_or(Value::Null),
                "deleted_by": ret.and_then(|r| r.get("deleted_by")).cloned().unwrap_or(Value::Null),
                "confirmed": conf,
            })
        })
        .collect();

    let stores: Vec<Value> = arr_slice(inv.get("stores"))
        .iter()
        .filter(|s| s.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|s| {
            let loc = redact_field(
                s.get("provenance")
                    .and_then(|p| p.get("locator"))
                    .filter(|v| yaml_rs::py::is_truthy(v))
                    .or_else(|| s.get("confirmed").and_then(|c| c.get("locator"))),
                "store_locator",
            );
            let mut found_fields: Vec<String> = s
                .get("found_fields")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            found_fields.sort();
            json!({
                "id": s.get("id").cloned().unwrap_or(Value::Null),
                "type": s.get("type").cloned().unwrap_or(Value::Null),
                "country": s.get("country").cloned().unwrap_or(Value::Null),
                "public": s.get("public").cloned().unwrap_or(Value::Null),
                "encryption_at_rest": s.get("encryption_at_rest").cloned().unwrap_or(Value::Null),
                "ttl_days": s.get("ttl_days").cloned().unwrap_or(Value::Null),
                "erasure_lock": s.get("erasure_lock").cloned().unwrap_or(Value::Null),
                "holds_personal_data": s.get("holds_personal_data").cloned().unwrap_or(Value::Null),
                "locator": loc,
                "found_fields": found_fields,
            })
        })
        .collect();

    let flows: Vec<Value> = arr_slice(inv.get("flows"))
        .iter()
        .filter(|f| f.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|f| {
            json!({
                "id": f.get("id").cloned().unwrap_or(Value::Null),
                "from": redact_field(f.get("from"), "flow_from"),
                "to": redact_field(f.get("to"), "flow_to"),
                "destination_country": f.get("destination_country").cloned().unwrap_or(Value::Null),
                "data_categories": f.get("data_categories").and_then(Value::as_array).cloned().unwrap_or_default(),
                "mechanism": f.get("mechanism").cloned().unwrap_or(Value::Null),
                "locator": redact_field(f.get("provenance").and_then(|p| p.get("locator")), "flow_locator"),
            })
        })
        .collect();

    let purposes: Vec<Value> = arr_slice(inv.get("purposes"))
        .iter()
        .filter(|p| p.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|p| {
            json!({
                "id": p.get("id").cloned().unwrap_or(Value::Null),
                "data_categories": p.get("data_categories").and_then(Value::as_array).cloned().unwrap_or_default(),
                "lawful_basis_claimed": p.get("lawful_basis_claimed").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    let consents: Vec<Value> = arr_slice(inv.get("consents"))
        .iter()
        .map(|c| {
            json!({
                "purpose": c.get("purpose").cloned().unwrap_or(Value::Null),
                "capture_point": c.get("capture_point").cloned().unwrap_or(Value::Null),
                "record_table": c.get("record_table").cloned().unwrap_or(Value::Null),
                "locator": redact_field(c.get("provenance").and_then(|p| p.get("locator")), "consent_locator"),
            })
        })
        .collect();

    let documents: Vec<Value> = arr_slice(inv.get("documents"))
        .iter()
        .map(|d| {
            json!({
                "kind": d.get("kind").cloned().unwrap_or(Value::Null),
                "path_or_url": redact_field(d.get("path_or_url"), "document_path_or_url"),
                "version": d.get("version").cloned().unwrap_or(Value::Null),
                "shown_before_submit": d.get("shown_before_submit").cloned().unwrap_or(Value::Null),
                "items_present": d.get("items_present").and_then(Value::as_array).cloned().unwrap_or_default(),
                "locator": redact_field(d.get("provenance").and_then(|p| p.get("locator")), "document_locator"),
            })
        })
        .collect();

    let automated_decisions: Vec<Value> = arr_slice(inv.get("automated_decisions"))
        .iter()
        .filter(|d| d.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|d| {
            json!({
                "id": d.get("id").cloned().unwrap_or(Value::Null),
                "component": d.get("component").cloned().unwrap_or(Value::Null),
                "inputs": d.get("inputs").and_then(Value::as_array).cloned().unwrap_or_default(),
                "human_review_step": d.get("human_review_step").cloned().unwrap_or(Value::Null),
                "contest_channel": redact_field(d.get("contest_channel"), "contest_channel"),
                "locator": redact_field(d.get("provenance").and_then(|p| p.get("locator")), "automated_decision_locator"),
            })
        })
        .collect();

    let deletion_jobs: Vec<Value> = arr_slice(inv.get("deletion_jobs"))
        .iter()
        .filter(|j| j.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|j| {
            json!({
                "id": j.get("id").cloned().unwrap_or(Value::Null),
                "deletes": j.get("deletes").and_then(Value::as_array).cloned().unwrap_or_default(),
                "data_categories": j.get("data_categories").and_then(Value::as_array).cloned().unwrap_or_default(),
                "after_days": j.get("after_days").cloned().unwrap_or(Value::Null),
                "locator": redact_field(j.get("provenance").and_then(|p| p.get("locator")), "deletion_job_locator"),
            })
        })
        .collect();

    let collection_points: Vec<Value> = arr_slice(inv.get("collection_points"))
        .iter()
        .filter(|p| p.get("id").is_some_and(yaml_rs::py::is_truthy))
        .map(|p| {
            json!({
                "id": p.get("id").cloned().unwrap_or(Value::Null),
                "kind": p.get("kind").cloned().unwrap_or(Value::Null),
                "fields": p.get("fields").and_then(Value::as_array).cloned().unwrap_or_default(),
                "notice_link": redact_field(p.get("notice_link"), "notice_link"),
                "notice_link_seen": p.get("notice_link_seen").cloned().unwrap_or(Value::Null),
                "locator": redact_field(p.get("provenance").and_then(|p| p.get("locator")), "collection_point_locator"),
            })
        })
        .collect();

    json!({
        "data_categories": data_categories,
        "stores": stores,
        "flows": flows,
        "purposes": purposes,
        "consents": consents,
        "documents": documents,
        "automated_decisions": automated_decisions,
        "deletion_jobs": deletion_jobs,
        "collection_points": collection_points,
    })
}

fn pack_rules(pack: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for r in arr_slice(pack.get("rules")) {
        let Some(id) = r.get("id").filter(|v| yaml_rs::py::is_truthy(v)) else {
            continue;
        };
        let cit = r.get("citation");
        let raw_quotes = arr_slice(cit.and_then(|c| c.get("quotes")));
        let quotes: Vec<Value> = if !raw_quotes.is_empty() {
            raw_quotes
                .iter()
                .filter(|q| q.get("text").is_some_and(yaml_rs::py::is_truthy))
                .map(|q| {
                    json!({
                        "ref": q.get("ref").cloned().unwrap_or(Value::Null),
                        "text": q.get("text").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        } else if let Some(q) = cit.and_then(|c| c.get("quote")).and_then(Value::as_str)
            && !q.trim().is_empty()
        {
            vec![json!({
                "ref": cit.and_then(|c| c.get("article")).cloned().unwrap_or(Value::Null),
                "text": q,
            })]
        } else {
            Vec::new()
        };
        out.push(json!({
            "id": id,
            "article": cit.and_then(|c| c.get("article")).cloned().unwrap_or(Value::Null),
            "obligation_type": r.get("core_obligation").cloned().unwrap_or(Value::Null),
            "checks": r.get("checks").and_then(Value::as_array).cloned().unwrap_or_default(),
            "review_question": r.get("evaluate").and_then(|e| e.get("review_question")).cloned().unwrap_or(Value::Null),
            "quotes": quotes,
        }));
    }
    out
}

pub fn build_review_pack(
    inventory: &Value,
    pack: Option<&Value>,
    source_root: Option<&Path>,
    with_git: bool,
) -> Result<Value, String> {
    build_review_pack_with_diff_and_recheck(inventory, pack, source_root, with_git, None, false)
}

pub fn build_review_pack_with_recheck(
    inventory: &Value,
    pack: Option<&Value>,
    source_root: Option<&Path>,
    with_git: bool,
    with_recheck: bool,
) -> Result<Value, String> {
    build_review_pack_with_diff_and_recheck(
        inventory,
        pack,
        source_root,
        with_git,
        None,
        with_recheck,
    )
}

pub fn build_review_pack_with_diff(
    inventory: &Value,
    pack: Option<&Value>,
    source_root: Option<&Path>,
    with_git: bool,
    diff_patch: Option<&str>,
) -> Result<Value, String> {
    build_review_pack_with_diff_and_recheck(
        inventory,
        pack,
        source_root,
        with_git,
        diff_patch,
        false,
    )
}

pub fn build_review_pack_with_diff_and_recheck(
    inventory: &Value,
    pack: Option<&Value>,
    source_root: Option<&Path>,
    with_git: bool,
    diff_patch: Option<&str>,
    with_recheck: bool,
) -> Result<Value, String> {
    if with_git && source_root.is_none() {
        return Err("with_git=True requires source_root".to_string());
    }
    let cov = inventory.get("coverage");
    let readers: Vec<String> = arr_slice(cov.and_then(|c| c.get("collectors_run")))
        .iter()
        .map(yaml_rs::py::py_str)
        .collect();
    let pr = pack.map(pack_rules).unwrap_or_default();
    let wanted_checks: Option<BTreeSet<String>> = pack.map(|_| {
        let mut s = BTreeSet::new();
        for r in &pr {
            for cid in arr_slice(r.get("checks")) {
                s.insert(yaml_rs::py::py_str(cid));
            }
        }
        s.insert("dsr.deletion_reaches_all_stores".to_string());
        s
    });
    let selected_checks: Vec<Value> = CHECKS
        .iter()
        .filter(|c| wanted_checks.as_ref().is_none_or(|w| w.contains(c.id)))
        .map(|c| {
            json!({
                "id": c.id,
                "obligation_type": c.obligation_type,
                "ask": c.ask,
                "can_settle": c.can_settle,
            })
        })
        .collect();

    let scans: Vec<Value> = arr_slice(cov.and_then(|c| c.get("scans")))
        .iter()
        .map(|s| {
            json!({
                "reader": s.get("reader").cloned().unwrap_or(Value::Null),
                "unit": redact_field(s.get("unit"), "scan_unit"),
                "read": s.get("read").cloned().unwrap_or(Value::Null),
                "held_nothing": s.get("held_nothing").cloned().unwrap_or(Value::Null),
                "failed": s.get("failed").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let read_failures: Vec<Value> = arr_slice(cov.and_then(|c| c.get("read_failures")))
        .iter()
        .map(|f| {
            json!({
                "reader": f.get("reader").cloned().unwrap_or(Value::Null),
                "target": redact_field(f.get("target"), "read_failure_target"),
                "problem": redact_field(f.get("problem"), "read_failure_problem"),
            })
        })
        .collect();

    let wanted_refs: Option<Vec<&str>> = wanted_checks
        .as_ref()
        .map(|s| s.iter().map(String::as_str).collect());
    let fms: Vec<Value> = failure_modes_for(wanted_refs.as_deref())
        .into_iter()
        .map(|fm| {
            json!({
                "id": fm.id,
                "check_id": fm.check_id,
                "obligation_type": fm.obligation_type,
                "title": fm.title,
                "how_it_fails": fm.how_it_fails,
                "evidence_to_look_for": fm.evidence_to_look_for,
                "skeptic_checks": fm.skeptic_checks,
                "question": fm.question,
            })
        })
        .collect();

    let mut out = Map::new();
    out.insert("evidex_review_pack".into(), json!(FORMAT));
    out.insert(
        "notice".into(),
        json!("Generated offline with no AI calls and no sampled data values. Any external agent output is a candidate lead for human review, never legal advice and never a pass/fail verdict."),
    );
    out.insert(
        "system".into(),
        redact_value(
            &safe_system(inventory),
            "system",
            "[redacted: possible secret or PII]",
        ),
    );
    out.insert("inventory_hash".into(), json!(inventory_hash(inventory)));
    out.insert(
        "inventory_summary".into(),
        redact_value(
            &inventory_summary(inventory),
            "inventory_summary",
            "[redacted: possible secret or PII]",
        ),
    );
    out.insert(
        "coverage".into(),
        redact_value(
            &json!({
                "not_seen": arr_slice(cov.and_then(|c| c.get("not_seen"))),
                "unclassified_columns": arr_slice(cov.and_then(|c| c.get("unclassified_columns"))),
                "open_questions": arr_slice(cov.and_then(|c| c.get("open_questions"))),
                "scans": scans,
                "read_failures": read_failures,
                "blind_spots": blind_spots_for(&readers),
            }),
            "coverage",
            "[redacted: possible secret or PII]",
        ),
    );
    out.insert("checks".into(), Value::Array(selected_checks));
    out.insert("failure_modes".into(), Value::Array(fms));
    out.insert("pack_rules".into(), Value::Array(pr));
    let mut rules_list = vec![
        "Set `tool.driver.name` to the external tool or agent name — never starting with 'Evidex'.",
        "Do NOT include any result property whose key starts with 'evidex'.",
        "Optional non-authoritative properties accepted by Evidex: `failure_mode`, `introducing_commit`, `skeptic_note`.",
        "Every imported finding stays a candidate until a person links it; it never changes a result.",
    ];
    if with_recheck {
        rules_list.push("Optional self-reported recheck properties (treated as untrusted metadata): `proposer_id` (<=120 chars), `skeptic_id` (<=120 chars), `recheck_status` (`reproduced` | `unverified` | `disputed`).");
    }
    out.insert(
        "sarif_contract".into(),
        json!({
            "format": "SARIF 2.1.0",
            "import_command": "evidex import-findings add <file.sarif> --imports imports.yaml",
            "rules": rules_list
        }),
    );
    let mut prompts = json!({
        "testable_definitions": "Review the inventory summary, open questions, and rule quotes. For each rule, propose concrete, system-specific testable requirements (for example what counts as deletion across primary tables, object stores, backups, logs, and derived copies). List every ambiguous term or open question a person must clarify before assessing the code.",
        "control_map": "For each testable requirement, map the technical controls that exist in the codebase and those that appear expected but missing (upstream checks, enforcement points, downstream propagation, failure handling, monitoring, and cross-system dependencies). Treat missing mechanisms as hypotheses to verify, not confirmed violations.",
        "failure_mode_hunt": "Using `failure_modes`, search the repository for candidate instances where a control could fail (silent fail-open, partial modality delete, unwired store, swallowed downstream error, timeout fallback to auto-reject, env-overridden destination, etc.). For each candidate, record file:line, expected behavior, failure_mode id, and the relevant rule or check.",
        "skeptic_disproof": "Act as an independent skeptic given each candidate finding and the same codebase. Try to disprove the finding: check up and down the stack for compensating controls, verify reachability and enabled defaults, check tests/docs/config for intended behavior, and record a concise `skeptic_note`. Never mark a rule compliant from absence of bugs; output remaining high-signal candidates as SARIF 2.1 for human review."
    });
    if with_recheck && let Some(pm) = prompts.as_object_mut() {
        pm.insert(
            "independent_recheck".into(),
            json!("In a fresh pass without the proposer's narrative, attempt to reproduce each surviving candidate strictly from its cited `file:line` spans and `inventory_summary`. Record self-reported `proposer_id`, `skeptic_id`, and `recheck_status` (`reproduced`, `unverified`, or `disputed`). Evidex treats these fields strictly as untrusted self-reported metadata and never alters rule verdicts."),
        );
    }
    if let Some(patch) = diff_patch {
        let mut deleted_tables = BTreeSet::new();
        for job in arr_slice(inventory.get("deletion_jobs")) {
            for t in arr_slice(job.get("deletes")) {
                if let Some(s) = t.as_str() {
                    let norm = s.rsplit('.').next().unwrap_or(s).to_ascii_lowercase();
                    deleted_tables.insert(norm);
                }
            }
        }
        let scope = crate::diff_scope::parse_unified_diff(patch, &deleted_tables);
        if let Some(pm) = prompts.as_object_mut() {
            pm.insert(
                "intent_aware_risk".into(),
                json!("Infer the intent of this diff alongside the full global inventory summary (including unchanged deletion jobs and stores). List concrete privacy failure mutants introduced while implementing that intent (for example a newly added table missing from an unchanged deletion job), and target verification checks at each risk."),
            );
            pm.insert(
                "dodgy_diff_delta".into(),
                json!("Treat every behavioral delta in this diff as a potential bug without assuming intent. Derive adversarial checks exposing concrete behavioral differences versus the base revision, cross-checking against global store and deletion coverage."),
            );
        }
        out.insert("diff_scope".into(), scope.to_json());
        out.insert("verification_stubs".into(), scope.verification_stubs());
    }
    out.insert("prompts".into(), prompts);
    if with_git && let Some(root) = source_root {
        let loc_strs = collect_locators(inventory);
        let blamed = git_blame_rs::blame_locators(
            root,
            &loc_strs,
            git_blame_rs::MAX_LOCATORS,
            git_blame_rs::TOTAL_TIMEOUT,
        );
        let mut git_map = Map::new();
        for (loc, info) in blamed {
            let mut m = Map::new();
            m.insert("commit".into(), json!(info.commit));
            m.insert(
                "file".into(),
                json!(redact_str(
                    &info.file,
                    "git_commit_file",
                    "[redacted: possible secret or PII]"
                )),
            );
            m.insert("line".into(), json!(info.line));
            if let Some(d) = info.date {
                m.insert("date".into(), json!(d));
            }
            if let Some(s) = info.summary {
                let mut lr = validation_rs::leak_lint::LeakReport::default();
                validation_rs::leak_lint::scan_text("git_commit_summary", &s, &mut lr);
                if let Some(raw) = info.raw_summary.as_deref() {
                    validation_rs::leak_lint::scan_text("git_commit_summary", raw, &mut lr);
                }
                let emitted = if lr.is_clean() {
                    s
                } else {
                    "[redacted: possible secret or PII in commit summary]".to_string()
                };
                m.insert("summary".into(), json!(emitted));
            }
            let rloc = redact_str(
                &loc,
                "git_commit_locator",
                "[redacted: possible secret or PII]",
            );
            git_map.insert(rloc, Value::Object(m));
        }
        out.insert("git_commits".into(), Value::Object(git_map));
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_recheck_prompt_is_opt_in() {
        let inv = json!({"system": {"name": "Test"}, "data_categories": [], "stores": []});
        let default_pack = build_review_pack(&inv, None, None, false).unwrap();
        assert!(
            default_pack["prompts"]
                .as_object()
                .unwrap()
                .get("independent_recheck")
                .is_none()
        );
        let default_rules = default_pack["sarif_contract"]["rules"].as_array().unwrap();
        assert!(
            !default_rules
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains("recheck_status")))
        );

        let recheck_pack = build_review_pack_with_recheck(&inv, None, None, false, true).unwrap();
        let prompt = recheck_pack["prompts"]["independent_recheck"]
            .as_str()
            .unwrap();
        assert!(prompt.contains("untrusted self-reported metadata"));
        assert!(prompt.contains("recheck_status"));
        let rules = recheck_pack["sarif_contract"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains("recheck_status")))
        );
    }
}
