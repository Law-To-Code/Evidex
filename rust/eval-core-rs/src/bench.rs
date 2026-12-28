//! Benchmark runner, mirroring `src/evidex/bench/__init__.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use discover_rs::answers::apply_answers;
use discover_rs::questions::questions;
use discover_rs::run::{FileSources, discover_files};
use record_files_rs::date::parse_date_iso;
use serde_json::{Map, Value, json};
use yaml_rs::load_document;

use crate::evaluate::evaluate;
use crate::packs::load_pack;

pub const RESULTS: &[&str] = &["passed", "failed", "needs_review", "not_applicable"];
use discover_rs::findings::UNRESOLVED_CALL;

fn arr_slice(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn str_list(obj: Option<&Value>, key: &str, folder: &Path) -> Vec<String> {
    arr_slice(obj.and_then(|o| o.get(key)))
        .iter()
        .filter_map(Value::as_str)
        .map(|p| folder.join(p).display().to_string())
        .collect()
}

pub fn load_benchmark(folder: &Path) -> Result<Value, String> {
    let mut bench = load_document(&folder.join("cases.yaml")).map_err(|e| e.to_string())?;
    let Some(obj) = bench.as_object_mut() else {
        return Err("cases.yaml: must be a mapping".to_string());
    };
    for key in [
        "benchmark",
        "law",
        "pack",
        "run_date",
        "system",
        "sources",
        "base_answers",
        "cases",
    ] {
        if !obj.contains_key(key) {
            return Err(format!(
                "cases.yaml: missing {}",
                yaml_rs::py::py_repr_str(key)
            ));
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let Some(cases) = obj.get("cases").and_then(Value::as_array).cloned() else {
        return Err("cases.yaml: cases must be a list".to_string());
    };
    for case in &cases {
        let cid_val = case.get("id").unwrap_or(&Value::Null);
        let cid = cid_val.as_str().unwrap_or("");
        if cid.is_empty() || !seen.insert(cid.to_string()) {
            return Err(format!(
                "cases.yaml: case ids must be present and unique, got {}",
                yaml_rs::py::py_repr(cid_val)
            ));
        }
        let expected = case.get("expected").and_then(Value::as_object);
        let Some(exp_map) = expected.filter(|m| !m.is_empty()) else {
            return Err(format!(
                "case {cid}: expected must give a result for every rule"
            ));
        };
        if exp_map
            .values()
            .any(|v| v.as_str().is_none_or(|s| !RESULTS.contains(&s)))
        {
            return Err(format!(
                "case {cid}: expected must give a result for every rule"
            ));
        }
        if let Some(h) = case.get("holdout")
            && !h.is_boolean()
        {
            return Err(format!("case {cid}: holdout must be a boolean"));
        }
        if let Some(sp) = case.get("split") {
            let Some(sp_s) = sp.as_str() else {
                return Err(format!("case {cid}: split must be 'train' or 'holdout'"));
            };
            if sp_s != "train" && sp_s != "holdout" {
                return Err(format!("case {cid}: split must be 'train' or 'holdout'"));
            }
            if let Some(h) = case.get("holdout").and_then(Value::as_bool)
                && ((sp_s == "holdout") != h)
            {
                return Err(format!("case {cid}: holdout and split disagree"));
            }
        }
        for p in arr_slice(case.get("planted")) {
            let res = p.get("result").and_then(Value::as_str).unwrap_or("");
            let gap = p.get("gap_contains").and_then(Value::as_str).unwrap_or("");
            if (res != "failed" && res != "needs_review") || gap.is_empty() {
                return Err(format!(
                    "case {cid}: each planted violation needs result and gap_contains"
                ));
            }
            let rule = p.get("rule").and_then(Value::as_str).unwrap_or("");
            if exp_map.get(rule).and_then(Value::as_str) != Some(res) {
                return Err(format!(
                    "case {cid}: planted {rule} disagrees with expected"
                ));
            }
        }
    }
    obj.insert(
        "_folder".into(),
        Value::String(folder.display().to_string()),
    );
    Ok(bench)
}

/// True when a benchmark case is reserved as a frozen holdout case.
pub fn is_holdout_case(case: &Value) -> bool {
    case.get("holdout").and_then(Value::as_bool) == Some(true)
        || case.get("split").and_then(Value::as_str) == Some("holdout")
}

/// Return non-holdout benchmark cases eligible for training/distillation.
pub fn non_holdout_cases(bench: &Value) -> Vec<&Value> {
    arr_slice(bench.get("cases"))
        .iter()
        .filter(|c| !is_holdout_case(c))
        .collect()
}

pub fn case_answers(bench: &Value, case: &Value) -> Value {
    let mut doc = bench
        .get("base_answers")
        .cloned()
        .unwrap_or_else(|| json!({ "answers": {} }));
    if let Some(doc_obj) = doc.as_object_mut() {
        let answers = doc_obj
            .entry("answers".to_string())
            .or_insert_with(|| json!({}));
        if let Some(ans_map) = answers.as_object_mut() {
            if case
                .get("drop_all_answers")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                ans_map.clear();
            }
            for qid in arr_slice(case.get("drop_answers")) {
                if let Some(s) = qid.as_str() {
                    ans_map.shift_remove(s);
                }
            }
            if let Some(overrides) = case.get("answers").and_then(Value::as_object) {
                for (k, v) in overrides {
                    ans_map.insert(k.clone(), v.clone());
                }
            }
        }
    }
    doc
}

fn discover_for_bench(bench: &Value, readers: bool) -> Result<Value, String> {
    let folder_s = bench.get("_folder").and_then(Value::as_str).unwrap_or("");
    let folder = Path::new(folder_s);
    let src = bench.get("sources");
    let ddl = str_list(src, "ddl", folder);
    let sqlite = str_list(src, "sqlite", folder);
    let models = str_list(src, "models", folder);
    let code = if readers {
        str_list(src, "code", folder)
    } else {
        Vec::new()
    };
    let iac = if readers {
        str_list(src, "iac", folder)
    } else {
        Vec::new()
    };
    let ui = if readers {
        str_list(src, "ui", folder)
    } else {
        Vec::new()
    };
    let store = src
        .and_then(|s| s.get("store"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let run_date = bench
        .get("run_date")
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    let version = bench
        .get("system")
        .and_then(|s| s.get("version"))
        .filter(|v| !v.is_null())
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    let name = bench
        .get("system")
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let fs = FileSources {
        name,
        ddl: &ddl,
        sqlite: &sqlite,
        models: &models,
        code: &code,
        iac: &iac,
        ui: &ui,
        answers: &[],
        store,
        sample: 0,
        detector: None,
        scanned_on: Some(&run_date),
        version: Some(&version),
    };
    let (inv, _) = discover_files(&fs).map_err(|e| e.to_string())?;
    Ok(inv)
}

pub fn run_case(
    bench: &Value,
    case: &Value,
    pack: &Value,
    opa: Option<&str>,
) -> Result<Value, String> {
    let folder = Path::new(bench.get("_folder").and_then(Value::as_str).unwrap_or(""));
    let run_date_s = bench
        .get("run_date")
        .map(yaml_rs::py::py_str)
        .unwrap_or_default();
    let on = parse_date_iso(&run_date_s)
        .ok_or_else(|| format!("cases.yaml: invalid run_date {run_date_s}"))?;
    let readers = case
        .get("readers")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut inv = discover_for_bench(bench, readers)?;
    let answers = case_answers(bench, case);
    let has_answers = answers
        .get("answers")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    if has_answers {
        let cid = case.get("id").and_then(Value::as_str).unwrap_or("");
        inv = apply_answers(&inv, &answers, &format!("cases.yaml#{cid}"), false, None)
            .map_err(|e| e.to_string())?;
    }
    let open_ids: Vec<Value> = questions(&inv)
        .into_iter()
        .map(|q| Value::String(q.id))
        .collect();
    if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
        cov.insert("open_questions".into(), Value::Array(open_ids));
    }
    if let Err(errs) = record_files_rs::inventory::validate_inventory_value(&inv) {
        let mut msg = format!("inventory: {} problem(s)", errs.len());
        for e in errs {
            msg.push_str("\n  - ");
            msg.push_str(&e);
        }
        return Err(msg);
    }
    let pack_path: PathBuf = folder.join(bench.get("pack").and_then(Value::as_str).unwrap_or(""));
    evaluate(&inv, &[(pack.clone(), pack_path)], Some(on), opa, None).map_err(|e| e.to_string())
}

pub fn score_case(case: &Value, report: &Value) -> Value {
    let mut rows: BTreeMap<String, &Value> = BTreeMap::new();
    for f in arr_slice(report.get("findings")) {
        if let Some(rid) = f.get("rule_id").and_then(Value::as_str) {
            rows.insert(rid.to_string(), f);
        }
    }
    let mut planted = Vec::new();
    for p in arr_slice(case.get("planted")) {
        let rule = p.get("rule").and_then(Value::as_str).unwrap_or("");
        let want_res = p.get("result").and_then(Value::as_str).unwrap_or("");
        let needle = p.get("gap_contains").and_then(Value::as_str).unwrap_or("");
        let row = rows.get(rule).copied();
        let got_res = row.and_then(|r| r.get("result")).and_then(Value::as_str);
        let got_gap = row
            .and_then(|r| r.get("gap"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let caught = got_res == Some(want_res) && got_gap.contains(needle);
        let mut entry = p.as_object().cloned().unwrap_or_default();
        entry.insert("caught".into(), Value::Bool(caught));
        entry.insert(
            "got".into(),
            got_res
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        planted.push(Value::Object(entry));
    }
    let mut mismatches = Map::new();
    if let Some(exp) = case.get("expected").and_then(Value::as_object) {
        for (rule, want) in exp {
            let want_s = want.as_str().unwrap_or("");
            let got_s = rows
                .get(rule)
                .and_then(|r| r.get("result"))
                .and_then(Value::as_str);
            if got_s != Some(want_s) {
                mismatches.insert(
                    rule.clone(),
                    json!({
                        "expected": want_s,
                        "got": got_s,
                    }),
                );
            }
        }
    }
    let mut results = Map::new();
    for (r, f) in rows {
        results.insert(r, f.get("result").cloned().unwrap_or(Value::Null));
    }
    json!({
        "id": case.get("id").cloned().unwrap_or(Value::Null),
        "results": Value::Object(results),
        "planted": planted,
        "mismatches": Value::Object(mismatches),
    })
}

pub fn summarise(bench: &Value, scored: &[Value]) -> Value {
    let mut rules: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    let cases: BTreeMap<String, &Value> = arr_slice(bench.get("cases"))
        .iter()
        .filter_map(|c| {
            c.get("id")
                .and_then(Value::as_str)
                .map(|id| (id.to_string(), c))
        })
        .collect();
    fn ensure_rule_entry<'a>(
        rules: &'a mut BTreeMap<String, BTreeMap<String, i64>>,
        rule: &str,
    ) -> &'a mut BTreeMap<String, i64> {
        rules.entry(rule.to_string()).or_insert_with(|| {
            let mut m = BTreeMap::new();
            for k in [
                "planted",
                "caught",
                "failed_rows",
                "true_failed_rows",
                "unsafe_passes",
                "mismatches",
            ] {
                m.insert(k.to_string(), 0);
            }
            m
        })
    }
    let ensure = ensure_rule_entry;
    for s in scored {
        let cid = s.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(case) = cases.get(cid).copied() else {
            continue;
        };
        let planted_failed: BTreeSet<String> = arr_slice(case.get("planted"))
            .iter()
            .filter(|p| p.get("result").and_then(Value::as_str) == Some("failed"))
            .filter_map(|p| p.get("rule").and_then(Value::as_str).map(str::to_string))
            .collect();
        for p in arr_slice(s.get("planted")) {
            let r = p.get("rule").and_then(Value::as_str).unwrap_or("");
            let e = ensure(&mut rules, r);
            *e.entry("planted".to_string()).or_insert(0) += 1;
            if p.get("caught").and_then(Value::as_bool).unwrap_or(false) {
                *e.entry("caught".to_string()).or_insert(0) += 1;
            }
        }
        if let Some(res_map) = s.get("results").and_then(Value::as_object) {
            for (rule, res) in res_map {
                let e = ensure(&mut rules, rule);
                let res_s = res.as_str().unwrap_or("");
                if res_s == "failed" {
                    *e.entry("failed_rows".to_string()).or_insert(0) += 1;
                    if planted_failed.contains(rule) {
                        *e.entry("true_failed_rows".to_string()).or_insert(0) += 1;
                    }
                }
                let expected = case
                    .get("expected")
                    .and_then(|ex| ex.get(rule))
                    .and_then(Value::as_str);
                if res_s == "passed" && expected != Some("passed") {
                    *e.entry("unsafe_passes".to_string()).or_insert(0) += 1;
                }
            }
        }
        if let Some(mm) = s.get("mismatches").and_then(Value::as_object) {
            for rule in mm.keys() {
                let e = ensure(&mut rules, rule);
                *e.entry("mismatches".to_string()).or_insert(0) += 1;
            }
        }
    }
    let mut rules_out = Map::new();
    let mut ok = true;
    for (rule, e) in rules {
        let planted = e["planted"];
        let caught = e["caught"];
        let failed_rows = e["failed_rows"];
        let true_failed = e["true_failed_rows"];
        let unsafe_passes = e["unsafe_passes"];
        let mismatches = e["mismatches"];
        let recall = if planted > 0 {
            Some((caught as f64) / (planted as f64))
        } else {
            None
        };
        let precision = if failed_rows > 0 {
            Some((true_failed as f64) / (failed_rows as f64))
        } else {
            None
        };
        if recall.is_some_and(|r| (r - 1.0).abs() > f64::EPSILON)
            || precision.is_some_and(|p| (p - 1.0).abs() > f64::EPSILON)
            || unsafe_passes != 0
            || mismatches != 0
        {
            ok = false;
        }
        rules_out.insert(
            rule,
            json!({
                "planted": planted,
                "caught": caught,
                "failed_rows": failed_rows,
                "true_failed_rows": true_failed,
                "unsafe_passes": unsafe_passes,
                "mismatches": mismatches,
                "recall": recall,
                "precision": precision,
            }),
        );
    }
    json!({
        "benchmark": bench.get("benchmark").cloned().unwrap_or(Value::Null),
        "law": bench.get("law").cloned().unwrap_or(Value::Null),
        "cases": scored.len(),
        "rules": Value::Object(rules_out),
        "ok": ok,
        "case_results": scored,
        "labels_reviewed": false,
    })
}

fn kind_key(kind: &str) -> &str {
    match kind {
        "store" => "stores",
        "flow" => "flows",
        "decision" => "automated_decisions",
        "deletion_job" => "deletion_jobs",
        "form" => "collection_points",
        other => other,
    }
}

fn file_of_item(item: &Value, folder: &Path) -> String {
    let source = item
        .get("provenance")
        .and_then(|p| p.get("source"))
        .and_then(Value::as_str);
    let first_found = item
        .get("found_fields")
        .and_then(Value::as_object)
        .and_then(|m| m.values().next())
        .and_then(Value::as_str);
    let where_ = if let Some(ff) = first_found
        && source != Some("iac")
    {
        ff
    } else {
        item.get("provenance")
            .and_then(|p| p.get("locator"))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    let path_str = where_.split(':').next().unwrap_or(where_);
    let p = Path::new(path_str);
    let abs_p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let abs_f = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.to_path_buf());
    if let Ok(rel) = abs_p.strip_prefix(&abs_f) {
        rel.to_string_lossy().replace('\\', "/")
    } else {
        path_str.to_string()
    }
}

fn is_alarm(key: &str, x: &Value) -> bool {
    match key {
        "stores" => {
            x.get("public").and_then(Value::as_bool) == Some(true)
                || x.get("encryption_at_rest").and_then(Value::as_bool) == Some(false)
        }
        "automated_decisions" => x.get("human_review_step").and_then(Value::as_bool) == Some(false),
        "collection_points" => x.get("notice_link_seen").and_then(Value::as_bool) == Some(false),
        _ => false,
    }
}

pub fn score_readers(bench: &Value) -> Result<Option<Value>, String> {
    let expected = arr_slice(bench.get("reader_expected"));
    if expected.is_empty() {
        return Ok(None);
    }
    let folder = Path::new(bench.get("_folder").and_then(Value::as_str).unwrap_or(""));
    let inv = discover_for_bench(bench, true)?;
    let mut found = Vec::new();
    let mut planted_files = BTreeSet::new();
    let mut found_count = 0usize;
    for e in expected {
        let kind = e.get("kind").and_then(Value::as_str).unwrap_or("");
        let id = e.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(where_want) = e.get("where").and_then(Value::as_str) else {
            return Err(format!(
                "benchmark reader_expected item missing 'where' (id={id})"
            ));
        };
        planted_files.insert(where_want.to_string());
        let item = arr_slice(inv.get(kind_key(kind)))
            .iter()
            .find(|x| x.get("id").and_then(Value::as_str) == Some(id));
        let mut ok = item.is_some_and(|x| file_of_item(x, folder) == where_want);
        if ok
            && let Some(field) = e.get("field").and_then(Value::as_str)
            && let Some(x) = item
        {
            let got = x.get(field).unwrap_or(&Value::Null);
            let want = e.get("value").unwrap_or(&Value::Null);
            ok = got == want;
        }
        if ok {
            found_count += 1;
        }
        let mut obj = e.as_object().cloned().unwrap_or_default();
        obj.insert("found".into(), Value::Bool(ok));
        found.push(Value::Object(obj));
    }
    let mut false_alarms = Vec::new();
    for key in ["stores", "automated_decisions", "collection_points"] {
        for x in arr_slice(inv.get(key)) {
            if is_alarm(key, x) {
                let w = file_of_item(x, folder);
                if !planted_files.contains(&w) {
                    false_alarms.push(json!({
                        "kind": key,
                        "id": x.get("id").cloned().unwrap_or(Value::Null),
                        "where": w,
                    }));
                }
            }
        }
    }
    let recall = (found_count as f64) / (expected.len() as f64);
    let prefix = format!("{UNRESOLVED_CALL}: ");
    let listed: BTreeSet<String> = arr_slice(inv.get("coverage").and_then(|c| c.get("not_seen")))
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|line| line.strip_prefix(&prefix))
        .map(|loc| file_of_item(&json!({ "provenance": { "locator": loc } }), folder))
        .collect();
    let missed: Vec<Value> = arr_slice(bench.get("reader_unresolved"))
        .iter()
        .filter(|f| f.as_str().is_some_and(|s| !listed.contains(s)))
        .cloned()
        .collect();
    Ok(Some(json!({
        "expected": found,
        "recall": recall,
        "false_alarms": false_alarms,
        "unresolved_missed": missed,
    })))
}

pub fn run_benchmark(folder: &Path, opa: Option<&str>) -> Result<Value, String> {
    run_benchmark_with_metrics(folder, opa, false)
}

fn is_positive_label(label: Option<&str>) -> bool {
    matches!(label, Some("failed" | "needs_review"))
}

const SCORE_TOL: f64 = 1e-12;

fn compute_f1(tp: i64, fp: i64, fn_: i64) -> Option<f64> {
    let denom = 2.0 * (tp as f64) + (fp as f64) + (fn_ as f64);
    if denom <= 0.0 {
        None
    } else {
        Some((2.0 * (tp as f64)) / denom)
    }
}

fn compute_mcc(tp: i64, fp: i64, fn_: i64, tn: i64) -> Option<f64> {
    let (tp_f, fp_f, fn_f, tn_f) = (tp as f64, fp as f64, fn_ as f64, tn as f64);
    let denom = (tp_f + fp_f) * (tp_f + fn_f) * (tn_f + fp_f) * (tn_f + fn_f);
    if denom <= 0.0 {
        None
    } else {
        // Compute numerator in i128 to avoid f64 catastrophic cancellation above 2^53.
        let num = (tp as i128) * (tn as i128) - (fp as i128) * (fn_ as i128);
        Some((num as f64) / denom.sqrt())
    }
}

/// Summarise benchmark results with PAI-style decoupled v2 metrics:
/// per-rule confusion matrices, F1, MCC, macro-F1, rare-class flags,
/// explicit human-escalation items, and deterministic `brake_state`.
///
/// Positive class: `failed` or `needs_review`.
/// Legacy [`summarise`] stays unchanged for byte-compatibility.
pub fn summarise_v2(bench: &Value, scored: &[Value]) -> Value {
    let mut out = summarise(bench, scored);
    let cases: BTreeMap<String, &Value> = arr_slice(bench.get("cases"))
        .iter()
        .filter_map(|c| {
            c.get("id")
                .and_then(Value::as_str)
                .map(|id| (id.to_string(), c))
        })
        .collect();

    // (tp, fp, fn, tn) per rule (positive class: failed | needs_review)
    let mut cm: BTreeMap<String, (i64, i64, i64, i64)> = BTreeMap::new();
    #[derive(Default)]
    struct RuleClassCounts {
        failed_tp: i64,
        failed_fp: i64,
        failed_fn: i64,
        review_tp: i64,
        review_fp: i64,
        review_fn: i64,
        f_to_r: i64,
        r_to_f: i64,
    }
    let mut sep: BTreeMap<String, RuleClassCounts> = BTreeMap::new();
    let mut unexpected_failed: BTreeSet<String> = BTreeSet::new();
    let mut unexpected_review: BTreeSet<String> = BTreeSet::new();
    let mut unexpected_other: BTreeSet<String> = BTreeSet::new();
    let mut holdout_case_ids: BTreeSet<String> = BTreeSet::new();
    let mut train_case_count = 0i64;
    let mut holdout_mismatches = 0i64;
    let mut holdout_unsafe_passes = 0i64;
    let mut holdout_planted = 0i64;
    let mut holdout_caught = 0i64;

    for s in scored {
        let cid = s.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(case) = cases.get(cid).copied() else {
            continue;
        };
        let is_holdout = is_holdout_case(case);
        if is_holdout {
            holdout_case_ids.insert(cid.to_string());
            if let Some(mm) = s.get("mismatches").and_then(Value::as_object) {
                holdout_mismatches += mm.len() as i64;
            }
            for p in arr_slice(s.get("planted")) {
                holdout_planted += 1;
                if p.get("caught").and_then(Value::as_bool).unwrap_or(false) {
                    holdout_caught += 1;
                }
            }
        } else {
            train_case_count += 1;
        }
        let Some(exp_map) = case.get("expected").and_then(Value::as_object) else {
            continue;
        };
        let res_map = s.get("results").and_then(Value::as_object);
        for (rule, want_val) in exp_map {
            let want_s = want_val.as_str();
            let got_s = res_map.and_then(|m| m.get(rule)).and_then(Value::as_str);
            let exp_pos = is_positive_label(want_s);
            let got_pos = is_positive_label(got_s);
            let entry = cm.entry(rule.clone()).or_insert((0, 0, 0, 0));
            match (exp_pos, got_pos) {
                (true, true) => entry.0 += 1,
                (false, true) => entry.1 += 1,
                (true, false) => entry.2 += 1,
                (false, false) => entry.3 += 1,
            }
            let se = sep.entry(rule.clone()).or_default();
            match (want_s == Some("failed"), got_s == Some("failed")) {
                (true, true) => se.failed_tp += 1,
                (false, true) => se.failed_fp += 1,
                (true, false) => se.failed_fn += 1,
                (false, false) => {}
            }
            match (
                want_s == Some("needs_review"),
                got_s == Some("needs_review"),
            ) {
                (true, true) => se.review_tp += 1,
                (false, true) => se.review_fp += 1,
                (true, false) => se.review_fn += 1,
                (false, false) => {}
            }
            if want_s == Some("failed") && got_s == Some("needs_review") {
                se.f_to_r += 1;
            } else if want_s == Some("needs_review") && got_s == Some("failed") {
                se.r_to_f += 1;
            }
            if is_holdout && got_s == Some("passed") && want_s != Some("passed") {
                holdout_unsafe_passes += 1;
            }
        }
        if let Some(rm) = res_map {
            for (rule, got_val) in rm {
                if exp_map.contains_key(rule) {
                    continue;
                }
                if is_holdout {
                    holdout_mismatches += 1;
                }
                match got_val.as_str() {
                    Some("failed") => {
                        cm.entry(rule.clone()).or_insert((0, 0, 0, 0)).1 += 1;
                        sep.entry(rule.clone()).or_default().failed_fp += 1;
                        unexpected_failed.insert(rule.clone());
                    }
                    Some("needs_review") => {
                        cm.entry(rule.clone()).or_insert((0, 0, 0, 0)).1 += 1;
                        sep.entry(rule.clone()).or_default().review_fp += 1;
                        unexpected_review.insert(rule.clone());
                    }
                    Some("passed") => {
                        if is_holdout {
                            holdout_unsafe_passes += 1;
                        }
                        unexpected_other.insert(rule.clone());
                    }
                    _ => {
                        unexpected_other.insert(rule.clone());
                    }
                }
            }
        }
    }

    // Union expected rules with legacy scored rules so extra scored-only rules
    // (e.g. unexpected unsafe passes or false failures) are never silently dropped.
    let mut all_rules: BTreeSet<String> = cm.keys().cloned().collect();
    if let Some(legacy_rules) = out.get("rules").and_then(Value::as_object) {
        all_rules.extend(legacy_rules.keys().cloned());
    }

    let mut total_tp = 0i64;
    let mut total_fp = 0i64;
    let mut total_fn = 0i64;
    let mut total_tn = 0i64;
    let mut total_failed_to_review = 0i64;
    let mut total_review_to_failed = 0i64;
    let mut f1_values = Vec::new();
    let mut rare_classes = Vec::new();
    let mut escalation_items = Vec::new();
    let mut per_rule_v2 = Map::new();
    let mut any_unsafe = false;
    let mut any_missed_or_rare = false;
    let mut any_mismatch = false;

    for rule in all_rules {
        let (tp, fp, fn_, tn) = cm.get(&rule).copied().unwrap_or((0, 0, 0, 0));
        let sc = sep.get(&rule);
        let (f_tp, f_fp, f_fn, r_tp, r_fp, r_fn, f_to_r, r_to_f) =
            sc.map_or((0, 0, 0, 0, 0, 0, 0, 0), |c| {
                (
                    c.failed_tp,
                    c.failed_fp,
                    c.failed_fn,
                    c.review_tp,
                    c.review_fp,
                    c.review_fn,
                    c.f_to_r,
                    c.r_to_f,
                )
            });
        total_tp += tp;
        total_fp += fp;
        total_fn += fn_;
        total_tn += tn;
        total_failed_to_review += f_to_r;
        total_review_to_failed += r_to_f;
        let support = tp + fn_;
        let rare = support > 0 && support <= 2;
        if rare {
            rare_classes.push(Value::String(rule.clone()));
        }
        let class_recall = if support > 0 {
            Some(tp as f64 / support as f64)
        } else {
            None
        };
        let f1 = compute_f1(tp, fp, fn_);
        if let Some(v) = f1 {
            f1_values.push(v);
        }
        let mcc = compute_mcc(tp, fp, fn_, tn);
        let legacy = out
            .get("rules")
            .and_then(|r| r.get(&rule))
            .and_then(Value::as_object);
        let unsafe_passes = legacy
            .and_then(|m| m.get("unsafe_passes"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let mismatches = legacy
            .and_then(|m| m.get("mismatches"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let planted_recall = legacy.and_then(|m| m.get("recall")).and_then(Value::as_f64);

        if unsafe_passes > 0 {
            any_unsafe = true;
            escalation_items.push(json!({ "rule": rule, "reason": "unsafe_pass" }));
        }
        if unexpected_failed.contains(&rule) {
            any_missed_or_rare = true;
            escalation_items.push(json!({ "rule": rule, "reason": "unexpected_rule" }));
        } else if unexpected_review.contains(&rule) || unexpected_other.contains(&rule) {
            any_mismatch = true;
            escalation_items.push(json!({ "rule": rule, "reason": "unexpected_rule" }));
        }
        if f_to_r > 0 {
            any_missed_or_rare = true;
            escalation_items.push(json!({ "rule": rule, "reason": "failed_to_review_regression" }));
        }
        if rare && class_recall.is_some_and(|r| r < 1.0 - SCORE_TOL) {
            any_missed_or_rare = true;
            escalation_items.push(json!({ "rule": rule, "reason": "rare_class_missed" }));
        }
        if planted_recall.is_some_and(|r| r < 1.0 - SCORE_TOL) {
            any_missed_or_rare = true;
            escalation_items.push(json!({ "rule": rule, "reason": "planted_missed" }));
        }
        if mismatches > 0 {
            any_mismatch = true;
            escalation_items.push(json!({ "rule": rule, "reason": "result_mismatch" }));
        }
        if mcc.is_some_and(|v| v < 1.0 - SCORE_TOL) {
            escalation_items.push(json!({ "rule": rule, "reason": "imperfect_mcc" }));
        }

        per_rule_v2.insert(
            rule,
            json!({
                "tp": tp,
                "fp": fp,
                "fn": fn_,
                "tn": tn,
                "failed_tp": f_tp,
                "failed_fp": f_fp,
                "failed_fn": f_fn,
                "review_tp": r_tp,
                "review_fp": r_fp,
                "review_fn": r_fn,
                "failed_to_review": f_to_r,
                "review_to_failed": r_to_f,
                "support": support,
                "rare_class": rare,
                "class_recall": class_recall,
                "f1": f1,
                "mcc": mcc,
            }),
        );
    }

    let macro_f1 = if f1_values.is_empty() {
        None
    } else {
        Some(f1_values.iter().sum::<f64>() / f1_values.len() as f64)
    };
    let overall_mcc = compute_mcc(total_tp, total_fp, total_fn, total_tn);
    let brake_state = if any_unsafe {
        "diagnosing"
    } else if any_missed_or_rare {
        "pausing"
    } else if any_mismatch || macro_f1.is_some_and(|v| v < 1.0 - SCORE_TOL) {
        "conserving"
    } else {
        "observing"
    };

    let holdout_recall = if holdout_planted > 0 {
        Some(holdout_caught as f64 / holdout_planted as f64)
    } else {
        None
    };

    let holdout_cases_vec: Vec<String> = holdout_case_ids.into_iter().collect();
    let holdout_count = holdout_cases_vec.len() as i64;
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "metrics_v2".into(),
            json!({
                "positive_labels": ["failed", "needs_review"],
                "rare_class_max_support": 2,
                "per_rule": Value::Object(per_rule_v2),
                "macro_f1": macro_f1,
                "overall_mcc": overall_mcc,
                "failed_to_review_regressions": total_failed_to_review,
                "review_to_failed_shifts": total_review_to_failed,
                "holdout_cases": holdout_cases_vec,
                "train_count": train_case_count,
                "holdout_count": holdout_count,
                "holdout_mismatches": holdout_mismatches,
                "holdout_unsafe_passes": holdout_unsafe_passes,
                "holdout_recall": holdout_recall,
                "rare_classes": rare_classes,
                "escalation_items": escalation_items,
                "brake_state": brake_state,
            }),
        );
    }
    out
}

pub fn run_benchmark_with_metrics(
    folder: &Path,
    opa: Option<&str>,
    metrics_v2: bool,
) -> Result<Value, String> {
    let bench = load_benchmark(folder)?;
    let pack_path = folder.join(bench.get("pack").and_then(Value::as_str).unwrap_or(""));
    let pack = load_pack(&pack_path)?;
    let mut scored = Vec::new();
    for c in arr_slice(bench.get("cases")) {
        let rep = run_case(&bench, c, &pack, opa)?;
        scored.push(score_case(c, &rep));
    }
    let mut out = if metrics_v2 {
        summarise_v2(&bench, &scored)
    } else {
        summarise(&bench, &scored)
    };
    if let Some(readers) = score_readers(&bench)? {
        let recall_ok = readers
            .get("recall")
            .and_then(Value::as_f64)
            .is_some_and(|r| (r - 1.0).abs() <= f64::EPSILON);
        let no_fa = arr_slice(readers.get("false_alarms")).is_empty();
        let no_missed = arr_slice(readers.get("unresolved_missed")).is_empty();
        let readers_ok = recall_ok && no_fa && no_missed;
        let prev_ok = out.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if let Some(obj) = out.as_object_mut() {
            obj.insert("readers".into(), readers);
            obj.insert("ok".into(), Value::Bool(prev_ok && readers_ok));
            if !readers_ok
                && let Some(m2) = obj.get_mut("metrics_v2").and_then(Value::as_object_mut)
            {
                if let Some(items) = m2.get_mut("escalation_items").and_then(Value::as_array_mut) {
                    items.push(json!({ "rule": "_readers", "reason": "readers_regression" }));
                }
                if m2.get("brake_state").and_then(Value::as_str) != Some("diagnosing") {
                    m2.insert("brake_state".into(), Value::String("pausing".to_string()));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarise_v2_flags_rare_class_regression_and_brake_state() {
        let mut cases = Vec::new();
        let mut scored = Vec::new();
        // 9 majority-class cases pass cleanly; 1 rare special-category case unsafely passes.
        for i in 0..9 {
            let cid = format!("c{i}");
            let exp_common = if i < 5 { "failed" } else { "passed" };
            cases.push(json!({
                "id": cid,
                "expected": { "common": exp_common, "rare_health": "passed" },
                "planted": if i < 5 { json!([{ "rule": "common", "result": "failed" }]) } else { json!([]) }
            }));
            scored.push(json!({
                "id": cid,
                "results": { "common": exp_common, "rare_health": "passed" },
                "planted": if i < 5 { json!([{ "rule": "common", "caught": true }]) } else { json!([]) },
                "mismatches": {}
            }));
        }
        cases.push(json!({
            "id": "c_rare",
            "expected": { "common": "passed", "rare_health": "failed" },
            "planted": [{ "rule": "rare_health", "result": "failed" }]
        }));
        scored.push(json!({
            "id": "c_rare",
            "results": { "common": "passed", "rare_health": "passed" },
            "planted": [{ "rule": "rare_health", "caught": false }],
            "mismatches": { "rare_health": { "expected": "failed", "got": "passed" } }
        }));

        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": cases
        });

        // Legacy summarise stays free of metrics_v2.
        let v1 = summarise(&bench, &scored);
        assert!(v1.get("metrics_v2").is_none());

        let v2 = summarise_v2(&bench, &scored);
        let m = v2.get("metrics_v2").expect("metrics_v2 present");
        assert_eq!(m["brake_state"], "diagnosing");
        assert_eq!(m["rare_classes"], json!(["rare_health"]));
        assert_eq!(m["per_rule"]["rare_health"]["rare_class"], true);
        assert_eq!(m["per_rule"]["rare_health"]["class_recall"], 0.0);
        assert!(m["macro_f1"].as_f64().unwrap() < 0.6);
        assert!(m["overall_mcc"].as_f64().unwrap() < 0.9);
        let reasons: Vec<&str> = m["escalation_items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["reason"].as_str())
            .collect();
        assert!(reasons.contains(&"unsafe_pass"));
        assert!(reasons.contains(&"rare_class_missed"));
    }

    #[test]
    fn summarise_v2_perfect_run_stays_observing() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [
                {
                    "id": "c1",
                    "expected": { "r1": "failed", "r2": "passed" },
                    "planted": [{ "rule": "r1", "result": "failed" }]
                },
                {
                    "id": "c2",
                    "expected": { "r1": "passed", "r2": "needs_review" },
                    "planted": []
                }
            ]
        });
        let scored = vec![
            json!({
                "id": "c1",
                "results": { "r1": "failed", "r2": "passed" },
                "planted": [{ "rule": "r1", "caught": true }],
                "mismatches": {}
            }),
            json!({
                "id": "c2",
                "results": { "r1": "passed", "r2": "needs_review" },
                "planted": [],
                "mismatches": {}
            }),
        ];
        let v2 = summarise_v2(&bench, &scored);
        let m = v2.get("metrics_v2").expect("metrics_v2 present");
        assert_eq!(m["brake_state"], "observing");
        assert!((m["macro_f1"].as_f64().unwrap() - 1.0).abs() < 1e-12);
        assert!((m["overall_mcc"].as_f64().unwrap() - 1.0).abs() < 1e-12);
        assert_eq!(m["escalation_items"], json!([]));
    }

    #[test]
    fn compute_mcc_does_not_overflow_i64() {
        let mcc = compute_mcc(4_000_000_000, 0, 0, 4_000_000_000).expect("mcc defined");
        assert!((mcc - 1.0).abs() < 1e-12);
    }

    #[test]
    fn summarise_v2_escalates_scored_only_extra_rule_unsafe_pass() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [
                {
                    "id": "c1",
                    "expected": { "r1": "passed" },
                    "planted": []
                }
            ]
        });
        let scored = vec![json!({
            "id": "c1",
            "results": { "r1": "passed", "extra_rule": "passed" },
            "planted": [],
            "mismatches": {}
        })];
        let v2 = summarise_v2(&bench, &scored);
        assert_eq!(v2["ok"], false);
        let m = v2.get("metrics_v2").expect("metrics_v2 present");
        assert_eq!(m["brake_state"], "diagnosing");
        assert!(
            m["escalation_items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule"] == "extra_rule" && e["reason"] == "unsafe_pass")
        );
    }

    #[test]
    fn compute_mcc_preserves_precision_above_2_pow_53() {
        let base = 1_i64 << 27;
        // (base + 1)^2 - base * (base + 2) = +1
        let mcc = compute_mcc(base + 1, base, base + 2, base + 1).expect("mcc defined");
        assert!(mcc > 0.0, "expected positive MCC, got {mcc}");
    }

    #[test]
    fn summarise_v2_escalates_scored_only_extra_rule_failed_and_review() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [{ "id": "c1", "expected": { "r1": "passed" }, "planted": [] }]
        });
        let scored_fail = vec![json!({
            "id": "c1",
            "results": { "r1": "passed", "extra_rule": "failed" },
            "planted": [],
            "mismatches": {}
        })];
        let v2_fail = summarise_v2(&bench, &scored_fail);
        assert_eq!(v2_fail["ok"], false);
        assert_eq!(v2_fail["metrics_v2"]["brake_state"], "pausing");
        assert_eq!(v2_fail["metrics_v2"]["per_rule"]["extra_rule"]["fp"], 1);
        assert!(
            v2_fail["metrics_v2"]["escalation_items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule"] == "extra_rule" && e["reason"] == "unexpected_rule")
        );

        let scored_review = vec![json!({
            "id": "c1",
            "results": { "r1": "passed", "extra_rule": "needs_review" },
            "planted": [],
            "mismatches": {}
        })];
        let v2_rev = summarise_v2(&bench, &scored_review);
        assert_eq!(v2_rev["metrics_v2"]["brake_state"], "conserving");
        assert_eq!(v2_rev["metrics_v2"]["per_rule"]["extra_rule"]["fp"], 1);
        assert!(
            v2_rev["metrics_v2"]["escalation_items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule"] == "extra_rule" && e["reason"] == "unexpected_rule")
        );
    }

    #[test]
    fn summarise_v2_unexpected_other_never_stays_observing() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [{ "id": "c1", "expected": { "r1": "passed" }, "planted": [] }]
        });
        let scored = vec![json!({
            "id": "c1",
            "results": { "r1": "passed", "extra_rule": "not_applicable" },
            "planted": [],
            "mismatches": {}
        })];
        let v2 = summarise_v2(&bench, &scored);
        let m = &v2["metrics_v2"];
        assert_ne!(m["brake_state"], "observing");
        assert_eq!(m["brake_state"], "conserving");
        assert!(
            m["escalation_items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule"] == "extra_rule" && e["reason"] == "unexpected_rule")
        );
    }

    #[test]
    fn summarise_v2_tracks_failed_to_review_regression_separately() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [{
                "id": "c1",
                "expected": { "r1": "failed", "r2": "needs_review" },
                "planted": [{ "rule": "r1", "result": "failed" }]
            }]
        });
        let scored = vec![json!({
            "id": "c1",
            "results": { "r1": "needs_review", "r2": "failed" },
            "planted": [{ "rule": "r1", "caught": false }],
            "mismatches": {
                "r1": { "expected": "failed", "got": "needs_review" },
                "r2": { "expected": "needs_review", "got": "failed" }
            }
        })];
        let v2 = summarise_v2(&bench, &scored);
        let m = &v2["metrics_v2"];
        // Both stay in binary positive class (tp=1), yet severity shift is surfaced.
        assert_eq!(m["per_rule"]["r1"]["tp"], 1);
        assert_eq!(m["per_rule"]["r1"]["failed_to_review"], 1);
        assert_eq!(m["per_rule"]["r1"]["failed_fn"], 1);
        assert_eq!(m["per_rule"]["r2"]["review_to_failed"], 1);
        assert_eq!(m["failed_to_review_regressions"], 1);
        assert_eq!(m["review_to_failed_shifts"], 1);
        assert_eq!(m["brake_state"], "pausing");
        assert!(
            m["escalation_items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["rule"] == "r1" && e["reason"] == "failed_to_review_regression")
        );
    }

    #[test]
    fn holdout_split_separates_train_from_evaluation() {
        let bench = json!({
            "benchmark": "test",
            "law": "eu-gdpr",
            "cases": [
                { "id": "t1", "split": "train", "expected": { "r1": "passed" }, "planted": [] },
                { "id": "h1", "holdout": true, "expected": { "r1": "failed" }, "planted": [{ "rule": "r1", "result": "failed" }] },
                { "id": "h2", "split": "holdout", "expected": { "r1": "needs_review" }, "planted": [] }
            ]
        });
        let train = non_holdout_cases(&bench);
        assert_eq!(train.len(), 1);
        assert_eq!(train[0]["id"], "t1");

        let scored = vec![
            json!({ "id": "t1", "results": { "r1": "passed" }, "planted": [], "mismatches": {} }),
            json!({ "id": "h1", "results": { "r1": "passed", "extra": "passed" }, "planted": [{ "rule": "r1", "caught": false }], "mismatches": { "r1": { "expected": "failed", "got": "passed" } } }),
        ];
        let v2 = summarise_v2(&bench, &scored);
        let m = &v2["metrics_v2"];
        assert_eq!(m["train_count"], 1);
        // h2 was not in scored, so holdout_count aligns with holdout_cases (1).
        assert_eq!(m["holdout_count"], 1);
        assert_eq!(m["holdout_cases"], json!(["h1"]));
        // 1 expected mismatch + 1 unexpected scored-only rule on holdout.
        assert_eq!(m["holdout_mismatches"], 2);
        assert_eq!(m["holdout_unsafe_passes"], 2);
        assert_eq!(m["holdout_recall"], 0.0);
    }
}
