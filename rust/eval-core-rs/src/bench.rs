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
    let bench = load_benchmark(folder)?;
    let pack_path = folder.join(bench.get("pack").and_then(Value::as_str).unwrap_or(""));
    let pack = load_pack(&pack_path)?;
    let mut scored = Vec::new();
    for c in arr_slice(bench.get("cases")) {
        let rep = run_case(&bench, c, &pack, opa)?;
        scored.push(score_case(c, &rep));
    }
    let mut out = summarise(&bench, &scored);
    if let Some(readers) = score_readers(&bench)? {
        let recall_ok = readers
            .get("recall")
            .and_then(Value::as_f64)
            .is_some_and(|r| (r - 1.0).abs() <= f64::EPSILON);
        let no_fa = arr_slice(readers.get("false_alarms")).is_empty();
        let no_missed = arr_slice(readers.get("unresolved_missed")).is_empty();
        let prev_ok = out.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if let Some(obj) = out.as_object_mut() {
            obj.insert("readers".into(), readers);
            obj.insert(
                "ok".into(),
                Value::Bool(prev_ok && recall_ok && no_fa && no_missed),
            );
        }
    }
    Ok(out)
}
