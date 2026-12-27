#![forbid(unsafe_code)]
//! Pure-Rust ports of the Evidex record-file modules.

pub mod acceptances;
pub mod breach_clock;
pub mod canon;
pub mod crosswalk;
pub mod date;
pub mod duties;
pub mod github_issues;
pub mod imports;
pub mod inventory;
pub mod plan;
pub mod records;
pub mod renames;
pub mod retention;
pub mod signoff;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("evidex-record-files-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn signoff_flow_enforces_order_roles_and_subject_hash() {
        let dir = temp_dir("signoff");
        let pack = dir.join("pack.yaml");
        fs::write(&pack, "pack: 1\n").unwrap();
        let out = dir.join("records").join("signoff.yaml");
        fs::create_dir_all(out.parent().unwrap()).unwrap();
        let d1 = date::Date::from_ymd(2026, 12, 18).unwrap();
        let d2 = date::Date::from_ymd(2026, 12, 19).unwrap();
        let roles = vec!["lawyer".to_string(), "dpo".to_string()];
        signoff::start(&out, &pack, "rule_pack", "P", &roles, "Sam Ortiz", d1).unwrap();
        let so = signoff::load_signoff(&out).unwrap();
        assert_eq!(so["subject"]["file"], "../pack.yaml");
        let st = signoff::status(&so, None).unwrap();
        assert_eq!(st["state"], "in_progress");
        signoff::decide(&out, "step1", "Dana Lee", "lawyer", "approved", d2, None).unwrap();
        let err =
            signoff::decide(&out, "step2", "Dana Lee", "dpo", "approved", d2, None).unwrap_err();
        assert!(err.to_string().contains("different person"));
        signoff::decide(&out, "step2", "Kim Tran", "dpo", "approved", d2, Some("ok")).unwrap();
        let st = signoff::status(&signoff::load_signoff(&out).unwrap(), None).unwrap();
        assert_eq!(st["state"], "approved");
        assert_eq!(st["people"], json!(["Dana Lee", "Kim Tran"]));
        let text = fs::read_to_string(&out).unwrap();
        assert!(text.starts_with("# Sign-off record."));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duties_states_and_text() {
        let dir = temp_dir("duties");
        let path = dir.join("duties.yaml");
        fs::write(
            &path,
            "evidex_duties: 1\nduties:\n  - id: annual\n    title: Annual review\n    every_days: 365\n    basis: policy\n    done:\n      - {date: 2025-05-01, by: HR}\n  - id: never\n    title: Never done\n    every_days: 30\n    basis: policy\n    since: 2025-01-01\n",
        )
        .unwrap();
        let doc = duties::load_duties(&path).unwrap();
        let rows = duties::check_duties(&doc, date::Date::from_ymd(2026, 12, 18)).unwrap();
        assert_eq!(rows[0]["state"], "overdue");
        assert!(rows[0]["text"].as_str().unwrap().contains("days late"));
        assert_eq!(rows[1]["state"], "overdue");
        assert!(
            rows[1]["text"]
                .as_str()
                .unwrap()
                .contains("no act is logged")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crosswalk_reverse_and_counterparts() {
        let dir = temp_dir("crosswalk");
        let path = dir.join("cw.yaml");
        fs::write(
            &path,
            "evidex_crosswalk: 1\nfrom: {law: eu-gdpr, articles: \"1-99\"}\nto:\n  law: xx-sample\n  articles: [\"1-30\", \"12a\"]\nlinks:\n  - {from: \"5(1)(e)\", to: \"12a\", relationship: subset, confidence: medium}\n  - {from: \"22\", to: null, relationship: no_counterpart, confidence: low}\n",
        )
        .unwrap();
        let cw = crosswalk::load_crosswalk(&path).unwrap();
        let s = crosswalk::summary(&cw);
        assert_eq!(
            (s.links, s.reviewed, s.not_reviewed, s.no_counterpart),
            (2, 0, 2, 1)
        );
        let parts = crosswalk::counterparts(&cw, "5");
        assert_eq!(parts.len(), 1);
        assert!(crosswalk::line(&cw, &parts[0]).contains("covers part of what is in"));
        let back = crosswalk::reverse(&cw);
        assert_eq!(back.from.law, "xx-sample");
        let back_parts = crosswalk::counterparts(&back, "12a");
        assert_eq!(back_parts[0].relationship, "superset");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn acceptances_record_apply_and_expire() {
        let dir = temp_dir("acceptances");
        let report_path = dir.join("report.json");
        let report = json!({
            "run": {"date": "2026-12-18"},
            "findings": [{
                "rule_id": "eu-gdpr/A22",
                "law": "eu-gdpr",
                "article": "22",
                "result": "failed",
                "evidence": [{"fact_id": "auto", "locator": "a.py:12"}],
                "checks": [{"id": "automated_decisions.human_review", "outcome": "missing"}]
            }]
        });
        fs::write(&report_path, report.to_string()).unwrap();
        let mut doc = report.clone();
        let entry = acceptances::new_acceptance(
            &mut doc,
            "eu-gdpr/A22",
            "Dana Lee",
            "DPO",
            "Manual review until March.",
            date::Date::from_ymd(2027, 3, 1).unwrap(),
            Some(date::Date::from_ymd(2026, 12, 18).unwrap()),
        )
        .unwrap();
        let file = dir.join("acceptances.yaml");
        acceptances::add_to_file(&file, &entry).unwrap();
        let loaded = acceptances::load_acceptances(&[file]).unwrap();
        let mut applied = doc.clone();
        acceptances::apply_acceptances(&mut applied, &loaded).unwrap();
        assert_eq!(
            applied["findings"][0]["accepted_risk"]["status"],
            "accepted"
        );
        assert!(acceptances::is_accepted(&applied["findings"][0]));
        let warnings = acceptances::acceptance_warnings(&applied, 30).unwrap();
        assert!(warnings.is_empty());
        let mut late = applied.clone();
        late["run"]["date"] = json!("2027-04-01");
        acceptances::apply_acceptances(&mut late, &loaded).unwrap();
        assert_eq!(late["findings"][0]["accepted_risk"]["status"], "expired");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_compares_ttl_and_locks() {
        let dir = temp_dir("retention");
        let path = dir.join("r.yaml");
        fs::write(
            &path,
            "evidex_retention: 1\ncategories:\n  - category: cv\n    period_days: 180\n    basis: policy\n    erasure_exceptions: [\"Art 17(3)(e)\"]\n    confirmed_by: DPO\n    confirmed_on: 2026-12-01\n  - category: old\n    period_days: 30\n    basis: policy\n",
        )
        .unwrap();
        let schedule = retention::load_schedule(&path).unwrap();
        let inv = json!({
            "stores": [{"id": "s3", "ttl_days": 180, "erasure_lock": {"kind": "object_lock", "mode": "COMPLIANCE", "days": 2555}}],
            "data_categories": [{"id": "cv", "stores": ["s3"]}, {"id": "missing", "stores": []}]
        });
        let rows = retention::compare(&schedule, &inv).unwrap();
        assert_eq!(rows[0]["state"], "matches");
        assert_eq!(rows[0]["lock"], "longer_than_period");
        assert_eq!(rows[0]["erasure_conflict"], true);
        assert_eq!(rows[1]["state"], "not_scheduled");
        assert_eq!(rows[2]["state"], "not_in_inventory");
        assert!(retention::summary_lines(&rows)[1].contains("refuse deletion"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn imports_read_merge_link_and_apply() {
        let dir = temp_dir("imports");
        let sarif_path = dir.join("scan.sarif");
        fs::write(
            &sarif_path,
            json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "Semgrep"}},
                    "results": [{
                        "ruleId": "insecure-transport",
                        "level": "error",
                        "message": {"text": "HTTP used\x07"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 12}}}],
                        "partialFingerprints": {"h": "abc"},
                        "properties": {"evidex_result": "passed"}
                    }]
                }]
            })
            .to_string(),
        )
        .unwrap();
        let (found, warnings) = imports::read_sarif(&sarif_path).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["location"], "app.py:12");
        assert!(warnings[0].contains("evidex_result"));
        let mut doc = imports::new_file();
        let day = date::Date::from_ymd(2026, 12, 18).unwrap();
        let counts = imports::merge(&mut doc, &found, day).unwrap();
        assert_eq!(counts["new"], 1);
        let fid = found[0]["id"].as_str().unwrap();
        imports::link(&mut doc, fid, "eu-gdpr/A32", "Sam", "Lead", day, None).unwrap();
        let file = dir.join("imports.yaml");
        imports::save(&file, &doc).unwrap();
        let loaded = imports::load_imports(&file).unwrap();
        let mut report = json!({
            "findings": [{"rule_id": "eu-gdpr/A32", "law": "eu-gdpr", "article": "32", "result": "failed"}]
        });
        imports::apply_imports(&mut report, &loaded).unwrap();
        assert_eq!(report["imported_findings"]["linked"], 1);
        assert_eq!(
            report["findings"][0]["supporting_imports"][0]["linked_by"],
            "Sam"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_helpers_date_and_text() {
        let dir = temp_dir("records");
        let path = dir.join("a.yaml");
        fs::write(&path, "evidex_test: 1\ntitle: ' hello '\n").unwrap();
        let doc = records::read_record_file(&path, "evidex_test", 1).unwrap();
        assert_eq!(
            records::text(&doc, "title", "x", true).unwrap().as_deref(),
            Some("hello")
        );
        let bad = date::parse_date_iso("2026-02-30");
        assert!(bad.is_none());
        assert_eq!(
            date::parse_date_iso("2026-12-18").unwrap().isoformat(),
            "2026-12-18"
        );
        let _ = Path::new(&path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_update_aliases_validation_and_set() {
        let dir = temp_dir("plan");
        let mut plan = plan::new_plan("HireFlow");
        let mut report = json!({
            "run": {"date": "2026-12-18", "inventory_hash": "sha256:x"},
            "findings": [{
                "rule_id": "eu-gdpr/A22",
                "law": "eu-gdpr",
                "article": "22",
                "core_obligation": "mystery_type",
                "result": "failed",
                "evidence": [],
                "checks": []
            }]
        });
        let changes = plan::update_plan(&mut plan, &mut report).unwrap();
        assert!(changes[0].ends_with("eu-gdpr/A22: opened (failed)"));
        assert_eq!(plan["items"][0]["title"], "eu-gdpr 22: mystery type");
        let mut close = json!({
            "run": {"date": "2027-01-10", "inventory_hash": "sha256:x"},
            "findings": [{
                "rule_id": "eu-gdpr/A22",
                "law": "eu-gdpr",
                "article": "22",
                "core_obligation": "mystery_type",
                "result": "passed",
                "evidence": [],
                "checks": []
            }]
        });
        let (changes, aliases) = plan::update_plan_with_aliases(&mut plan, &mut close).unwrap();
        assert!(changes[0].contains("closed"));
        assert_eq!(aliases.len(), 1);
        let path = dir.join("fix-plan.yaml");
        plan::save_plan_with_aliases(&plan, &path, &aliases).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("updated_from: &id001"));
        assert!(text.contains("closed_by: *id001"));
        let loaded = plan::load_plan(&path).unwrap();
        assert_eq!(loaded["items"][0]["state"], "closed");

        let mut plan2 = plan::new_plan("X");
        let mut r2 = json!({
            "run": {"date": "2026-12-18", "inventory_hash": "sha256:x"},
            "findings": [{
                "rule_id": "eu-gdpr/A22",
                "law": "eu-gdpr",
                "article": "22",
                "core_obligation": "mystery_type",
                "result": "failed",
                "evidence": [],
                "checks": []
            }]
        });
        plan::update_plan(&mut plan2, &mut r2).unwrap();
        let item = plan::set_fields(
            &mut plan2,
            "eu-gdpr/A22",
            "2026-12-18",
            Some("Sam"),
            Some("Dana"),
            Some("2027-01-31"),
        )
        .unwrap();
        assert_eq!(item["due"], "2027-01-31");
        let err = plan::set_fields(
            &mut plan2,
            "eu-gdpr/A22",
            "2026-12-18",
            None,
            Some("  sam "),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("reviewer"));
        assert!(plan::same_person(Some("Straße"), Some("STRASSE")));
        assert!(!plan::same_person(Some(""), Some("")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn github_issues_markers_actions_and_apply() {
        assert_eq!(github_issues::check_repo("o/r").unwrap(), "o/r");
        assert!(github_issues::check_repo("../etc").is_err());
        assert_eq!(
            github_issues::marker_id("x <!-- evidex-plan-item: f-0123456789abcdef --> y")
                .as_deref(),
            Some("f-0123456789abcdef")
        );
        assert_eq!(
            github_issues::marker_id("<!-- evidex-plan-item: f-0123456789abcdeZ -->"),
            None
        );
        assert_eq!(github_issues::quote_component("a b&c"), "a%20b%26c");
        let marker_body = "<!-- evidex-plan-item: f-0123456789abcdef -->\nB";
        let payloads = vec![json!({
            "id": "f-0123456789abcdef",
            "title": "T",
            "body": marker_body,
            "labels": ["evidex-plan"],
            "state": "open"
        })];
        let mut calls: Vec<(String, String, Option<Value>)> = Vec::new();
        let mut call = |method: &str,
                        url: &str,
                        _token: &str,
                        body: Option<&Value>|
         -> Result<Option<Value>, records::Error> {
            calls.push((method.to_string(), url.to_string(), body.cloned()));
            match method {
                "GET" => Ok(Some(json!([{
                    "number": 7,
                    "title": "T",
                    "body": marker_body,
                    "state": "open",
                    "labels": [{"name": "evidex-plan"}]
                }]))),
                "POST" => Ok(Some(json!({"number": 8}))),
                _ => Ok(Some(json!({}))),
            }
        };
        let existing = github_issues::existing_issues(
            "o/r",
            "tok",
            "evidex-plan",
            &mut call,
            github_issues::API,
        )
        .unwrap();
        assert_eq!(existing.len(), 1);
        assert!(
            github_issues::plan_actions(&payloads, &existing)
                .unwrap()
                .is_empty()
        );
        let updated = vec![json!({
            "id": "f-0123456789abcdef",
            "title": "T2",
            "body": marker_body,
            "labels": ["evidex-plan"],
            "state": "closed"
        })];
        let acts = github_issues::plan_actions(&updated, &existing).unwrap();
        assert_eq!(acts[0]["action"], "close");
        let done = github_issues::apply_actions(acts, "o/r", "tok", &mut call, github_issues::API)
            .unwrap();
        assert_eq!(done[0]["number"], 7);
        let new_payload = vec![json!({
            "id": "f-fedcba9876543210",
            "title": "N",
            "body": "NB",
            "labels": ["evidex-plan"],
            "state": "open"
        })];
        let acts = github_issues::plan_actions(&new_payload, &existing).unwrap();
        assert_eq!(acts[0]["action"], "create");
        let done = github_issues::apply_actions(acts, "o/r", "tok", &mut call, github_issues::API)
            .unwrap();
        assert_eq!(done[0]["number"], 8);
        assert!(calls.iter().any(|(m, u, b)| {
            m == "PATCH" && u.ends_with("/issues/7") && b.as_ref().unwrap()["state"] == "closed"
        }));
        assert!(calls.iter().any(|(m, u, b)| {
            m == "POST" && u.ends_with("/repos/o/r/issues") && b.as_ref().unwrap()["title"] == "N"
        }));
    }

    #[test]
    fn regression_duties_overflow_crosswalk_unicode_and_retention_u64() {
        let dusk = duties::Duty {
            id: "x".into(),
            title: "X".into(),
            every_days: 4000000,
            basis: "b".into(),
            law: None,
            article: None,
            since: None,
            owner: None,
            done: vec![duties::Act {
                on: date::Date::from_ymd(2026, 1, 1).unwrap(),
                by: Some("A".into()),
                evidence: None,
            }],
        };
        assert!(matches!(
            duties::check_duty(&dusk, date::Date::from_ymd(2026, 12, 18).unwrap()),
            Err(records::Error::Fallback)
        ));

        let dir = temp_dir("reg-crosswalk");
        let path = dir.join("cw.yaml");
        fs::write(
            &path,
            "evidex_crosswalk: 1\nfrom: {law: eu-gdpr, articles: \"\u{0665}-\u{0667}\"}\nto:\n  law: xx-sample\n  articles: [\"1-30\"]\nlinks:\n  - {from: \"5\", to: \"1\", relationship: related, confidence: low}\n",
        )
        .unwrap();
        let cw = crosswalk::load_crosswalk(&path).unwrap();
        assert_eq!(cw.from.articles.len(), 3);
        assert_eq!(crosswalk::counterparts(&cw, "5").len(), 1);
        let _ = fs::remove_dir_all(&dir);

        let schedule = retention::Schedule {
            categories: vec![retention::Entry {
                category: "cv".into(),
                period_days: 30,
                starts: "collection".into(),
                basis: "b".into(),
                erasure_exceptions: vec![],
                confirmed_by: Some("D".into()),
                confirmed_on: None,
            }],
            path: "r.yaml".into(),
        };
        let inv: serde_json::Value =
            serde_json::from_str(r#"{"stores":[{"id":"s","ttl_days":30,"erasure_lock":{"days":9223372036854775808}}],"data_categories":[{"id":"cv","stores":["s"]}]}"#).unwrap();
        let rows = retention::compare(&schedule, &inv).unwrap();
        assert_eq!(rows[0]["lock"], "longer_than_period");
        assert_eq!(rows[0]["erasure_conflict"], true);
    }
}
