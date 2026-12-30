#![forbid(unsafe_code)]
//! Planted-value / canary tests across discover, review-pack, evaluate, html, sarif, and bundle.
//!
//! Verifies that planted secrets and PII placed in SQL comments, source comments, Terraform
//! comments, git commit summaries, and optional sample strings never appear in emitted outputs,
//! and that `validation_rs::leak_lint` detects planted patterns without echoing secret values.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use discover_rs::run::{FileSources, discover_sources};
use eval_core_rs::bundle::{BundleRequest, make_bundle};
use eval_core_rs::evaluate::evaluate;
use eval_core_rs::packs::load_pack;
use eval_core_rs::review_pack::build_review_pack;
use record_files_rs::date::parse_date_iso;
use validation_rs::leak_lint::{LINT_DISCLAIMER, LeakReport, format_report, scan_path, scan_text};

fn make_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("evidex-canary-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_fake_opa(dir: &Path) -> PathBuf {
    let opa = dir.join("fake-opa.sh");
    let script = r#"#!/usr/bin/env bash
if [ "$1" = "capabilities" ]; then
  printf '{"builtins":[]}\n'
  exit 0
fi
if [ "$1" = "eval" ]; then
  rule='{"applies":true,"not_applicable_reason":null,"failed_on":[],"gaps":[],"passed_on":[],"review":["check"],"about":[]}'
  printf '{"result":[{"expressions":[{"value":{"scope":{"applies":"yes","reason":"check"},"rules":{"eu-gdpr/A5-1-e":%s,"eu-gdpr/A13":%s,"eu-gdpr/A22":%s,"eu-gdpr/A32":%s,"eu-gdpr/A44-46":%s}}}]}]}\n' "$rule" "$rule" "$rule" "$rule" "$rule"
  exit 0
fi
exit 1
"#;
    fs::write(&opa, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&opa).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&opa, perms).unwrap();
    }
    opa
}

fn assert_no_canaries(label: &str, text: &str, canaries: &[String]) {
    for c in canaries {
        assert!(
            !text.contains(c.as_str()),
            "canary leaked into {label}: matched secret length={}",
            c.len()
        );
    }
}

#[test]
fn planted_canaries_never_appear_across_all_outputs() {
    let tmp = make_temp_dir("pipeline");
    let repo = tmp.join("repo");
    fs::create_dir_all(&repo).unwrap();

    // Construct synthetic secrets/PII dynamically so static scanners do not flag test code.
    let canary_aws = format!("{}{}", "AKIA", "CANARYTEST012345");
    let canary_gh = format!("{}{}", "ghp_", "CanarySecretTokenValue0123456789abcd");
    let canary_email = format!("canary.person{}@secret-org.test", "7f9a");
    let canary_dsn_pass = format!("{}P4ssCanary!", "DsnS3cr3t");
    let canary_ssn = format!("999-{}-4242", "00");
    let canary_sample = format!("CANARY_SAMPLE_{}", "88b1d4e2");

    let sql_path = repo.join("schema.sql");
    fs::write(
        &sql_path,
        format!(
            "-- owner: {canary_email}\n\
             -- backup dsn: postgres://svc:{canary_dsn_pass}@db.internal/app\n\
             CREATE TABLE users (\n\
               id INT PRIMARY KEY,\n\
               email TEXT,\n\
               notes TEXT\n\
             );\n\
             INSERT INTO users VALUES (1, '{canary_email}', '{canary_sample}');\n"
        ),
    )
    .unwrap();

    let py_path = repo.join("app.py");
    fs::write(
        &py_path,
        format!(
            "# token={canary_gh}\n\
             # ssn={canary_ssn}\n\
             def save_user(conn, email):\n\
                 conn.execute('INSERT INTO users(email) VALUES (?)', (email,))\n"
        ),
    )
    .unwrap();

    let tf_path = repo.join("main.tf");
    fs::write(
        &tf_path,
        format!(
            "# aws_key={canary_aws}\n\
             resource \"aws_s3_bucket\" \"data\" {{\n\
               bucket = \"canary-test-bucket\"\n\
             }}\n"
        ),
    )
    .unwrap();

    let ui_path = repo.join("signup.html");
    fs::write(
        &ui_path,
        format!(
            "<!-- {canary_aws} {canary_gh} -->\n\
             <form action=\"/signup\" method=\"post\">\n\
               <input type=\"email\" name=\"email\" value=\"{canary_email}\">\n\
               <input type=\"hidden\" name=\"ssn\" value=\"{canary_ssn}\">\n\
             </form>\n"
        ),
    )
    .unwrap();

    // Create a real SQLite DB with planted row values so sample: 5 exercises live sampling.
    let db_path = tmp.join("canary.sqlite");
    let sqlite_ok = Command::new("python3")
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('CREATE TABLE members (id INT PRIMARY KEY, email TEXT, ssn TEXT, notes TEXT)'); c.execute('INSERT INTO members VALUES (1, ?, ?, ?)', (sys.argv[2], sys.argv[3], sys.argv[4])); c.commit(); c.close()",
            db_path.to_str().unwrap(),
            &canary_email,
            &canary_ssn,
            &canary_sample,
        ])
        .status()
        .is_ok_and(|s| s.success());

    // Initialize a git repo with a commit message carrying a planted canary.
    let git_ok = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    let with_git = if git_ok {
        let _ = Command::new("git")
            .args(["config", "user.email", "noreply@example.com"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "Canary Test"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["add", "."])
            .current_dir(&repo)
            .status();
        Command::new("git")
            .args([
                "commit",
                "-q",
                "-m",
                &format!("add schema ({canary_email} / {canary_aws})"),
            ])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    };

    assert!(
        sqlite_ok,
        "python3 sqlite3 must succeed to test live SQLite sampling"
    );
    assert!(
        with_git,
        "git commit must succeed to test git_commits redaction"
    );

    let canaries = vec![
        canary_aws.clone(),
        canary_gh.clone(),
        canary_email.clone(),
        canary_dsn_pass.clone(),
        canary_ssn.clone(),
        canary_sample.clone(),
    ];

    let ddl = vec![sql_path.to_string_lossy().into_owned()];
    let sqlite = vec![db_path.to_string_lossy().into_owned()];
    let code = vec![py_path.to_string_lossy().into_owned()];
    let iac = vec![tf_path.to_string_lossy().into_owned()];
    let ui = vec![ui_path.to_string_lossy().into_owned()];
    let det = discover_rs::detect::PatternDetector::new();
    let (inv, questions) = discover_sources(
        &FileSources {
            name: "CanaryApp",
            ddl: &ddl,
            sqlite: &sqlite,
            models: &[],
            code: &code,
            iac: &iac,
            ui: &ui,
            answers: &[],
            store: Some("main_db"),
            sample: 5,
            detector: Some(&det),
            scanned_on: Some("2026-12-20"),
            version: None,
        },
        &[],
    )
    .unwrap();

    let inv_json = serde_json::to_string_pretty(&inv).unwrap();
    assert!(
        inv_json.contains("members"),
        "expected SQLite members table to be discovered"
    );
    let saw_sqlite_values = inv["data_categories"].as_array().is_some_and(|cats| {
        cats.iter().any(|c| {
            c["evidence"]
                .as_array()
                .is_some_and(|evs| evs.iter().any(|e| e["collector"] == "sqlite+values"))
        })
    });
    assert!(
        saw_sqlite_values,
        "expected at least one data_category with collector == 'sqlite+values' proving live sampling ran"
    );
    let not_seen = inv["coverage"]["not_seen"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !not_seen.iter().any(|v| {
            v.as_str()
                == Some("values stored in columns (no samples were read, so only column names were checked)")
        }),
        "SQLite sampling unexpectedly reported no samples read: {not_seen:?}"
    );
    let q_text = format!("{questions:?}");
    assert_no_canaries("discover inventory", &inv_json, &canaries);
    assert_no_canaries("discover questions", &q_text, &canaries);

    let pack_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packs")
        .join("eu-gdpr.yaml");
    let pack = load_pack(&pack_path).unwrap();

    // 2. review-pack (including with_git when git is available)
    let rp = build_review_pack(&inv, Some(&pack), Some(&repo), with_git).unwrap();
    let rp_json = serde_json::to_string_pretty(&rp).unwrap();
    let git_commits = rp["git_commits"]
        .as_object()
        .expect("review-pack must contain git_commits object when with_git=true");
    assert!(
        !git_commits.is_empty(),
        "expected non-empty git_commits to prove commit-summary redaction ran"
    );
    assert!(
        git_commits.values().any(|entry| {
            entry["summary"].as_str()
                == Some("[redacted: possible secret or PII in commit summary]")
        }),
        "expected at least one redacted commit summary, got {git_commits:?}"
    );
    assert_no_canaries("review-pack", &rp_json, &canaries);

    // 3. evaluate
    let opa = write_fake_opa(&tmp);
    let report = evaluate(
        &inv,
        &[(pack, pack_path.clone())],
        parse_date_iso("2026-12-20"),
        Some(opa.to_str().unwrap()),
        None,
    )
    .unwrap();
    let rep_json = serde_json::to_string_pretty(&report).unwrap();
    assert_no_canaries("evaluate report.json", &rep_json, &canaries);

    // 4. html
    let html = html_rs::render_html(&report).unwrap();
    assert_no_canaries("report.html", &html, &canaries);

    // 5. sarif
    let sarif = sarif_rs::to_sarif(&report, Some(&repo), "0.1.0.dev0").unwrap();
    let sarif_json = serde_json::to_string_pretty(&sarif).unwrap();
    assert_no_canaries("report.sarif", &sarif_json, &canaries);

    // 6. bundle (write files and scan entire bundle dir)
    let inv_file = tmp.join("inventory.yaml");
    let rep_file = tmp.join("report.json");
    let bundle_dir = tmp.join("bundle");
    fs::write(&inv_file, &inv_json).unwrap();
    fs::write(&rep_file, &rep_json).unwrap();
    let manifest = make_bundle(&BundleRequest {
        out_dir: &bundle_dir,
        report: &rep_file,
        inventory: &inv_file,
        packs: &[pack_path],
        answers: &[],
        key: None,
        signer: None,
        made_on: Some("2026-12-20"),
        live_records: &[],
        records: &[],
        bundle_seq: None,
        include_pack_currency_digest: false,
        lexproof: None,
    })
    .unwrap();
    let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
    assert_no_canaries("bundle manifest.json", &manifest_json, &canaries);

    // Also run output leak lint across the clean bundle and HTML/SARIF/review-pack outputs.
    let bundle_lint = scan_path(&bundle_dir);
    assert!(
        bundle_lint.is_clean(),
        "unexpected leak lint findings on clean bundle: {:?}",
        format_report(&bundle_lint)
    );
    let mut mem_lint = LeakReport::default();
    scan_text("review-pack.json", &rp_json, &mut mem_lint);
    scan_text("report.html", &html, &mut mem_lint);
    scan_text("report.sarif", &sarif_json, &mut mem_lint);
    assert!(
        mem_lint.is_clean(),
        "unexpected leak lint findings on clean outputs: {:?}",
        format_report(&mem_lint)
    );
    let formatted_clean = format_report(&bundle_lint).join("\n");
    assert!(formatted_clean.contains(LINT_DISCLAIMER));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn review_pack_redacts_untrusted_inventory_strings_and_nested_values() {
    let aws = format!("{}{}", "AKIA", "CANARYTEST999999");
    let email = format!("secret.{}@corp.test", "owner");
    let marker = "[redacted: possible secret or PII]";
    let inv = serde_json::json!({
        "system": { "name": "RedactTest" },
        "data_categories": [],
        "stores": [],
        "flows": [{
            "id": "f1",
            "from": format!("mailto:{email}"),
            "to": { "url": format!("https://svc:{aws}@hook.internal/events") },
            "provenance": { "source": "code", "locator": "a.py:1", "collector": "test", "confidence": "low" }
        }],
        "documents": [{
            "kind": "privacy_notice",
            "path_or_url": [format!("mailto:{email}")],
            "provenance": { "source": "ui", "locator": "index.html:1", "collector": "test", "confidence": "low" }
        }],
        "collection_points": [{
            "id": "cp1",
            "kind": "form",
            "notice_link": format!("https://svc%3A{aws}@notice.internal/p"),
            "provenance": { "source": "ui", "locator": "form.html:1", "collector": "test", "confidence": "low" }
        }],
        "automated_decisions": [{
            "id": "ad1",
            "component": "scorer",
            "contest_channel": "appeals\\u0040corp.test",
            "provenance": { "source": "code", "locator": "s.py:1", "collector": "test", "confidence": "low" }
        }],
        "coverage": {
            "read_failures": [{
                "reader": "pg",
                "target": format!("postgres://svc:{aws}@db.internal/app"),
                "problem": format!("failed with {email}")
            }]
        }
    });
    let rp = build_review_pack(&inv, None, None, false).unwrap();
    assert_eq!(rp["inventory_summary"]["flows"][0]["from"], marker);
    assert_eq!(rp["inventory_summary"]["flows"][0]["to"]["url"], marker);
    assert_eq!(
        rp["inventory_summary"]["documents"][0]["path_or_url"][0],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["collection_points"][0]["notice_link"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["automated_decisions"][0]["contest_channel"],
        marker
    );
    assert_eq!(rp["coverage"]["read_failures"][0]["target"], marker);
    assert_eq!(rp["coverage"]["read_failures"][0]["problem"], marker);
    let json = serde_json::to_string_pretty(&rp).unwrap();
    assert_no_canaries("review-pack summary fields", &json, &[aws, email]);
}

#[test]
fn leak_lint_catches_encoded_and_multiline_bearer() {
    let mut lr = LeakReport::default();
    scan_text("enc.txt", "mailto:alice%40corp.test\n", &mut lr);
    assert!(!lr.is_clean(), "expected percent-encoded email detection");

    let mut lr2 = LeakReport::default();
    scan_text("uni.txt", "contact: alice\\u0040corp.test\n", &mut lr2);
    assert!(!lr2.is_clean(), "expected unicode-escaped email detection");

    let mut lr3 = LeakReport::default();
    scan_text(
        "hdr.txt",
        "Authorization:\nBearer tok_live_9x8c7v6b5n4m3k2j1h0g\n",
        &mut lr3,
    );
    assert!(!lr3.is_clean(), "expected multiline Bearer detection");

    let mut lr4 = LeakReport::default();
    scan_text(
        "hdr-enc.txt",
        "Authorization%3A\n  \"Bearer tok_live_9x8c7v6b5n4m3k2j1h0g\"\n",
        &mut lr4,
    );
    assert!(
        !lr4.is_clean(),
        "expected encoded/quoted multiline Bearer detection"
    );

    let mut lr5 = LeakReport::default();
    scan_text("dbl.txt", "mailto:alice%2540corp.test\n", &mut lr5);
    assert!(!lr5.is_clean(), "expected double-encoded email detection");

    let mut lr6 = LeakReport::default();
    scan_text(
        "tab.txt",
        "Authorization:%09Bearer%09tok_live_9x8c7v6b5n4m3k2j1h0g\n",
        &mut lr6,
    );
    assert!(!lr6.is_clean(), "expected tab-escaped Bearer detection");

    let mut lr7 = LeakReport::default();
    scan_text(
        "blank.txt",
        "Authorization:\n\nBearer tok_live_9x8c7v6b5n4m3k2j1h0g\n",
        &mut lr7,
    );
    assert!(
        !lr7.is_clean(),
        "expected blank-line multiline Bearer detection"
    );

    let mut lr8 = LeakReport::default();
    scan_text("pass1.txt", "alice%40corp.test%2531\n", &mut lr8);
    assert!(
        !lr8.is_clean(),
        "expected intermediate pass-1 email detection"
    );
}

#[test]
fn review_pack_redacts_cross_field_secrets_and_found_fields_keys() {
    let marker = "[redacted: possible secret or PII]";
    let inv = serde_json::json!({
        "system": { "name": "CrossFieldTest" },
        "data_categories": [],
        "stores": [{
            "id": "s1",
            "found_fields": { "owner_alice@corp.test": "db.sql:1" },
            "provenance": { "source": "schema", "locator": "db.sql:1", "collector": "test", "confidence": "low" }
        }],
        "flows": [{
            "id": "f1",
            "from": "app",
            "to": {
                "client_secret": "a1B2c3D4e5F6g7H8i9J0k1==",
                "Authorization": "Bearer tok_live_9x8c7v6b5n4m3k2j1h0g",
                "auth_tab": { "Authorization": "Bearer\ttok_live_tabsecret12345678" },
                "auth_nl": { "Authorization": "\nBearer tok_live_nlsecret123456789" },
                "auth_quoted": { "Authorization": "\"Bearer tok_live_qsecret12345678\"" },
                "auth_nl_quoted": { "Authorization": "\"\nBearer tok_live_nlqsecret1234567\"" },
                "auth_bearer_nl": { "Authorization": "Bearer\ntok_live_bnlsecret1234567" },
                "auth_bearer_val_quoted": { "Authorization": "Bearer \"tok_live_bvqsecret1234567\"" }
            },
            "provenance": { "source": "code", "locator": "a.py:1", "collector": "test", "confidence": "low" }
        }]
    });
    let rp = build_review_pack(&inv, None, None, false).unwrap();
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["client_secret"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_tab"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_nl"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_quoted"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_nl_quoted"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_bearer_nl"]["Authorization"],
        marker
    );
    assert_eq!(
        rp["inventory_summary"]["flows"][0]["to"]["auth_bearer_val_quoted"]["Authorization"],
        marker
    );
    let json = serde_json::to_string_pretty(&rp).unwrap();
    assert!(!json.contains("a1B2c3D4e5F6g7H8i9J0k1=="));
    assert!(!json.contains("tok_live_9x8c7v6b5n4m3k2j1h0g"));
    assert!(!json.contains("tok_live_tabsecret12345678"));
    assert!(!json.contains("tok_live_nlsecret123456789"));
    assert!(!json.contains("tok_live_qsecret12345678"));
    assert!(!json.contains("tok_live_nlqsecret1234567"));
    assert!(!json.contains("tok_live_bnlsecret1234567"));
    assert!(!json.contains("tok_live_bvqsecret1234567"));
    assert!(!json.contains("owner_alice@corp.test"));
}

#[test]
fn review_pack_redacts_long_and_invisible_char_commit_summaries() {
    let tmp = std::env::temp_dir().join(format!(
        "evidex-rp-git-sec-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let fpath = tmp.join("app.py");
    fs::write(&fpath, "x = 1\ny = 2\nz = 3\n").unwrap();
    let pad = "a".repeat(150);
    let ws_pad = " ".repeat(2050);
    let aws = format!("{}{}", "AKIA", "LONGCOMMIT123456");
    let invis = format!("{}AKIA\u{00ad}SPLITSECRET12345", "fix ");
    let ws_invis = format!("{ws_pad}{pad} AKIA\u{00ad}WSPADSECRET12345");
    let _ = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&tmp)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.email", "noreply@example.com"])
        .current_dir(&tmp)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "T"])
        .current_dir(&tmp)
        .status();
    let _ = Command::new("git")
        .args(["add", "."])
        .current_dir(&tmp)
        .status();
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", &format!("{pad} {aws}")])
            .current_dir(&tmp)
            .status()
            .unwrap()
            .success()
    );
    fs::write(&fpath, "x = 1\ny = 3\nz = 3\n").unwrap();
    assert!(
        Command::new("git")
            .args(["commit", "-qa", "-m", &invis])
            .current_dir(&tmp)
            .status()
            .unwrap()
            .success()
    );
    fs::write(&fpath, "x = 1\ny = 3\nz = 4\n").unwrap();
    assert!(
        Command::new("git")
            .args(["commit", "-qa", "--cleanup=verbatim", "-m", &ws_invis])
            .current_dir(&tmp)
            .status()
            .unwrap()
            .success()
    );
    let inv = serde_json::json!({
        "system": { "name": "GitSec" },
        "data_categories": [],
        "stores": [{
            "id": "s1",
            "provenance": { "source": "code", "locator": "app.py:1", "collector": "test", "confidence": "low" }
        }],
        "flows": [
            { "id": "f1", "provenance": { "source": "code", "locator": "app.py:2", "collector": "test", "confidence": "low" } },
            { "id": "f2", "provenance": { "source": "code", "locator": "app.py:3", "collector": "test", "confidence": "low" } }
        ]
    });
    let rp = build_review_pack(&inv, None, Some(&tmp), true).unwrap();
    let gc = rp["git_commits"].as_object().unwrap();
    assert_eq!(gc.len(), 3, "expected all 3 commits blamed: {gc:?}");
    for (k, v) in gc {
        assert_eq!(
            v["summary"].as_str(),
            Some("[redacted: possible secret or PII in commit summary]"),
            "locator {k} was not redacted: {v:?}"
        );
    }
    let _ = fs::remove_dir_all(&tmp);
}
