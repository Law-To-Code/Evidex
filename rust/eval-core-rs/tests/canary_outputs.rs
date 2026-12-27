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
        "expected SQLite members table to be discovered and sampled"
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
    // Note: commit messages are currently tested explicitly here; if a canary leaks via
    // git_commits, this assertion catches it immediately.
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
fn review_pack_redacts_untrusted_inventory_strings() {
    let aws = format!("{}{}", "AKIA", "CANARYTEST999999");
    let email = format!("secret.{}@corp.test", "owner");
    let inv = serde_json::json!({
        "system": { "name": "RedactTest" },
        "data_categories": [],
        "stores": [],
        "flows": [{
            "id": "f1",
            "from": "app",
            "to": format!("https://svc:{aws}@hook.internal/events"),
            "provenance": { "source": "code", "locator": "a.py:1", "collector": "test", "confidence": "low" }
        }],
        "documents": [{
            "kind": "privacy_notice",
            "path_or_url": format!("mailto:{email}"),
            "provenance": { "source": "ui", "locator": "index.html:1", "collector": "test", "confidence": "low" }
        }],
        "collection_points": [{
            "id": "cp1",
            "kind": "form",
            "notice_link": format!("https://svc:{aws}@notice.internal/p"),
            "provenance": { "source": "ui", "locator": "form.html:1", "collector": "test", "confidence": "low" }
        }],
        "coverage": {
            "read_failures": [{
                "reader": "pg",
                "target": "db",
                "problem": format!("failed with {email}")
            }]
        }
    });
    let rp = build_review_pack(&inv, None, None, false).unwrap();
    let json = serde_json::to_string_pretty(&rp).unwrap();
    assert_no_canaries("review-pack summary fields", &json, &[aws, email]);
    assert!(json.contains("[redacted: possible secret or PII]"));
}
