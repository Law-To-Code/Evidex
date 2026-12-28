//! Native handlers for `evaluate`, `explain`, `laws`, `review-pack`, `benchmark`, `demo`, and `run`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use discover_rs::questions::questions_document;
use discover_rs::run::{FileSources, discover_files, make_detector};
use eval_core_rs::bench::{case_answers, load_benchmark, run_benchmark_with_metrics};
use eval_core_rs::diff_scope::{read_diff_file, read_git_diff};
use eval_core_rs::evaluate::{evaluate, find_opa};
use eval_core_rs::explain::{apply_explanations, check_file, problems, read_explanation};
use eval_core_rs::format_json_pretty;
use eval_core_rs::packs::{compare_text, load_pack, summary_line};
use eval_core_rs::review_pack::build_review_pack_with_diff_and_recheck;
use eval_core_rs::run::{RunOptions, RunSettings, execute_run};
use eval_core_rs::setup::{default_pack, hireflow_dir};
use record_files_rs::acceptances::{
    SOON_DAYS, acceptance_warnings, apply_acceptances, load_acceptances,
};
use record_files_rs::crosswalk::{apply_crosswalk, load_crosswalk};
use record_files_rs::date::parse_date_iso;
use record_files_rs::duties::{apply_duties, load_duties};
use record_files_rs::imports::{apply_imports, load_imports};
use record_files_rs::retention::{apply_schedule, load_schedule, summary_lines};
use record_files_rs::signoff::{load_signoff, status as signoff_status};
use serde_json::Value;
use yaml_rs::{DumpOptions, dump_yaml, load_document};

const EVIDEX_VERSION: &str = eval_core_rs::EVIDEX_VERSION;

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn write_all(w: &mut impl Write, text: &str) -> bool {
    match w.write_all(text.as_bytes()) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Result<Vec<String>, String> {
    args.iter()
        .map(|a| {
            a.clone()
                .into_string()
                .map_err(|_| "arguments must be valid UTF-8".to_string())
        })
        .collect()
}

fn take_opt(tokens: &[String], i: &mut usize, flag: &str) -> Result<Option<String>, String> {
    let tok = &tokens[*i];
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(Some(rest.to_string()));
    }
    if tok == flag {
        let Some(next) = tokens.get(*i + 1) else {
            return Err(format!("argument {flag}: expected one argument"));
        };
        if next.starts_with('-') && next.len() > 1 {
            return Err(format!("argument {flag}: expected one argument"));
        }
        *i += 1;
        return Ok(Some(next.clone()));
    }
    Ok(None)
}

fn resolve_packs(given: &[String]) -> Result<Vec<String>, String> {
    if !given.is_empty() {
        return Ok(given.to_vec());
    }
    match default_pack() {
        Some(p) => Ok(vec![p.display().to_string()]),
        None => Err(
            "no rule pack given, and none came with this install. Pass --pack FILE, for example --pack packs/eu-gdpr.yaml."
                .to_string(),
        ),
    }
}

fn write_sarif(
    report: &Value,
    out_path: &Path,
    source_root: Option<&Path>,
    err: &mut impl Write,
) -> Result<(), String> {
    let sarif = sarif_rs::to_sarif(report, source_root, EVIDEX_VERSION)?;
    fs::write(out_path, format_json_pretty(&sarif)).map_err(|e| e.to_string())?;
    let run = &sarif["runs"][0];
    let missing = run["properties"]["results_without_location"]
        .as_u64()
        .unwrap_or(0);
    if missing > 0 {
        let _ = write_line(
            err,
            &format!(
                "note: {missing} result(s) rest only on answers or web pages, with no file line; GitHub code scanning does not show those. The JSON and HTML reports list them."
            ),
        );
    }
    if run["results"].as_array().is_some_and(|rs| {
        rs.iter()
            .any(|r| r.get("kind").and_then(Value::as_str) == Some("review"))
    }) {
        let _ = write_line(
            err,
            "note: needs-review rows are written with SARIF level 'none', as the standard requires; some code scanning tools hide them. The JSON and HTML reports list them.",
        );
    }
    Ok(())
}

pub fn run_explain(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("explain: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut file: Option<String> = None;
    let mut pack_path: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some(v) = match take_opt(&tokens, &mut i, "--pack") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex explain: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            pack_path = Some(v);
        } else if tokens[i].starts_with('-') {
            let _ = write_line(
                err,
                &format!(
                    "evidex explain: error: unrecognized arguments: {}",
                    tokens[i]
                ),
            );
            return ExitCode::from(2);
        } else if file.is_none() {
            file = Some(tokens[i].clone());
        } else {
            let _ = write_line(
                err,
                &format!(
                    "evidex explain: error: unrecognized arguments: {}",
                    tokens[i]
                ),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let (Some(file), Some(pack_path)) = (file, pack_path) else {
        let _ = write_line(
            err,
            "evidex explain: error: the following arguments are required: file, --pack",
        );
        return ExitCode::from(2);
    };
    let (doc, pack) = match (
        read_explanation(Path::new(&file)),
        load_pack(Path::new(&pack_path)),
    ) {
        (Ok(d), Ok(p)) => (d, p),
        (Err(e), _) | (_, Err(e)) => {
            let _ = write_line(err, &format!("explain: {e}"));
            return ExitCode::from(1);
        }
    };
    let found = problems(&doc, &pack);
    if !found.is_empty() {
        let _ = write_line(
            err,
            &format!("{file}: refused, {} problem(s):", found.len()),
        );
        for line in found {
            let _ = write_line(err, &format!("  - {line}"));
        }
        return ExitCode::from(1);
    }
    let n = doc
        .get("claims")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let _ = write_line(
        out,
        &format!(
            "{file}: every one of the {n} claim(s) is one sentence citing the pack's quotes word for word. That is all Evidex checks: a lawyer still has to judge whether each sentence is a fair reading."
        ),
    );
    ExitCode::SUCCESS
}

pub fn run_laws(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("laws: {e}"));
            return ExitCode::from(2);
        }
    };
    for t in &tokens {
        if t.starts_with('-') {
            let _ = write_line(
                err,
                &format!("evidex laws: error: unrecognized arguments: {t}"),
            );
            return ExitCode::from(2);
        }
    }
    let pack_paths = match resolve_packs(&tokens) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_line(err, &format!("laws: {e}"));
            return ExitCode::from(1);
        }
    };
    let mut packs = Vec::with_capacity(pack_paths.len());
    for p in &pack_paths {
        match load_pack(Path::new(p)) {
            Ok(v) => packs.push(v),
            Err(e) => {
                let _ = write_line(err, &format!("laws: {e}"));
                return ExitCode::from(1);
            }
        }
    }
    let text = compare_text(&packs);
    if write_all(out, &text) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn run_review_pack(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("review-pack: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut inventory: Option<String> = None;
    let mut pack_path: Option<String> = None;
    let mut source_root: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut with_git = false;
    let mut with_recheck = false;
    let mut diff_range: Option<String> = None;
    let mut diff_file: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--git" {
            with_git = true;
        } else if tok == "--recheck" {
            with_recheck = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--inventory") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            inventory = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--pack") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            pack_path = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--source-root") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            source_root = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--diff") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            if diff_range.is_some() {
                let _ = write_line(err, "evidex review-pack: error: duplicate --diff");
                return ExitCode::from(2);
            }
            if v.trim().is_empty() {
                let _ = write_line(err, "evidex review-pack: error: --diff cannot be empty");
                return ExitCode::from(2);
            }
            diff_range = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--diff-file") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            if diff_file.is_some() {
                let _ = write_line(err, "evidex review-pack: error: duplicate --diff-file");
                return ExitCode::from(2);
            }
            if v.is_empty() {
                let _ = write_line(
                    err,
                    "evidex review-pack: error: --diff-file cannot be empty",
                );
                return ExitCode::from(2);
            }
            diff_file = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "-o") {
            Ok(Some(v)) => Some(v),
            Ok(None) => match take_opt(&tokens, &mut i, "--out") {
                Ok(x) => x,
                Err(e) => {
                    let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                let _ = write_line(err, &format!("evidex review-pack: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            out_path = Some(v);
        } else {
            let _ = write_line(
                err,
                &format!("evidex review-pack: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let Some(inventory) = inventory else {
        let _ = write_line(
            err,
            "evidex review-pack: error: the following arguments are required: --inventory",
        );
        return ExitCode::from(2);
    };
    if diff_range.is_some() && diff_file.is_some() {
        let _ = write_line(
            err,
            "evidex review-pack: error: --diff and --diff-file are mutually exclusive",
        );
        return ExitCode::from(2);
    }
    if with_git && source_root.is_none() {
        let _ = write_line(err, "review-pack: --git requires --source-root");
        return ExitCode::from(1);
    }
    if diff_range.is_some() && source_root.is_none() {
        let _ = write_line(err, "review-pack: --diff requires --source-root");
        return ExitCode::from(1);
    }
    if source_root.is_some() && !with_git && diff_range.is_none() {
        let _ = write_line(
            err,
            "review-pack: note: --source-root has no effect without --git or --diff",
        );
    }
    let inv = match load_document(Path::new(&inventory)) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_line(err, &format!("review-pack: {e}"));
            return ExitCode::from(1);
        }
    };
    let pack = match pack_path {
        Some(ref p) => match load_pack(Path::new(p)) {
            Ok(v) => Some(v),
            Err(e) => {
                let _ = write_line(err, &format!("review-pack: {e}"));
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let sr = source_root.as_deref().map(Path::new);
    let diff_patch: Option<String> = if let Some(ref df) = diff_file {
        match read_diff_file(Path::new(df)) {
            Ok(p) => Some(p),
            Err(e) => {
                let _ = write_line(err, &format!("review-pack: {e}"));
                return ExitCode::from(1);
            }
        }
    } else if let Some(ref dr) = diff_range {
        match read_git_diff(sr.unwrap(), dr) {
            Ok(p) => Some(p),
            Err(e) => {
                let _ = write_line(err, &format!("review-pack: {e}"));
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let data = match build_review_pack_with_diff_and_recheck(
        &inv,
        pack.as_ref(),
        sr,
        with_git,
        diff_patch.as_deref(),
        with_recheck,
    ) {
        Ok(d) => d,
        Err(e) => {
            let _ = write_line(err, &format!("review-pack: {e}"));
            return ExitCode::from(1);
        }
    };
    let json = format_json_pretty(&data);
    if let Some(op) = out_path {
        if let Err(e) = fs::write(&op, &json) {
            let _ = write_line(err, &format!("review-pack: {e}"));
            return ExitCode::from(1);
        }
        let checks_n = data
            .get("checks")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let fms_n = data
            .get("failure_modes")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let _ = write_line(
            out,
            &format!("{op}: wrote review pack ({checks_n} check(s), {fms_n} failure mode(s))"),
        );
        ExitCode::SUCCESS
    } else if write_all(out, &json) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub fn run_evaluate(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("evaluate: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut inventory: Option<String> = None;
    let mut packs_arg: Vec<String> = Vec::new();
    let mut date_arg: Option<String> = None;
    let mut opa: Option<String> = None;
    let mut max_source_age: Option<i64> = None;
    let mut out_path = String::from("report.json");
    let mut html_path: Option<String> = None;
    let mut sarif_path: Option<String> = None;
    let mut source_root: Option<String> = None;
    let mut acceptances_arg: Vec<PathBuf> = Vec::new();
    let mut crosswalk_arg: Vec<PathBuf> = Vec::new();
    let mut imports_arg: Option<PathBuf> = None;
    let mut explanation_arg: Vec<PathBuf> = Vec::new();
    let mut signoff_arg: Vec<PathBuf> = Vec::new();
    let mut duties_arg: Option<PathBuf> = None;
    let mut retention_arg: Option<PathBuf> = None;

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        macro_rules! opt {
            ($flag:expr) => {
                match take_opt(&tokens, &mut i, $flag) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_line(err, &format!("evidex evaluate: error: {e}"));
                        return ExitCode::from(2);
                    }
                }
            };
        }
        if let Some(v) = opt!("--inventory") {
            inventory = Some(v);
        } else if let Some(v) = opt!("--pack") {
            packs_arg.push(v);
        } else if let Some(v) = opt!("--date") {
            date_arg = Some(v);
        } else if let Some(v) = opt!("--opa") {
            opa = Some(v);
        } else if let Some(v) = opt!("--max-source-age") {
            match v.trim().parse::<i64>() {
                Ok(d) if d >= 1 => max_source_age = Some(d),
                Ok(_) => {
                    let _ = write_line(
                        err,
                        "evidex evaluate: error: argument --max-source-age: give at least 1 day",
                    );
                    return ExitCode::from(2);
                }
                Err(_) => {
                    let _ = write_line(
                        err,
                        &format!(
                            "evidex evaluate: error: argument --max-source-age: give a whole number of days, not {}",
                            yaml_rs::py::py_repr_str(&v)
                        ),
                    );
                    return ExitCode::from(2);
                }
            }
        } else if let Some(v) = opt!("-o") {
            out_path = v;
        } else if let Some(v) = opt!("--out") {
            out_path = v;
        } else if let Some(v) = opt!("--html") {
            html_path = Some(v);
        } else if let Some(v) = opt!("--sarif") {
            sarif_path = Some(v);
        } else if let Some(v) = opt!("--source-root") {
            source_root = Some(v);
        } else if let Some(v) = opt!("--acceptances") {
            acceptances_arg.push(PathBuf::from(v));
        } else if let Some(v) = opt!("--crosswalk") {
            crosswalk_arg.push(PathBuf::from(v));
        } else if let Some(v) = opt!("--imports") {
            imports_arg = Some(PathBuf::from(v));
        } else if let Some(v) = opt!("--explanation") {
            explanation_arg.push(PathBuf::from(v));
        } else if let Some(v) = opt!("--signoff") {
            signoff_arg.push(PathBuf::from(v));
        } else if let Some(v) = opt!("--duties") {
            duties_arg = Some(PathBuf::from(v));
        } else if let Some(v) = opt!("--retention") {
            retention_arg = Some(PathBuf::from(v));
        } else {
            let _ = write_line(
                err,
                &format!("evidex evaluate: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }

    let Some(inventory) = inventory else {
        let _ = write_line(
            err,
            "evidex evaluate: error: the following arguments are required: --inventory",
        );
        return ExitCode::from(2);
    };

    let run = (|| -> Result<Value, String> {
        let on = match date_arg {
            Some(ref d) => {
                Some(parse_date_iso(d).ok_or_else(|| format!("invalid isoformat string: {d}"))?)
            }
            None => None,
        };
        let inv = load_document(Path::new(&inventory)).map_err(|e| e.to_string())?;
        let pack_paths = resolve_packs(&packs_arg)?;
        let mut packs = Vec::with_capacity(pack_paths.len());
        for p in &pack_paths {
            let path = PathBuf::from(p);
            packs.push((load_pack(&path)?, path));
        }
        let mut report = evaluate(&inv, &packs, on, opa.as_deref(), max_source_age)
            .map_err(|e| e.to_string())?;
        if !acceptances_arg.is_empty() {
            let accs = load_acceptances(&acceptances_arg).map_err(|e| e.to_string())?;
            apply_acceptances(&mut report, &accs).map_err(|e| e.to_string())?;
        }
        for cw_path in &crosswalk_arg {
            let cw = load_crosswalk(cw_path).map_err(|e| e.to_string())?;
            apply_crosswalk(&mut report, &cw);
        }
        if let Some(ref imp_path) = imports_arg {
            let imp = load_imports(imp_path).map_err(|e| e.to_string())?;
            apply_imports(&mut report, &imp).map_err(|e| e.to_string())?;
        }
        if !explanation_arg.is_empty() {
            let pack_by_id: BTreeMap<String, &Value> = packs
                .iter()
                .filter_map(|(p, _)| {
                    p.get("pack")
                        .and_then(|m| m.get("id"))
                        .and_then(Value::as_str)
                        .map(|id| (id.to_string(), p))
                })
                .collect();
            let mut checked = Vec::new();
            for f in &explanation_arg {
                let doc = read_explanation(f)?;
                let rid = doc.get("rule").and_then(Value::as_str).unwrap_or("");
                let pid = rid.split('/').next().unwrap_or("");
                let Some(pack) = pack_by_id.get(pid) else {
                    return Err(format!(
                        "{}: explains {rid}, but no rule pack for it was given",
                        f.display()
                    ));
                };
                checked.push(check_file(f, pack)?);
            }
            apply_explanations(&mut report, &checked)?;
        }
        if !signoff_arg.is_empty() {
            let mut statuses = Vec::new();
            for f in &signoff_arg {
                let so = load_signoff(f).map_err(|e| e.to_string())?;
                statuses.push(signoff_status(&so, None).map_err(|e| e.to_string())?);
            }
            report
                .as_object_mut()
                .unwrap()
                .insert("signoffs".into(), Value::Array(statuses));
        }
        if let Some(ref duties_path) = duties_arg {
            let duties = load_duties(duties_path).map_err(|e| e.to_string())?;
            apply_duties(&mut report, &duties, on).map_err(|e| e.to_string())?;
        }
        if let Some(ref ret_path) = retention_arg {
            let sched = load_schedule(ret_path).map_err(|e| e.to_string())?;
            apply_schedule(&mut report, &sched, &inv).map_err(|e| e.to_string())?;
        }
        if !crate::report_check::is_valid_report(&report) {
            return Err("generated report does not match the report schema".to_string());
        }
        Ok(report)
    })();

    let report = match run {
        Ok(r) => r,
        Err(e) => {
            let _ = write_line(err, &format!("evaluate: {e}"));
            return ExitCode::from(1);
        }
    };

    if let Err(e) = fs::write(&out_path, format_json_pretty(&report)) {
        let _ = write_line(err, &format!("evaluate: {e}"));
        return ExitCode::from(1);
    }
    if let Some(ref hp) = html_path {
        let page = match html_rs::render_html(&report) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("evaluate: {e}"));
                return ExitCode::from(1);
            }
        };
        if let Err(e) = fs::write(hp, page) {
            let _ = write_line(err, &format!("evaluate: {e}"));
            return ExitCode::from(1);
        }
    }
    if let Some(ref sp) = sarif_path
        && let Err(e) = write_sarif(
            &report,
            Path::new(sp),
            source_root.as_deref().map(Path::new),
            err,
        )
    {
        let _ = write_line(err, &format!("evaluate: {e}"));
        return ExitCode::from(1);
    }
    if let Some(sbl) = report.get("summary_by_law").and_then(Value::as_object) {
        for (law, c) in sbl {
            let _ = write_line(
                out,
                &format!(
                    "{law}: {} rule(s) failed, {} need a person to review, {} passed, {} do not apply",
                    c.get("failed").and_then(Value::as_u64).unwrap_or(0),
                    c.get("needs_review").and_then(Value::as_u64).unwrap_or(0),
                    c.get("passed").and_then(Value::as_u64).unwrap_or(0),
                    c.get("not_applicable").and_then(Value::as_u64).unwrap_or(0),
                ),
            );
        }
    }
    if let Some(packs) = report
        .get("run")
        .and_then(|r| r.get("packs"))
        .and_then(Value::as_array)
    {
        for p in packs {
            if let Some(cur) = p.get("currency")
                && cur.get("status").and_then(Value::as_str) != Some("current")
            {
                let pid = p.get("id").and_then(Value::as_str).unwrap_or("");
                let _ = write_line(err, &summary_line(pid, cur));
            }
        }
    }
    if let Some(duties) = report.get("periodic_duties").and_then(Value::as_array) {
        for d in duties {
            let _ = write_line(
                out,
                &format!(
                    "duty: {}",
                    d.get("text").and_then(Value::as_str).unwrap_or("")
                ),
            );
        }
    }
    if let Some(rs) = report.get("retention_schedule").and_then(Value::as_array) {
        for line in summary_lines(rs) {
            let _ = write_line(out, &line);
        }
    }
    if let Some(accs) = report.get("risk_acceptances").and_then(Value::as_array)
        && !accs.is_empty()
    {
        let n = accs
            .iter()
            .filter(|a| a.get("status").and_then(Value::as_str) == Some("accepted"))
            .count();
        let _ = write_line(
            out,
            &format!(
                "accepted risks: {n} of {} record(s) cover their row",
                accs.len()
            ),
        );
        if let Ok(warns) = acceptance_warnings(&report, SOON_DAYS) {
            for w in warns {
                let _ = write_line(err, &format!("note: {w}"));
            }
        }
    }
    let html_part = html_path.as_deref().map_or_else(String::new, |hp| {
        format!("; {hp}: open it in a web browser")
    });
    let _ = write_line(out, &format!("{out_path}: report written{html_part}"));
    if let Some(sp) = sarif_path {
        let _ = write_line(
            out,
            &format!("{sp}: SARIF written, for code scanning tools"),
        );
    }
    ExitCode::SUCCESS
}

pub fn run_benchmark_cli(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("benchmark: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut folder: Option<String> = None;
    let mut opa: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut metrics_v2 = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if let Some(v) = match take_opt(&tokens, &mut i, "--opa") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex benchmark: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            opa = Some(v);
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--metrics") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex benchmark: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            match v.as_str() {
                "v1" => metrics_v2 = false,
                "v2" => metrics_v2 = true,
                other => {
                    let _ = write_line(
                        err,
                        &format!(
                            "evidex benchmark: error: argument --metrics: invalid choice: '{other}' (choose from 'v1', 'v2')"
                        ),
                    );
                    return ExitCode::from(2);
                }
            }
        } else if let Some(v) = match take_opt(&tokens, &mut i, "-o") {
            Ok(Some(v)) => Some(v),
            Ok(None) => match take_opt(&tokens, &mut i, "--out") {
                Ok(x) => x,
                Err(e) => {
                    let _ = write_line(err, &format!("evidex benchmark: error: {e}"));
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                let _ = write_line(err, &format!("evidex benchmark: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            out_path = Some(v);
        } else if tok.starts_with('-') {
            let _ = write_line(
                err,
                &format!("evidex benchmark: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        } else if folder.is_none() {
            folder = Some(tok.clone());
        } else {
            let _ = write_line(
                err,
                &format!("evidex benchmark: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let Some(folder) = folder else {
        let _ = write_line(
            err,
            "evidex benchmark: error: the following arguments are required: folder",
        );
        return ExitCode::from(2);
    };
    let result = match run_benchmark_with_metrics(Path::new(&folder), opa.as_deref(), metrics_v2) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_line(err, &format!("benchmark: {e}"));
            return ExitCode::from(1);
        }
    };
    if let Some(op) = out_path
        && let Err(e) = fs::write(&op, format_json_pretty(&result))
    {
        let _ = write_line(err, &format!("benchmark: {e}"));
        return ExitCode::from(1);
    }
    let pct = |x: Option<f64>| -> String {
        match x {
            None => "n/a".to_string(),
            Some(v) => format!("{:.0}%", v * 100.0),
        }
    };
    let name = format!(
        "{} ({})",
        result
            .get("benchmark")
            .and_then(Value::as_str)
            .unwrap_or(""),
        result.get("law").and_then(Value::as_str).unwrap_or("")
    );
    let cases = result.get("cases").and_then(Value::as_u64).unwrap_or(0);
    let _ = write_line(
        out,
        &format!("{name}: {cases} cases; labels not yet reviewed by a lawyer"),
    );
    let _ = write_line(
        out,
        &format!(
            "{:<16} {:>7} {:>6} {:>6} {:>6} {:>9} {:>13}",
            "rule", "planted", "caught", "recall", "failed", "precision", "unsafe passes"
        ),
    );
    if let Some(rules) = result.get("rules").and_then(Value::as_object) {
        for (rule, e) in rules {
            let _ = write_line(
                out,
                &format!(
                    "{:<16} {:>7} {:>6} {:>6} {:>6} {:>9} {:>13}",
                    rule,
                    e.get("planted").and_then(Value::as_i64).unwrap_or(0),
                    e.get("caught").and_then(Value::as_i64).unwrap_or(0),
                    pct(e.get("recall").and_then(Value::as_f64)),
                    e.get("failed_rows").and_then(Value::as_i64).unwrap_or(0),
                    pct(e.get("precision").and_then(Value::as_f64)),
                    e.get("unsafe_passes").and_then(Value::as_i64).unwrap_or(0),
                ),
            );
        }
    }
    if let Some(cr) = result.get("case_results").and_then(Value::as_array) {
        for case in cr {
            let cid = case.get("id").and_then(Value::as_str).unwrap_or("");
            if let Some(mm) = case.get("mismatches").and_then(Value::as_object) {
                for (rule, m) in mm {
                    let _ = write_line(
                        out,
                        &format!(
                            "  {cid}: {rule} expected {}, got {}",
                            m.get("expected").and_then(Value::as_str).unwrap_or("None"),
                            m.get("got").and_then(Value::as_str).unwrap_or("None"),
                        ),
                    );
                }
            }
            if let Some(pl) = case.get("planted").and_then(Value::as_array) {
                for p in pl {
                    if !p.get("caught").and_then(Value::as_bool).unwrap_or(false) {
                        let _ = write_line(
                            out,
                            &format!(
                                "  {cid}: missed {} ({})",
                                p.get("rule").and_then(Value::as_str).unwrap_or(""),
                                p.get("where").and_then(Value::as_str).unwrap_or(""),
                            ),
                        );
                    }
                }
            }
        }
    }
    if let Some(readers) = result.get("readers") {
        let exp = readers
            .get("expected")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let found_n = exp
            .iter()
            .filter(|e| e.get("found").and_then(Value::as_bool).unwrap_or(false))
            .count();
        let fas = readers
            .get("false_alarms")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let _ = write_line(
            out,
            &format!(
                "readers: found {found_n} of {} planted violations in their files ({}), {} false alarm(s)",
                exp.len(),
                pct(readers.get("recall").and_then(Value::as_f64)),
                fas.len()
            ),
        );
        for e in exp {
            if !e.get("found").and_then(Value::as_bool).unwrap_or(false) {
                let _ = write_line(
                    out,
                    &format!(
                        "  readers missed {} ({})",
                        e.get("rule").and_then(Value::as_str).unwrap_or(""),
                        e.get("where").and_then(Value::as_str).unwrap_or(""),
                    ),
                );
            }
        }
        for a in fas {
            let _ = write_line(
                out,
                &format!(
                    "  readers: false alarm {} {} ({})",
                    a.get("kind").and_then(Value::as_str).unwrap_or(""),
                    a.get("id").and_then(Value::as_str).unwrap_or(""),
                    a.get("where").and_then(Value::as_str).unwrap_or(""),
                ),
            );
        }
        if let Some(missed) = readers.get("unresolved_missed").and_then(Value::as_array) {
            for f in missed {
                let _ = write_line(
                    out,
                    &format!(
                        "  readers: did not list the untraced outside call in {}",
                        f.as_str().unwrap_or("")
                    ),
                );
            }
        }
    }
    if let Some(m2) = result.get("metrics_v2") {
        let fmt_opt = |k: &str| match m2.get(k).and_then(Value::as_f64) {
            Some(v) => format!("{v:.3}"),
            None => "n/a".to_string(),
        };
        let brake = m2
            .get("brake_state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let rare_n = m2
            .get("rare_classes")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let esc_n = m2
            .get("escalation_items")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let _ = write_line(
            out,
            &format!(
                "metrics v2: brake={brake} macro_f1={} overall_mcc={} rare_classes={rare_n} escalations={esc_n}",
                fmt_opt("macro_f1"),
                fmt_opt("overall_mcc"),
            ),
        );
    }
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if ok {
        let _ = write_line(out, "all planted violations caught, no false failures");
        ExitCode::SUCCESS
    } else {
        let _ = write_line(out, "benchmark FAILED");
        ExitCode::from(1)
    }
}

pub fn run_demo(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("demo: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut out_dir = String::from("evidex-demo");
    let mut opa: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if let Some(v) = match take_opt(&tokens, &mut i, "-o") {
            Ok(Some(v)) => Some(v),
            Ok(None) => match take_opt(&tokens, &mut i, "--out") {
                Ok(x) => x,
                Err(e) => {
                    let _ = write_line(err, &format!("evidex demo: error: {e}"));
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                let _ = write_line(err, &format!("evidex demo: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            out_dir = v;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--opa") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex demo: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            opa = Some(v);
        } else {
            let _ = write_line(
                err,
                &format!("evidex demo: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }

    let res = (|| -> Result<(), String> {
        let (Some(folder), Some(pack_path)) = (hireflow_dir(), default_pack()) else {
            return Err(
                "The demo needs the example app and the GDPR rule pack, which come with Evidex. They are missing from this install: reinstall Evidex."
                    .to_string(),
            );
        };
        let binary = find_opa(opa.as_deref()).map_err(|e| e.to_string())?;
        let bench = load_benchmark(&folder)?;
        let case = bench
            .get("cases")
            .and_then(Value::as_array)
            .and_then(|cs| {
                cs.iter()
                    .find(|c| c.get("id").and_then(Value::as_str) == Some("as-read"))
            })
            .ok_or_else(|| "demo case 'as-read' not found".to_string())?;
        let run_date_s = bench
            .get("run_date")
            .map(yaml_rs::py::py_str)
            .unwrap_or_default();
        let on =
            parse_date_iso(&run_date_s).ok_or_else(|| format!("bad run_date: {run_date_s}"))?;
        let src = bench.get("sources");
        let list = |k: &str| -> Vec<String> {
            src.and_then(|s| s.get(k))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|p| folder.join(p).display().to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        let ddl = list("ddl");
        let code = list("code");
        let iac = list("iac");
        let ui = list("ui");
        let store = src
            .and_then(|s| s.get("store"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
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
            .unwrap_or("HireFlow");
        let out_p = Path::new(&out_dir);
        fs::create_dir_all(out_p).map_err(|e| e.to_string())?;
        let yopts = DumpOptions {
            allow_unicode: true,
            sort_keys: false,
            width: 100,
            ..DumpOptions::default()
        };
        let _ = write_line(
            out,
            &format!(
                "Step 1 of 3: reading {name}'s database plan, code, cloud settings and web pages"
            ),
        );
        let (draft, qs) = discover_files(&FileSources {
            name,
            ddl: &ddl,
            sqlite: &[],
            models: &[],
            code: &code,
            iac: &iac,
            ui: &ui,
            answers: &[],
            store,
            sample: 0,
            detector: None,
            scanned_on: Some(&run_date_s),
            version: Some(&version),
        })
        .map_err(|e| e.to_string())?;
        fs::write(out_p.join("draft-inventory.yaml"), dump_yaml(&draft, yopts))
            .map_err(|e| e.to_string())?;
        fs::write(
            out_p.join("questions.yaml"),
            dump_yaml(&questions_document(&qs), yopts),
        )
        .map_err(|e| e.to_string())?;
        let arr_len = |k: &str| draft.get(k).and_then(Value::as_array).map_or(0, Vec::len);
        let _ = write_line(
            out,
            &format!(
                "  Found {} kinds of personal data, {} outside services, {} automated decisions, {} forms.",
                arr_len("data_categories"),
                arr_len("flows"),
                arr_len("automated_decisions"),
                arr_len("collection_points"),
            ),
        );
        let _ = write_line(
            out,
            &format!(
                "  {} questions are left that only a person at the company can answer.",
                qs.len()
            ),
        );
        let _ = write_line(
            out,
            "Step 2 of 3: adding the answers from HireFlow's data protection officer (made up)",
        );
        let ans_path = out_p.join("answers.yaml");
        let ans_yaml = dump_yaml(
            &case_answers(&bench, case),
            DumpOptions {
                allow_unicode: true,
                sort_keys: false,
                ..DumpOptions::default()
            },
        );
        fs::write(
            &ans_path,
            format!(
                "# Made-up answers for the HireFlow demo. On your own system, a person at your company\n# answers the questions in questions.yaml in a file like this one.\n{ans_yaml}"
            ),
        )
        .map_err(|e| e.to_string())?;
        let ans_list = vec![ans_path.display().to_string()];
        let (inv, left) = discover_files(&FileSources {
            name,
            ddl: &ddl,
            sqlite: &[],
            models: &[],
            code: &code,
            iac: &iac,
            ui: &ui,
            answers: &ans_list,
            store,
            sample: 0,
            detector: None,
            scanned_on: Some(&run_date_s),
            version: Some(&version),
        })
        .map_err(|e| e.to_string())?;
        fs::write(out_p.join("inventory.yaml"), dump_yaml(&inv, yopts))
            .map_err(|e| e.to_string())?;
        let _ = write_line(out, &format!("  {} questions are still open.", left.len()));
        let _ = write_line(
            out,
            "Step 3 of 3: checking the system against the GDPR rules",
        );
        let pack = load_pack(&pack_path)?;
        let report = evaluate(&inv, &[(pack, pack_path)], Some(on), binary.to_str(), None)
            .map_err(|e| e.to_string())?;
        fs::write(out_p.join("report.json"), format_json_pretty(&report))
            .map_err(|e| e.to_string())?;
        let html_path = out_p.join("report.html");
        fs::write(&html_path, html_rs::render_html(&report)?).map_err(|e| e.to_string())?;
        if let Some(sbl) = report.get("summary_by_law").and_then(Value::as_object) {
            for c in sbl.values() {
                let _ = write_line(
                    out,
                    &format!(
                        "  Rules failed: {}. Need a person to review: {}. Passed: {}. Do not apply: {}.",
                        c.get("failed").and_then(Value::as_u64).unwrap_or(0),
                        c.get("needs_review").and_then(Value::as_u64).unwrap_or(0),
                        c.get("passed").and_then(Value::as_u64).unwrap_or(0),
                        c.get("not_applicable").and_then(Value::as_u64).unwrap_or(0),
                    ),
                );
            }
        }
        let _ = write_line(out, "");
        let _ = write_line(
            out,
            &format!(
                "Done. Open {} in your web browser to read the report.",
                html_path.display()
            ),
        );
        let _ = write_line(
            out,
            "To run the same steps yourself, see 'Run the same steps yourself' in docs/quickstart.md.",
        );
        Ok(())
    })();

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = write_line(err, &format!("demo: {e}"));
            ExitCode::from(1)
        }
    }
}

pub fn run_pipeline_cli(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("run: {e}. The run did not finish."));
            return ExitCode::from(1);
        }
    };
    let mut config = String::from("evidex.yaml");
    let mut run_dir: Option<String> = None;
    let mut baseline: Option<String> = None;
    let mut files_only = false;
    let mut no_sign = false;
    let mut opa: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        macro_rules! opt {
            ($flag:expr) => {
                match take_opt(&tokens, &mut i, $flag) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_line(err, &format!("evidex run: error: {e}"));
                        return ExitCode::from(2);
                    }
                }
            };
        }
        if tok == "--files-only" {
            files_only = true;
        } else if tok == "--no-sign" {
            no_sign = true;
        } else if let Some(v) = opt!("-c") {
            config = v;
        } else if let Some(v) = opt!("--config") {
            config = v;
        } else if let Some(v) = opt!("--run-dir") {
            run_dir = Some(v);
        } else if let Some(v) = opt!("--baseline") {
            baseline = Some(v);
        } else if let Some(v) = opt!("--opa") {
            opa = Some(v);
        } else {
            let _ = write_line(
                err,
                &format!("evidex run: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }

    let opts = RunOptions {
        settings_path: Path::new(&config),
        run_dir: run_dir.as_deref().map(Path::new),
        baseline: baseline.as_deref().map(Path::new),
        files_only,
        no_sign,
        opa: opa.as_deref(),
    };
    let discover_cb = |cfg: &RunSettings,
                       fo: bool,
                       env_conns: &[String],
                       notes: &mut Vec<String>|
     -> Result<
        (Value, Vec<discover_rs::questions::Question>, Vec<Value>),
        String,
    > {
        let s = &cfg.sources;
        let det = if s.sample != 0 {
            Some(make_detector(&s.detector, s.spacy_model.as_deref()).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let pg_list: Vec<String> = if fo {
            Vec::new()
        } else {
            let mut v = s.postgres.clone();
            v.extend_from_slice(env_conns);
            v
        };
        let site_list: &[String] = if fo { &[] } else { &s.sites };
        let prev_cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        std::env::set_current_dir(&cfg.root).map_err(|e| e.to_string())?;
        let res = (|| {
            let ans_strs: Vec<String> = cfg
                .answers
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let mut records = Vec::new();
            let mut live_collected = Vec::new();
            let mut site_findings = discover_rs::model::Findings::default();
            let mut has_site = false;
            let mut web_checks = Vec::new();
            if !pg_list.is_empty() {
                for (idx, conn) in pg_list.iter().enumerate() {
                    let pw_allowed = idx >= s.postgres.len();
                    let (col, rec) = crate::live_postgres::read_postgres(
                        conn,
                        s.store.as_deref(),
                        s.sample,
                        det.as_ref(),
                        pw_allowed,
                    )?;
                    live_collected.push(col);
                    records.push(rec);
                }
            }
            if !site_list.is_empty() {
                for url in site_list {
                    let (found, rec, checks) = crate::live_site::read_site(
                        url,
                        s.site_delay,
                        s.site_pages as usize,
                        s.site_ca.as_deref(),
                    )?;
                    site_findings.extend(found);
                    has_site = true;
                    records.push(rec);
                    web_checks.push(checks);
                }
            }
            let (mut inv, mut qs) = if cfg.has_file_sources() {
                let fs = FileSources {
                    name: &cfg.name,
                    ddl: &s.ddl,
                    sqlite: &s.sqlite,
                    models: &s.models,
                    code: &s.code,
                    iac: &s.iac,
                    ui: &s.ui,
                    answers: &[],
                    store: s.store.as_deref(),
                    sample: s.sample,
                    detector: det.as_ref(),
                    scanned_on: None,
                    version: cfg.version.as_deref(),
                };
                discover_rs::run::discover_sources(&fs, &live_collected)
                    .map_err(|e| e.to_string())?
            } else {
                let mut inv = discover_rs::build::build_inventory(
                    &cfg.name,
                    &live_collected,
                    None,
                    cfg.version.as_deref(),
                );
                if s.sample != 0 {
                    let det_name = det.as_ref().map(|d| d.name()).unwrap_or("patterns");
                    if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
                        let mut runs: std::collections::BTreeSet<String> = cov
                            .get("collectors_run")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        runs.insert(format!("values:{det_name}"));
                        cov.insert(
                            "collectors_run".into(),
                            Value::Array(runs.into_iter().map(Value::String).collect()),
                        );
                    }
                }
                let qs = discover_rs::questions::questions(&inv);
                (inv, qs)
            };
            if has_site {
                site_findings.readers_run.sort();
                site_findings.readers_run.dedup();
                inv = discover_rs::findings::add_findings(&inv, &site_findings);
            }
            if !records.is_empty()
                && let Some(scope) = inv
                    .get_mut("system")
                    .and_then(|s| s.get_mut("scan_scope"))
                    .and_then(Value::as_object_mut)
            {
                let live_reads: Vec<Value> = records
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "target": r.get("target").cloned().unwrap_or(Value::Null),
                            "read_at": r.get("read_at").cloned().unwrap_or(Value::Null),
                        })
                    })
                    .collect();
                scope.insert("live_reads".into(), Value::Array(live_reads));
            }
            if !web_checks.is_empty() {
                if let Some(obj) = inv.as_object_mut() {
                    obj.insert("web_checks".into(), Value::Array(web_checks.clone()));
                }
                if let Some(scope) = inv
                    .get_mut("system")
                    .and_then(|s| s.get_mut("scan_scope"))
                    .and_then(Value::as_object_mut)
                {
                    let mut envs: std::collections::BTreeSet<String> = scope
                        .get("environments")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    for w in &web_checks {
                        if let Some(s) = w.get("site").and_then(Value::as_str) {
                            envs.insert(s.to_string());
                        }
                    }
                    scope.insert(
                        "environments".into(),
                        Value::Array(envs.into_iter().map(Value::String).collect()),
                    );
                }
            }
            if !ans_strs.is_empty() {
                for a in &ans_strs {
                    let doc = load_document(Path::new(a)).map_err(|e| e.to_string())?;
                    let label = Path::new(a)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(a.as_str());
                    inv = discover_rs::answers::apply_answers_carefully(&inv, &doc, label, notes)
                        .map_err(|e| e.to_string())?;
                }
            }
            if has_site || !ans_strs.is_empty() {
                qs = discover_rs::questions::questions(&inv);
                if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
                    cov.insert(
                        "open_questions".into(),
                        Value::Array(qs.iter().map(|q| Value::String(q.id.clone())).collect()),
                    );
                }
            }
            Ok((inv, qs, records))
        })();
        let _ = std::env::set_current_dir(prev_cwd);
        res
    };

    match execute_run(&opts, discover_cb, |line| {
        let _ = write_line(out, line);
    }) {
        Ok(res) => ExitCode::from(res.status),
        Err(e) => {
            let _ = write_line(err, &format!("run: {e}. The run did not finish."));
            ExitCode::from(1)
        }
    }
}
