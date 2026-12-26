#![allow(clippy::question_mark, clippy::collapsible_if)]
//! Native handler for `evidex discover` (file-based sources).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use discover_rs::detect::PatternDetector;
use discover_rs::model::Error as DiscoverError;
use discover_rs::questions::questions_document;
use discover_rs::run::{FileSources, discover_files, names_line, unmatched_databases};
use serde_json::Value;
use yaml_rs::{DumpOptions, dump_yaml};

const HEADER: &str = "# Draft inventory written by evidex discover: the personal data this system holds,\n# where it goes and what it is used for. A fact with confirmed_by: null is something the\n# tool read in a file and nobody has confirmed yet. Treat it as a lead, not a finding.\n";

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Option<Vec<String>> {
    args.iter().map(|a| a.clone().into_string().ok()).collect()
}

fn take_value(tokens: &[String], i: &mut usize, flag: &str) -> Option<Option<String>> {
    let tok = tokens.get(*i)?;
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Some(Some(rest.to_string()));
    }
    if tok == flag {
        let next = tokens.get(*i + 1)?;
        if next.starts_with('-') && next != "-" {
            return None;
        }
        *i += 1;
        return Some(Some(next.clone()));
    }
    Some(None)
}

struct Args {
    name: String,
    version: Option<String>,
    ddl: Vec<String>,
    sqlite: Vec<String>,
    models: Vec<String>,
    code: Vec<String>,
    iac: Vec<String>,
    ui: Vec<String>,
    answers: Vec<String>,
    store: Option<String>,
    sample: i64,
    out: String,
    questions: String,
}

fn parse_args(tokens: &[String]) -> Option<Args> {
    let mut name: Option<String> = None;
    let mut version = None;
    let mut ddl = Vec::new();
    let mut sqlite = Vec::new();
    let mut models = Vec::new();
    let mut code = Vec::new();
    let mut iac = Vec::new();
    let mut ui = Vec::new();
    let mut postgres = Vec::new();
    let mut postgres_env = Vec::new();
    let mut site = Vec::new();
    let mut answers = Vec::new();
    let mut store = None;
    let mut sample: i64 = 0;
    let mut detector = "patterns".to_string();
    let mut out = "inventory.yaml".to_string();
    let mut questions = "questions.yaml".to_string();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--help" || tok == "-h" || tok == "--" {
            return None;
        }
        if tok == "-o" {
            let next = tokens.get(i + 1)?;
            if next.starts_with('-') && next != "-" {
                return None;
            }
            out = next.clone();
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("-o")
            && !v.is_empty()
            && !tok.starts_with("--")
        {
            out = v.to_string();
            i += 1;
            continue;
        }
        if !tok.starts_with("--") {
            return None;
        }
        let flag = tok.split('=').next().unwrap_or(tok);
        macro_rules! single {
            ($slot:expr) => {{
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => $slot = Some(v),
                    None => return None,
                }
                i += 1;
            }};
        }
        macro_rules! append {
            ($slot:expr) => {{
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => $slot.push(v),
                    None => return None,
                }
                i += 1;
            }};
        }
        match flag {
            "--name" => single!(name),
            "--version" => single!(version),
            "--ddl" => append!(ddl),
            "--sqlite" => append!(sqlite),
            "--models" => append!(models),
            "--code" => append!(code),
            "--iac" => append!(iac),
            "--ui" => append!(ui),
            "--postgres" => append!(postgres),
            "--postgres-env" => append!(postgres_env),
            "--site" => append!(site),
            "--answers" => append!(answers),
            "--store" => single!(store),
            "--live-record" | "--site-ca" | "--spacy-model" => {
                // accepted; live-site/live-postgres or Presidio fall back below when used
                match take_value(tokens, &mut i, flag)? {
                    Some(_) => {}
                    None => return None,
                }
                i += 1;
            }
            "--site-delay" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => {
                        let _: f64 = v.trim().parse().ok()?;
                    }
                    None => return None,
                }
                i += 1;
            }
            "--site-pages" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => {
                        let _: i64 = v.trim().parse().ok()?;
                    }
                    None => return None,
                }
                i += 1;
            }
            "--sample" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    sample = v.trim().parse().ok()?;
                    i += 1;
                }
                None => return None,
            },
            "--detector" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    if !matches!(v.as_str(), "patterns" | "presidio") {
                        return None;
                    }
                    detector = v;
                    i += 1;
                }
                None => return None,
            },
            "--out" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    out = v;
                    i += 1;
                }
                None => return None,
            },
            "--questions" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    questions = v;
                    i += 1;
                }
                None => return None,
            },
            _ => return None,
        }
    }
    let name = name?;
    if !postgres.is_empty() || !postgres_env.is_empty() || !site.is_empty() {
        return None;
    }
    if sample != 0 && detector == "presidio" {
        return None;
    }
    Some(Args {
        name,
        version,
        ddl,
        sqlite,
        models,
        code,
        iac,
        ui,
        answers,
        store,
        sample,
        out,
        questions,
    })
}

fn is_unconfirmed(item: &Value) -> bool {
    item.get("provenance")
        .and_then(Value::as_object)
        .and_then(|p| p.get("confirmed_by"))
        .is_none_or(|v| !yaml_rs::py::is_truthy(v))
}

fn is_user_answer(item: &Value) -> bool {
    item.get("provenance")
        .and_then(Value::as_object)
        .and_then(|p| p.get("source"))
        .and_then(Value::as_str)
        == Some("user_answer")
}

pub fn run_discover(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let parsed = parse_args(&tokens)?;
    let detector = if parsed.sample != 0 {
        Some(PatternDetector::new())
    } else {
        None
    };
    let src = FileSources {
        name: &parsed.name,
        ddl: &parsed.ddl,
        sqlite: &parsed.sqlite,
        models: &parsed.models,
        code: &parsed.code,
        iac: &parsed.iac,
        ui: &parsed.ui,
        answers: &parsed.answers,
        store: parsed.store.as_deref(),
        sample: parsed.sample,
        detector: detector.as_ref(),
        scanned_on: None,
        version: parsed.version.as_deref(),
    };
    let (inv, open_qs) = match discover_files(&src) {
        Ok(v) => v,
        Err(DiscoverError::Fallback) => return None,
        Err(DiscoverError::Message(msg)) => {
            let _ = write_line(err, &format!("discover: {msg}"));
            return Some(ExitCode::from(1));
        }
        Err(DiscoverError::Live(msg)) => {
            let _ = write_line(err, &format!("discover: {msg}. Nothing was written."));
            return Some(ExitCode::from(1));
        }
    };
    let inv_dump = dump_yaml(
        &inv,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 80,
            default_flow_style: Some(false),
        },
    );
    let inv_out = format!("{HEADER}{inv_dump}");
    let q_doc = questions_document(&open_qs);
    let q_dump = dump_yaml(
        &q_doc,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        },
    );
    let out_path = yaml_rs::py::py_path(Path::new(&parsed.out));
    let q_path = yaml_rs::py::py_path(Path::new(&parsed.questions));
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return None;
    }
    if let Some(parent) = q_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return None;
    }
    if fs::write(&out_path, inv_out.as_bytes()).is_err() {
        return None;
    }
    if fs::write(&q_path, q_dump.as_bytes()).is_err() {
        return None;
    }
    let cats = inv
        .get("data_categories")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let stores = inv
        .get("stores")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let columns = inv
        .get("coverage")
        .and_then(|c| c.get("columns_seen"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if !write_line(
        out,
        &format!(
            "{}: found {cats} kind(s) of personal data in {stores} data store(s), from {columns} database column(s)",
            parsed.out
        ),
    ) {
        return Some(ExitCode::FAILURE);
    }
    let kinds = [
        "flows",
        "automated_decisions",
        "deletion_jobs",
        "collection_points",
    ];
    let mut counts: Vec<usize> = Vec::new();
    let mut open_count = 0usize;
    let mut total = 0usize;
    for kind in kinds {
        let items: Vec<&Value> = inv
            .get(kind)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter(|x| !is_user_answer(x)).collect())
            .unwrap_or_default();
        counts.push(items.len());
        for x in items {
            total += 1;
            if is_unconfirmed(x) {
                open_count += 1;
            }
        }
    }
    if total > 0 {
        let state = if open_count == total {
            "none confirmed yet".to_string()
        } else if open_count == 0 {
            "all confirmed".to_string()
        } else {
            format!("{open_count} not confirmed yet")
        };
        if !write_line(
            out,
            &format!(
                "  in the files: {} outside service(s), {} automated decision(s), {} deletion job(s), {} form(s); {state}",
                counts[0], counts[1], counts[2], counts[3]
            ),
        ) {
            return Some(ExitCode::FAILURE);
        }
    }
    let (read_dbs, infra_dbs) = unmatched_databases(&inv);
    if !read_dbs.is_empty() && !infra_dbs.is_empty() {
        if !write_line(
            out,
            &format!(
                "  note: the database in your SQL or models is called {} here, and your Terraform sets up {}. If they are the same database, run this command again with --store {} so the tool treats them as one.",
                names_line(&read_dbs),
                names_line(&infra_dbs),
                infra_dbs[0]
            ),
        ) {
            return Some(ExitCode::FAILURE);
        }
    }
    let line = if open_qs.is_empty() {
        format!(
            "{}: no open questions. Next: run `evidex evaluate --inventory {}`.",
            parsed.questions, parsed.out
        )
    } else {
        format!(
            "{}: {} question(s) only a person can answer. Answer them in a new file, then run this command again with --answers FILE.",
            parsed.questions,
            open_qs.len()
        )
    };
    if !write_line(out, &line) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}
