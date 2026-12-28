//! Native handler for evidex screen.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use record_files_rs::imports::load_imports;
use screen_rs::{ScreenError, load_questions, load_review_pack, render_screen_with_imports};
use yaml_rs::load_document;

use crate::report_check::is_valid_report;

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Option<Vec<String>> {
    args.iter()
        .map(|a| a.clone().into_string().ok())
        .collect::<Option<Vec<_>>>()
}

fn option(tokens: &[String], i: &mut usize, flag: &str) -> Result<Option<String>, ()> {
    let tok = tokens.get(*i).ok_or(())?;
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(Some(rest.to_string()));
    }
    if tok == flag {
        let next = tokens.get(*i + 1).ok_or(())?;
        if next.starts_with('-') {
            return Err(());
        }
        *i += 1;
        return Ok(Some(next.clone()));
    }
    Ok(None)
}

pub fn run_screen(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut report_path: Option<String> = None;
    let mut questions_path: Option<String> = None;
    let mut review_path: Option<String> = None;
    let mut imports_path: Option<String> = None;
    let mut out_path = "evidex-screen.html".to_string();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if let Some(v) = option(&tokens, &mut i, "--report").ok()? {
            if report_path.is_some() {
                return None;
            }
            report_path = Some(v);
        } else if let Some(v) = option(&tokens, &mut i, "--questions").ok()? {
            if questions_path.is_some() {
                return None;
            }
            questions_path = Some(v);
        } else if let Some(v) = option(&tokens, &mut i, "--review-pack").ok()? {
            if review_path.is_some() {
                return None;
            }
            review_path = Some(v);
        } else if let Some(v) = option(&tokens, &mut i, "--imports").ok()? {
            if imports_path.is_some() || v.is_empty() {
                return None;
            }
            imports_path = Some(v);
        } else if tok == "-o" || tok == "--out" {
            let flag = if tok == "-o" { "-o" } else { "--out" };
            match option(&tokens, &mut i, flag) {
                Ok(Some(v)) => out_path = v,
                _ => return None,
            }
        } else {
            let v = option(&tokens, &mut i, "--out").ok()??;
            out_path = v;
        }
        i += 1;
    }
    if report_path.is_none()
        && questions_path.is_none()
        && review_path.is_none()
        && imports_path.is_none()
    {
        let _ = write_line(
            err,
            "screen: give --report, --questions, --review-pack, --imports or more than one",
        );
        return Some(ExitCode::from(2));
    }
    let report = match report_path {
        Some(path) => {
            let doc = match load_document(Path::new(&path)) {
                Ok(doc) => doc,
                Err(e) => {
                    let _ = write_line(err, &format!("screen: {path}: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if !is_valid_report(&doc) {
                let _ = write_line(err, &format!("screen: {path}: invalid report"));
                return Some(ExitCode::from(1));
            }
            Some(doc)
        }
        None => None,
    };
    let questions = match questions_path {
        Some(path) => match load_questions(&path) {
            Ok(q) => Some(q),
            Err(ScreenError::Message(msg)) => {
                let _ = write_line(err, &format!("screen: {msg}"));
                return Some(ExitCode::from(1));
            }
            Err(ScreenError::Fallback) => {
                let _ = write_line(err, &format!("screen: could not read {path}"));
                return Some(ExitCode::from(1));
            }
        },
        None => None,
    };
    let review_pack = match review_path {
        Some(path) => match load_review_pack(&path) {
            Ok(p) => Some(p),
            Err(ScreenError::Message(msg)) => {
                let _ = write_line(err, &format!("screen: {msg}"));
                return Some(ExitCode::from(1));
            }
            Err(ScreenError::Fallback) => {
                let _ = write_line(err, &format!("screen: could not read {path}"));
                return Some(ExitCode::from(1));
            }
        },
        None => None,
    };
    let imports = match imports_path {
        Some(path) => match load_imports(Path::new(&path)) {
            Ok(imp) => Some(imp),
            Err(e) => {
                let _ = write_line(err, &format!("screen: {e}"));
                return Some(ExitCode::from(1));
            }
        },
        None => None,
    };
    let page = match render_screen_with_imports(
        report.as_ref(),
        questions.as_ref(),
        review_pack.as_ref(),
        imports.as_ref(),
    ) {
        Ok(page) => page,
        Err(ScreenError::Message(msg)) => {
            let _ = write_line(err, &format!("screen: {msg}"));
            return Some(ExitCode::from(1));
        }
        Err(ScreenError::Fallback) => {
            let _ = write_line(err, "screen: could not render screen");
            return Some(ExitCode::from(1));
        }
    };
    let write_path = yaml_rs::py::py_path(Path::new(&out_path));
    if let Err(e) = fs::write(&write_path, page.as_bytes()) {
        let _ = write_line(err, &format!("screen: {out_path}: {e}"));
        return Some(ExitCode::from(1));
    }
    let line =
        format!("Wrote {out_path}. Open it in a browser; it needs no network and sends nothing.");
    if !write_line(out, &line) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}
