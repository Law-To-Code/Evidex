//! Native handler for evidex breach-clock.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use record_files_rs::breach_clock::{breach_clock, load_incident, to_text};
use record_files_rs::date::parse_moment;
use record_files_rs::records::Error;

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

pub fn run_breach_clock(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut incident: Option<String> = None;
    let mut packs: Vec<String> = Vec::new();
    let mut as_of_text: Option<String> = None;
    let mut format = "text".to_string();
    let mut out_path: Option<String> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--pack" || tok.starts_with("--pack=") {
            let v = option(&tokens, &mut i, "--pack").ok()??;
            packs.push(v);
        } else if tok == "--as-of" || tok.starts_with("--as-of=") {
            as_of_text = Some(option(&tokens, &mut i, "--as-of").ok()??);
        } else if tok == "--format" || tok.starts_with("--format=") {
            let v = option(&tokens, &mut i, "--format").ok()??;
            if !matches!(v.as_str(), "text" | "json") {
                return None;
            }
            format = v;
        } else if tok == "-o" || tok == "--out" {
            let flag = if tok == "-o" { "-o" } else { "--out" };
            out_path = Some(option(&tokens, &mut i, flag).ok()??);
        } else if tok.starts_with("--out=") {
            out_path = Some(option(&tokens, &mut i, "--out").ok()??);
        } else if tok.starts_with('-') {
            return None;
        } else if incident.is_none() {
            incident = Some(tok.clone());
        } else {
            return None;
        }
        i += 1;
    }
    let incident_path = incident?;
    let pack_paths = if packs.is_empty() {
        match eval_core_rs::setup::default_pack() {
            Some(p) => vec![p.display().to_string()],
            None => {
                let _ = write_line(
                    err,
                    "breach-clock: no rule pack given, and none came with this install. Pass --pack FILE, for example --pack packs/eu-gdpr.yaml.",
                );
                return Some(ExitCode::from(1));
            }
        }
    } else {
        packs
    };
    let as_of = match as_of_text {
        None => None,
        Some(text) if text.is_empty() => None,
        Some(text) => {
            let Some((moment, offset)) = parse_moment(&text) else {
                let _ = write_line(
                    err,
                    &format!("breach-clock: --as-of: not a date/time: {text}"),
                );
                return Some(ExitCode::from(1));
            };
            if offset.is_none() {
                let _ = write_line(
                    err,
                    "breach-clock: --as-of needs a time zone, e.g. 2026-12-20T09:00:00+07:00",
                );
                return Some(ExitCode::from(1));
            }
            Some(moment)
        }
    };
    let inc = match load_incident(Path::new(&incident_path)) {
        Ok(inc) => inc,
        Err(Error::Record(msg)) => {
            let _ = write_line(err, &format!("breach-clock: {msg}"));
            return Some(ExitCode::from(1));
        }
        Err(Error::Fallback) => {
            let _ = write_line(
                err,
                &format!("breach-clock: could not read incident file {incident_path}"),
            );
            return Some(ExitCode::from(1));
        }
    };
    let mut pack_docs = Vec::new();
    for p in &pack_paths {
        match validation_rs::pack::validate_pack_path(Path::new(p)) {
            validation_rs::pack::PackOutcome::Valid => {}
            validation_rs::pack::PackOutcome::Problems(errors) => {
                let mut msg = format!("rule pack: {} problem(s)", errors.len());
                for e in errors {
                    msg.push_str(&format!("\n  - {e}"));
                }
                let _ = write_line(err, &format!("breach-clock: {p}: {msg}"));
                return Some(ExitCode::from(1));
            }
            validation_rs::pack::PackOutcome::Fallback => {
                let _ = write_line(
                    err,
                    &format!("breach-clock: {p}: could not validate rule pack"),
                );
                return Some(ExitCode::from(1));
            }
        }
        let doc = match yaml_rs::load_document(Path::new(p)) {
            Ok(doc) => doc,
            Err(e) => {
                let _ = write_line(err, &format!("breach-clock: {p}: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        pack_docs.push(doc);
    }
    let result = match breach_clock(&inc, &pack_docs, as_of) {
        Ok(result) => result,
        Err(Error::Record(msg)) => {
            let _ = write_line(err, &format!("breach-clock: {msg}"));
            return Some(ExitCode::from(1));
        }
        Err(Error::Fallback) => {
            let _ = write_line(err, "breach-clock: could not compute breach clock");
            return Some(ExitCode::from(1));
        }
    };
    let text = if format == "json" {
        let mut s = serde_json::to_string_pretty(&result).ok()?;
        s.push('\n');
        s
    } else {
        to_text(&result)
    };
    if let Some(out_path) = out_path {
        let path = yaml_rs::py::py_path(Path::new(&out_path));
        if let Err(e) = fs::write(&path, text.as_bytes()) {
            let _ = write_line(err, &format!("breach-clock: {out_path}: {e}"));
            return Some(ExitCode::from(1));
        }
        if !write_line(out, &format!("{out_path}: breach clock written")) {
            return Some(ExitCode::FAILURE);
        }
    } else if !write_all(out, &text) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}

fn write_all(w: &mut impl Write, text: &str) -> bool {
    match w.write_all(text.as_bytes()) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}
