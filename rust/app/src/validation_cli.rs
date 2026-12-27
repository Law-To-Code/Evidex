//! Native handlers for Wave 2: validate and verify.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use validation_rs::bundle::{VerifyOutcome, verify_bundle};
use validation_rs::leak_lint::{
    format_report as format_leak_report, scan_path as scan_output_leaks,
};
use validation_rs::pack::{PackOutcome, validate_pack_path};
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

fn py_path_str(path: &str) -> String {
    yaml_rs::py::py_path(Path::new(path))
        .to_string_lossy()
        .into_owned()
}

enum ValidateLine {
    Valid(String),
    Invalid(String),
}

pub fn run_validate(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut check_leaks = false;
    let mut positional: Vec<String> = Vec::new();
    for tok in &tokens {
        if tok == "--check-output-leaks" {
            if check_leaks {
                let _ = write_line(
                    err,
                    "evidex validate: error: duplicate --check-output-leaks",
                );
                return Some(ExitCode::from(2));
            }
            check_leaks = true;
        } else if tok.starts_with('-') {
            return None;
        } else {
            positional.push(tok.clone());
        }
    }
    let kind = positional.first()?.as_str();
    if !matches!(kind, "inventory" | "pack" | "report") || positional.len() < 2 {
        return None;
    }
    let files = &positional[1..];
    let mut lines: Vec<ValidateLine> = Vec::new();
    for file in files {
        match kind {
            "inventory" => {
                match record_files_rs::inventory::load_inventory_strict(Path::new(file)) {
                    Ok(_) => lines.push(ValidateLine::Valid(format!("{file}: valid inventory"))),
                    Err(e) => lines.push(ValidateLine::Invalid(format!("{file}: {e}"))),
                }
            }
            "pack" => match validate_pack_path(Path::new(file)) {
                PackOutcome::Valid => {
                    lines.push(ValidateLine::Valid(format!("{file}: valid pack")))
                }
                PackOutcome::Problems(errors) => {
                    let mut message = format!("rule pack: {} problem(s)", errors.len());
                    for e in errors {
                        message.push_str(&format!("\n  - {e}"));
                    }
                    lines.push(ValidateLine::Invalid(format!("{file}: {message}")));
                }
                PackOutcome::Fallback => {
                    lines.push(ValidateLine::Invalid(format!(
                        "{file}: could not validate rule pack"
                    )));
                }
            },
            "report" => match load_document(Path::new(file)) {
                Ok(doc) if is_valid_report(&doc) => {
                    lines.push(ValidateLine::Valid(format!("{file}: valid report")))
                }
                Ok(_) => lines.push(ValidateLine::Invalid(format!("{file}: invalid report"))),
                Err(e) => lines.push(ValidateLine::Invalid(format!("{file}: {e}"))),
            },
            _ => return None,
        }
    }
    let mut failed = false;
    for line in lines {
        match line {
            ValidateLine::Valid(text) => {
                if !write_line(out, &text) {
                    return Some(ExitCode::FAILURE);
                }
            }
            ValidateLine::Invalid(text) => {
                failed = true;
                let _ = write_line(err, &text);
            }
        }
    }
    if check_leaks {
        for file in files {
            let report = scan_output_leaks(Path::new(file));
            let clean = report.is_clean();
            for line in format_leak_report(&report) {
                let ok = if clean {
                    write_line(out, &line)
                } else {
                    write_line(err, &line)
                };
                if !ok {
                    return Some(ExitCode::FAILURE);
                }
            }
            if !clean {
                failed = true;
            }
        }
    }
    Some(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

pub fn run_verify(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut folder: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut check_leaks = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--check-output-leaks" {
            if check_leaks {
                let _ = write_line(err, "evidex verify: error: duplicate --check-output-leaks");
                return Some(ExitCode::from(2));
            }
            check_leaks = true;
            i += 1;
            continue;
        }
        if tok == "--public-key" {
            let val = tokens.get(i + 1)?;
            if val.starts_with('-') || public_key.is_some() {
                return None;
            }
            public_key = Some(py_path_str(val));
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--public-key=") {
            if public_key.is_some() {
                return None;
            }
            public_key = Some(py_path_str(val));
        } else if tok.starts_with('-') {
            return None;
        } else if folder.is_none() {
            folder = Some(tok.clone());
        } else {
            return None;
        }
        i += 1;
    }
    let folder = folder?;
    let folder_path = Path::new(&folder);
    let key_path = public_key.as_deref().map(Path::new);
    let result = verify_bundle(folder_path, key_path);
    let v = match result {
        VerifyOutcome::Checked(v) => v,
        VerifyOutcome::Error(msg) => {
            let _ = write_line(err, &format!("verify: {msg}"));
            if check_leaks && folder_path.exists() {
                let report = scan_output_leaks(folder_path);
                let clean = report.is_clean();
                for line in format_leak_report(&report) {
                    let ok = if clean {
                        write_line(out, &line)
                    } else {
                        write_line(err, &line)
                    };
                    if !ok {
                        return Some(ExitCode::FAILURE);
                    }
                }
            }
            return Some(ExitCode::from(1));
        }
    };
    for problem in &v.problems {
        if !write_line(out, &format!("problem: {problem}")) {
            return Some(ExitCode::FAILURE);
        }
    }
    for note in &v.notes {
        if !write_line(out, &format!("note: {note}")) {
            return Some(ExitCode::FAILURE);
        }
    }
    let mut failed = !v.ok;
    if v.ok {
        let suffix = if v.signature_checked {
            "; signature checked"
        } else {
            ""
        };
        if !write_line(
            out,
            &format!("{folder}: every file matches the manifest{suffix}"),
        ) {
            return Some(ExitCode::FAILURE);
        }
    } else if !write_line(out, &format!("{folder}: does NOT match; do not rely on it")) {
        return Some(ExitCode::FAILURE);
    }
    if check_leaks {
        let report = scan_output_leaks(folder_path);
        let clean = report.is_clean();
        for line in format_leak_report(&report) {
            let ok = if clean {
                write_line(out, &line)
            } else {
                write_line(err, &line)
            };
            if !ok {
                return Some(ExitCode::FAILURE);
            }
        }
        if !clean {
            failed = true;
        }
    }
    Some(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
