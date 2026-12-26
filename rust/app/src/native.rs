//! Hand-written native CLI fast paths kept separate from `units/mod.rs`
//! (which `rust-anything app wire` regenerates).
//!
//! Only invocations that match Python byte-for-byte with zero external runtime dependencies
//! are handled here. Everything else returns `None` and falls back to `python -m evidex`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;

use crate::report_check::is_valid_report;

/// Kept in sync with `src/evidex/__init__.py` and `pyproject.toml` by
/// `.github/scripts/check_core_data_embedded.py`.
pub const EVIDEX_VERSION: &str = "0.1.0.dev0";

/// Matches `MAX_DOCUMENT_BYTES` in `src/evidex/_files.py`.
const MAX_DOCUMENT_BYTES: u64 = 20_000_000;

pub fn dispatch(argv: &[OsString]) -> Option<ExitCode> {
    let mode = std::env::var_os("RUST_ANYTHING_MODE");
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out_handle = stdout.lock();
    let mut err_handle = stderr.lock();
    dispatch_with_env(
        argv,
        mode.as_deref(),
        |name| std::env::var_os(name),
        &mut out_handle,
        &mut err_handle,
    )
}

fn write_line_ignore_pipe(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn write_all_ignore_pipe(w: &mut impl Write, data: &str) -> bool {
    match w.write_all(data.as_bytes()) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn load_valid_json_report(path: &OsStr) -> Option<Value> {
    let p = Path::new(path);
    let meta = fs::metadata(p).ok()?;
    if meta.len() > MAX_DOCUMENT_BYTES {
        return None;
    }
    let bytes = fs::read(p).ok()?;
    if (bytes.len() as u64) > MAX_DOCUMENT_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let value: Value = serde_json::from_str(text).ok()?;
    if is_valid_report(&value) {
        Some(value)
    } else {
        None
    }
}

/// Only take valid UTF-8 option values; for space-separated options, reject dash-prefixed
/// tokens so `argparse` handles them identically (exit 2). `--flag=-val` is allowed.
fn take_opt_value(args: &[OsString], idx: &mut usize, flag: &str) -> Option<OsString> {
    let cur = args.get(*idx)?.to_str()?;
    if cur == flag {
        let next = args.get(*idx + 1)?;
        let next_str = next.to_str()?;
        if next_str.starts_with('-') {
            return None;
        }
        *idx += 1;
        return Some(next.clone());
    }
    if let Some(rest) = cur.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Some(OsString::from(rest));
    }
    None
}

/// Return true if a locator uses non-ASCII digits after ':' or an integer exceeding `u64::MAX`,
/// so `native.rs` falls back cleanly to Python's Unicode `\d` and arbitrary-precision `int`.
fn has_exotic_locator(report: &Value) -> bool {
    report
        .get("findings")
        .and_then(Value::as_array)
        .is_some_and(|findings| {
            findings.iter().any(|f| {
                f.get("evidence")
                    .and_then(Value::as_array)
                    .is_some_and(|evs| {
                        evs.iter().any(|e| {
                            e.get("locator").and_then(Value::as_str).is_some_and(|loc| {
                                loc.split(':').skip(1).any(|part| {
                                    if part
                                        .chars()
                                        .take_while(|c| c.is_numeric())
                                        .any(|c| !c.is_ascii_digit())
                                    {
                                        return true;
                                    }
                                    let digits: String =
                                        part.chars().take_while(|c| c.is_ascii_digit()).collect();
                                    digits.len() >= 19 && digits.parse::<u64>().is_err()
                                })
                            })
                        })
                    })
            })
        })
}

/// Ensure the parent directory exists before attempting `fs::write` so non-existent dirs fall
/// back cleanly to Python without creating or truncating a file.
fn write_output_file(path: &Path, content: &str) -> bool {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return false;
    }
    fs::write(path, content.as_bytes()).is_ok()
}

struct SarifArgs {
    report: OsString,
    out: OsString,
    source_root: Option<OsString>,
}

fn parse_sarif_args(args: &[OsString]) -> Option<SarifArgs> {
    let mut report: Option<OsString> = None;
    let mut out: Option<OsString> = None;
    let mut source_root: Option<OsString> = None;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_str()?;
        if s == "--" {
            return None;
        }
        if let Some(val) =
            take_opt_value(args, &mut i, "--out").or_else(|| take_opt_value(args, &mut i, "-o"))
        {
            if out.is_some() {
                return None;
            }
            out = Some(val);
        } else if let Some(val) = take_opt_value(args, &mut i, "--source-root") {
            if source_root.is_some() {
                return None;
            }
            source_root = Some(val);
        } else if s.starts_with('-') {
            return None;
        } else if report.is_none() {
            report = Some(args[i].clone());
        } else {
            return None;
        }
        i += 1;
    }
    Some(SarifArgs {
        report: report?,
        out: out.unwrap_or_else(|| OsString::from("evidex.sarif")),
        source_root,
    })
}

fn run_sarif(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    let parsed = parse_sarif_args(args)?;
    let report = load_valid_json_report(&parsed.report)?;
    if has_exotic_locator(&report) {
        return None;
    }
    let src_root = parsed.source_root.as_deref().map(Path::new);
    let sarif = sarif_rs::to_sarif(&report, src_root, EVIDEX_VERSION).ok()?;
    let json = format!("{}\n", serde_json::to_string_pretty(&sarif).ok()?);
    let out_path = Path::new(&parsed.out);
    if !write_output_file(out_path, &json) {
        return None;
    }
    let run = &sarif["runs"][0];
    let missing = run["properties"]["results_without_location"]
        .as_u64()
        .unwrap_or(0);
    if missing > 0 {
        let _ = write_line_ignore_pipe(
            err,
            &format!(
                "note: {missing} result(s) rest only on answers or web pages, with no file line; GitHub code scanning does not show those. The JSON and HTML reports list them."
            ),
        );
    }
    let results = run["results"].as_array()?;
    if results
        .iter()
        .any(|r| r.get("kind").and_then(Value::as_str) == Some("review"))
    {
        let _ = write_line_ignore_pipe(
            err,
            "note: needs-review rows are written with SARIF level 'none', as the standard requires; some code scanning tools hide them. The JSON and HTML reports list them.",
        );
    }
    let out_display = parsed.out.to_str()?;
    let ok = write_line_ignore_pipe(
        out,
        &format!(
            "{out_display}: {} result(s) written as SARIF (failed and needs-review rows only)",
            results.len()
        ),
    );
    Some(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

struct DiffArgs {
    old: OsString,
    new: OsString,
    format: String,
    out: Option<OsString>,
    fail_on: Option<String>,
}

fn parse_diff_args(args: &[OsString]) -> Option<DiffArgs> {
    let mut old: Option<OsString> = None;
    let mut new: Option<OsString> = None;
    let mut format: Option<String> = None;
    let mut out: Option<OsString> = None;
    let mut fail_on: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_str()?;
        if s == "--" {
            return None;
        }
        if let Some(val) = take_opt_value(args, &mut i, "--format") {
            if format.is_some() {
                return None;
            }
            let fmt = val.to_str()?;
            if !matches!(fmt, "text" | "markdown" | "json") {
                return None;
            }
            format = Some(fmt.to_string());
        } else if let Some(val) =
            take_opt_value(args, &mut i, "--out").or_else(|| take_opt_value(args, &mut i, "-o"))
        {
            if out.is_some() {
                return None;
            }
            out = Some(val);
        } else if let Some(val) = take_opt_value(args, &mut i, "--fail-on") {
            if fail_on.is_some() {
                return None;
            }
            let fo = val.to_str()?;
            if !diff_rs::FAIL_ON.contains(&fo) {
                return None;
            }
            fail_on = Some(fo.to_string());
        } else if s.starts_with('-') {
            return None;
        } else if old.is_none() {
            old = Some(args[i].clone());
        } else if new.is_none() {
            new = Some(args[i].clone());
        } else {
            return None;
        }
        i += 1;
    }
    Some(DiffArgs {
        old: old?,
        new: new?,
        format: format.unwrap_or_else(|| "text".to_string()),
        out,
        fail_on,
    })
}

fn run_diff(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    let parsed = parse_diff_args(args)?;
    let old = load_valid_json_report(&parsed.old)?;
    let new = load_valid_json_report(&parsed.new)?;
    let d = diff_rs::diff_reports(&old, &new).ok()?;
    let text = match parsed.format.as_str() {
        "json" => format!("{}\n", serde_json::to_string_pretty(&d).ok()?),
        "markdown" => diff_rs::to_markdown(&d),
        _ => diff_rs::to_text(&d),
    };
    let ok = if let Some(out_path) = parsed.out {
        if !write_output_file(Path::new(&out_path), &text) {
            return None;
        }
        write_line_ignore_pipe(out, &format!("{}: diff written", out_path.to_str()?))
    } else {
        write_all_ignore_pipe(out, &text)
    };
    if !ok {
        return Some(ExitCode::FAILURE);
    }
    if diff_rs::should_fail(&d, parsed.fail_on.as_deref()).ok()? {
        if let Some(fo) = parsed.fail_on {
            let _ = write_line_ignore_pipe(err, &format!("diff: --fail-on {fo}: condition met"));
        }
        return Some(ExitCode::from(1));
    }
    Some(ExitCode::SUCCESS)
}

enum HistoryCmd {
    Verify {
        history: OsString,
        inventory: Option<OsString>,
    },
    Show {
        history: OsString,
        fact: Option<String>,
    },
    Record {
        inventory: OsString,
        history: OsString,
        by: Option<String>,
    },
}

fn parse_history_args(args: &[OsString]) -> Option<HistoryCmd> {
    let sub = args.first()?.to_str()?;
    let rest = &args[1..];
    match sub {
        "verify" => {
            let mut history: Option<OsString> = None;
            let mut inventory: Option<OsString> = None;
            let mut i = 0;
            while i < rest.len() {
                let s = rest[i].to_str()?;
                if s == "--" {
                    return None;
                }
                if let Some(val) = take_opt_value(rest, &mut i, "--inventory") {
                    if inventory.is_some() {
                        return None;
                    }
                    inventory = Some(val);
                } else if s.starts_with('-') {
                    return None;
                } else if history.is_none() {
                    history = Some(rest[i].clone());
                } else {
                    return None;
                }
                i += 1;
            }
            Some(HistoryCmd::Verify {
                history: history?,
                inventory,
            })
        }
        "show" => {
            let mut history: Option<OsString> = None;
            let mut fact: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                let s = rest[i].to_str()?;
                if s == "--" {
                    return None;
                }
                if let Some(val) = take_opt_value(rest, &mut i, "--fact") {
                    if fact.is_some() {
                        return None;
                    }
                    fact = Some(val.to_str()?.to_string());
                } else if s.starts_with('-') {
                    return None;
                } else if history.is_none() {
                    history = Some(rest[i].clone());
                } else {
                    return None;
                }
                i += 1;
            }
            Some(HistoryCmd::Show {
                history: history?,
                fact,
            })
        }
        "record" => {
            let mut inventory: Option<OsString> = None;
            let mut history: Option<OsString> = None;
            let mut by: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                let s = rest[i].to_str()?;
                if s == "--" {
                    return None;
                }
                if let Some(val) = take_opt_value(rest, &mut i, "--inventory") {
                    if inventory.is_some() {
                        return None;
                    }
                    inventory = Some(val);
                } else if let Some(val) = take_opt_value(rest, &mut i, "--history") {
                    if history.is_some() {
                        return None;
                    }
                    history = Some(val);
                } else {
                    let val = take_opt_value(rest, &mut i, "--by")?;
                    if by.is_some() {
                        return None;
                    }
                    by = Some(val.to_str()?.to_string());
                }
                i += 1;
            }
            Some(HistoryCmd::Record {
                inventory: inventory?,
                history: history.unwrap_or_else(|| OsString::from("confirmations.jsonl")),
                by,
            })
        }
        _ => None,
    }
}

fn run_history(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    let cmd = parse_history_args(args)?;
    match cmd {
        HistoryCmd::Verify { history, inventory } => {
            let display = history.to_str()?;
            if history_utf8_invalid(&history) {
                return None;
            }
            let entries = match history_rs::read_history(Path::new(&history)) {
                Ok(entries) => entries,
                Err(msg) => {
                    let _ = write_line_ignore_pipe(err, &format!("history: {msg}"));
                    return Some(ExitCode::from(1));
                }
            };
            if let Some(inv_path) = inventory.filter(|p| !p.is_empty()) {
                let inv = match load_inventory_or_report(&inv_path, err) {
                    Ok(Some(inv)) => inv,
                    Ok(None) => return None,
                    Err(code) => return code,
                };
                let problems = history_rs::unrecorded(&entries, &inv);
                for line in &problems {
                    let _ = write_line_ignore_pipe(err, &format!("history: {line}"));
                }
                if !problems.is_empty() {
                    let _ = write_line_ignore_pipe(
                        err,
                        &format!(
                            "history: {} confirmation(s) differ from the history",
                            problems.len()
                        ),
                    );
                    return Some(ExitCode::from(1));
                }
            }
            let line = history_rs::format_verify(display, &entries);
            let ok = write_line_ignore_pipe(out, &line);
            Some(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        HistoryCmd::Show { history, fact } => {
            if history_utf8_invalid(&history) {
                return None;
            }
            match history_rs::read_history(Path::new(&history)) {
                Ok(entries) => {
                    let fact = fact.as_deref().filter(|s| !s.is_empty());
                    for line in history_rs::format_show(&entries, fact) {
                        if !write_line_ignore_pipe(out, &line) {
                            return Some(ExitCode::FAILURE);
                        }
                    }
                    Some(ExitCode::SUCCESS)
                }
                Err(msg) => {
                    let _ = write_line_ignore_pipe(err, &format!("history: {msg}"));
                    Some(ExitCode::from(1))
                }
            }
        }
        HistoryCmd::Record {
            inventory,
            history,
            by,
        } => {
            let display = history.to_str()?;
            let inv = match load_inventory_or_report(&inventory, err) {
                Ok(Some(inv)) => inv,
                Ok(None) => return None,
                Err(code) => return code,
            };
            if history_utf8_invalid(&history) {
                return None;
            }
            let path = Path::new(&history);
            if path.is_dir() {
                return None;
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                return None;
            }
            let new = match history_rs::record(path, &inv, by.as_deref(), None) {
                Ok(new) => new,
                Err(msg) => {
                    let _ = write_line_ignore_pipe(err, &format!("history: {msg}"));
                    return Some(ExitCode::from(1));
                }
            };
            let count = |action: &str| -> usize {
                new.iter()
                    .filter(|e| e.get("action").and_then(Value::as_str) == Some(action))
                    .count()
            };
            let confirmed = count("confirmed");
            let changed = count("changed");
            let withdrawn = count("withdrawn");
            let word = if new.len() == 1 { "entry" } else { "entries" };
            let line = format!(
                "{display}: {} {word} added ({confirmed} confirmed, {changed} changed, {withdrawn} withdrawn)",
                new.len()
            );
            let ok = write_line_ignore_pipe(out, &line);
            Some(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn inventory_io_error(path: &OsStr, err: &io::Error, errw: &mut impl Write) -> Option<ExitCode> {
    let (code, text) = match err.kind() {
        io::ErrorKind::NotFound => (2, "No such file or directory"),
        io::ErrorKind::PermissionDenied => (13, "Permission denied"),
        _ => return None,
    };
    let display = path.to_str()?;
    let _ = write_line_ignore_pipe(
        errw,
        &format!(
            "history: [Errno {code}] {text}: {}",
            yaml_rs::py::py_repr_str(display)
        ),
    );
    Some(ExitCode::from(1))
}

fn history_utf8_invalid(path: &OsStr) -> bool {
    let p = yaml_rs::py::py_path(Path::new(path));
    if !p.is_file() {
        return false;
    }
    match fs::read(&p) {
        Ok(bytes) => std::str::from_utf8(&bytes).is_err(),
        Err(_) => false,
    }
}

fn load_inventory_or_report(
    path: &OsStr,
    errw: &mut impl Write,
) -> Result<Option<Value>, Option<ExitCode>> {
    let p = yaml_rs::py::py_path(Path::new(path));
    if let Err(err) = fs::metadata(&p) {
        let norm = p.as_os_str();
        return Err(inventory_io_error(norm, &err, errw));
    }
    if p.is_dir() {
        let Some(display) = p.to_str() else {
            return Ok(None);
        };
        let _ = write_line_ignore_pipe(
            errw,
            &format!(
                "history: [Errno 21] Is a directory: {}",
                yaml_rs::py::py_repr_str(display)
            ),
        );
        return Err(Some(ExitCode::from(1)));
    }
    match record_files_rs::inventory::load_inventory_for_native(&p) {
        Ok(Some(inv)) => Ok(Some(inv)),
        _ => Ok(None),
    }
}

fn env_is_original(get_env: &impl Fn(&str) -> Option<OsString>, names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| get_env(name).as_deref().is_some_and(|v| v == "original"))
}

fn dispatch_with_env(
    argv: &[OsString],
    mode: Option<&OsStr>,
    get_env: impl Fn(&str) -> Option<OsString>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    if mode.is_some_and(|v| v == "old") {
        return None;
    }
    // Check raw argv (not clap's stripped trailing args) so `evidex -- --version` falls back.
    if argv.len() == 2 && argv[1] == "--version" {
        if get_env("RUST_ANYTHING_UNIT_VERSION")
            .as_deref()
            .is_some_and(|v| v == "original")
        {
            return None;
        }
        return Some(
            if write_line_ignore_pipe(out, &format!("evidex {EVIDEX_VERSION}")) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            },
        );
    }
    if argv.len() >= 2 && argv[1] == "sarif" {
        if get_env("RUST_ANYTHING_UNIT_SARIF")
            .as_deref()
            .is_some_and(|v| v == "original")
        {
            return None;
        }
        return run_sarif(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "diff" {
        if get_env("RUST_ANYTHING_UNIT_DIFF")
            .as_deref()
            .is_some_and(|v| v == "original")
        {
            return None;
        }
        return run_diff(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "signoff" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_SIGNOFF"]) {
            return None;
        }
        return crate::records_cli::run_signoff(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "duties" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_DUTIES"]) {
            return None;
        }
        return crate::records_cli::run_duties(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "crosswalk" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_CROSSWALK"]) {
            return None;
        }
        return crate::records_cli::run_crosswalk(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "accept" {
        if env_is_original(
            &get_env,
            &[
                "RUST_ANYTHING_UNIT_ACCEPT",
                "RUST_ANYTHING_UNIT_ACCEPTANCES",
            ],
        ) {
            return None;
        }
        return crate::records_cli::run_accept(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "import-findings" {
        if env_is_original(
            &get_env,
            &[
                "RUST_ANYTHING_UNIT_IMPORT_FINDINGS",
                "RUST_ANYTHING_UNIT_IMPORT-FINDINGS",
                "RUST_ANYTHING_UNIT_IMPORTS",
            ],
        ) {
            return None;
        }
        return crate::records_cli::run_import_findings(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "breach-clock" {
        if env_is_original(
            &get_env,
            &[
                "RUST_ANYTHING_UNIT_BREACH_CLOCK",
                "RUST_ANYTHING_UNIT_BREACH-CLOCK",
            ],
        ) {
            return None;
        }
        return crate::breach_cli::run_breach_clock(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "screen" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_SCREEN"]) {
            return None;
        }
        return crate::screen_cli::run_screen(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "validate" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_VALIDATE"]) {
            return None;
        }
        return crate::validation_cli::run_validate(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "verify" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_VERIFY"]) {
            return None;
        }
        return crate::validation_cli::run_verify(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "history" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_HISTORY"]) {
            return None;
        }
        return run_history(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "plan" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_PLAN"]) {
            return None;
        }
        return crate::plan_cli::run_plan(&argv[2..], out, err);
    }
    if argv.len() >= 2 && argv[1] == "discover" {
        if env_is_original(&get_env, &["RUST_ANYTHING_UNIT_DISCOVER"]) {
            return None;
        }
        return crate::discover_cli::run_discover(&argv[2..], out, err);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dispatches_exact_version_only() {
        let mut buf = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "--version"]),
                None,
                |_| None,
                &mut buf,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            format!("evidex {EVIDEX_VERSION}\n")
        );

        for case in [
            &["evidex", "--", "--version"][..],
            &["evidex", "--version", "extra"][..],
            &["evidex", "--version", "--"][..],
            &["evidex", "--vers"][..],
            &["evidex", "-h"][..],
            &["evidex", "--help"][..],
            &["evidex", "demo"][..],
        ] {
            let mut out = Vec::new();
            let mut e = Vec::new();
            assert_eq!(
                dispatch_with_env(&args(case), None, |_| None, &mut out, &mut e),
                None
            );
            assert!(out.is_empty());
        }
    }

    #[test]
    fn respects_fallback_env_and_broken_pipe() {
        let mut buf = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "--version"]),
                Some(OsStr::new("old")),
                |_| None,
                &mut buf,
                &mut err
            ),
            None
        );
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "--version"]),
                None,
                |k| (k == "RUST_ANYTHING_UNIT_VERSION").then(|| OsString::from("original")),
                &mut buf,
                &mut err
            ),
            None
        );
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "sarif", "r.json"]),
                None,
                |k| (k == "RUST_ANYTHING_UNIT_SARIF").then(|| OsString::from("original")),
                &mut buf,
                &mut err
            ),
            None
        );
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "diff", "a.json", "b.json"]),
                None,
                |k| (k == "RUST_ANYTHING_UNIT_DIFF").then(|| OsString::from("original")),
                &mut buf,
                &mut err
            ),
            None
        );
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "history", "verify", "h.jsonl"]),
                None,
                |k| (k == "RUST_ANYTHING_UNIT_HISTORY").then(|| OsString::from("original")),
                &mut buf,
                &mut err
            ),
            None
        );
        for (command, env_name) in [
            ("signoff", "RUST_ANYTHING_UNIT_SIGNOFF"),
            ("duties", "RUST_ANYTHING_UNIT_DUTIES"),
            ("crosswalk", "RUST_ANYTHING_UNIT_CROSSWALK"),
            ("accept", "RUST_ANYTHING_UNIT_ACCEPT"),
            ("import-findings", "RUST_ANYTHING_UNIT_IMPORT_FINDINGS"),
            ("breach-clock", "RUST_ANYTHING_UNIT_BREACH_CLOCK"),
            ("screen", "RUST_ANYTHING_UNIT_SCREEN"),
            ("validate", "RUST_ANYTHING_UNIT_VALIDATE"),
            ("verify", "RUST_ANYTHING_UNIT_VERIFY"),
            ("plan", "RUST_ANYTHING_UNIT_PLAN"),
            ("discover", "RUST_ANYTHING_UNIT_DISCOVER"),
        ] {
            assert_eq!(
                dispatch_with_env(
                    &args(&["evidex", command, "--help"]),
                    None,
                    |k| (k == env_name).then(|| OsString::from("original")),
                    &mut buf,
                    &mut err
                ),
                None
            );
            assert_eq!(
                dispatch_with_env(
                    &args(&["evidex", command, "--help"]),
                    Some(OsStr::new("old")),
                    |_| None,
                    &mut buf,
                    &mut err
                ),
                None
            );
        }
        assert!(buf.is_empty());

        let mut pipe = BrokenPipeWriter;
        assert_eq!(
            dispatch_with_env(
                &args(&["evidex", "--version"]),
                None,
                |_| None,
                &mut pipe,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
    }

    #[test]
    fn rejects_ambiguous_cli_flags_and_dash_values_for_fallback() {
        assert!(parse_sarif_args(&args(&["r.json", "--help"])).is_none());
        assert!(parse_sarif_args(&args(&["--", "r.json"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "-o", "a", "-o", "b"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "-o", "--out"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "--out", "-h"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "--source-root", "-x"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "extra.json"])).is_none());
        assert!(parse_sarif_args(&args(&["r.json", "--source-root"])).is_none());

        assert!(parse_diff_args(&args(&["a.json", "b.json", "--format", "xml"])).is_none());
        assert!(parse_diff_args(&args(&["a.json", "b.json", "--fail-on", "bogus"])).is_none());
        assert!(parse_diff_args(&args(&["a.json", "b.json", "-o", "-v"])).is_none());
        assert!(parse_diff_args(&args(&["a.json"])).is_none());
        assert!(parse_diff_args(&args(&["a.json", "b.json", "--", "-x"])).is_none());

        assert!(parse_history_args(&args(&["record", "h.jsonl"])).is_none());
        assert!(
            parse_history_args(&args(&["verify", "h.jsonl", "--inventory", "i.yaml"])).is_some()
        );
        assert!(
            parse_history_args(&args(&[
                "record",
                "--inventory",
                "i.yaml",
                "--history",
                "h.jsonl",
                "--by",
                "Sam"
            ]))
            .is_some()
        );
        assert!(parse_history_args(&args(&["record", "h.jsonl"])).is_none());
        assert!(parse_history_args(&args(&["verify", "--help"])).is_none());
        assert!(parse_history_args(&args(&["show", "h.jsonl", "--fact", "-x"])).is_none());
        assert!(
            parse_history_args(&args(&["show", "h.jsonl", "--fact", "a", "--fact", "b"])).is_none()
        );
        assert!(parse_history_args(&args(&["verify", "h.jsonl"])).is_some());
        assert!(
            parse_history_args(&args(&["show", "h.jsonl", "--fact", "stores/s3/confirmed"]))
                .is_some()
        );

        let ok_sarif = parse_sarif_args(&args(&[
            "r.json",
            "--out=-weird.sarif",
            "--source-root",
            "/src",
        ]))
        .unwrap();
        assert_eq!(ok_sarif.out, OsString::from("-weird.sarif"));
        assert_eq!(ok_sarif.source_root, Some(OsString::from("/src")));

        let ok_diff = parse_diff_args(&args(&[
            "a.json",
            "b.json",
            "--format=markdown",
            "--fail-on",
            "worse",
        ]))
        .unwrap();
        assert_eq!(ok_diff.format, "markdown");
        assert_eq!(ok_diff.fail_on.as_deref(), Some("worse"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_utf8_option_values() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        let argv = vec![OsString::from("r.json"), OsString::from("-o"), bad];
        assert!(parse_sarif_args(&argv).is_none());
    }
}
