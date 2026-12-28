//! Pure-Rust CLI command handlers for `sarif`, `diff`, `history`, and routing to sibling
//! CLI modules (`records_cli`, `breach_cli`, `screen_cli`, `validation_cli`, `plan_cli`,
//! `discover_cli`).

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

pub fn dispatch_io(
    argv: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    dispatch(argv, out, err)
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

fn load_valid_json_report(path: &OsStr, cmd: &str) -> Result<Value, String> {
    let p = Path::new(path);
    let display = path.to_string_lossy();
    let meta = fs::metadata(p).map_err(|e| format!("{cmd}: {display}: {e}"))?;
    if meta.len() > MAX_DOCUMENT_BYTES {
        return Err(format!("{cmd}: {display}: file exceeds 20 MB limit"));
    }
    let bytes = fs::read(p).map_err(|e| format!("{cmd}: {display}: {e}"))?;
    if (bytes.len() as u64) > MAX_DOCUMENT_BYTES {
        return Err(format!("{cmd}: {display}: file exceeds 20 MB limit"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("{cmd}: {display}: {e}"))?;
    let value: Value = serde_json::from_str(text).map_err(|e| format!("{cmd}: {display}: {e}"))?;
    if is_valid_report(&value) {
        Ok(value)
    } else {
        Err(format!("{cmd}: {display}: invalid report"))
    }
}

/// Only take valid UTF-8 option values; for space-separated options, reject dash-prefixed
/// tokens so argument handling matches argparse (exit 2). `--flag=-val` is allowed.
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

fn write_output_file(path: &Path, content: &str) -> io::Result<()> {
    fs::write(path, content.as_bytes())
}

struct SarifArgs {
    report: OsString,
    out: OsString,
    source_root: Option<OsString>,
    lineage: Option<OsString>,
}

fn parse_sarif_args(args: &[OsString]) -> Option<SarifArgs> {
    let mut report: Option<OsString> = None;
    let mut out: Option<OsString> = None;
    let mut source_root: Option<OsString> = None;
    let mut lineage: Option<OsString> = None;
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
        } else if let Some(val) = take_opt_value(args, &mut i, "--lineage") {
            if lineage.is_some() || val.is_empty() {
                return None;
            }
            lineage = Some(val);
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
        lineage,
    })
}

fn attach_lineage_code_flows(
    report: &mut serde_json::Value,
    lineage_path: &Path,
) -> Result<(), String> {
    const MAX_LINEAGE_BYTES: u64 = 20_000_000;
    // Match sarif-rs MAX_CODE_FLOWS_PER_RESULT (32) + 1 sentinel so truncation is still flagged.
    const MAX_FLOWS_PER_RULE: usize = 33;
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(lineage_path)
        .map_err(|e| format!("{}: {e}", lineage_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", lineage_path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", lineage_path.display()));
    }
    let mut buf = Vec::new();
    file.take(MAX_LINEAGE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", lineage_path.display()))?;
    if (buf.len() as u64) > MAX_LINEAGE_BYTES {
        return Err(format!(
            "{}: exceeds {MAX_LINEAGE_BYTES}-byte limit",
            lineage_path.display()
        ));
    }
    let doc: serde_json::Value = serde_json::from_slice(&buf)
        .map_err(|e| format!("{}: invalid JSON ({e})", lineage_path.display()))?;
    if doc.get("format").and_then(serde_json::Value::as_str) != Some("evidex-lineage/1") {
        return Err(format!(
            "{}: expected format evidex-lineage/1",
            lineage_path.display()
        ));
    }
    let flows = match doc.get("code_flows") {
        Some(serde_json::Value::Array(arr)) => arr.as_slice(),
        Some(_) => {
            return Err(format!(
                "{}: code_flows must be an array",
                lineage_path.display()
            ));
        }
        None => {
            return Err(format!(
                "{}: missing code_flows array",
                lineage_path.display()
            ));
        }
    };
    let mut by_rule: std::collections::HashMap<&str, Vec<&serde_json::Value>> =
        std::collections::HashMap::new();
    for fl in flows {
        let Some(rid) = fl
            .get("rule_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let bucket = by_rule.entry(rid).or_default();
        if bucket.len() < MAX_FLOWS_PER_RULE {
            bucket.push(fl);
        }
    }
    let Some(findings) = report
        .get_mut("findings")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return Ok(());
    };
    for finding in findings.iter_mut() {
        let Some(fobj) = finding.as_object_mut() else {
            continue;
        };
        let Some(rule_id) = fobj
            .get("rule_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        let Some(bucket) = by_rule.get(rule_id.as_str()) else {
            continue;
        };
        let existing_len = fobj
            .get("code_flows")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if existing_len >= MAX_FLOWS_PER_RULE {
            continue;
        }
        let room = MAX_FLOWS_PER_RULE - existing_len;
        let to_add: Vec<serde_json::Value> =
            bucket.iter().take(room).map(|v| (*v).clone()).collect();
        if to_add.is_empty() {
            continue;
        }
        if let Some(serde_json::Value::Array(existing)) = fobj.get_mut("code_flows") {
            existing.extend(to_add);
        } else {
            fobj.insert("code_flows".into(), serde_json::Value::Array(to_add));
        }
    }
    Ok(())
}

fn run_sarif(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    let parsed = parse_sarif_args(args)?;
    let out_path = Path::new(&parsed.out);
    if let Some(ref lp) = parsed.lineage {
        let lpath = Path::new(lp);
        let lp_res = match crate::discover_cli::resolve_path_for_guard(lpath) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line_ignore_pipe(err, &format!("sarif: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        let out_res = match crate::discover_cli::resolve_path_for_guard(out_path) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line_ignore_pipe(err, &format!("sarif: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        if crate::discover_cli::paths_alias_ignore_ascii_case(&lp_res, &out_res)
            || crate::discover_cli::same_existing_inode(lpath, out_path)
        {
            let _ = write_line_ignore_pipe(err, "sarif: --lineage path must differ from -o");
            return Some(ExitCode::from(1));
        }
    }
    let mut report = match load_valid_json_report(&parsed.report, "sarif") {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_line_ignore_pipe(err, &msg);
            return Some(ExitCode::from(1));
        }
    };
    if let Some(ref lp) = parsed.lineage
        && let Err(msg) = attach_lineage_code_flows(&mut report, Path::new(lp))
    {
        let _ = write_line_ignore_pipe(err, &format!("sarif: {msg}"));
        return Some(ExitCode::from(1));
    }
    let src_root = parsed.source_root.as_deref().map(Path::new);
    let sarif = match sarif_rs::to_sarif(&report, src_root, EVIDEX_VERSION) {
        Ok(s) => s,
        Err(e) => {
            let _ = write_line_ignore_pipe(err, &format!("sarif: {e}"));
            return Some(ExitCode::from(1));
        }
    };
    let json = match serde_json::to_string_pretty(&sarif) {
        Ok(s) => format!("{s}\n"),
        Err(e) => {
            let _ = write_line_ignore_pipe(err, &format!("sarif: {e}"));
            return Some(ExitCode::from(1));
        }
    };
    if let Err(e) = write_output_file(out_path, &json) {
        let _ = write_line_ignore_pipe(err, &format!("sarif: {}: {e}", out_path.display()));
        return Some(ExitCode::from(1));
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
    let results = run["results"].as_array().map_or(&[][..], Vec::as_slice);
    if results
        .iter()
        .any(|r| r.get("kind").and_then(Value::as_str) == Some("review"))
    {
        let _ = write_line_ignore_pipe(
            err,
            "note: needs-review rows are written with SARIF level 'none', as the standard requires; some code scanning tools hide them. The JSON and HTML reports list them.",
        );
    }
    let out_display = parsed.out.to_string_lossy();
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
    let old = match load_valid_json_report(&parsed.old, "diff") {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_line_ignore_pipe(err, &msg);
            return Some(ExitCode::from(1));
        }
    };
    let new = match load_valid_json_report(&parsed.new, "diff") {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_line_ignore_pipe(err, &msg);
            return Some(ExitCode::from(1));
        }
    };
    let d = match diff_rs::diff_reports(&old, &new) {
        Ok(d) => d,
        Err(e) => {
            let _ = write_line_ignore_pipe(err, &format!("diff: {e}"));
            return Some(ExitCode::from(1));
        }
    };
    let text = match parsed.format.as_str() {
        "json" => match serde_json::to_string_pretty(&d) {
            Ok(s) => format!("{s}\n"),
            Err(e) => {
                let _ = write_line_ignore_pipe(err, &format!("diff: {e}"));
                return Some(ExitCode::from(1));
            }
        },
        "markdown" => diff_rs::to_markdown(&d),
        _ => diff_rs::to_text(&d),
    };
    let ok = if let Some(out_path) = parsed.out {
        if let Err(e) = write_output_file(Path::new(&out_path), &text) {
            let _ = write_line_ignore_pipe(
                err,
                &format!("diff: {}: {e}", Path::new(&out_path).display()),
            );
            return Some(ExitCode::from(1));
        }
        write_line_ignore_pipe(
            out,
            &format!("{}: diff written", out_path.to_string_lossy()),
        )
    } else {
        write_all_ignore_pipe(out, &text)
    };
    if !ok {
        return Some(ExitCode::FAILURE);
    }
    match diff_rs::should_fail(&d, parsed.fail_on.as_deref()) {
        Ok(true) => {
            if let Some(fo) = parsed.fail_on {
                let _ =
                    write_line_ignore_pipe(err, &format!("diff: --fail-on {fo}: condition met"));
            }
            Some(ExitCode::from(1))
        }
        Ok(false) => Some(ExitCode::SUCCESS),
        Err(e) => {
            let _ = write_line_ignore_pipe(err, &format!("diff: {e}"));
            Some(ExitCode::from(1))
        }
    }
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
    let display = path.to_string_lossy();
    let msg = match err.kind() {
        io::ErrorKind::NotFound => format!(
            "history: [Errno 2] No such file or directory: {}",
            yaml_rs::py::py_repr_str(&display)
        ),
        io::ErrorKind::PermissionDenied => format!(
            "history: [Errno 13] Permission denied: {}",
            yaml_rs::py::py_repr_str(&display)
        ),
        _ => format!("history: {display}: {err}"),
    };
    let _ = write_line_ignore_pipe(errw, &msg);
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
    match record_files_rs::inventory::load_inventory_strict(&p) {
        Ok(inv) => Ok(Some(inv)),
        Err(msg) => {
            let _ = write_line_ignore_pipe(errw, &format!("history: {msg}"));
            Err(Some(ExitCode::from(1)))
        }
    }
}

fn dispatch(argv: &[OsString], out: &mut impl Write, err: &mut impl Write) -> Option<ExitCode> {
    if argv.len() < 2 {
        return None;
    }
    match argv[1].to_str()? {
        "sarif" => run_sarif(&argv[2..], out, err),
        "diff" => run_diff(&argv[2..], out, err),
        "signoff" => crate::records_cli::run_signoff(&argv[2..], out, err),
        "duties" => crate::records_cli::run_duties(&argv[2..], out, err),
        "crosswalk" => crate::records_cli::run_crosswalk(&argv[2..], out, err),
        "accept" => crate::records_cli::run_accept(&argv[2..], out, err),
        "import-findings" => crate::records_cli::run_import_findings(&argv[2..], out, err),
        "breach-clock" => crate::breach_cli::run_breach_clock(&argv[2..], out, err),
        "screen" => crate::screen_cli::run_screen(&argv[2..], out, err),
        "validate" => crate::validation_cli::run_validate(&argv[2..], out, err),
        "verify" => crate::validation_cli::run_verify(&argv[2..], out, err),
        "history" => run_history(&argv[2..], out, err),
        "plan" => crate::plan_cli::run_plan(&argv[2..], out, err),
        "discover" => crate::discover_cli::run_discover(&argv[2..], out, err),
        "distill" => crate::distill_cli::run_distill(&argv[2..], out, err),
        _ => None,
    }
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
    fn dispatch_ignores_unrouted_commands_and_handles_broken_pipe() {
        for case in [
            &["evidex"][..],
            &["evidex", "--version"][..],
            &["evidex", "-h"][..],
            &["evidex", "--help"][..],
            &["evidex", "demo"][..],
            &["evidex", "unknown"][..],
        ] {
            let mut out = Vec::new();
            let mut e = Vec::new();
            assert_eq!(dispatch(&args(case), &mut out, &mut e), None);
            assert!(out.is_empty());
        }

        let mut pipe = BrokenPipeWriter;
        assert!(write_line_ignore_pipe(&mut pipe, "hello"));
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
