#![forbid(unsafe_code)]

mod breach_cli;
mod bundle_cli;
mod discover_cli;
mod eval_cli;
mod help_cli;
mod live_postgres;
mod live_site;
mod native;
mod plan_cli;
mod records_cli;
mod report_check;
mod screen_cli;
mod setup_cli;
mod validation_cli;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

pub const EVIDEX_VERSION: &str = eval_core_rs::EVIDEX_VERSION;

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    dispatch_pure_rust(&argv, &mut out, &mut err)
}

pub fn dispatch_pure_rust(
    argv: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    if argv.len() < 2 {
        let _ = writeln!(
            err,
            "evidex: error: the following arguments are required: COMMAND"
        );
        return ExitCode::from(2);
    }
    let cmd = argv[1].to_string_lossy();
    let rest = &argv[2..];
    if cmd == "-h" || cmd == "--help" {
        return help_cli::print_root_help(out);
    }
    if cmd == "--version" && rest.is_empty() {
        let _ = writeln!(out, "evidex {EVIDEX_VERSION}");
        return ExitCode::SUCCESS;
    }
    if rest.iter().any(|a| a == "-h" || a == "--help") && is_known_command(&cmd) {
        return help_cli::print_subcommand_help(&cmd, out);
    }
    match cmd.as_ref() {
        "get-opa" => return setup_cli::run_get_opa(rest, out, err),
        "doctor" => return setup_cli::run_doctor(rest, out, err),
        "demo" => return eval_cli::run_demo(rest, out, err),
        "evaluate" => return eval_cli::run_evaluate(rest, out, err),
        "run" => return eval_cli::run_pipeline_cli(rest, out, err),
        "benchmark" => return eval_cli::run_benchmark_cli(rest, out, err),
        "explain" => return eval_cli::run_explain(rest, out, err),
        "laws" => return eval_cli::run_laws(rest, out, err),
        "review-pack" => return eval_cli::run_review_pack(rest, out, err),
        "bundle" => return bundle_cli::run_bundle(rest, out, err),
        "keygen" => return bundle_cli::run_keygen(rest, out, err),
        _ => {}
    }
    if let Some(code) = native::dispatch_io(argv, out, err) {
        return code;
    }
    if is_known_command(&cmd) {
        let _ = writeln!(
            err,
            "evidex {cmd}: error: invalid or unsupported arguments (run `evidex {cmd} --help`)"
        );
        return ExitCode::from(2);
    }
    let _ = writeln!(
        err,
        "evidex: error: argument COMMAND: invalid choice: '{cmd}' (run `evidex --help`)"
    );
    ExitCode::from(2)
}

fn is_known_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "get-opa"
            | "doctor"
            | "demo"
            | "discover"
            | "evaluate"
            | "accept"
            | "plan"
            | "import-findings"
            | "crosswalk"
            | "duties"
            | "explain"
            | "signoff"
            | "history"
            | "breach-clock"
            | "run"
            | "laws"
            | "diff"
            | "sarif"
            | "bundle"
            | "verify"
            | "keygen"
            | "validate"
            | "benchmark"
            | "screen"
            | "review-pack"
    )
}
