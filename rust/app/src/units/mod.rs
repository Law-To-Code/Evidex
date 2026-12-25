//! Command dispatch for the `rust/app` front door.
//!
//! Only commands that match Python byte-for-byte with no external runtime dependencies are handled
//! natively here; everything else returns `None` and falls back to `python -m evidex`.
//! Set `RUST_ANYTHING_UNIT_VERSION=original` (or `RUST_ANYTHING_MODE=old`) to force Python.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

use crate::cli;

/// Kept in sync with `src/evidex/__init__.py` by `.github/scripts/check_core_data_embedded.py`.
pub const EVIDEX_VERSION: &str = "0.1.0.dev0";

fn fallback_requested(var: &str) -> bool {
    std::env::var_os(var).is_some_and(|v| v == "original")
}

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    if command == cli::ROOT && !fallback_requested("RUST_ANYTHING_UNIT_VERSION") {
        let args: Vec<&OsString> = matches
            .get_many::<OsString>("args")
            .into_iter()
            .flatten()
            .collect();
        if args.len() == 1 && args[0] == "--version" {
            println!("evidex {EVIDEX_VERSION}");
            return Some(ExitCode::SUCCESS);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_version_flag_only() {
        let ver = cli::command()
            .try_get_matches_from(["evidex", "--version"])
            .unwrap();
        let (cmd, sub) = ver.subcommand().unwrap_or((cli::ROOT, &ver));
        assert_eq!(dispatch(cmd, sub), Some(ExitCode::SUCCESS));

        let extra = cli::command()
            .try_get_matches_from(["evidex", "--version", "extra"])
            .unwrap();
        let (cmd, sub) = extra.subcommand().unwrap_or((cli::ROOT, &extra));
        assert_eq!(dispatch(cmd, sub), None);

        let demo = cli::command()
            .try_get_matches_from(["evidex", "demo"])
            .unwrap();
        let (cmd, sub) = demo.subcommand().unwrap_or((cli::ROOT, &demo));
        assert_eq!(dispatch(cmd, sub), None);
    }
}
