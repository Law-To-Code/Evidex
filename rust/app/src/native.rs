//! Hand-written native CLI fast paths kept separate from `units/mod.rs`
//! (which `rust-anything app wire` regenerates).
//!
//! Only invocations that match Python byte-for-byte with zero external runtime dependencies
//! are handled here. Everything else returns `None` and falls back to `python -m evidex`.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::process::ExitCode;

/// Kept in sync with `src/evidex/__init__.py` and `pyproject.toml` by
/// `.github/scripts/check_core_data_embedded.py`.
pub const EVIDEX_VERSION: &str = "0.1.0.dev0";

pub fn dispatch(argv: &[OsString]) -> Option<ExitCode> {
    let mode = std::env::var_os("RUST_ANYTHING_MODE");
    let unit_override = std::env::var_os("RUST_ANYTHING_UNIT_VERSION");
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    dispatch_inner(argv, mode.as_deref(), unit_override.as_deref(), &mut handle)
}

fn dispatch_inner(
    argv: &[OsString],
    mode: Option<&OsStr>,
    unit_override: Option<&OsStr>,
    out: &mut impl Write,
) -> Option<ExitCode> {
    if mode.is_some_and(|v| v == "old") || unit_override.is_some_and(|v| v == "original") {
        return None;
    }
    // Check raw argv (not clap's stripped trailing args) so `evidex -- --version` falls back.
    if argv.len() == 2 && argv[1] == "--version" {
        if let Err(err) = writeln!(out, "evidex {EVIDEX_VERSION}")
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Some(ExitCode::FAILURE);
        }
        return Some(ExitCode::SUCCESS);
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
        assert_eq!(
            dispatch_inner(&args(&["evidex", "--version"]), None, None, &mut buf),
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
            assert_eq!(dispatch_inner(&args(case), None, None, &mut out), None);
            assert!(out.is_empty());
        }
    }

    #[test]
    fn respects_fallback_env_and_broken_pipe() {
        let mut buf = Vec::new();
        assert_eq!(
            dispatch_inner(
                &args(&["evidex", "--version"]),
                Some(OsStr::new("old")),
                None,
                &mut buf
            ),
            None
        );
        assert_eq!(
            dispatch_inner(
                &args(&["evidex", "--version"]),
                None,
                Some(OsStr::new("original")),
                &mut buf
            ),
            None
        );
        assert!(buf.is_empty());

        let mut pipe = BrokenPipeWriter;
        assert_eq!(
            dispatch_inner(&args(&["evidex", "--version"]), None, None, &mut pipe),
            Some(ExitCode::SUCCESS)
        );
    }
}
