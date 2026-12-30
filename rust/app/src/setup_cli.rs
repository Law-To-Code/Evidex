//! Native handlers for `evidex get-opa` and `evidex doctor`.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use eval_core_rs::evaluate::opa_version;
use eval_core_rs::setup::{OPA_VERSION, doctor_checks, download_opa_with};

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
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

fn take_val(tokens: &[String], i: &mut usize, flag: &str) -> Result<Option<String>, String> {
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

#[allow(deprecated)]
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn fetch_https_bytes(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(format!(
            "Refusing to download from an address that is not https: {url}"
        ));
    }
    install_ring_provider();
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut current = url.to_string();
    let mut redirects = 0usize;
    loop {
        if !current.starts_with("https://") {
            return Err(format!(
                "The download was redirected to an address that is not https: {current}"
            ));
        }
        let resp = agent
            .get(&current)
            .config()
            .max_redirects(0)
            .build()
            .call()
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects >= 5 {
                return Err("too many redirects".to_string());
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirect without Location header".to_string())?;
            if !loc.starts_with("https://") {
                return Err(format!(
                    "The download was redirected to an address that is not https: {loc}"
                ));
            }
            current = loc.to_string();
            redirects += 1;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}"));
        }
        let mut bytes = Vec::new();
        resp.into_body()
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        return Ok(bytes);
    }
}

pub fn run_get_opa(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("get-opa: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut to: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        match take_val(&tokens, &mut i, "--to") {
            Ok(Some(v)) => to = Some(v),
            Ok(None) => {
                let _ = write_line(
                    err,
                    &format!(
                        "evidex get-opa: error: unrecognized arguments: {}",
                        tokens[i]
                    ),
                );
                return ExitCode::from(2);
            }
            Err(e) => {
                let _ = write_line(err, &format!("evidex get-opa: error: {e}"));
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let _ = write_line(
        out,
        &format!("Downloading OPA {OPA_VERSION} from GitHub..."),
    );
    let dest = to.as_deref().map(Path::new);
    let path = match download_opa_with(dest, OPA_VERSION, None, fetch_https_bytes) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_line(err, &format!("get-opa: {e}"));
            return ExitCode::from(1);
        }
    };
    let Some(version) = opa_version(&path) else {
        let _ = write_line(
            err,
            &format!(
                "get-opa: saved {}, but it does not run on this computer.",
                path.display()
            ),
        );
        return ExitCode::from(1);
    };
    let _ = write_line(
        out,
        &format!(
            "Saved OPA {version} to {} and checked its checksum.",
            path.display()
        ),
    );
    if to.is_some() {
        let _ = write_line(
            out,
            &format!(
                "Pass --opa {} or set EVIDEX_OPA={} so Evidex can find it.",
                path.display(),
                path.display()
            ),
        );
    }
    let _ = write_line(out, "Next: run `evidex doctor`.");
    ExitCode::SUCCESS
}

fn parse_days(value: &str) -> Result<i64, String> {
    let days: i64 = value.parse().map_err(|_| {
        format!(
            "give a whole number of days, not {}",
            yaml_rs::py::py_repr_str(value)
        )
    })?;
    if days < 1 {
        return Err("give at least 1 day".to_string());
    }
    Ok(days)
}

pub fn run_doctor(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("doctor: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut opa: Option<String> = None;
    let mut max_source_age: Option<i64> = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some(v) = match take_val(&tokens, &mut i, "--opa") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex doctor: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            opa = Some(v);
        } else if let Some(v) = match take_val(&tokens, &mut i, "--max-source-age") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex doctor: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            match parse_days(&v) {
                Ok(d) => max_source_age = Some(d),
                Err(e) => {
                    let _ = write_line(
                        err,
                        &format!("evidex doctor: error: argument --max-source-age: {e}"),
                    );
                    return ExitCode::from(2);
                }
            }
        } else {
            let _ = write_line(
                err,
                &format!(
                    "evidex doctor: error: unrecognized arguments: {}",
                    tokens[i]
                ),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let checks = doctor_checks(opa.as_deref(), max_source_age);
    let mut any_missing = false;
    for c in &checks {
        let _ = write_line(out, &format!("[{:>8}] {}: {}", c.status, c.name, c.detail));
        if c.status != "ok" && !c.fix.is_empty() {
            let _ = write_line(out, &format!("           {}", c.fix));
        }
        if c.is_missing {
            any_missing = true;
        }
    }
    if any_missing {
        let _ = write_line(
            out,
            "\nFix the items marked missing or invalid, then run `evidex doctor` again.",
        );
        ExitCode::from(1)
    } else {
        let _ = write_line(out, "\nAll set. Try `evidex demo` next.");
        ExitCode::SUCCESS
    }
}
