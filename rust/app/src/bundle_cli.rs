//! Native handlers for `evidex bundle` and `evidex keygen`.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use eval_core_rs::bundle::{BundleRequest, RECORD_ROLES, make_bundle, make_keys};
use eval_core_rs::setup::default_pack;
use serde_json::Value;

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

fn take_opt(tokens: &[String], i: &mut usize, flag: &str) -> Result<Option<String>, String> {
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

pub fn run_keygen(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("keygen: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut out_path = String::from("evidex-key");
    let mut passphrase = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--passphrase" {
            passphrase = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "-o") {
            Ok(Some(v)) => Some(v),
            Ok(None) => match take_opt(&tokens, &mut i, "--out") {
                Ok(x) => x,
                Err(e) => {
                    let _ = write_line(err, &format!("evidex keygen: error: {e}"));
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                let _ = write_line(err, &format!("evidex keygen: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            out_path = v;
        } else {
            let _ = write_line(
                err,
                &format!("evidex keygen: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    match make_keys(Path::new(&out_path), passphrase) {
        Ok((priv_p, pub_p, fp)) => {
            let suffix = if passphrase { "" } else { " (no passphrase)" };
            let _ = write_line(
                out,
                &format!(
                    "{}: private key, keep it to yourself{suffix}",
                    priv_p.display()
                ),
            );
            let _ = write_line(
                out,
                &format!("{}: public key, give it to reviewers", pub_p.display()),
            );
            let _ = write_line(out, &format!("key: {fp}"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = write_line(err, &format!("keygen: {e}"));
            ExitCode::from(1)
        }
    }
}

pub fn run_bundle(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("bundle: {e}"));
            return ExitCode::from(2);
        }
    };
    let mut report: Option<PathBuf> = None;
    let mut inventory: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut packs: Vec<PathBuf> = Vec::new();
    let mut answers: Vec<PathBuf> = Vec::new();
    let mut live_records: Vec<PathBuf> = Vec::new();
    let mut records: Vec<(String, PathBuf)> = Vec::new();
    let mut bundle_seq: Option<u64> = None;
    let mut include_pack_currency_digest = false;
    let mut lexproof: Option<PathBuf> = None;

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        let mut matched = false;
        if tok == "--pack-currency-digest" {
            if include_pack_currency_digest {
                let _ = write_line(
                    err,
                    "evidex bundle: error: duplicate --pack-currency-digest",
                );
                return ExitCode::from(2);
            }
            include_pack_currency_digest = true;
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--bundle-seq") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            if bundle_seq.is_some() {
                let _ = write_line(err, "evidex bundle: error: duplicate --bundle-seq");
                return ExitCode::from(2);
            }
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                let _ = write_line(
                    err,
                    "evidex bundle: error: --bundle-seq must be a positive integer (>= 1)",
                );
                return ExitCode::from(2);
            }
            let Ok(n) = v.parse::<u64>() else {
                let _ = write_line(err, "evidex bundle: error: --bundle-seq is out of range");
                return ExitCode::from(2);
            };
            if n == 0 {
                let _ = write_line(
                    err,
                    "evidex bundle: error: --bundle-seq must be a positive integer (>= 1)",
                );
                return ExitCode::from(2);
            }
            bundle_seq = Some(n);
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--report") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            report = Some(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--inventory") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            inventory = Some(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--answers") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            answers.push(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--pack") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            packs.push(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--live-record") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            live_records.push(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--key") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            key = Some(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "--lexproof") {
            Ok(x) => x,
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            if lexproof.is_some() {
                let _ = write_line(err, "evidex bundle: error: duplicate --lexproof");
                return ExitCode::from(2);
            }
            lexproof = Some(PathBuf::from(v));
            matched = true;
        } else if let Some(v) = match take_opt(&tokens, &mut i, "-o") {
            Ok(Some(v)) => Some(v),
            Ok(None) => match take_opt(&tokens, &mut i, "--out") {
                Ok(x) => x,
                Err(e) => {
                    let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                return ExitCode::from(2);
            }
        } {
            out_dir = Some(PathBuf::from(v));
            matched = true;
        } else {
            for &role in RECORD_ROLES {
                let flag = format!("--{role}");
                match take_opt(&tokens, &mut i, &flag) {
                    Ok(Some(v)) => {
                        records.push((role.to_string(), PathBuf::from(v)));
                        matched = true;
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = write_line(err, &format!("evidex bundle: error: {e}"));
                        return ExitCode::from(2);
                    }
                }
            }
        }
        if !matched {
            let _ = write_line(
                err,
                &format!("evidex bundle: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }

    let (Some(report), Some(inventory), Some(out_dir)) = (report, inventory, out_dir) else {
        let _ = write_line(
            err,
            "evidex bundle: error: the following arguments are required: --report, --inventory, -o/--out",
        );
        return ExitCode::from(2);
    };
    if packs.is_empty() {
        match default_pack() {
            Some(p) => packs.push(p),
            None => {
                let _ = write_line(
                    err,
                    "bundle: no rule pack given, and none came with this install. Pass --pack FILE, for example --pack packs/eu-gdpr.yaml.",
                );
                return ExitCode::from(1);
            }
        }
    }
    let has_key = key.is_some();
    let req = BundleRequest {
        out_dir: &out_dir,
        report: &report,
        inventory: &inventory,
        packs: &packs,
        answers: &answers,
        key: key.as_deref(),
        signer: None,
        made_on: None,
        live_records: &live_records,
        records: &records,
        bundle_seq,
        include_pack_currency_digest,
        lexproof: lexproof.as_deref(),
    };
    match make_bundle(&req) {
        Ok(m) => {
            let files_n = m.get("files").and_then(Value::as_array).map_or(0, Vec::len);
            let conf_n = m
                .get("confirmations")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let open_n = m
                .get("facts_not_confirmed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let signed_word = if has_key { "signed" } else { "not signed" };
            let _ = write_line(
                out,
                &format!(
                    "{}: {files_n} file(s) hashed; {conf_n} fact(s) confirmed by a person, {open_n} not yet; {signed_word}",
                    out_dir.display()
                ),
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = write_line(err, &format!("bundle: {e}"));
            ExitCode::from(1)
        }
    }
}
