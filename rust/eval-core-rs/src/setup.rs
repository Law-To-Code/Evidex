//! Setup helpers (`evidex get-opa` and `evidex doctor`), mirroring `src/evidex/setup.py`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::EVIDEX_VERSION;
use crate::evaluate::{find_opa, opa_version};
use crate::packs::{CURRENT, load_pack, other_versions, pack_currency};

pub const OPA_VERSION: &str = "1.4.2";

pub fn opa_url(version: &str, asset: &str) -> String {
    format!("https://github.com/open-policy-agent/opa/releases/download/v{version}/{asset}")
}

pub fn pinned_opa_sha256(asset: &str) -> Option<&'static str> {
    match asset {
        "opa_linux_amd64_static" => {
            Some("2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f")
        }
        "opa_linux_arm64_static" => {
            Some("facd6a9ea375c6299701f86b90b470e52305c5726c4f136e2980fa6123ae9613")
        }
        "opa_darwin_amd64" => {
            Some("5509df39af8bbfb6518f05c7f32966ffc19e6af9f4657ca2fb30405d6256ff7c")
        }
        "opa_darwin_arm64_static" => {
            Some("e6cc4a691625958c3ad315eac8a51838ab8a1c13372777736342021fbc6b8cc3")
        }
        "opa_windows_amd64.exe" => {
            Some("9c047d572dceebaf54c540c16ddf8c811504b9d511b6ce00287ae8933508aa56")
        }
        _ => None,
    }
}

pub fn evidex_home() -> PathBuf {
    if let Some(h) = env::var_os("EVIDEX_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(h);
    }
    if let Some(home) = env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home).join(".evidex");
    }
    if let Some(home) = env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(home).join(".evidex");
    }
    PathBuf::from(".evidex")
}

pub fn opa_install_path() -> PathBuf {
    let exe = if cfg!(windows) { "opa.exe" } else { "opa" };
    evidex_home().join("bin").join(exe)
}

pub fn opa_asset(system: Option<&str>, machine: Option<&str>) -> Result<&'static str, String> {
    let sys = system.unwrap_or(env::consts::OS).to_lowercase();
    let sys_norm = match sys.as_str() {
        "macos" => "darwin",
        other => other,
    };
    let raw_mach = machine.unwrap_or(env::consts::ARCH).to_lowercase();
    let mach_norm = match raw_mach.as_str() {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        other => other,
    };
    match (sys_norm, mach_norm) {
        ("linux", "amd64") => Ok("opa_linux_amd64_static"),
        ("linux", "arm64") => Ok("opa_linux_arm64_static"),
        ("darwin", "amd64") => Ok("opa_darwin_amd64"),
        ("darwin", "arm64") => Ok("opa_darwin_arm64_static"),
        ("windows", "amd64") => Ok("opa_windows_amd64.exe"),
        _ => Err(format!(
            "There is no ready-made OPA download for this computer ({sys_norm}, {mach_norm}). Install OPA 1.x yourself (see docs/installation.md) and pass --opa PATH or set EVIDEX_OPA."
        )),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn download_opa_with<F>(
    dest: Option<&Path>,
    version: &str,
    asset: Option<&str>,
    mut fetch: F,
) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Result<Vec<u8>, String>,
{
    let asset = match asset {
        Some(a) => a,
        None => opa_asset(None, None)?,
    };
    let dest = dest.map(Path::to_path_buf).unwrap_or_else(opa_install_path);
    let url = opa_url(version, asset);
    let sum_url = format!("{url}.sha256");
    let sum_bytes = fetch(&sum_url).map_err(|e| {
        format!(
            "Could not download OPA from {url}: {e}. Check your internet connection, or download that file yourself and pass --opa PATH."
        )
    })?;
    let expected = String::from_utf8_lossy(&sum_bytes)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    let binary = fetch(&url).map_err(|e| {
        format!(
            "Could not download OPA from {url}: {e}. Check your internet connection, or download that file yourself and pass --opa PATH."
        )
    })?;
    let actual = sha256_hex(&binary);
    let valid_hex = expected.len() == 64
        && expected
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let pinned_ok = if version == OPA_VERSION {
        pinned_opa_sha256(asset).is_none_or(|k| k == actual)
    } else {
        true
    };
    if !valid_hex || actual != expected || !pinned_ok {
        return Err(
            "The downloaded OPA file does not match the checksum OPA published, so it was not saved. Try again later, or download it yourself.".to_string(),
        );
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let tmp = parent.join(format!(
        ".opa.tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut file = opts.open(&tmp).map_err(|e| e.to_string())?;
    {
        use std::io::Write as _;
        if let Err(e) = file.write_all(&binary) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&tmp) {
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            let _ = fs::set_permissions(&tmp, perms);
        }
    }
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })?;
    Ok(dest)
}

fn candidate_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..5 {
            if let Some(p) = cur {
                roots.push(p.to_path_buf());
                cur = p.parent();
            } else {
                break;
            }
        }
    }
    let compile_root = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    roots.push(compile_root);
    roots
}

pub fn repo_root() -> Option<PathBuf> {
    candidate_roots()
        .into_iter()
        .find(|r| r.join("packs").join("eu-gdpr.yaml").is_file())
}

pub fn packs_dir() -> Option<PathBuf> {
    if let Some(r) = repo_root() {
        return Some(r.join("packs"));
    }
    for r in candidate_roots() {
        let b = r.join("src").join("evidex").join("data").join("packs");
        if b.join("eu-gdpr.yaml").is_file() {
            return Some(b);
        }
    }
    None
}

pub fn hireflow_dir() -> Option<PathBuf> {
    if let Some(r) = repo_root() {
        let hf = r.join("benchmark").join("hireflow");
        if hf.join("cases.yaml").is_file() {
            return Some(hf);
        }
    }
    for r in candidate_roots() {
        let b = r.join("src").join("evidex").join("data").join("hireflow");
        if b.join("cases.yaml").is_file() {
            return Some(b);
        }
    }
    None
}

pub fn default_pack() -> Option<PathBuf> {
    packs_dir().map(|d| d.join("eu-gdpr.yaml"))
}

pub struct DoctorCheck {
    pub name: String,
    pub status: &'static str, // "ok" | "missing" | "optional" | "warning" | "note"
    pub is_missing: bool,
    pub detail: String,
    pub fix: String,
}

pub fn doctor_checks(opa: Option<&str>, max_source_age: Option<i64>) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    checks.push(DoctorCheck {
        name: "evidex".to_string(),
        status: "ok",
        is_missing: false,
        detail: format!("{EVIDEX_VERSION} (native Rust)"),
        fix: String::new(),
    });
    let pack = default_pack();
    checks.push(DoctorCheck {
        name: "GDPR rule pack".to_string(),
        status: if pack.is_some() { "ok" } else { "missing" },
        is_missing: pack.is_none(),
        detail: pack
            .as_ref()
            .map_or_else(|| "not found".to_string(), |p| p.display().to_string()),
        fix:
            "Reinstall Evidex (the rule pack comes with it), or pass --pack with a rule pack file."
                .to_string(),
    });
    if let Some(pack_path) = &pack {
        checks.push(currency_check(pack_path, max_source_age));
    }
    match find_opa(opa) {
        Err(_) => checks.push(DoctorCheck {
            name: "OPA (runs the rules)".to_string(),
            status: "missing",
            is_missing: true,
            detail: "not found".to_string(),
            fix: "Run `evidex get-opa` to download it.".to_string(),
        }),
        Ok(binary) => {
            let ver = opa_version(&binary);
            let good = ver
                .as_deref()
                .is_some_and(|v| v.split('.').next() == Some("1"));
            checks.push(DoctorCheck {
                name: "OPA (runs the rules)".to_string(),
                status: if good { "ok" } else { "missing" },
                is_missing: !good,
                detail: format!(
                    "{} at {}",
                    ver.as_deref().unwrap_or("does not run"),
                    binary.display()
                ),
                fix: format!(
                    "This tool needs OPA 1.x. Run `evidex get-opa` to download OPA {OPA_VERSION}."
                ),
            });
        }
    }
    checks.push(DoctorCheck {
        name: "Presidio".to_string(),
        status: "optional",
        is_missing: false,
        detail: "not built in (use --detector patterns)".to_string(),
        fix: "Only needed for `--detector presidio`; the native Rust binary uses the built-in pattern detector."
            .to_string(),
    });
    checks.push(DoctorCheck {
        name: "PostgreSQL driver".to_string(),
        status: "ok",
        is_missing: false,
        detail: "built in (native Rust)".to_string(),
        fix: String::new(),
    });
    checks.push(DoctorCheck {
        name: "Signing (ed25519)".to_string(),
        status: "ok",
        is_missing: false,
        detail: "built in (native Rust)".to_string(),
        fix: String::new(),
    });
    checks.push(lexproof_check());
    checks
}

fn is_lexproof_dir(candidate: &Path) -> bool {
    let is_sym = fs::symlink_metadata(candidate)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    !is_sym && candidate.is_dir() && candidate.join("release.json").is_file()
}

fn find_lexproof_dir_for(env_dir: Option<&std::ffi::OsStr>, cwd: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = env_dir.filter(|s| !s.is_empty()) {
        let candidate = PathBuf::from(dir);
        return is_lexproof_dir(&candidate).then_some(candidate);
    }
    if let Some(cwd) = cwd {
        for name in ["lexproof-eu-gdpr", "lexproof"] {
            let candidate = cwd.join(name);
            if is_lexproof_dir(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn find_lexproof_dir() -> Option<PathBuf> {
    let env_dir = env::var_os("EVIDEX_LEXPROOF_DIR");
    let cwd = env::current_dir().ok();
    find_lexproof_dir_for(env_dir.as_deref(), cwd.as_deref())
}

fn lexproof_check_for(env_dir: Option<&std::ffi::OsStr>, cwd: Option<&Path>) -> DoctorCheck {
    let name = "Lexproof records".to_string();
    let env_set = env_dir.filter(|s| !s.is_empty());
    let Some(folder) = find_lexproof_dir_for(env_set, cwd) else {
        if let Some(dir) = env_set {
            return DoctorCheck {
                name,
                status: "invalid",
                is_missing: true,
                detail: format!(
                    "EVIDEX_LEXPROOF_DIR={} is missing or has no release.json",
                    Path::new(dir).display()
                ),
                fix: "Point EVIDEX_LEXPROOF_DIR at a Lexproof release directory, or unset it."
                    .to_string(),
            };
        }
        return DoctorCheck {
            name,
            status: "optional",
            is_missing: false,
            detail: "no Lexproof records".to_string(),
            fix:
                "Optional: run `evidex lexproof export --source-file FILE --out lexproof-eu-gdpr`."
                    .to_string(),
        };
    };
    let now = validation_rs::bundle::utc_now_rfc3339();
    let info = validation_rs::bundle::verify_lexproof_dir(
        &folder,
        Some(&now),
        Some(validation_rs::bundle::DEFAULT_MAX_CURRENCY_DAYS),
    );
    let signers = if info.signers.is_empty() {
        "none".to_string()
    } else {
        info.signers.join(", ")
    };
    let release_id = info.release_id.as_deref().unwrap_or("unknown");
    let detail = format!(
        "{}: release {release_id}; verdict {}; signers: {signers}",
        folder.display(),
        info.status
    );
    match info.status.as_str() {
        "verified" => DoctorCheck {
            name,
            status: "ok",
            is_missing: false,
            detail,
            fix: String::new(),
        },
        "verified_with_warnings" => DoctorCheck {
            name,
            status: "warning",
            is_missing: false,
            detail,
            fix: "Run `lexproof pack verify <dir>` to see the warnings.".to_string(),
        },
        "invalid" => DoctorCheck {
            name,
            status: "invalid",
            is_missing: true,
            detail,
            fix: "Run `lexproof pack verify <dir>` to see what failed.".to_string(),
        },
        _ => {
            let extra = if info.detail.is_empty() {
                "not checked"
            } else {
                info.detail.as_str()
            };
            DoctorCheck {
                name,
                status: "warning",
                is_missing: false,
                detail: format!("{detail} ({extra})"),
                fix: "Check that release.json, citations.json, reviews.json and keys.json are readable."
                    .to_string(),
            }
        }
    }
}

fn currency_check(pack_path: &Path, max_source_age: Option<i64>) -> DoctorCheck {
    let name = "GDPR rule pack up to date".to_string();
    let pack = match load_pack(pack_path) {
        Ok(p) => p,
        Err(e) => {
            return DoctorCheck {
                name,
                status: "missing",
                is_missing: true,
                detail: format!("the pack does not load: {e}"),
                fix: String::new(),
            };
        }
    };
    let cur = pack_currency(
        &pack,
        record_files_rs::date::today(),
        max_source_age,
        &other_versions(pack_path),
    );
    let status = cur.get("status").and_then(Value::as_str).unwrap_or("");
    if status == CURRENT {
        let read = cur
            .get("newest_source_read_on")
            .and_then(Value::as_str)
            .unwrap_or("");
        let days = cur
            .get("max_source_age_days")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        return DoctorCheck {
            name,
            status: "ok",
            is_missing: false,
            detail: format!("law text read on {read}; check again within {days} days of that"),
            fix: String::new(),
        };
    }
    let out_of_date = status == "out_of_date";
    let msgs: Vec<&str> = cur
        .get("warnings")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|w| w.get("message").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let _ = json!(null_placeholder());
    DoctorCheck {
        name,
        status: if out_of_date { "warning" } else { "note" },
        is_missing: false,
        detail: msgs.join(" "),
        fix: if out_of_date {
            "The pack still runs, and every report shows this warning. See docs/pack-currency.md."
                .to_string()
        } else {
            "Nothing to fix now: every report lists this note. See docs/pack-currency.md."
                .to_string()
        },
    }
}

fn null_placeholder() -> Value {
    Value::Null
}

pub fn lexproof_check() -> DoctorCheck {
    let env_dir = env::var_os("EVIDEX_LEXPROOF_DIR");
    let cwd = env::current_dir().ok();
    lexproof_check_for(env_dir.as_deref(), cwd.as_deref())
}

#[cfg(test)]
mod lexproof_setup_tests {
    use super::*;

    #[test]
    fn explicit_env_dir_does_not_fall_through_to_cwd_default() {
        let dir = std::env::temp_dir().join(format!(
            "evidex-setup-lp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let default_lp = dir.join("lexproof-eu-gdpr");
        fs::create_dir_all(&default_lp).unwrap();
        fs::write(default_lp.join("release.json"), "{}").unwrap();
        let missing = dir.join("does-not-exist");

        let check = lexproof_check_for(Some(missing.as_os_str()), Some(&dir));
        assert_eq!(check.status, "invalid");
        assert!(check.is_missing);
        assert!(check.detail.contains("EVIDEX_LEXPROOF_DIR="));
        assert!(!check.detail.contains("lexproof-eu-gdpr"));

        let fallback = lexproof_check_for(None, Some(&dir));
        assert!(fallback.detail.contains("lexproof-eu-gdpr"));
        let _ = fs::remove_dir_all(&dir);
    }
}
