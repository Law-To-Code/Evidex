//! Evidence-bundle verification mirroring verify_bundle in src/evidex/bundle.py.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use yaml_rs::py::{canonical_bytes, py_path, py_repr, py_strip};

pub const FORMAT: &str = "evidex-bundle/1";
pub const FORMAT_V2: &str = "evidex-bundle/2";
pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.sig";
pub const MAX_AGE_DAYS_LIMIT: u64 = 36_500;
pub const SIG_DOMAIN_PREFIX_V2: &[u8] = b"evidex-bundle/sig/v2\0";
pub const HYBRID_PQ_RESERVED_ALGORITHMS: &[&str] = &["ed25519+ml-dsa-65"];
pub const ROLES: &[&str] = &[
    "report",
    "inventory",
    "answers",
    "pack",
    "rules",
    "live",
    "acceptances",
    "plan",
    "incident",
    "duties",
    "history",
    "imports",
    "signoff",
    "crosswalk",
    "retention",
    "lexproof",
];

#[derive(Debug, Default, Clone)]
pub struct VerifyOptions<'a> {
    pub public_key: Option<&'a Path>,
    /// Maximum allowed age in days, comparing signer-claimed `made_on` against the local UTC clock.
    pub max_age_days: Option<u64>,
    /// Expected tip hash (`sha256:<64 lowercase hex>`) of the bundle's history chain, supplied externally.
    pub expect_history_tip: Option<&'a str>,
    /// Require a valid `lexproof/` release directory (hashes and `release.json` consistency).
    pub require_lexproof: bool,
    /// Deterministic local UTC date override `(year, month, day)` for unit tests only.
    pub today_override: Option<(i32, u32, u32)>,
}

pub const DEFAULT_MAX_CURRENCY_DAYS: i64 = 180;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexproofCheckSummary {
    pub name: String,
    pub status: String,
    pub messages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexproofReport {
    pub status: String,
    pub release_id: Option<String>,
    pub signers: Vec<String>,
    pub detail: String,
    pub checks: Vec<LexproofCheckSummary>,
}

#[derive(Debug, Default)]
pub struct Verification {
    pub ok: bool,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
    pub signed: bool,
    pub signature_checked: bool,
    pub lexproof: Option<LexproofReport>,
}

impl Verification {
    fn new() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    fn fail(&mut self, text: String) {
        self.ok = false;
        self.problems.push(text);
    }
}

const MAX_DOCUMENT_BYTES: u64 = 20_000_000;
const MAX_SYMLINK_DEPTH: usize = 64;

pub enum VerifyOutcome {
    Checked(Verification),
    /// Human-readable error message for unreadable/malformed manifest, key, or IO failure.
    Error(String),
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        use std::io::Read as _;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let digest = hash.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn legacy_sha256(data: &Value) -> String {
    fn write(value: &Value, out: &mut String) {
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => {
                if n.is_f64() {
                    out.push_str(&yaml_rs::py::py_float(n.as_f64().unwrap_or(0.0)));
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Value::String(s) => {
                // Python json.dumps default ensure_ascii=True.
                out.push_str(&yaml_rs::py::json_quote(s, true));
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                for (i, key) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&yaml_rs::py::json_quote(key, true));
                    out.push_str(": ");
                    write(&map[*key], out);
                }
                out.push('}');
            }
        }
    }
    let mut text = String::new();
    write(data, &mut text);
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::from("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha256_of(data: &Value) -> String {
    let digest = Sha256::digest(canonical_bytes(data));
    let mut out = String::from("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn inventory_hash_matches(inv: &Value, recorded: &str) -> bool {
    recorded == sha256_of(inv) || recorded == legacy_sha256(inv)
}

/// Returns true iff `s` is `"sha256:"` followed by exactly 64 lowercase ASCII hex digits.
pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Domain-separated signing message for future non-legacy signature schemes
/// (for example hybrid PQ schemes such as `"ed25519+ml-dsa-65"`).
/// Uses a 4-byte big-endian length prefix for `algorithm` to prevent delimiter collisions.
/// Legacy `"ed25519"` continues to sign raw `canonical_bytes(manifest)` for
/// byte-for-byte compatibility with existing bundles.
pub fn domain_separated_message(algorithm: &str, canonical_manifest: &[u8]) -> Vec<u8> {
    let alg_bytes = algorithm.as_bytes();
    let alg_len = u32::try_from(alg_bytes.len()).unwrap_or(u32::MAX);
    let mut msg = Vec::with_capacity(
        SIG_DOMAIN_PREFIX_V2.len() + 4 + alg_bytes.len() + canonical_manifest.len(),
    );
    msg.extend_from_slice(SIG_DOMAIN_PREFIX_V2);
    msg.extend_from_slice(&alg_len.to_be_bytes());
    msg.extend_from_slice(alg_bytes);
    msg.extend_from_slice(canonical_manifest);
    msg
}

/// Compute a Lexproof release ID using RFC 8785 JCS via `lexproof-core`:
/// lowercase hex SHA-256 of JCS(`release.json` with top-level `"signature"` removed).
pub fn compute_lexproof_release_id(release_doc: &Value) -> Option<String> {
    release_doc.as_object()?;
    let bytes = lexproof_core::canonical_without_signature(release_doc).ok()?;
    Some(lexproof_core::sha256_hex(&bytes))
}

/// Format current UTC time as `YYYY-MM-DDTHH:MM:SSZ` for Lexproof currency staleness checks.
pub fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Verify a Lexproof release directory offline using `lexproof_core::verify_dir` / `verify_dir_at`.
pub fn verify_lexproof_dir(
    dir: &Path,
    now: Option<&str>,
    max_currency_days: Option<i64>,
) -> LexproofReport {
    let verdict = match (now, max_currency_days) {
        (Some(_), Some(_)) => lexproof_core::verify_dir_at(dir, now, max_currency_days),
        _ => lexproof_core::verify_dir(dir),
    };
    let verdict = match verdict {
        Ok(v) => v,
        Err(e) => {
            return LexproofReport {
                status: "error".into(),
                release_id: None,
                signers: Vec::new(),
                detail: e.to_string(),
                checks: Vec::new(),
            };
        }
    };
    let status = match verdict.status {
        lexproof_core::VerdictStatus::Verified => "verified",
        lexproof_core::VerdictStatus::VerifiedWithWarnings => "verified_with_warnings",
        lexproof_core::VerdictStatus::Invalid => "invalid",
    }
    .to_string();
    let checks: Vec<LexproofCheckSummary> = verdict
        .checks
        .iter()
        .map(|c| LexproofCheckSummary {
            name: c.name.clone(),
            status: match c.status {
                lexproof_core::CheckStatus::Pass => "pass",
                lexproof_core::CheckStatus::Warn => "warn",
                lexproof_core::CheckStatus::Fail => "fail",
            }
            .to_string(),
            messages: c.messages.clone(),
        })
        .collect();
    let signers = collect_approved_signers(dir);
    let detail = if status == "invalid" {
        let fails: Vec<String> = checks
            .iter()
            .filter(|c| c.status == "fail")
            .map(|c| {
                let msgs = c.messages.join("; ");
                if msgs.is_empty() {
                    c.name.clone()
                } else {
                    format!("{}: {msgs}", c.name)
                }
            })
            .collect();
        let joined = fails.join("; ");
        let trimmed: String = joined.chars().take(500).collect();
        if trimmed.is_empty() {
            "the release did not verify".into()
        } else {
            trimmed
        }
    } else if status == "verified_with_warnings" {
        let warns: Vec<String> = checks
            .iter()
            .filter(|c| c.status == "warn")
            .map(|c| {
                let msgs = c.messages.join("; ");
                if msgs.is_empty() {
                    c.name.clone()
                } else {
                    format!("{}: {msgs}", c.name)
                }
            })
            .collect();
        warns.join("; ").chars().take(500).collect()
    } else {
        String::new()
    };
    LexproofReport {
        status,
        release_id: verdict.release_id,
        signers,
        detail,
        checks,
    }
}

fn collect_approved_signers(dir: &Path) -> Vec<String> {
    let Ok(bundle) = lexproof_core::load_release_dir(dir) else {
        return Vec::new();
    };
    let mut signers = Vec::new();
    for review in &bundle.reviews {
        if !review.decision.is_approval() {
            continue;
        }
        let name = review.reviewer.name.trim();
        if !name.is_empty() && !signers.iter().any(|s: &String| s == name) {
            signers.push(name.to_string());
        }
    }
    signers
}

/// One plain line reporting the Lexproof verdict, release id, and signers.
pub fn format_lexproof_verdict_line(info: &LexproofReport) -> String {
    let signers = if info.signers.is_empty() {
        "none".to_string()
    } else {
        info.signers.join(", ")
    };
    let release_id = info.release_id.as_deref().unwrap_or("unknown");
    let head = match info.status.as_str() {
        "verified" => "verified",
        "verified_with_warnings" => "verified with warnings",
        "invalid" => "INVALID",
        "skipped" => "skipped",
        _ => "could not verify",
    };
    let mut line = format!("lexproof: {head}; release {release_id}; signers: {signers}");
    if info.status != "verified" && !info.detail.is_empty() {
        line.push_str("; ");
        line.push_str(&info.detail);
    }
    line
}

fn pack_currency_digest_from_docs(pack_docs: &[(String, Value)]) -> Result<String, String> {
    if pack_docs.is_empty() {
        return Err("pack_currency_digest requires at least one rule pack".into());
    }
    let mut rows: Vec<(String, String, Value)> = Vec::with_capacity(pack_docs.len());
    for (file_sha, doc) in pack_docs {
        if !is_valid_sha256_digest(file_sha) {
            return Err(format!("invalid pack sha256 digest: {file_sha}"));
        }
        let meta = doc.get("pack").and_then(Value::as_object);
        let id = meta
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let field = |k: &str| meta.and_then(|m| m.get(k)).cloned().unwrap_or(Value::Null);
        let row = serde_json::json!({
            "id": id,
            "sha256": file_sha,
            "effective_from": field("effective_from"),
            "effective_to": field("effective_to"),
            "law_status": field("law_status"),
            "known_changes": field("known_changes"),
            "sign_off": field("sign_off"),
        });
        rows.push((id, file_sha.clone(), row));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let arr: Vec<Value> = rows.into_iter().map(|(_, _, v)| v).collect();
    Ok(sha256_of(&Value::Array(arr)))
}

/// Deterministically compute `pack_currency_digest` over sorted rule-pack currency metadata
/// and file SHA-256 hashes. Each element in `pack_entries` is `(file_sha256, path_to_pack_yaml)`.
pub fn compute_pack_currency_digest(pack_entries: &[(String, PathBuf)]) -> Result<String, String> {
    if pack_entries.is_empty() {
        return Err("pack_currency_digest requires at least one rule pack".into());
    }
    let mut docs: Vec<(String, Value)> = Vec::with_capacity(pack_entries.len());
    for (file_sha, path) in pack_entries {
        if !is_valid_sha256_digest(file_sha) {
            return Err(format!("invalid pack sha256 digest: {file_sha}"));
        }
        if fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!("{}: symlink not allowed", path.display()));
        }
        let doc = yaml_rs::load_document(path).map_err(|e| format!("{}: {e}", path.display()))?;
        docs.push((file_sha.clone(), doc));
    }
    pack_currency_digest_from_docs(&docs)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Strict `YYYY-MM-DD` parser (exact 10 ASCII bytes, valid calendar date).
pub fn parse_iso_date(s: &str) -> Option<(i32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |slice: &[u8]| -> Option<u32> {
        if !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse().ok()
    };
    let year = i32::try_from(digits(&b[0..4])?).ok()?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

/// Howard Hinnant's civil-to-days conversion (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil conversion from days since 1970-01-01.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

fn today_utc_date() -> (i32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    civil_from_days(secs.div_euclid(86_400))
}

fn parse_strict_positive_u64(val: &Value) -> Option<u64> {
    let num = val.as_number()?;
    let n = num.as_u64()?;
    // Reject floats like 1.0 (arbitrary_precision preserves them as non-u64 or strings).
    if num.to_string().contains(['.', 'e', 'E']) || n == 0 {
        return None;
    }
    Some(n)
}

fn manifest_problem(manifest: &Value) -> Option<String> {
    let Some(obj) = manifest.as_object() else {
        return Some(format!("{MANIFEST} is not a JSON object"));
    };
    let fmt = obj.get("format").and_then(Value::as_str);
    if fmt != Some(FORMAT) && fmt != Some(FORMAT_V2) {
        return Some(format!(
            "unknown bundle format {}",
            py_repr(obj.get("format").unwrap_or(&Value::Null))
        ));
    }
    let Some(files) = obj.get("files").and_then(Value::as_array) else {
        return Some(format!("{MANIFEST} has no usable list of files"));
    };
    if files.iter().any(|e| {
        !e.as_object().is_some_and(|eo| {
            eo.get("name").is_some_and(Value::is_string)
                && eo.get("sha256").is_some_and(Value::is_string)
        })
    }) {
        return Some(format!("{MANIFEST} has no usable list of files"));
    }
    if !obj
        .get("report")
        .and_then(Value::as_object)
        .is_some_and(|r| r.get("inventory_hash").is_some_and(Value::is_string))
    {
        return Some(format!(
            "{MANIFEST} does not record which inventory the report came from"
        ));
    }
    if let Some(seq_val) = obj.get("bundle_seq")
        && parse_strict_positive_u64(seq_val).is_none()
    {
        return Some("bundle_seq must be a positive integer (>= 1)".into());
    }
    if let Some(pcd_val) = obj.get("pack_currency_digest")
        && !pcd_val.as_str().is_some_and(is_valid_sha256_digest)
    {
        return Some("pack_currency_digest must be a sha256:<64 lowercase hex> digest".into());
    }
    None
}

fn resolve_root(path: &Path) -> PathBuf {
    let normalized = py_path(path);
    let abs = if normalized.is_absolute() {
        normalized
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(normalized)
    };
    fs::canonicalize(&abs).unwrap_or(abs)
}

fn resolve_with_symlinks(path: &Path) -> PathBuf {
    let mut visited = std::collections::HashSet::new();
    resolve_with_symlinks_inner(path, &mut visited, 0)
}

fn resolve_with_symlinks_inner(
    path: &Path,
    visited: &mut std::collections::HashSet<PathBuf>,
    depth: usize,
) -> PathBuf {
    if depth >= MAX_SYMLINK_DEPTH || !visited.insert(path.to_path_buf()) {
        return path.to_path_buf();
    }
    if let Ok(resolved) = fs::canonicalize(path) {
        return resolved;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
        && let Ok(target) = fs::read_link(path)
    {
        let next = if target.is_absolute() {
            target
        } else {
            path.parent().unwrap_or(Path::new("/")).join(target)
        };
        return resolve_with_symlinks_inner(&next, visited, depth + 1);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        return resolve_with_symlinks_inner(parent, visited, depth + 1).join(name);
    }
    path.to_path_buf()
}

const MAX_KEY_SIG_BYTES: u64 = 1_000_000;
const MAX_WALK_DEPTH: usize = 64;
const MAX_WALK_ENTRIES: usize = 50_000;

fn read_bounded_utf8_limit(path: &Path, limit: u64) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > limit {
        return Err(format!("exceeds {limit} byte limit"));
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    use std::io::Read as _;
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > limit {
        return Err(format!("exceeds {limit} byte limit"));
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

fn load_public_key(path: &Path) -> Option<[u8; 32]> {
    let text = read_bounded_utf8_limit(path, MAX_KEY_SIG_BYTES).ok()?;
    let mut b64 = String::new();
    let mut inside = false;
    let mut finished = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN PUBLIC KEY-----" {
            inside = true;
            continue;
        }
        if line == "-----END PUBLIC KEY-----" {
            finished = inside;
            break;
        }
        if inside {
            b64.push_str(line);
        }
    }
    if !inside || !finished {
        return None;
    }
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    const PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if der.len() == 44 && der.starts_with(PREFIX) {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&der[12..]);
        Some(raw)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureScheme {
    Ed25519,
    ReservedHybridPq(&'static str),
}

impl SignatureScheme {
    fn parse(alg: &str) -> Result<Self, String> {
        if alg == "ed25519" {
            return Ok(Self::Ed25519);
        }
        if let Some(&reserved) = HYBRID_PQ_RESERVED_ALGORITHMS.iter().find(|&&a| a == alg) {
            return Ok(Self::ReservedHybridPq(reserved));
        }
        Err(format!(
            "unsupported signature algorithm {}",
            py_repr(&Value::String(alg.to_string()))
        ))
    }
}

fn check_signature(
    v: &mut Verification,
    manifest: &Value,
    sig_path: &Path,
    public_key: &Path,
) -> Result<(), String> {
    let Some(block) = manifest.get("signature").and_then(Value::as_object) else {
        v.fail(
            "the signature is incomplete: the manifest and manifest.sig must both be there".into(),
        );
        return Ok(());
    };
    let Some(alg) = block.get("algorithm").and_then(Value::as_str) else {
        v.fail(
            "the signature is incomplete: the manifest and manifest.sig must both be there".into(),
        );
        return Ok(());
    };
    let scheme = match SignatureScheme::parse(alg) {
        Ok(s) => s,
        Err(msg) => {
            v.fail(msg);
            return Ok(());
        }
    };
    if let SignatureScheme::ReservedHybridPq(name) = scheme {
        v.fail(format!(
            "hybrid PQ signature scheme {name} is reserved but not yet enabled; refusing until an audited #![forbid(unsafe_code)] verifier is pinned"
        ));
        return Ok(());
    }
    let raw_key = load_public_key(public_key).ok_or_else(|| {
        format!(
            "{}: not a valid Ed25519 public key PEM file",
            public_key.display()
        )
    })?;
    let public_hex = format!(
        "ed25519:{}",
        raw_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    if !sig_path.is_file() {
        v.fail(
            "the signature is incomplete: the manifest and manifest.sig must both be there".into(),
        );
        return Ok(());
    }
    if block.get("public_key").and_then(Value::as_str) != Some(public_hex.as_str()) {
        v.fail("signed with a different key from the one you trust".into());
        return Ok(());
    }
    let Ok(sig_text) = read_bounded_utf8_limit(sig_path, MAX_KEY_SIG_BYTES) else {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    };
    if !sig_text.is_ascii() {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    }
    let Ok(sig_bytes) =
        base64::engine::general_purpose::STANDARD.decode(py_strip(&sig_text).as_bytes())
    else {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    };
    let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes) else {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    };
    let signature = Signature::from_bytes(&sig_array);
    let key =
        VerifyingKey::from_bytes(&raw_key).map_err(|e| format!("{}: {e}", public_key.display()))?;
    if key.verify(&canonical_bytes(manifest), &signature).is_err() {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    }
    v.signature_checked = true;
    Ok(())
}

fn walk_entries(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    walk_entries_depth(root, 0, out)
}

fn walk_entries_depth(root: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bundle directory nesting exceeds maximum depth",
        ));
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if out.len() >= MAX_WALK_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bundle directory exceeds maximum entry count",
            ));
        }
        let is_dir = fs::symlink_metadata(&path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        out.push(path.clone());
        if is_dir {
            walk_entries_depth(&path, depth + 1, out)?;
        }
    }
    Ok(())
}

pub fn verify_bundle(folder: &Path, public_key: Option<&Path>) -> VerifyOutcome {
    verify_bundle_with_options(
        folder,
        &VerifyOptions {
            public_key,
            ..Default::default()
        },
    )
}

pub fn verify_bundle_with_options(folder: &Path, opts: &VerifyOptions<'_>) -> VerifyOutcome {
    let root = resolve_root(folder);
    let mut v = Verification::new();
    let manifest_path = root.join(MANIFEST);
    let sig_path = root.join(SIGNATURE);
    let is_symlink = |p: &Path| {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    };
    if is_symlink(&manifest_path) || is_symlink(&sig_path) {
        v.fail(format!(
            "{MANIFEST} or {SIGNATURE} is a symlink, not a file in the bundle"
        ));
        return VerifyOutcome::Checked(v);
    }
    if !manifest_path.is_file() {
        return VerifyOutcome::Error(format!("{}: not a regular file", manifest_path.display()));
    }
    let text = match read_bounded_utf8(&manifest_path) {
        Ok(text) => text,
        Err(e) => return VerifyOutcome::Error(format!("{}: {e}", manifest_path.display())),
    };
    let manifest: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(e) => return VerifyOutcome::Error(format!("{MANIFEST}: {e}")),
    };
    if let Some(problem) = manifest_problem(&manifest) {
        v.fail(problem);
        return VerifyOutcome::Checked(v);
    }

    let files = manifest["files"].as_array().cloned().unwrap_or_default();
    for (role, (least, most)) in [
        ("report", (1i64, Some(1i64))),
        ("inventory", (1, Some(1))),
        ("pack", (1, None)),
        ("history", (0, Some(1))),
        ("retention", (0, Some(1))),
        ("duties", (0, Some(1))),
    ] {
        let n = files
            .iter()
            .filter(|e| e.get("role").and_then(Value::as_str) == Some(role))
            .count() as i64;
        if n < least || most.is_some_and(|m| n > m) {
            v.fail(format!(
                "the manifest lists {n} {role} file(s); a bundle has {}",
                if Some(least) == most {
                    format!("exactly {least}")
                } else {
                    format!("at least {least}")
                }
            ));
        }
    }

    let mut listed = std::collections::HashSet::new();
    let expected_pcd = manifest.get("pack_currency_digest").and_then(Value::as_str);
    let mut verified_pack_docs: Vec<(String, Value)> = Vec::new();
    let mut verified_inventory: Option<(String, PathBuf)> = None;
    let mut verified_histories: Vec<PathBuf> = Vec::new();
    let mut verified_lexproof_files: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut pack_failed = false;
    let mut lp_failed = false;
    for entry in &files {
        let Some(eo) = entry.as_object() else {
            continue;
        };
        let name = eo.get("name").and_then(Value::as_str).unwrap_or("");
        let role = eo.get("role").and_then(Value::as_str);
        let path = root.join(name);
        let raw_parts: Vec<&str> = name.split('/').collect();
        let resolved = resolve_with_symlinks(&path);
        let bad = !role.is_some_and(|r| ROLES.contains(&r))
            || !resolved.starts_with(&root)
            || role.is_none_or(|r| raw_parts.first() != Some(&r))
            || raw_parts.iter().any(|p| matches!(*p, ".." | "." | ""))
            || name.contains('\\');
        if bad {
            if role == Some("pack") {
                pack_failed = true;
            }
            if role == Some("lexproof") {
                lp_failed = true;
            }
            v.fail(format!("{name}: not a file this bundle may list"));
            continue;
        }
        if !listed.insert(name.to_string()) {
            if role == Some("pack") {
                pack_failed = true;
            }
            if role == Some("lexproof") {
                lp_failed = true;
            }
            v.fail(format!("{name}: listed more than once in {MANIFEST}"));
            continue;
        }
        if is_symlink(&path) {
            if role == Some("pack") {
                pack_failed = true;
            }
            if role == Some("lexproof") {
                lp_failed = true;
            }
            v.fail(format!(
                "{name}: is a link to another file, not a file in the bundle"
            ));
        } else if !path.is_file() {
            if role == Some("pack") {
                pack_failed = true;
            }
            if role == Some("lexproof") {
                lp_failed = true;
            }
            v.fail(format!("{name}: missing"));
        } else if role == Some("pack") && expected_pcd.is_some() {
            let expected = eo.get("sha256").and_then(Value::as_str).unwrap_or("");
            match read_bounded_utf8(&path) {
                Err(e) => {
                    pack_failed = true;
                    v.fail(format!("{name}: {e}"));
                }
                Ok(raw_text) => {
                    let sum = Sha256::digest(raw_text.as_bytes());
                    let mut digest = String::with_capacity(7 + 64);
                    digest.push_str("sha256:");
                    for byte in sum {
                        use std::fmt::Write as _;
                        let _ = write!(digest, "{byte:02x}");
                    }
                    if digest != expected {
                        pack_failed = true;
                        v.fail(format!("{name}: changed since the bundle was made"));
                    } else {
                        let parsed = if path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                        {
                            serde_json::from_str::<Value>(&raw_text).map_err(|e| e.to_string())
                        } else {
                            yaml_rs::load_yaml(&raw_text).map_err(|e| e.to_string())
                        };
                        match parsed {
                            Ok(doc) => verified_pack_docs.push((digest, doc)),
                            Err(e) => {
                                pack_failed = true;
                                v.fail(format!("pack_currency_digest could not parse {name}: {e}"));
                            }
                        }
                    }
                }
            }
        } else {
            let expected = eo.get("sha256").and_then(Value::as_str).unwrap_or("");
            match sha256_file(&path) {
                Ok(digest) if digest != expected => {
                    if role == Some("pack") {
                        pack_failed = true;
                    }
                    if role == Some("lexproof") {
                        lp_failed = true;
                    }
                    v.fail(format!("{name}: changed since the bundle was made"));
                }
                Err(_) => {
                    if role == Some("pack") {
                        pack_failed = true;
                    }
                    if role == Some("lexproof") {
                        lp_failed = true;
                    }
                    v.fail(format!("{name}: missing"));
                }
                Ok(_) => match role {
                    Some("inventory") if verified_inventory.is_none() => {
                        verified_inventory = Some((name.to_string(), path));
                    }
                    Some("history") => verified_histories.push(path),
                    Some("lexproof") => {
                        verified_lexproof_files.insert(name.to_string());
                    }
                    _ => {}
                },
            }
        }
    }

    if let Some(expected_pcd) = expected_pcd
        && !pack_failed
    {
        if verified_pack_docs.is_empty() {
            v.fail("pack_currency_digest is set, but no valid pack files were verified".into());
        } else {
            match pack_currency_digest_from_docs(&verified_pack_docs) {
                Ok(actual_pcd) if !ct_eq(actual_pcd.as_bytes(), expected_pcd.as_bytes()) => {
                    v.fail(
                        "pack_currency_digest does not match the rule pack files in this bundle"
                            .into(),
                    );
                }
                Err(e) => v.fail(format!("pack_currency_digest could not be checked: {e}")),
                Ok(_) => {}
            }
        }
    }

    let mut all: Vec<PathBuf> = Vec::new();
    if let Err(e) = walk_entries(&root, &mut all) {
        return VerifyOutcome::Error(format!("{}: {e}", root.display()));
    }
    for p in all {
        let Ok(rel) = p.strip_prefix(&root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str == MANIFEST || rel_str == SIGNATURE || listed.contains(&rel_str) {
            continue;
        }
        if is_symlink(&p) {
            if rel_str == "lexproof" || rel_str.starts_with("lexproof/") {
                lp_failed = true;
            }
            v.fail(format!("{rel_str}: a link added after the bundle was made"));
        } else if p.is_file() {
            if rel_str.starts_with("lexproof/") {
                lp_failed = true;
            }
            v.fail(format!("{rel_str}: added after the bundle was made"));
        }
    }

    // Only inspect inventory and history entries that passed containment, symlink,
    // duplicate, and SHA-256 verification in the validated loop above.
    let mut history_tip: Option<String> = None;
    let mut history_checked = false;
    if let Some((inv_name, inv_path)) = verified_inventory {
        let inv_doc = match yaml_rs::load_document(&inv_path) {
            Ok(doc) => doc,
            Err(e) => return VerifyOutcome::Error(format!("{inv_name}: {e}")),
        };
        let recorded = manifest["report"]["inventory_hash"].as_str().unwrap_or("");
        if !inventory_hash_matches(&inv_doc, recorded) {
            v.fail("the report was not written from the inventory in this bundle".into());
        }
        if verified_histories.len() == 1 {
            let hp = &verified_histories[0];
            match history_rs::read_history(hp) {
                Ok(entries) => {
                    history_checked = true;
                    history_tip = entries
                        .last()
                        .and_then(|entry| entry.get("hash"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    for line in history_rs::unrecorded(&entries, &inv_doc) {
                        v.fail(format!("confirmation history: {line}"));
                    }
                }
                Err(err) => v.fail(err),
            }
        }
    }

    v.signed = manifest.get("signature").is_some() || sig_path.exists();
    match (v.signed, opts.public_key) {
        (false, Some(_)) => v.fail("not signed, but you asked to check a signature".into()),
        (false, None) => v.notes.push(
            "not signed: the hashes show the files match the manifest, not who made it".into(),
        ),
        (true, None) => v.notes.push(
            "signed, but the signature was not checked: give --public-key with a key you trust"
                .into(),
        ),
        (true, Some(key)) => {
            if let Err(e) = check_signature(&mut v, &manifest, &sig_path, key) {
                return VerifyOutcome::Error(e);
            }
        }
    }

    // Check optional freshness bound (--max-age-days).
    if let Some(max_days) = opts.max_age_days {
        if max_days > MAX_AGE_DAYS_LIMIT {
            v.fail(format!(
                "max-age-days {max_days} exceeds maximum allowed limit ({MAX_AGE_DAYS_LIMIT})"
            ));
        } else {
            v.notes.push(
                "freshness check compares signer-claimed made_on against the local clock (not a monotonic or trusted timestamp)"
                    .into(),
            );
            let made_on = manifest.get("made_on").and_then(Value::as_str);
            match made_on.and_then(parse_iso_date) {
                None => v.fail(
                    "made_on is missing or not a valid YYYY-MM-DD date; cannot check --max-age-days"
                        .into(),
                ),
                Some((my, mm, md)) => {
                    let (ty, tm, td) = opts.today_override.unwrap_or_else(today_utc_date);
                    let made_days = days_from_civil(my, mm, md);
                    let today_days = days_from_civil(ty, tm, td);
                    if made_days > today_days {
                        v.fail(format!(
                            "made_on ({:04}-{:02}-{:02}) is in the future relative to local UTC date ({:04}-{:02}-{:02})",
                            my, mm, md, ty, tm, td
                        ));
                    } else {
                        let age = (today_days - made_days) as u64;
                        if age > max_days {
                            v.fail(format!(
                                "bundle is {age} day(s) old (signer-claimed made_on {:04}-{:02}-{:02}), exceeding --max-age-days {max_days}",
                                my, mm, md
                            ));
                        }
                    }
                }
            }
        }
    }

    // Check optional external history tip anchor (--expect-history-tip).
    if let Some(expected_tip) = opts.expect_history_tip {
        if !is_valid_sha256_digest(expected_tip) {
            v.fail("expected history tip must be a sha256:<64 lowercase hex> digest".into());
        } else if verified_histories.len() != 1 || !history_checked {
            v.fail(
                "no single verified confirmation history file in bundle to match --expect-history-tip"
                    .into(),
            );
        } else {
            match history_tip.as_deref() {
                None => v.fail(
                    "confirmation history is empty; cannot match --expect-history-tip".into(),
                ),
                Some(actual) if !ct_eq(actual.as_bytes(), expected_tip.as_bytes()) => {
                    v.fail("confirmation history tip does not match --expect-history-tip".into())
                }
                Some(_) => v.notes.push(
                    "history tip matches caller-supplied expected tip (external anchor)".into(),
                ),
            }
        }
    }

    // Check lexproof/ metadata and optional --require-lexproof.
    // Release ID matches Python `src/evidex/lexproof_check.py`:
    // sha256(canonical_bytes(release.json without "signature")).hexdigest().
    let lp_meta = manifest.get("lexproof");
    let lp_dir = root.join("lexproof");
    let has_verified_lp_release = verified_lexproof_files.contains("lexproof/release.json");
    let mut lp_release_ok = false;
    if is_symlink(&lp_dir) {
        lp_failed = true;
        v.fail("lexproof: is a link, not a directory in the bundle".into());
    } else if lp_dir.is_dir() || lp_meta.is_some() || !verified_lexproof_files.is_empty() {
        let release_path = lp_dir.join("release.json");
        let mut release_id_from_dir: Option<String> = None;
        if is_symlink(&release_path) {
            lp_failed = true;
            v.fail("lexproof/release.json: is a link, not a file in the bundle".into());
        } else if has_verified_lp_release && release_path.is_file() {
            match read_bounded_utf8(&release_path) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(doc) => {
                        release_id_from_dir = compute_lexproof_release_id(&doc);
                        if release_id_from_dir.is_none() {
                            lp_failed = true;
                            v.fail("lexproof/release.json must be a JSON object".into());
                        }
                    }
                    Err(e) => {
                        lp_failed = true;
                        v.fail(format!("lexproof/release.json: {e}"));
                    }
                },
                Err(e) => {
                    lp_failed = true;
                    v.fail(format!("lexproof/release.json: {e}"));
                }
            }
        } else if opts.require_lexproof || lp_meta.is_some() || !verified_lexproof_files.is_empty()
        {
            lp_failed = true;
            v.fail("lexproof/release.json: missing or unverified".into());
        }
        if let Some(meta) = lp_meta {
            let meta_obj = meta.as_object();
            let dir_ok = meta_obj
                .and_then(|o| o.get("dir"))
                .is_none_or(|d| d.as_str() == Some("lexproof"));
            let meta_id = meta_obj
                .and_then(|o| o.get("release_id"))
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                });
            match (dir_ok, meta_id) {
                (false, _) | (_, None) => {
                    lp_failed = true;
                    v.fail("the manifest's lexproof block is not usable".into());
                }
                (true, Some(meta_id)) => {
                    if let Some(ref dir_id) = release_id_from_dir {
                        if !ct_eq(dir_id.as_bytes(), meta_id.as_bytes()) {
                            lp_failed = true;
                            v.fail("the Lexproof release id does not match the manifest".into());
                        } else {
                            lp_release_ok = true;
                        }
                    }
                }
            }
        } else if opts.require_lexproof {
            lp_failed = true;
            v.fail("the manifest is missing its lexproof block (--require-lexproof)".into());
        } else if release_id_from_dir.is_some() {
            lp_release_ok = true;
        }
        if !lp_failed && lp_release_ok && !verified_lexproof_files.is_empty() {
            let now = match opts.today_override {
                Some((y, m, d)) => format!("{y:04}-{m:02}-{d:02}T00:00:00Z"),
                None => utc_now_rfc3339(),
            };
            let info = verify_lexproof_dir(&lp_dir, Some(&now), Some(DEFAULT_MAX_CURRENCY_DAYS));
            match info.status.as_str() {
                "verified" => {
                    v.notes.push("lexproof: verified".into());
                }
                "verified_with_warnings" => {
                    v.notes.push("lexproof: verified with warnings".into());
                }
                "invalid" => {
                    lp_failed = true;
                    let detail = if info.detail.is_empty() {
                        "invalid"
                    } else {
                        info.detail.as_str()
                    };
                    v.fail(format!("lexproof: the release does NOT verify: {detail}"));
                }
                _ => {
                    lp_failed = true;
                    let detail = if info.detail.is_empty() {
                        "error"
                    } else {
                        info.detail.as_str()
                    };
                    v.fail(format!(
                        "lexproof: the verifier could not check it: {detail}"
                    ));
                }
            }
            v.lexproof = Some(info);
        }
    }
    if opts.require_lexproof
        && (lp_failed
            || !has_verified_lp_release
            || !lp_dir.is_dir()
            || is_symlink(&lp_dir)
            || !lp_release_ok)
    {
        v.fail(
            "bundle does not include a valid lexproof/ release directory (--require-lexproof)"
                .into(),
        );
    }

    VerifyOutcome::Checked(v)
}

fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    file.take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(format!("exceeds {MAX_DOCUMENT_BYTES} byte limit"));
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("evidex-b4a-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_minimal_bundle(
        dir: &Path,
        format: &str,
        extra_manifest: serde_json::Map<String, Value>,
    ) {
        fs::create_dir_all(dir.join("report")).unwrap();
        fs::create_dir_all(dir.join("inventory")).unwrap();
        fs::create_dir_all(dir.join("pack")).unwrap();
        let inv_yaml = "system:\n  name: Test\ndata_categories: []\nstores: []\n";
        let pack_yaml = "pack:\n  id: eu-gdpr\n  effective_from: '2018-05-25'\n  law_status:\n    status: in_force\n  known_changes: []\n  sign_off: null\n";
        fs::write(dir.join("inventory/inv.yaml"), inv_yaml).unwrap();
        fs::write(dir.join("pack/eu-gdpr.yaml"), pack_yaml).unwrap();
        let inv_doc = yaml_rs::load_document(&dir.join("inventory/inv.yaml")).unwrap();
        let inv_hash = sha256_of(&inv_doc);
        let rep_json = format!("{{\"run\":{{\"inventory_hash\":\"{inv_hash}\"}}}}\n");
        fs::write(dir.join("report/report.json"), rep_json).unwrap();

        let files = vec![
            serde_json::json!({"role":"report","name":"report/report.json","sha256":sha256_file(&dir.join("report/report.json")).unwrap()}),
            serde_json::json!({"role":"inventory","name":"inventory/inv.yaml","sha256":sha256_file(&dir.join("inventory/inv.yaml")).unwrap()}),
            serde_json::json!({"role":"pack","name":"pack/eu-gdpr.yaml","sha256":sha256_file(&dir.join("pack/eu-gdpr.yaml")).unwrap()}),
        ];
        let mut m = serde_json::Map::new();
        m.insert("format".into(), Value::String(format.into()));
        m.insert("made_on".into(), Value::String("2026-12-20".into()));
        m.insert(
            "report".into(),
            serde_json::json!({"inventory_hash": inv_hash}),
        );
        m.insert("files".into(), Value::Array(files));
        for (k, v) in extra_manifest {
            m.insert(k, v);
        }
        fs::write(
            dir.join(MANIFEST),
            serde_json::to_string_pretty(&Value::Object(m)).unwrap(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cyclic_symlink_fails_cleanly() {
        let dir = temp_dir("symcycle");
        let a = dir.join("a");
        let b = dir.join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        let manifest = serde_json::json!({
            "format": FORMAT,
            "files": [{"path": "a", "sha256": "sha256:00", "role": "report"}]
        });
        fs::write(dir.join(MANIFEST), manifest.to_string()).unwrap();
        let res = verify_bundle(&dir, None);
        let _ = fs::remove_dir_all(&dir);
        match res {
            VerifyOutcome::Error(_) => {}
            VerifyOutcome::Checked(v) => assert!(!v.ok),
        }
    }

    #[test]
    fn dual_format_v1_v2_and_bundle_seq_validation() {
        let dir_v2 = temp_dir("v2");
        let mut extra = serde_json::Map::new();
        extra.insert("bundle_seq".into(), serde_json::json!(7));
        write_minimal_bundle(&dir_v2, FORMAT_V2, extra);
        let VerifyOutcome::Checked(v) = verify_bundle(&dir_v2, None) else {
            panic!("expected Checked");
        };
        assert!(v.ok, "problems: {:?}", v.problems);
        let _ = fs::remove_dir_all(&dir_v2);

        for bad_seq in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!("7"),
            serde_json::json!(true),
            serde_json::json!(1.5),
            serde_json::json!(1.0),
        ] {
            let dir = temp_dir("badseq");
            let mut extra = serde_json::Map::new();
            extra.insert("bundle_seq".into(), bad_seq.clone());
            write_minimal_bundle(&dir, FORMAT, extra);
            let VerifyOutcome::Checked(v) = verify_bundle(&dir, None) else {
                panic!("expected Checked");
            };
            assert!(!v.ok, "expected failure for bundle_seq={bad_seq}");
            let _ = fs::remove_dir_all(&dir);
        }

        let dir_v3 = temp_dir("v3");
        write_minimal_bundle(&dir_v3, "evidex-bundle/3", serde_json::Map::new());
        let VerifyOutcome::Checked(v) = verify_bundle(&dir_v3, None) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        let _ = fs::remove_dir_all(&dir_v3);
    }

    #[test]
    fn pack_currency_digest_verified_and_tamper_detected() {
        let dir = temp_dir("pcd");
        write_minimal_bundle(&dir, FORMAT, serde_json::Map::new());
        let p_path = dir.join("pack/eu-gdpr.yaml");
        let p_sha = sha256_file(&p_path).unwrap();
        let digest = compute_pack_currency_digest(&[(p_sha, p_path)]).unwrap();

        let mut extra = serde_json::Map::new();
        extra.insert("pack_currency_digest".into(), Value::String(digest));
        write_minimal_bundle(&dir, FORMAT, extra);
        let VerifyOutcome::Checked(v) = verify_bundle(&dir, None) else {
            panic!("expected Checked");
        };
        assert!(v.ok, "problems: {:?}", v.problems);

        let mut bad_extra = serde_json::Map::new();
        bad_extra.insert(
            "pack_currency_digest".into(),
            Value::String(format!("sha256:{}", "0".repeat(64))),
        );
        write_minimal_bundle(&dir, FORMAT, bad_extra);
        let VerifyOutcome::Checked(v) = verify_bundle(&dir, None) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(
            v.problems
                .iter()
                .any(|p| p.contains("pack_currency_digest"))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_age_days_checks_fresh_stale_and_future() {
        let dir = temp_dir("age");
        write_minimal_bundle(&dir, FORMAT, serde_json::Map::new()); // made_on: 2026-12-20

        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                max_age_days: Some(10),
                today_override: Some((2026, 12, 27)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(v.ok, "problems: {:?}", v.problems);
        assert!(v.notes.iter().any(|n| n.contains("local clock")));

        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                max_age_days: Some(6),
                today_override: Some((2026, 12, 27)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(
            v.problems
                .iter()
                .any(|p| p.contains("exceeding --max-age-days"))
        );

        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                max_age_days: Some(30),
                today_override: Some((2026, 12, 19)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(v.problems.iter().any(|p| p.contains("in the future")));
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_signed_lexproof_release(dir: &Path, revoke_reviewer: bool) -> String {
        use lexproof_core::crypto::{encode_public_key, generate_signing_key, sign_record};
        use lexproof_core::{
            Checked, CitationRecord, Compatibility, Decision, Digests, Extraction, Instrument,
            KeyRecord, Law, LawStatus, Licences, MatchInfo, Provision, Quote, ReleaseRecord,
            ReviewRecord, Reviewer, SPEC_VERSION, Signature, Source, Tests, citations_digest,
            domains, release_id, sha256_hex,
        };

        let publisher = generate_signing_key().unwrap();
        let reviewer = generate_signing_key().unwrap();
        let quote_text = "Where personal data relating to a data subject are collected from the data subject, the controller shall provide information.";
        let citation = CitationRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "citation".into(),
            id: "eu-gdpr/a13/13-1".into(),
            instrument: Instrument {
                jurisdiction: "EU".into(),
                title: "GDPR".into(),
                official_id: Some("CELEX:32016R0679".into()),
                language: Some("en".into()),
            },
            provision: Provision {
                article: "13".into(),
                paragraph: Some("1".into()),
                point: None,
                annex: None,
                language: Some("en".into()),
            },
            quote: Quote {
                text: quote_text.into(),
                sha256: sha256_hex(quote_text.as_bytes()),
                language: Some("en".into()),
                context_before: None,
                context_after: None,
            },
            source: Source {
                url: "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng".into(),
                retrieved_at: "2026-12-25T10:00:00Z".into(),
                http_status: Some(200),
                content_type: Some("text/html".into()),
                content_sha256: "0".repeat(64),
                extraction: Extraction {
                    method: "html_text".into(),
                    tool: "evidex lexproof export".into(),
                    page: None,
                    anchor: None,
                },
                snapshot: None,
            },
            match_info: MatchInfo {
                match_type: "exact".into(),
                normalisation: "lp-norm-v1".into(),
                offset: Some(0),
                occurrences: Some(1),
            },
            checked: Checked {
                by: "tool".into(),
                at: "2026-12-25T10:00:00Z".into(),
                tool: "evidex lexproof export".into(),
            },
            notes: String::new(),
        };
        let citations = vec![citation];
        let tests = Tests {
            suite: "benchmark/hireflow".into(),
            cases: 29,
            metrics: None,
            digest: None,
        };
        let tests_sha = lexproof_core::sha256_of_canonical(&tests).unwrap();
        let mut release = ReleaseRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "release".into(),
            pack: "eu-gdpr".into(),
            version: "0.1.0".into(),
            created_at: "2026-12-25T12:00:00Z".into(),
            rules: vec!["eu-gdpr/A13".into()],
            law: Law {
                id: "eu-gdpr".into(),
                jurisdiction: "EU".into(),
                title: "Regulation (EU) 2016/679 (GDPR)".into(),
                status: LawStatus::InForce,
                adopted_on: Some("2016-04-27".into()),
                applies_from: Some("2018-05-25".into()),
                repealed_on: None,
                checked_on: Some("2026-12-18".into()),
                checked_by: "computer".into(),
            },
            digests: Digests {
                citations_sha256: citations_digest(&citations).unwrap(),
                tests_sha256: Some(tests_sha),
            },
            tests: Some(tests),
            changelog: "test".into(),
            licences: Licences {
                code: "MIT".into(),
                pack: "CC-BY-4.0".into(),
            },
            compatibility: Compatibility {
                lexproof: "0.1".into(),
                evidex_pack_schema: Some("1".into()),
            },
            signature: None,
        };
        let rid = release_id(&release).unwrap();
        let mut review = ReviewRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "review".into(),
            id: "eu-gdpr@0.1.0/review/1".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            pack_sha256: rid.clone(),
            scope: vec!["eu-gdpr/A13".into()],
            decision: Decision::Approved,
            notes: None,
            reviewer: Reviewer {
                name: "A. Reviewer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                key: encode_public_key(&reviewer.verifying_key()),
                credentials: "self-attested".into(),
            },
            reviewed_at: "2026-12-25T12:00:00Z".into(),
            signature: Signature {
                alg: "Ed25519".into(),
                key: encode_public_key(&reviewer.verifying_key()),
                domain: domains::REVIEW.into(),
                value: String::new(),
            },
        };
        let rev_val = serde_json::to_value(&review).unwrap();
        review.signature.value = sign_record(&reviewer, domains::REVIEW, &rev_val).unwrap();
        let pub_sig = sign_record(
            &publisher,
            domains::RELEASE,
            &serde_json::to_value(&release).unwrap(),
        )
        .unwrap();
        release.signature = Some(Signature {
            alg: "Ed25519".into(),
            key: encode_public_key(&publisher.verifying_key()),
            domain: domains::RELEASE.into(),
            value: pub_sig,
        });
        let keys = vec![
            KeyRecord {
                lexproof_version: SPEC_VERSION.into(),
                kind: "key".into(),
                key: encode_public_key(&publisher.verifying_key()),
                name: "Publisher".into(),
                role: "Publisher".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                contact: None,
                created_at: "2026-12-01T00:00:00Z".into(),
                revoked_at: None,
                credentials: "self-attested".into(),
            },
            KeyRecord {
                lexproof_version: SPEC_VERSION.into(),
                kind: "key".into(),
                key: encode_public_key(&reviewer.verifying_key()),
                name: "A. Reviewer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                contact: None,
                created_at: "2026-12-01T00:00:00Z".into(),
                revoked_at: revoke_reviewer.then(|| "2026-12-10T00:00:00Z".into()),
                credentials: "self-attested".into(),
            },
        ];
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("release.json"),
            serde_json::to_string_pretty(&release).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("citations.json"),
            serde_json::to_string_pretty(&citations).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("reviews.json"),
            serde_json::to_string_pretty(&vec![review]).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("keys.json"),
            serde_json::to_string_pretty(&keys).unwrap(),
        )
        .unwrap();
        rid
    }

    fn register_lexproof_files(bundle_dir: &Path, release_id: &str) {
        let mut m: Value =
            serde_json::from_str(&fs::read_to_string(bundle_dir.join(MANIFEST)).unwrap()).unwrap();
        m["files"]
            .as_array_mut()
            .unwrap()
            .retain(|f| f.get("role").and_then(Value::as_str) != Some("lexproof"));
        for name in [
            "release.json",
            "citations.json",
            "reviews.json",
            "keys.json",
        ] {
            let path = bundle_dir.join("lexproof").join(name);
            m["files"].as_array_mut().unwrap().push(serde_json::json!({
                "role": "lexproof",
                "name": format!("lexproof/{name}"),
                "sha256": sha256_file(&path).unwrap()
            }));
        }
        m["lexproof"] = serde_json::json!({"dir": "lexproof", "release_id": release_id});
        fs::write(
            bundle_dir.join(MANIFEST),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn compute_lexproof_release_id_uses_rfc8785_jcs() {
        let doc = serde_json::json!({
            "b": "é",
            "a": 1,
            "signature": {"alg": "Ed25519", "value": "ignored"}
        });
        let got = compute_lexproof_release_id(&doc).unwrap();
        // RFC 8785 JCS preserves non-ASCII UTF-8 bytes directly (`"é"` not `"\u00e9"`),
        // unlike Python `json.dumps(ensure_ascii=True)`.
        let expected_jcs = r#"{"a":1,"b":"é"}"#;
        let expected = lexproof_core::sha256_hex(expected_jcs.as_bytes());
        assert_eq!(got, expected);
    }

    #[test]
    fn lexproof_role_and_require_lexproof() {
        let dir = temp_dir("lp");
        write_minimal_bundle(&dir, FORMAT, serde_json::Map::new());
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);

        // Stub release.json without citations/reviews/keys must fail lexproof_core verification.
        fs::create_dir_all(dir.join("lexproof")).unwrap();
        let rel_path = dir.join("lexproof/release.json");
        let rel_doc = serde_json::json!({"pack": "eu-gdpr", "version": "1", "signature": "sig"});
        fs::write(&rel_path, serde_json::to_string(&rel_doc).unwrap()).unwrap();
        let stub_id = compute_lexproof_release_id(&rel_doc).unwrap();
        let mut m: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(MANIFEST)).unwrap()).unwrap();
        m["files"].as_array_mut().unwrap().push(serde_json::json!({
            "role": "lexproof",
            "name": "lexproof/release.json",
            "sha256": sha256_file(&rel_path).unwrap()
        }));
        m["lexproof"] = serde_json::json!({"dir": "lexproof", "release_id": stub_id});
        fs::write(
            dir.join(MANIFEST),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(
            v.problems
                .iter()
                .any(|p| p.contains("lexproof: the verifier could not check it"))
        );

        // Full signed Lexproof release verifies cleanly via lexproof_core::verify_dir_at.
        let _ = fs::remove_dir_all(dir.join("lexproof"));
        let rel_id = write_signed_lexproof_release(&dir.join("lexproof"), false);
        register_lexproof_files(&dir, &rel_id);
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                today_override: Some((2026, 12, 30)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(v.ok, "problems: {:?}", v.problems);
        assert!(v.notes.iter().any(|n| n == "lexproof: verified"));
        let lp = v.lexproof.expect("expected lexproof report");
        assert_eq!(lp.status, "verified");
        assert_eq!(lp.release_id.as_deref(), Some(rel_id.as_str()));
        assert_eq!(lp.signers, vec!["A. Reviewer"]);

        // Bad dir in manifest.lexproof must fail.
        let mut m: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(MANIFEST)).unwrap()).unwrap();
        m["lexproof"] = serde_json::json!({"dir": "../evil", "release_id": rel_id});
        fs::write(
            dir.join(MANIFEST),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);

        // Mismatched release_id must fail and must NOT emit verified note.
        m["lexproof"] = serde_json::json!({"dir": "lexproof", "release_id": "0".repeat(64)});
        fs::write(
            dir.join(MANIFEST),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(!v.notes.iter().any(|n| n.contains("lexproof: verified")));

        // Tampered quote inside citations.json (even after re-hashing manifest!) must fail verification.
        let cit_path = dir.join("lexproof/citations.json");
        let mut cits: Value =
            serde_json::from_str(&fs::read_to_string(&cit_path).unwrap()).unwrap();
        cits[0]["quote"]["text"] = Value::String("Tampered legal quote text.".into());
        fs::write(&cit_path, serde_json::to_string_pretty(&cits).unwrap()).unwrap();
        register_lexproof_files(&dir, &rel_id);
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                today_override: Some((2026, 12, 30)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(
            v.problems
                .iter()
                .any(|p| p.contains("lexproof: the release does NOT verify"))
        );

        // Revoked reviewer key (even with valid bundle file hashes) must fail verification.
        let _ = fs::remove_dir_all(dir.join("lexproof"));
        let revoked_id = write_signed_lexproof_release(&dir.join("lexproof"), true);
        register_lexproof_files(&dir, &revoked_id);
        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                require_lexproof: true,
                today_override: Some((2026, 12, 30)),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(v.problems.iter().any(|p| p.contains("revoked")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_history_entry_never_read_or_anchored() {
        let base = temp_dir("trav");
        let dir = base.join("bundle");
        fs::create_dir_all(&dir).unwrap();
        write_minimal_bundle(&dir, FORMAT, serde_json::Map::new());
        let outside = base.join("outside.jsonl");
        let mut h_entry = serde_json::json!({
            "seq": 1,
            "fact": "stores.db",
            "action": "confirmed",
            "value_sha256": format!("sha256:{}", "a".repeat(64)),
            "confirmed_by": "Alice",
            "confirmed_on": "2026-12-20",
            "recorded_by": "Test",
            "prev": Value::Null,
        });
        let tip = sha256_of(&h_entry);
        h_entry["hash"] = Value::String(tip.clone());
        fs::write(
            &outside,
            format!("{}\n", serde_json::to_string(&h_entry).unwrap()),
        )
        .unwrap();

        let mut m: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(MANIFEST)).unwrap()).unwrap();
        m["files"].as_array_mut().unwrap().push(serde_json::json!({
            "role": "history",
            "name": "history/../../outside.jsonl",
            "sha256": sha256_file(&outside).unwrap()
        }));
        fs::write(
            dir.join(MANIFEST),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();

        let VerifyOutcome::Checked(v) = verify_bundle_with_options(
            &dir,
            &VerifyOptions {
                expect_history_tip: Some(&tip),
                ..Default::default()
            },
        ) else {
            panic!("expected Checked");
        };
        assert!(!v.ok);
        assert!(!v.notes.iter().any(|n| n.contains("history tip matches")));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hybrid_pq_reserved_and_domain_separation() {
        let m1 = domain_separated_message("ed25519+ml-dsa-65", b"{\"a\":1}");
        let m2 = domain_separated_message("other-alg", b"{\"a\":1}");
        let m3 = domain_separated_message("a\0b", b"c");
        let m4 = domain_separated_message("a", b"b\0c");
        assert!(m1.starts_with(SIG_DOMAIN_PREFIX_V2));
        assert_ne!(m1, m2);
        assert_ne!(m3, m4);
        assert_eq!(
            SignatureScheme::parse("ed25519"),
            Ok(SignatureScheme::Ed25519)
        );
        assert_eq!(
            SignatureScheme::parse("ed25519+ml-dsa-65"),
            Ok(SignatureScheme::ReservedHybridPq("ed25519+ml-dsa-65"))
        );
        assert!(SignatureScheme::parse("ED25519").is_err());
        assert!(SignatureScheme::parse("none").is_err());
    }
}
