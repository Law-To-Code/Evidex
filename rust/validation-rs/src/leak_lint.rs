//! Linear-time regex/entropy output leak lint for Evidex artifacts.
//!
//! IMPORTANT: This is a regex/entropy lint only — never an anonymization or
//! re-identification certification. Matched secret values are never stored,
//! returned, or printed; only the rule name, locator (`path:line:col`), and
//! a static note are emitted.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_SCAN_BYTES: u64 = 20_000_000;
pub const MAX_TOTAL_SCAN_BYTES: u64 = 200_000_000;
pub const MAX_SCAN_FILES: usize = 10_000;
pub const MAX_WALK_DEPTH: usize = 64;
pub const MAX_FINDINGS: usize = 500;
pub const MAX_SKIPPED_ENTRIES: usize = 500;
const MAX_ASSIGN_VALUE_BYTES: usize = 512;
pub const LINT_DISCLAIMER: &str =
    "regex/entropy lint only — never an anonymization or re-identification certification";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakFinding {
    pub rule: &'static str,
    pub locator: String,
    pub note: &'static str,
}

#[derive(Debug, Default)]
pub struct LeakReport {
    pub scanned_files: usize,
    pub findings: Vec<LeakFinding>,
    pub skipped: Vec<String>,
    pub truncated: bool,
}

impl LeakReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty() && self.skipped.is_empty() && !self.truncated
    }
}

fn is_unsafe_locator_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

fn sanitize_locator_text(s: &str) -> String {
    s.chars()
        .map(|c| if is_unsafe_locator_char(c) { '?' } else { c })
        .collect()
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_b64url_or_pad(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || (b'A'..=b'F').contains(&b)
}

fn is_env_var_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|&ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == b'_')
}

/// Exempt only well-formed closed placeholders, never arbitrary secrets starting
/// with `$`, `{`, `<`, or `***` (such as `$uperS3cr3tP4ss` or `$2b$12$...`).
fn is_placeholder(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    if v.len() >= 2 && v.starts_with('<') && v.ends_with('>') && !v.contains(char::is_whitespace) {
        return true;
    }
    if let Some(inner) = v.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
        && !inner.is_empty()
        && is_env_var_name(inner)
    {
        return true;
    }
    if let Some(inner) = v.strip_prefix('$')
        && is_env_var_name(inner)
    {
        return true;
    }
    if v.eq_ignore_ascii_case("redacted")
        || v.eq_ignore_ascii_case("changeme")
        || v.eq_ignore_ascii_case("placeholder")
        || v.eq_ignore_ascii_case("example")
        || v.eq_ignore_ascii_case("none")
        || v.eq_ignore_ascii_case("null")
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
    {
        return true;
    }
    v.bytes().all(|b| matches!(b, b'*' | b'x' | b'X' | b'.'))
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            h -= p * p.log2();
        }
    }
    h
}

fn looks_like_benign_value(val: &str) -> bool {
    let b = val.as_bytes();
    if val.len() == 71
        && b[..7].eq_ignore_ascii_case(b"sha256:")
        && b[7..].iter().all(|&ch| is_hex(ch))
    {
        return true;
    }
    if val.len() == 72
        && b[..8].eq_ignore_ascii_case(b"ed25519:")
        && b[8..].iter().all(|&ch| is_hex(ch))
    {
        return true;
    }
    // UUID (8-4-4-4-12)
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &ch)| matches!(i, 8 | 13 | 18 | 23) || is_hex(ch))
}

fn push_skipped(report: &mut LeakReport, msg: String) {
    if report.skipped.len() >= MAX_SKIPPED_ENTRIES {
        report.truncated = true;
        return;
    }
    report.skipped.push(msg);
}

fn push_finding(
    report: &mut LeakReport,
    rule: &'static str,
    file: &str,
    line: usize,
    col: usize,
    note: &'static str,
) {
    if report.findings.len() >= MAX_FINDINGS {
        report.truncated = true;
        return;
    }
    report.findings.push(LeakFinding {
        rule,
        locator: format!("{}:{line}:{col}", sanitize_locator_text(file)),
        note,
    });
}

fn scan_private_key_block(line: &str, file: &str, line_no: usize, report: &mut LeakReport) {
    let needle = "-----BEGIN ";
    let mut start = 0;
    while let Some(rel) = line[start..].find(needle) {
        let idx = start + rel;
        let rest = &line[idx + needle.len()..];
        if let Some(end) = rest.find("-----") {
            let label = &rest[..end];
            if label.len() <= 64
                && label.contains("PRIVATE KEY")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                push_finding(
                    report,
                    "private_key_block",
                    file,
                    line_no,
                    idx + 1,
                    "possible PEM private key header",
                );
                start = idx + needle.len() + end + 5;
            } else {
                // Advance past only this "-----BEGIN " prefix so nested headers are still seen.
                start = idx + needle.len();
            }
        } else {
            break;
        }
    }
}

fn scan_aws_access_key(bytes: &[u8], file: &str, line_no: usize, report: &mut LeakReport) {
    let mut i = 0;
    while i + 20 <= bytes.len() {
        let prefix_ok = &bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA";
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let right_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
        if prefix_ok
            && left_ok
            && right_ok
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            push_finding(
                report,
                "aws_access_key_id",
                file,
                line_no,
                i + 1,
                "possible AWS access key ID",
            );
            i += 20;
            continue;
        }
        i += 1;
    }
}

fn scan_github_token(bytes: &[u8], file: &str, line_no: usize, report: &mut LeakReport) {
    let prefixes: &[(&[u8], usize, bool)] = &[
        (b"ghp_", 36, false),
        (b"gho_", 36, false),
        (b"ghu_", 36, false),
        (b"ghs_", 36, false),
        (b"ghr_", 36, false),
        (b"github_pat_", 22, true),
    ];
    let mut i = 0;
    while i < bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if left_ok {
            let mut matched = false;
            for &(prefix, min_tail, allow_underscore) in prefixes {
                if bytes[i..].starts_with(prefix) {
                    let tail_start = i + prefix.len();
                    let mut j = tail_start;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || (allow_underscore && bytes[j] == b'_'))
                    {
                        j += 1;
                    }
                    let right_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
                    if right_ok && j - tail_start >= min_tail {
                        push_finding(
                            report,
                            "github_token",
                            file,
                            line_no,
                            i + 1,
                            "possible GitHub token",
                        );
                        i = j;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
        }
        i += 1;
    }
}

fn scan_jwt_token(bytes: &[u8], file: &str, line_no: usize, report: &mut LeakReport) {
    let mut i = 0;
    // Minimum JWT length is 11 (header) + 1 (.) + 11 (payload) + 1 (.) + 10 (sig) = 34.
    while i + 34 <= bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if left_ok && bytes[i..].starts_with(b"eyJ") {
            let mut p1 = i + 3;
            while p1 < bytes.len() && is_token_byte(bytes[p1]) {
                p1 += 1;
            }
            if p1 - i >= 11
                && p1 + 4 < bytes.len()
                && bytes[p1] == b'.'
                && bytes[p1 + 1..].starts_with(b"eyJ")
            {
                let mut p2 = p1 + 4;
                while p2 < bytes.len() && is_token_byte(bytes[p2]) {
                    p2 += 1;
                }
                if p2 - (p1 + 1) >= 11 && p2 + 1 < bytes.len() && bytes[p2] == b'.' {
                    let mut p3 = p2 + 1;
                    while p3 < bytes.len() && is_token_byte(bytes[p3]) {
                        p3 += 1;
                    }
                    let right_ok = p3 == bytes.len() || !is_token_byte(bytes[p3]);
                    if right_ok && p3 - (p2 + 1) >= 10 {
                        push_finding(
                            report,
                            "jwt_token",
                            file,
                            line_no,
                            i + 1,
                            "possible JWT token",
                        );
                        i = p3;
                        continue;
                    }
                }
            }
            i = p1.max(i + 1);
            continue;
        }
        i += 1;
    }
}

fn rfind_at_or_pct40(authority: &str) -> Option<usize> {
    if let Some(pos) = authority.rfind('@') {
        return Some(pos);
    }
    let lower = authority.to_ascii_lowercase();
    lower.rfind("%40")
}

fn scan_credential_in_url(line: &str, file: &str, line_no: usize, report: &mut LeakReport) {
    let schemes = [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mariadb://",
        "mssql://",
        "redis://",
        "rediss://",
        "mongodb://",
        "mongodb+srv://",
        "amqp://",
        "amqps://",
        "ftp://",
        "sftp://",
        "smtp://",
        "smtps://",
        "ldap://",
        "ldaps://",
        "http://",
        "https://",
    ];
    let lower = line.to_ascii_lowercase();
    for scheme in schemes {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(scheme) {
            let idx = start + rel;
            let auth_start = idx + scheme.len();
            let rest = &line[auth_start..];
            let delim = rest
                .find(['/', '?', '#', '"', '\'', ' ', '\t', ','])
                .unwrap_or(rest.len());
            let authority = &rest[..delim];
            if let Some(at_pos) = rfind_at_or_pct40(authority) {
                let userinfo = &authority[..at_pos];
                if let Some(colon) = userinfo.find(':') {
                    let pass = &userinfo[colon + 1..];
                    if !pass.is_empty() && !is_placeholder(pass) {
                        push_finding(
                            report,
                            "credential_in_url",
                            file,
                            line_no,
                            idx + 1,
                            "possible credential embedded in connection URL",
                        );
                    }
                }
            }
            start = auth_start + delim;
        }
    }
}

fn scan_bearer_token(line: &str, file: &str, line_no: usize, report: &mut LeakReport) {
    let lower = line.to_ascii_lowercase();
    let needle = "bearer";
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(needle) {
        let idx = start + rel;
        let after_word = idx + needle.len();
        if after_word >= bytes.len() || !matches!(bytes[after_word], b' ' | b'\t') {
            start = after_word;
            continue;
        }
        let mut tok_start = after_word;
        while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
            tok_start += 1;
        }
        while tok_start < bytes.len() && matches!(bytes[tok_start], b'"' | b'\'') {
            tok_start += 1;
        }
        let mut j = tok_start;
        while j < bytes.len() && is_b64url_or_pad(bytes[j]) {
            j += 1;
        }
        let token = &line[tok_start..j];
        if token.len() >= 20 && !is_placeholder(token) {
            let before = lower[..idx].trim_end_matches([' ', '\t', '"', '\'']);
            if before.ends_with(':') || before.ends_with('=') || before.ends_with("authorization") {
                push_finding(
                    report,
                    "bearer_token",
                    file,
                    line_no,
                    idx + 1,
                    "possible bearer token in header or field",
                );
            }
        }
        start = j.max(after_word);
    }
}

fn is_benign_email(local: &str, domain: &str) -> bool {
    let l = local.to_ascii_lowercase();
    let d = domain.to_ascii_lowercase();
    let doc_domain = matches!(
        d.as_str(),
        "example.com"
            | "example.org"
            | "example.net"
            | "evidex.local"
            | "localhost"
            | "w3.org"
            | "json-schema.org"
            | "eur-lex.europa.eu"
    ) || d.ends_with(".example")
        || d.ends_with(".example.com");
    doc_domain || ((l == "noreply" || l == "no-reply") && d == "github.com")
}

fn scan_email_address(line: &str, file: &str, line_no: usize, report: &mut LeakReport) {
    let bytes = line.as_bytes();
    let is_local = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-');
    let is_dom = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut l = i;
            while l > 0 && is_local(bytes[l - 1]) {
                l -= 1;
            }
            let mut r = i + 1;
            while r < bytes.len() && is_dom(bytes[r]) {
                r += 1;
            }
            while r > i + 1 && matches!(bytes[r - 1], b'.' | b'-') {
                r -= 1;
            }
            if l < i && r > i + 3 {
                let local = &line[l..i];
                let domain = &line[i + 1..r];
                if let Some(dot) = domain.rfind('.') {
                    let tld = &domain[dot + 1..];
                    if !local.starts_with('.')
                        && !local.ends_with('.')
                        && !domain.starts_with('.')
                        && !domain.starts_with('-')
                        && tld.len() >= 2
                        && tld.len() <= 24
                        && tld.bytes().all(|b| b.is_ascii_alphabetic())
                        && !is_benign_email(local, domain)
                    {
                        push_finding(
                            report,
                            "email_address",
                            file,
                            line_no,
                            l + 1,
                            "possible email address in output",
                        );
                    }
                }
            }
            i = r.max(i + 1);
            continue;
        }
        i += 1;
    }
}

/// Splits camelCase and non-alphanumeric separators in O(len) without regexes.
fn split_identifier_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let bytes = key.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if b.is_ascii_uppercase() && idx > 0 {
            let prev = bytes[idx - 1];
            let next_lower = bytes.get(idx + 1).is_some_and(|n| n.is_ascii_lowercase());
            if (prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_lower))
                && !cur.is_empty()
            {
                words.push(std::mem::take(&mut cur));
            }
        }
        cur.push((b as char).to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_secret_key_name(key: &str) -> bool {
    let words = split_identifier_words(key);
    words.iter().any(|w| {
        matches!(
            w.as_str(),
            "secret" | "token" | "password" | "passwd" | "apikey" | "privatekey"
        )
    }) || words.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("api", "key")
                | ("private", "key")
                | ("access", "token")
                | ("client", "secret")
                | ("auth", "token")
                | ("signing", "key")
        )
    })
}

fn scan_high_entropy_assignment(line: &str, file: &str, line_no: usize, report: &mut LeakReport) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' || bytes[i] == b'=' {
            // Bound key backward scan strictly so malformed long prefixes remain O(n).
            let key_limit = i.saturating_sub(128);
            let mut ks = i;
            while ks > key_limit
                && (bytes[ks - 1].is_ascii_alphanumeric()
                    || matches!(bytes[ks - 1], b'_' | b'-' | b'"' | b'\''))
            {
                ks -= 1;
            }
            let key = &line[ks..i];
            if !key.is_empty() && is_secret_key_name(key) {
                let mut vs = i + 1;
                while vs < bytes.len() && matches!(bytes[vs], b' ' | b'\t') {
                    vs += 1;
                }
                if vs >= bytes.len() {
                    break;
                }
                let (val_start, val_end, next_i) = if matches!(bytes[vs], b'"' | b'\'') {
                    let quote = bytes[vs];
                    let start = vs + 1;
                    let max_end = (start + MAX_ASSIGN_VALUE_BYTES).min(bytes.len());
                    let mut p = start;
                    let mut closed = false;
                    while p < bytes.len() {
                        if bytes[p] == b'\\' && p + 1 < bytes.len() {
                            p += 2;
                            continue;
                        }
                        if bytes[p] == quote {
                            closed = true;
                            break;
                        }
                        p += 1;
                    }
                    let slice_end = p.min(max_end);
                    let advance = if closed { p + 1 } else { bytes.len() };
                    (start, slice_end, advance)
                } else {
                    let start = vs;
                    let max_end = (start + MAX_ASSIGN_VALUE_BYTES).min(bytes.len());
                    let mut p = start;
                    while p < bytes.len()
                        && !bytes[p].is_ascii_whitespace()
                        && !matches!(bytes[p], b',' | b';' | b'}' | b']')
                    {
                        // Do not swallow another `key=value` assignment on the same unquoted run.
                        if matches!(bytes[p], b'=' | b':') {
                            break;
                        }
                        p += 1;
                    }
                    (start, p.min(max_end), p.max(i + 1))
                };
                if val_end >= val_start
                    && line.is_char_boundary(val_start)
                    && line.is_char_boundary(val_end)
                {
                    let val = &line[val_start..val_end];
                    if val.len() >= 24
                        && !is_placeholder(val)
                        && !looks_like_benign_value(val)
                        && shannon_entropy(val.as_bytes()) >= 3.8
                    {
                        push_finding(
                            report,
                            "high_entropy_assignment",
                            file,
                            line_no,
                            val_start + 1,
                            "possible high-entropy secret assigned to sensitive key",
                        );
                    }
                }
                i = next_i.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode `%XX` and `\uXXXX` ASCII/tab escapes in a single O(n) pass.
/// Returns `None` when the line contains no decodable escape so benign lines allocate nothing.
fn decode_escaped_ascii_once(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'\\') {
        return None;
    }
    let mut out = String::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let v = (h << 4) | l;
            if v == 0x09 || (0x20..=0x7e).contains(&v) {
                out.push(v as char);
                i += 3;
                changed = true;
                continue;
            }
        }
        if bytes[i] == b'\\'
            && i + 5 < bytes.len()
            && bytes[i + 1] == b'u'
            && let (Some(a), Some(b), Some(c), Some(d)) = (
                hex_val(bytes[i + 2]),
                hex_val(bytes[i + 3]),
                hex_val(bytes[i + 4]),
                hex_val(bytes[i + 5]),
            )
        {
            let cp = ((a as u32) << 12) | ((b as u32) << 8) | ((c as u32) << 4) | (d as u32);
            if cp == 0x09 || (0x20..=0x7e).contains(&cp) {
                out.push(cp as u8 as char);
                i += 6;
                changed = true;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

/// Up to 2 bounded O(n) decode passes to catch double-encoded escapes while also scanning pass 1.
fn decode_escaped_ascii_passes(line: &str) -> (Option<String>, Option<String>) {
    let Some(first) = decode_escaped_ascii_once(line) else {
        return (None, None);
    };
    let second = decode_escaped_ascii_once(&first);
    (Some(first), second)
}

fn ends_with_auth_header(line: &str) -> bool {
    let s = line.trim_end_matches([' ', '\t', '"', '\'']);
    let Some(before_colon) = s.strip_suffix(':') else {
        return false;
    };
    let k = before_colon
        .trim_end()
        .trim_end_matches(['"', '\''])
        .as_bytes();
    k.len() >= 13 && k[k.len() - 13..].eq_ignore_ascii_case(b"authorization")
}

fn ends_with_auth_bearer(line: &str) -> bool {
    let s = line.trim_end_matches([' ', '\t', '"', '\'']);
    if s.len() < 6 || !s.as_bytes()[s.len() - 6..].eq_ignore_ascii_case(b"bearer") {
        return false;
    }
    let before = s[..s.len() - 6].trim_end_matches([' ', '\t', '"', '\'']);
    ends_with_auth_header(before)
}

fn is_bare_bearer(line: &str) -> bool {
    let s = line.trim_matches([' ', '\t', '"', '\'']);
    s.len() == 6 && s.as_bytes().eq_ignore_ascii_case(b"bearer")
}

fn check_multiline_bearer(line: &str, label: &str, line_no: usize, report: &mut LeakReport) {
    let trimmed = line
        .trim_start()
        .trim_start_matches(['"', '\''])
        .trim_start();
    if trimmed.len() > 7
        && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"bearer")
        && matches!(trimmed.as_bytes()[6], b' ' | b'\t')
    {
        let synth = format!("Authorization: {trimmed}");
        scan_bearer_token(&synth, label, line_no, report);
    }
}

fn check_bearer_token_only(line: &str, label: &str, line_no: usize, report: &mut LeakReport) {
    let trimmed = line.trim_start_matches([' ', '\t', '"', '\'']);
    if !trimmed.is_empty() {
        let synth = format!("Authorization: Bearer {trimmed}");
        scan_bearer_token(&synth, label, line_no, report);
    }
}

fn scan_line_all(line: &str, label: &str, line_no: usize, report: &mut LeakReport) {
    let bytes = line.as_bytes();
    scan_private_key_block(line, label, line_no, report);
    scan_aws_access_key(bytes, label, line_no, report);
    scan_github_token(bytes, label, line_no, report);
    scan_jwt_token(bytes, label, line_no, report);
    scan_credential_in_url(line, label, line_no, report);
    scan_bearer_token(line, label, line_no, report);
    scan_email_address(line, label, line_no, report);
    scan_high_entropy_assignment(line, label, line_no, report);
}

/// Scan UTF-8 text in strict O(n) single-pass linear time per line.
pub fn scan_text(label: &str, text: &str, report: &mut LeakReport) {
    report.scanned_files += 1;
    let mut line_no = 0usize;
    let mut prev_was_auth_header = false;
    let mut prev_was_bearer_word = false;
    let mut rest = text;
    while !rest.is_empty() {
        if report.truncated {
            break;
        }
        line_no += 1;
        let (line, next) = match rest.find(['\n', '\r']) {
            Some(pos) => {
                let l = &rest[..pos];
                let after = if rest.as_bytes()[pos] == b'\r'
                    && rest.as_bytes().get(pos + 1) == Some(&b'\n')
                {
                    &rest[pos + 2..]
                } else {
                    &rest[pos + 1..]
                };
                (l, after)
            }
            None => (rest, ""),
        };
        rest = next;
        let (pass1, pass2) = decode_escaped_ascii_passes(line);
        let eff = pass2.as_deref().or(pass1.as_deref()).unwrap_or(line);
        scan_line_all(line, label, line_no, report);
        if prev_was_auth_header {
            check_multiline_bearer(line, label, line_no, report);
        }
        if prev_was_bearer_word {
            check_bearer_token_only(line, label, line_no, report);
        }
        if let Some(ref p1) = pass1 {
            scan_line_all(p1, label, line_no, report);
            if prev_was_auth_header {
                check_multiline_bearer(p1, label, line_no, report);
            }
            if prev_was_bearer_word {
                check_bearer_token_only(p1, label, line_no, report);
            }
        }
        if let Some(ref p2) = pass2 {
            scan_line_all(p2, label, line_no, report);
            if prev_was_auth_header {
                check_multiline_bearer(p2, label, line_no, report);
            }
            if prev_was_bearer_word {
                check_bearer_token_only(p2, label, line_no, report);
            }
        }
        if !eff.trim().is_empty() {
            let next_bearer =
                ends_with_auth_bearer(eff) || (prev_was_auth_header && is_bare_bearer(eff));
            prev_was_auth_header = ends_with_auth_header(eff);
            prev_was_bearer_word = next_bearer;
        }
    }
}

fn open_regular_nofollow(path: &Path) -> Result<fs::File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file (not scanned)".into());
    }
    Ok(file)
}

fn scan_file_bounded(path: &Path, label: &str, total_bytes: &mut u64, report: &mut LeakReport) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            push_skipped(report, format!("{}: {e}", sanitize_locator_text(label)));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        push_skipped(
            report,
            format!(
                "{}: symlink skipped (not scanned)",
                sanitize_locator_text(label)
            ),
        );
        return;
    }
    if !meta.is_file() {
        push_skipped(
            report,
            format!(
                "{}: not a regular file (not scanned)",
                sanitize_locator_text(label)
            ),
        );
        return;
    }
    if meta.len() > MAX_SCAN_BYTES {
        push_skipped(
            report,
            format!(
                "{}: exceeds {MAX_SCAN_BYTES} byte limit (not scanned)",
                sanitize_locator_text(label)
            ),
        );
        return;
    }
    let remaining = MAX_TOTAL_SCAN_BYTES.saturating_sub(*total_bytes);
    if remaining == 0 {
        report.truncated = true;
        push_skipped(
            report,
            format!(
                "{}: total scan budget ({MAX_TOTAL_SCAN_BYTES} bytes) reached",
                sanitize_locator_text(label)
            ),
        );
        return;
    }
    let file = match open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) => {
            push_skipped(report, format!("{}: {e}", sanitize_locator_text(label)));
            return;
        }
    };
    let read_cap = MAX_SCAN_BYTES.min(remaining);
    let mut buf = Vec::new();
    if let Err(e) = file.take(read_cap + 1).read_to_end(&mut buf) {
        push_skipped(report, format!("{}: {e}", sanitize_locator_text(label)));
        return;
    }
    if buf.len() as u64 > read_cap {
        if read_cap < MAX_SCAN_BYTES {
            *total_bytes = MAX_TOTAL_SCAN_BYTES;
            report.truncated = true;
        }
        push_skipped(
            report,
            format!(
                "{}: exceeds {read_cap} byte limit (not scanned)",
                sanitize_locator_text(label)
            ),
        );
        return;
    }
    *total_bytes = total_bytes.saturating_add(buf.len() as u64);
    let text = String::from_utf8_lossy(&buf);
    scan_text(label, &text, report);
}

fn walk_collect(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
    report: &mut LeakReport,
) {
    if depth > MAX_WALK_DEPTH {
        push_skipped(
            report,
            format!(
                "{}: directory depth exceeds {MAX_WALK_DEPTH}",
                sanitize_locator_text(&dir.display().to_string())
            ),
        );
        report.truncated = true;
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            push_skipped(
                report,
                format!("{}: {e}", sanitize_locator_text(&dir.display().to_string())),
            );
            return;
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for item in entries {
        if *visited >= MAX_SCAN_FILES {
            report.truncated = true;
            return;
        }
        *visited += 1;
        match item {
            Ok(e) => paths.push(e.path()),
            Err(e) => push_skipped(
                report,
                format!(
                    "{}: unreadable entry ({e})",
                    sanitize_locator_text(&dir.display().to_string())
                ),
            ),
        }
    }
    paths.sort();
    for p in paths {
        if out.len() >= MAX_SCAN_FILES {
            report.truncated = true;
            return;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                push_skipped(report, format!("{}: {e}", sanitize_locator_text(&rel)));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            push_skipped(
                report,
                format!(
                    "{}: symlink skipped (not scanned)",
                    sanitize_locator_text(&rel)
                ),
            );
            continue;
        }
        if meta.is_dir() {
            walk_collect(root, &p, depth + 1, visited, out, report);
        } else if meta.is_file() {
            out.push(p);
        } else {
            push_skipped(
                report,
                format!(
                    "{}: not a regular file or directory (not scanned)",
                    sanitize_locator_text(&rel)
                ),
            );
        }
    }
}

/// Scan a file or directory (bounded size, total bytes, depth, file count, and finding count).
pub fn scan_path(target: &Path) -> LeakReport {
    let mut report = LeakReport::default();
    let mut total_bytes = 0u64;
    let meta = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(e) => {
            push_skipped(
                &mut report,
                format!(
                    "{}: {e}",
                    sanitize_locator_text(&target.display().to_string())
                ),
            );
            return report;
        }
    };
    if meta.file_type().is_symlink() {
        push_skipped(
            &mut report,
            format!(
                "{}: symlink skipped (not scanned)",
                sanitize_locator_text(&target.display().to_string())
            ),
        );
        return report;
    }
    if meta.is_file() {
        scan_file_bounded(
            target,
            &target.display().to_string(),
            &mut total_bytes,
            &mut report,
        );
        return report;
    }
    if meta.is_dir() {
        let mut files = Vec::new();
        let mut visited = 0usize;
        walk_collect(target, target, 0, &mut visited, &mut files, &mut report);
        for f in files {
            if report.truncated
                && (report.findings.len() >= MAX_FINDINGS || total_bytes >= MAX_TOTAL_SCAN_BYTES)
            {
                break;
            }
            let rel = f
                .strip_prefix(target)
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            scan_file_bounded(&f, &rel, &mut total_bytes, &mut report);
        }
        return report;
    }
    push_skipped(
        &mut report,
        format!(
            "{}: not a regular file or directory",
            sanitize_locator_text(&target.display().to_string())
        ),
    );
    report
}

/// Format lint findings without ever echoing matched secret values.
pub fn format_report(report: &LeakReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("output-leak-lint: {LINT_DISCLAIMER}"));
    for f in &report.findings {
        lines.push(format!(
            "leak-lint: rule={} locator={} ({})",
            f.rule, f.locator, f.note
        ));
    }
    for s in &report.skipped {
        lines.push(format!("leak-lint: skipped: {s}"));
    }
    if report.truncated {
        lines.push("leak-lint: scan truncated at configured safety limit".to_string());
    }
    if report.is_clean() {
        lines.push(format!(
            "output-leak-lint: 0 finding(s) across {} file(s)",
            report.scanned_files
        ));
    } else {
        lines.push(format!(
            "output-leak-lint: {} finding(s), {} skipped across {} file(s)",
            report.findings.len(),
            report.skipped.len(),
            report.scanned_files
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_planted_secrets_without_echoing_values() {
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let gh = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let dsn = format!(
            "postgres://admin:{}{}@db.internal/app",
            "S3cr3t", "P4ssw0rd"
        );
        let bearer = format!(
            "Authorization: Bearer {}{}",
            "tok_live_", "9x8c7v6b5n4m3k2j1h0g"
        );
        let email = format!("alice.{}@acme-corp.test", "canary");
        let pem = format!("-----BEGIN {} PRIVATE KEY-----", "EC");
        let assign = format!("client_secret: \"{}-{}\"", "Zx9Cv8Bn7M", "qW6Er5Ty4Ui3Op2");

        let sample = [
            aws.as_str(),
            gh.as_str(),
            jwt.as_str(),
            dsn.as_str(),
            bearer.as_str(),
            email.as_str(),
            pem.as_str(),
            assign.as_str(),
        ]
        .join("\n");
        let mut report = LeakReport::default();
        scan_text("out.json", &sample, &mut report);
        let formatted = format_report(&report).join("\n");

        for expected in [
            "aws_access_key_id",
            "github_token",
            "jwt_token",
            "credential_in_url",
            "bearer_token",
            "email_address",
            "private_key_block",
            "high_entropy_assignment",
        ] {
            assert!(
                report.findings.iter().any(|f| f.rule == expected),
                "missing rule {expected} in {:?}",
                report.findings
            );
        }
        assert!(formatted.contains(LINT_DISCLAIMER));
        for secret in [
            &aws,
            &gh,
            &jwt,
            "S3cr3tP4ssw0rd",
            "9x8c7v6b5n4m3k2j1h0g",
            &email,
            "Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2",
        ] {
            assert!(
                !formatted.contains(secret),
                "leaked secret in output: {formatted}"
            );
        }
    }

    #[test]
    fn catches_review_edge_cases() {
        // Unclosed quote, escaped quote, camelCase keys, JSON/quoted bearer, tab bearer,
        // secrets starting with $/</{, nested PEM, 34-byte JWT, AWS_ prefix, %40 URL,
        // webhook URL, and trailing '-' on email.
        let cases = [
            (
                "high_entropy_assignment",
                "client_secret: \"Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2",
            ),
            (
                "high_entropy_assignment",
                "client_secret: \"a\\\"Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "\"clientSecret\": \"Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "myApiKey: \"Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "my_api_key_v2: \"Zx9Cv8Bn7M-qW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "client_secret: \"$x9Cv8Bn7MqW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "client_secret: \"<Zx9Cv8Bn7MqW6Er5Ty4Ui3Op2\"",
            ),
            (
                "high_entropy_assignment",
                "webhook_secret: \"https://hooks.slack.com/services/T0/B0/Zx9Cv8Bn7MqW6Er5\"",
            ),
            (
                "bearer_token",
                "{\"Authorization\": \"Bearer tok_live_9x8c7v6b5n4m3k2j1h0g\"}",
            ),
            (
                "bearer_token",
                "Authorization: 'Bearer tok_live_9x8c7v6b5n4m3k2j1h0g'",
            ),
            (
                "bearer_token",
                "Authorization: Bearer\ttok_live_9x8c7v6b5n4m3k2j1h0g",
            ),
            (
                "private_key_block",
                "-----BEGIN -----BEGIN EC PRIVATE KEY-----",
            ),
            ("jwt_token", "eyJ12345678.eyJ12345678.1234567890"),
            ("jwt_token", "session-eyJ12345678.eyJ12345678.1234567890"),
            ("aws_access_key_id", "AWS_AKIAIOSFODNN7EXAMPLE"),
            (
                "credential_in_url",
                "https://svc:S3cr3tP4ssw0rd@localhost:8443/hook",
            ),
            (
                "credential_in_url",
                "rediss://svc:S3cr3tP4ssw0rd@127.0.0.1:6379",
            ),
            (
                "credential_in_url",
                "postgres://admin:$uperS3cr3tP4ss@localhost/app",
            ),
            (
                "credential_in_url",
                "postgres://admin:S3cr3tP4ssw0rd%40db.internal/app",
            ),
            ("email_address", "alice@acme.com-"),
        ];
        for (rule, text) in cases {
            let mut r = LeakReport::default();
            scan_text("t.txt", text, &mut r);
            assert!(
                r.findings.iter().any(|f| f.rule == rule),
                "expected rule {rule} for `{text}`, got {:?}",
                r.findings
            );
        }
    }

    #[test]
    fn repeated_secret_assignments_stay_linear_time() {
        let hostile = "secret=".repeat(50_000);
        let mut r = LeakReport::default();
        scan_text("hostile.txt", &hostile, &mut r);
        assert!(r.is_clean());
    }

    #[test]
    fn ignores_digests_uuids_and_doc_emails() {
        let text = format!(
            "\"inventory_hash\": \"sha256:{}\"\n\"public_key\": \"ed25519:{}\"\n\"id\": \"550e8400-e29b-41d4-a716-446655440000\"\n\"contact\": \"team@example.com\"\n\"env\": \"${{API_SECRET}}\"\n\"schema\": \"https://evidex.local/schemas/report.schema.json\"\n",
            "a".repeat(64),
            "b".repeat(64),
        );
        let mut report = LeakReport::default();
        scan_text("report.json", &text, &mut report);
        assert!(
            report.is_clean(),
            "unexpected findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn sanitizes_control_and_bidi_chars_in_locator() {
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let mut report = LeakReport::default();
        scan_text("bad\n\x1b[31m\u{202e}file.txt", &aws, &mut report);
        assert_eq!(report.findings.len(), 1);
        assert!(!report.findings[0].locator.contains('\n'));
        assert!(!report.findings[0].locator.contains('\x1b'));
        assert!(!report.findings[0].locator.contains('\u{202e}'));
    }
}
