#![forbid(unsafe_code)]
//! Zero-dependency pure-Rust offline git blame lookup mirroring `src/evidex/git_blame.py`.
//!
//! Uses only local read-only `git` commands with scrubbed `GIT_*` environment variables,
//! `GIT_OPTIONAL_LOCKS=0`, `GIT_CONFIG_NOSYSTEM=1`, `--no-replace-objects`,
//! `core.fsmonitor=false`, `core.pager=cat`, `blame.ignoreRevsFile=`, `--no-textconv`,
//! fail-closed repo-root and shallow-clone checks, cwd `PATH` guarding, strict symlink-hop
//! containment, ANSI/OSC/bidi sanitization, bounded stdout reading, and hard count/time budgets.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_LOCATORS: usize = 100;
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SINGLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SUMMARY_CHARS: usize = 160;
const MAX_SYMLINK_HOPS: usize = 40;
/// Cap buffered stdout (headers are tiny; prevents OOM on huge minified blamed lines).
const MAX_STDOUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameInfo {
    pub commit: String,
    pub file: String,
    pub line: u32,
    pub date: Option<String>,
    pub summary: Option<String>,
    /// Cleaned commit summary before the 160-char display truncation (bounded to 2048 chars)
    /// so downstream redactors do not miss secrets clipped by display truncation.
    pub raw_summary: Option<String>,
}

fn is_unsafe_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Strip ANSI CSI (including colon subparameters), OSC, DCS/APC/PM/SOS, and 2-byte ESC sequences.
fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    // CSI: parameter bytes 0x30..=0x3f, intermediate 0x20..=0x2f, final 0x40..=0x7e.
                    let mut j = i + 2;
                    while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
                        j += 1;
                    }
                    while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                        continue;
                    }
                }
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    // OSC / DCS / SOS / PM / APC terminated by BEL (0x07) or ST (ESC \).
                    let mut j = i + 2;
                    while j < bytes.len() {
                        if bytes[j] == 0x07 {
                            j += 1;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            break;
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
                b' '..=b'~' => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strip ANSI/OSC/escape sequences and unsafe control/bidi chars, trim, and cap at `limit` chars.
pub fn clean_text(value: &str, limit: usize) -> String {
    let stripped = strip_ansi(value);
    let cleaned: String = stripped
        .chars()
        .map(|c| if is_unsafe_char(c) { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= limit {
        trimmed.to_string()
    } else if limit == 0 {
        String::new()
    } else {
        let mut out: String = trimmed.chars().take(limit - 1).collect();
        out.push('…');
        out
    }
}

/// Split a `path:line` locator; return `None` for URLs, newlines, NULs, `file:line:col`, or non-line locators.
pub fn parse_locator(locator: &str) -> Option<(String, u32)> {
    if locator.is_empty()
        || locator.contains("://")
        || locator.contains('\n')
        || locator.contains('\0')
    {
        return None;
    }
    let raw = locator.trim();
    let colon = raw.rfind(':')?;
    if colon == 0 {
        return None;
    }
    let path = &raw[..colon];
    let line_str = &raw[colon + 1..];
    if line_str.is_empty()
        || line_str.len() > 9
        || !line_str.bytes().all(|b| b.is_ascii_digit())
        || line_str.starts_with('0')
    {
        return None;
    }
    // Reject `file:line:col` so the column number is never misparsed as a line number.
    if let Some(prev_colon) = path.rfind(':') {
        let tail = &path[prev_colon + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let line = line_str.parse::<u32>().ok()?;
    Some((path.to_string(), line))
}

fn is_valid_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && !s.bytes().all(|b| b == b'0')
}

/// Convert Unix epoch seconds to UTC `YYYY-MM-DD` (Howard Hinnant's civil-from-days algorithm).
fn unix_to_iso_date(ts: i64) -> Option<String> {
    let days = ts.div_euclid(86_400);
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

/// Fail-closed component-by-component symlink resolver. Returns `None` on symlink loops,
/// unreadable symlinks, hop exhaustion (`>= MAX_SYMLINK_HOPS`), or unavailable cwd for relative paths.
fn resolve_path(path: &Path) -> Option<PathBuf> {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(path)
    };
    let mut pending: Vec<OsString> = base
        .components()
        .map(|c| match c {
            Component::Prefix(p) => p.as_os_str().to_os_string(),
            other => other.as_os_str().to_os_string(),
        })
        .collect();
    pending.reverse();
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;

    while let Some(part) = pending.pop() {
        if part == "/" {
            resolved.push("/");
            continue;
        }
        if part == "." || part.is_empty() {
            continue;
        }
        if part == ".." {
            if resolved.as_os_str() != "/" {
                resolved.pop();
            }
            if resolved.as_os_str().is_empty() {
                resolved.push("/");
            }
            continue;
        }
        let candidate = resolved.join(&part);
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
        {
            if hops >= MAX_SYMLINK_HOPS {
                return None;
            }
            let target = fs::read_link(&candidate).ok()?;
            hops += 1;
            let mut target_parts: Vec<OsString> = target
                .components()
                .map(|c| c.as_os_str().to_os_string())
                .collect();
            if target.is_absolute() {
                resolved.clear();
            }
            target_parts.reverse();
            pending.extend(target_parts);
            continue;
        }
        resolved = candidate;
    }
    if resolved.as_os_str().is_empty() {
        Some(PathBuf::from("/"))
    } else {
        Some(resolved)
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Confirm the candidate executable can actually be invoked (so a `0o700` root-owned decoy earlier
/// in `PATH` does not shadow a real `/usr/bin/git`).
fn probe_git_executable(candidate: &Path) -> bool {
    Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Find `git` on `PATH`, never resolving from inside `cwd` unless `PATH` explicitly lists `cwd`.
fn git_on_path() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let cwd = env::current_dir().ok().and_then(|p| resolve_path(&p))?;
    let on_path: Vec<PathBuf> = env::split_paths(&path_var)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let cwd_listed = on_path
        .iter()
        .filter_map(|p| resolve_path(p))
        .any(|p| p == cwd);
    for dir in &on_path {
        let candidate = dir.join(if cfg!(windows) { "git.exe" } else { "git" });
        if !is_executable_file(&candidate) {
            continue;
        }
        let Some(resolved) = resolve_path(&candidate) else {
            continue;
        };
        if resolved.starts_with(&cwd) && !cwd_listed {
            continue;
        }
        if probe_git_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Read stdout up to `max_bytes`, stopping buffering once a blame header ends (`\n\t`) when
/// `stop_at_source` is set and draining remaining bytes to `io::sink()` so `git` does not die
/// from `SIGPIPE` on huge source lines. Returns `Err` on actual read failure.
fn read_bounded(
    mut pipe: impl Read,
    max_bytes: usize,
    stop_at_source: bool,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = pipe.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let take = n.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&chunk[..take]);
        if stop_at_source && out.windows(2).any(|w| w == b"\n\t") {
            let _ = io::copy(&mut pipe, &mut io::sink());
            break;
        }
        if out.len() >= max_bytes {
            return if stop_at_source {
                // Header exceeded byte cap before reaching '\n\t': fail closed.
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "git blame header exceeded byte cap",
                ))
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "git output exceeded byte cap",
                ))
            };
        }
    }
    Ok(out)
}

fn configure_safe_git_env(cmd: &mut Command) {
    // Scrub inherited GIT_* vars so GIT_DIR/GIT_WORK_TREE/GIT_SHALLOW_FILE/GIT_CONFIG_* cannot
    // bypass repo-root or shallow-clone checks.
    for (key, _) in env::vars_os() {
        if key.to_str().is_some_and(|k| k.starts_with("GIT_")) {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1");
}

fn run_git(
    git: &Path,
    args: &[&OsStr],
    timeout: Duration,
    stop_at_source: bool,
) -> Option<(i32, String)> {
    let mut cmd = Command::new(git);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    configure_safe_git_env(&mut cmd);
    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take()?;

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = read_bounded(stdout_pipe, MAX_STDOUT_BYTES, stop_at_source);
        let _ = tx.send(res);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let wait_left = deadline.saturating_duration_since(Instant::now());
    let read_res = rx.recv_timeout(wait_left).ok()?;
    let bytes = read_res.ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Some((status.code().unwrap_or(-1), text))
}

fn is_repo_root(git: &Path, root: &Path, timeout: Duration) -> bool {
    let args = [
        OsStr::new("-C"),
        root.as_os_str(),
        OsStr::new("--no-replace-objects"),
        OsStr::new("-c"),
        OsStr::new("core.fsmonitor=false"),
        OsStr::new("rev-parse"),
        OsStr::new("--show-toplevel"),
    ];
    let Some((code, out)) = run_git(git, &args, timeout, false) else {
        return false;
    };
    if code != 0 {
        return false;
    }
    let top = out.trim();
    !top.is_empty() && resolve_path(Path::new(top)).as_deref() == Some(root)
}

fn is_shallow_repo(git: &Path, root: &Path, timeout: Duration) -> bool {
    let args = [
        OsStr::new("-C"),
        root.as_os_str(),
        OsStr::new("--no-replace-objects"),
        OsStr::new("-c"),
        OsStr::new("core.fsmonitor=false"),
        OsStr::new("rev-parse"),
        OsStr::new("--is-shallow-repository"),
    ];
    let Some((code, out)) = run_git(git, &args, timeout, false) else {
        return true;
    };
    if code != 0 {
        return true;
    }
    out.trim() != "false"
}

fn resolve_target(root: &Path, rel_or_abs: &str) -> Option<(PathBuf, String)> {
    let candidate = Path::new(rel_or_abs);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };
    let target = resolve_path(&joined)?;
    let rel = target.strip_prefix(root).ok()?;
    if !target.is_file() {
        return None;
    }
    // Preserve literal backslashes on POSIX filenames; only normalize separators on Windows.
    let rel_str = rel.to_str()?;
    let rel_posix = if cfg!(windows) {
        rel_str.replace('\\', "/")
    } else {
        rel_str.to_string()
    };
    Some((target, rel_posix))
}

fn blame_with_context(
    git: &Path,
    root: &Path,
    rel: &str,
    line: u32,
    timeout: Duration,
    is_shallow: bool,
) -> Option<BlameInfo> {
    let range = format!("{line},{line}");
    let args = [
        OsStr::new("-C"),
        root.as_os_str(),
        OsStr::new("--no-replace-objects"),
        OsStr::new("-c"),
        OsStr::new("core.fsmonitor=false"),
        OsStr::new("-c"),
        OsStr::new("core.pager=cat"),
        OsStr::new("-c"),
        OsStr::new("blame.ignoreRevsFile="),
        OsStr::new("blame"),
        OsStr::new("--porcelain"),
        OsStr::new("--no-textconv"),
        OsStr::new("-M"),
        OsStr::new("-L"),
        OsStr::new(&range),
        OsStr::new("--"),
        OsStr::new(rel),
    ];
    let (code, stdout) = run_git(git, &args, timeout, true)?;
    if code != 0 || stdout.is_empty() {
        return None;
    }
    let mut lines = stdout.split('\n');
    let first = lines.next()?;
    let sha = first.split(' ').next()?;
    if !is_valid_sha(sha) {
        return None;
    }
    let mut summary: Option<String> = None;
    let mut raw_summary: Option<String> = None;
    let mut date: Option<String> = None;
    for raw_item in lines {
        if raw_item.starts_with('\t') {
            break;
        }
        let item = raw_item.strip_suffix('\r').unwrap_or(raw_item);
        if item == "boundary" && is_shallow {
            return None;
        }
        if let Some(rest) = item.strip_prefix("summary ") {
            let full: String = strip_ansi(rest)
                .chars()
                .filter_map(|c| {
                    if matches!(
                        c,
                        '\u{00ad}'
                            | '\u{034f}'
                            | '\u{061c}'
                            | '\u{115f}'
                            | '\u{1160}'
                            | '\u{180e}'
                            | '\u{200b}'..='\u{200f}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}'
                            | '\u{3164}'
                            | '\u{fe00}'..='\u{fe0f}'
                            | '\u{feff}'
                            | '\u{ffa0}'
                            | '\u{e0000}'..='\u{e007f}'
                            | '\u{e0100}'..='\u{e01ef}'
                    ) {
                        None
                    } else if is_unsafe_char(c) {
                        Some(' ')
                    } else {
                        Some(c)
                    }
                })
                .skip_while(|c| c.is_whitespace())
                .take(2048)
                .collect();
            let cleaned = clean_text(rest, MAX_SUMMARY_CHARS);
            raw_summary = (!full.trim().is_empty()).then_some(full);
            summary = (!cleaned.is_empty()).then_some(cleaned);
        } else if let Some(rest) = item.strip_prefix("author-time ") {
            date = rest.trim().parse::<i64>().ok().and_then(unix_to_iso_date);
        }
    }
    Some(BlameInfo {
        commit: sha[..12].to_string(),
        file: rel.to_string(),
        line,
        date,
        summary,
        raw_summary,
    })
}

/// Return commit metadata for one `file:line` locator inside `source_root`, or `None`.
pub fn blame_locator(source_root: &Path, locator: &str) -> Option<BlameInfo> {
    blame_locator_with_timeout(source_root, locator, DEFAULT_SINGLE_TIMEOUT)
}

pub fn blame_locator_with_timeout(
    source_root: &Path,
    locator: &str,
    timeout: Duration,
) -> Option<BlameInfo> {
    let deadline = Instant::now() + timeout;
    let (rel_or_abs, line) = parse_locator(locator)?;
    let git = git_on_path()?;
    let root = resolve_path(source_root)?;
    let (_, rel) = resolve_target(&root, &rel_or_abs)?;
    let rem = deadline.checked_duration_since(Instant::now())?;
    if !is_repo_root(&git, &root, rem) {
        return None;
    }
    let rem = deadline.checked_duration_since(Instant::now())?;
    let is_shallow = is_shallow_repo(&git, &root, rem);
    let rem = deadline.checked_duration_since(Instant::now())?;
    blame_with_context(&git, &root, &rel, line, rem, is_shallow)
}

/// Map each resolvable unique locator in `locators` to its git blame metadata.
pub fn blame_locators(
    source_root: &Path,
    locators: &[String],
    max_locators: usize,
    total_timeout: Duration,
) -> BTreeMap<String, BlameInfo> {
    let mut out = BTreeMap::new();
    if locators.is_empty() || max_locators == 0 {
        return out;
    }
    let deadline = Instant::now() + total_timeout;
    let Some(git) = git_on_path() else {
        return out;
    };
    let Some(root) = resolve_path(source_root) else {
        return out;
    };
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return out;
    };
    if !is_repo_root(&git, &root, rem.min(DEFAULT_SINGLE_TIMEOUT)) {
        return out;
    }
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return out;
    };
    let is_shallow = is_shallow_repo(&git, &root, rem.min(DEFAULT_SINGLE_TIMEOUT));
    let unique: BTreeSet<&String> = locators.iter().collect();
    let mut cache: BTreeMap<(String, u32), Option<BlameInfo>> = BTreeMap::new();

    for loc in unique {
        let Some((path, line)) = parse_locator(loc) else {
            continue;
        };
        let Some((_, rel)) = resolve_target(&root, &path) else {
            continue;
        };
        let key = (rel.clone(), line);
        if !cache.contains_key(&key) {
            if cache.len() >= max_locators {
                break;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let info = blame_with_context(
                &git,
                &root,
                &rel,
                line,
                remaining.min(DEFAULT_SINGLE_TIMEOUT),
                is_shallow,
            );
            cache.insert(key.clone(), info);
        }
        if let Some(Some(info)) = cache.get(&key) {
            out.insert(loc.clone(), info.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_cmd(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_AUTHOR_DATE", "2026-12-01T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-01T12:00:00Z")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    #[test]
    fn parses_locators_and_rejects_urls_newlines_nuls_and_columns() {
        assert_eq!(
            parse_locator("src/app.py:42"),
            Some(("src/app.py".to_string(), 42))
        );
        assert_eq!(
            parse_locator("  src/a.py:1  "),
            Some(("src/a.py".to_string(), 1))
        );
        assert_eq!(parse_locator("src/app.py:0"), None);
        assert_eq!(parse_locator("src/app.py:12:4"), None);
        assert_eq!(parse_locator("a\nb.py:1"), None);
        assert_eq!(parse_locator("a\0b.py:1"), None);
        assert_eq!(parse_locator("https://example.com/a:1"), None);
        assert_eq!(parse_locator("src/app.py:1234567890"), None);
        assert_eq!(parse_locator(":5"), None);
    }

    #[test]
    fn sanitizes_ansi_osc_truecolor_bidi_and_truncates() {
        assert_eq!(
            clean_text("\x1b[31mfix\x1b[0m\u{202e} bug\nnow", 160),
            "fix  bug now"
        );
        assert_eq!(
            clean_text("\x1b]8;;https://evil\x07click\x1b]8;;\x07", 160),
            "click"
        );
        assert_eq!(clean_text("\x1b[38:2:255:0:0mhi\x1b[0m", 160), "hi");
        assert_eq!(clean_text("a\u{061c}b", 160), "a b");
        let long = "x".repeat(200);
        let cleaned = clean_text(&long, 160);
        assert_eq!(cleaned.chars().count(), 160);
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn validates_shas_and_unix_dates() {
        assert!(is_valid_sha(&"a".repeat(40)));
        assert!(is_valid_sha(&"f".repeat(64)));
        assert!(!is_valid_sha(&"0".repeat(40)));
        assert!(!is_valid_sha(&"0".repeat(64)));
        assert!(!is_valid_sha(&"A".repeat(40)));
        assert_eq!(unix_to_iso_date(0).as_deref(), Some("1970-01-01"));
        assert_eq!(unix_to_iso_date(-86_400).as_deref(), Some("1969-12-31"));
        assert_eq!(
            unix_to_iso_date(1_766_620_800).as_deref(),
            Some("2025-12-25")
        );
        assert_eq!(
            unix_to_iso_date(1_709_164_800).as_deref(),
            Some("2024-02-29")
        );
        assert!(unix_to_iso_date(i64::MIN).is_none());
        assert!(unix_to_iso_date(i64::MAX).is_none());
    }

    #[test]
    fn read_bounded_stops_at_source_line_and_caps_headers() {
        let data = b"abc\n\thuge-line-after-header-xxxxxxxxxxxxxxxx";
        let got = read_bounded(&data[..], 1024, true).unwrap();
        assert!(got.starts_with(b"abc\n\t"));
        assert!(read_bounded(&vec![b'a'; 64][..], 16, true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_hop_exhaustion_fails_closed() {
        use std::os::unix::fs::symlink;
        let base = env::temp_dir().join(format!("evidex-git-blame-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        symlink(".", base.join("loop")).unwrap();
        let deep = (0..45).fold(base.clone(), |acc, _| acc.join("loop"));
        assert!(resolve_path(&deep.join("file.py")).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn blames_real_temp_git_repo_and_rejects_outside_and_shallow_boundary() {
        let base = env::temp_dir().join(format!("evidex-git-blame-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        git_cmd(&base, &["init", "-b", "main"]);
        fs::write(base.join("app.py"), "line1 = 1\nline2 = 2\n").unwrap();
        git_cmd(&base, &["add", "app.py"]);
        git_cmd(&base, &["commit", "-m", "initial commit"]);

        let info = blame_locator(&base, "app.py:2").unwrap();
        assert_eq!(info.commit.len(), 12);
        assert_eq!(info.file, "app.py");
        assert_eq!(info.line, 2);
        assert_eq!(info.date.as_deref(), Some("2026-12-01"));
        assert_eq!(info.summary.as_deref(), Some("initial commit"));

        // Reject escaping path and subdirectory non-root.
        assert!(blame_locator(&base, "../etc/passwd:1").is_none());
        let sub = base.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("f.py"), "x = 1\n").unwrap();
        assert!(blame_locator(&sub, "f.py:1").is_none());

        // Deduplicate app.py:1 and ./app.py:1 while skipping URL.
        let batch = blame_locators(
            &base,
            &[
                "app.py:1".to_string(),
                "./app.py:1".to_string(),
                "app.py:2".to_string(),
                "https://example.com/a:1".to_string(),
            ],
            MAX_LOCATORS,
            TOTAL_TIMEOUT,
        );
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.get("app.py:1"), batch.get("./app.py:1"));

        // Shallow clone cutoff must return None (even if caller sets GIT_SHALLOW_FILE).
        let shallow = env::temp_dir().join(format!("evidex-git-blame-sh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&shallow);
        let url = format!("file://{}", base.display());
        let st = Command::new("git")
            .args(["clone", "--depth", "1", &url, shallow.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(st.success());
        assert!(blame_locator(&shallow, "app.py:1").is_none());

        let _ = fs::remove_dir_all(&shallow);
        let _ = fs::remove_dir_all(&base);
    }
}
