#![forbid(unsafe_code)]
//! Zero-dependency pure-Rust offline git blame lookup mirroring `src/evidex/git_blame.py`.
//!
//! Uses only local read-only `git` commands with `GIT_OPTIONAL_LOCKS=0`, `core.fsmonitor=false`,
//! `core.pager=cat`, `--no-textconv`, strict repo-root and shallow-clone checks, cwd `PATH`
//! guarding, ANSI/bidi sanitization, and hard count/time budgets.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_LOCATORS: usize = 100;
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SINGLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SUMMARY_CHARS: usize = 160;
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameInfo {
    pub commit: String,
    pub file: String,
    pub line: u32,
    pub date: Option<String>,
    pub summary: Option<String>,
}

fn is_unsafe_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Strip ANSI CSI sequences (`\x1b\[[0-9;?]*[ -/]*[@-~]`).
fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || matches!(bytes[j], b';' | b'?'))
            {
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
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strip ANSI CSI and unsafe control/bidi chars, trim, and cap at `limit` characters.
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

/// Split a `path:line` locator; return `None` for URLs, `file:line:col`, or non-line locators.
pub fn parse_locator(locator: &str) -> Option<(String, u32)> {
    if locator.is_empty() || locator.contains("://") {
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
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

fn resolve_path(path: &Path) -> PathBuf {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut pending: Vec<OsString> = base
        .components()
        .map(|c| c.as_os_str().to_os_string())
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
            && hops < MAX_SYMLINK_HOPS
            && let Ok(target) = fs::read_link(&candidate)
        {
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
        PathBuf::from("/")
    } else {
        resolved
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

/// Find `git` on `PATH`, never resolving from cwd unless `PATH` explicitly lists it.
fn git_on_path() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let cwd = env::current_dir().ok().map(|p| resolve_path(&p));
    let on_path: Vec<PathBuf> = env::split_paths(&path_var)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let cwd_listed = cwd
        .as_ref()
        .is_some_and(|c| on_path.iter().any(|p| resolve_path(p) == *c));
    for dir in &on_path {
        let candidate = dir.join(if cfg!(windows) { "git.exe" } else { "git" });
        if is_executable_file(&candidate) {
            let resolved = resolve_path(&candidate);
            if let (Some(parent), Some(c)) = (resolved.parent(), cwd.as_ref())
                && parent == c.as_path()
                && !cwd_listed
            {
                return None;
            }
            return Some(candidate);
        }
    }
    None
}

fn run_git(git: &Path, args: &[&str], timeout: Duration) -> Option<(i32, String)> {
    let mut child = Command::new(git)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };
    let bytes = reader.join().ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Some((status.code().unwrap_or(-1), text))
}

fn is_repo_root(git: &Path, root: &Path, timeout: Duration) -> bool {
    let root_s = root.to_string_lossy();
    let Some((code, out)) = run_git(
        git,
        &[
            "-C",
            &root_s,
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--show-toplevel",
        ],
        timeout,
    ) else {
        return false;
    };
    if code != 0 {
        return false;
    }
    let top = out.trim();
    !top.is_empty() && resolve_path(Path::new(top)) == root
}

fn is_shallow_repo(git: &Path, root: &Path, timeout: Duration) -> bool {
    let root_s = root.to_string_lossy();
    let Some((code, out)) = run_git(
        git,
        &[
            "-C",
            &root_s,
            "-c",
            "core.fsmonitor=false",
            "rev-parse",
            "--is-shallow-repository",
        ],
        timeout,
    ) else {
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
    let target = resolve_path(&joined);
    let rel = target.strip_prefix(root).ok()?;
    if !target.is_file() {
        return None;
    }
    let rel_posix = rel.to_str()?.replace('\\', "/");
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
    let root_s = root.to_string_lossy();
    let range = format!("{line},{line}");
    let (code, stdout) = run_git(
        git,
        &[
            "-C",
            &root_s,
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.pager=cat",
            "blame",
            "--porcelain",
            "--no-textconv",
            "-M",
            "-L",
            &range,
            "--",
            rel,
        ],
        timeout,
    )?;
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
    let mut date: Option<String> = None;
    for item in lines {
        if item.starts_with('\t') {
            break;
        }
        if item == "boundary" && is_shallow {
            return None;
        }
        if let Some(rest) = item.strip_prefix("summary ") {
            let cleaned = clean_text(rest, MAX_SUMMARY_CHARS);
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
    let (_, line) = parse_locator(locator)?;
    let (rel_or_abs, _) = parse_locator(locator)?;
    let git = git_on_path()?;
    let root = resolve_path(source_root);
    let (_, rel) = resolve_target(&root, &rel_or_abs)?;
    if !is_repo_root(&git, &root, timeout) {
        return None;
    }
    let is_shallow = is_shallow_repo(&git, &root, timeout);
    blame_with_context(&git, &root, &rel, line, timeout, is_shallow)
}

/// Map each resolvable unique locator in `locators` to its git blame metadata.
pub fn blame_locators(
    source_root: &Path,
    locators: &[String],
    max_locators: usize,
    total_timeout: Duration,
) -> BTreeMap<String, BlameInfo> {
    let mut out = BTreeMap::new();
    let Some(git) = git_on_path() else {
        return out;
    };
    let root = resolve_path(source_root);
    if !is_repo_root(&git, &root, DEFAULT_SINGLE_TIMEOUT) {
        return out;
    }
    let is_shallow = is_shallow_repo(&git, &root, DEFAULT_SINGLE_TIMEOUT);
    let deadline = Instant::now() + total_timeout;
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
            if cache.len() >= max_locators || Instant::now() >= deadline {
                break;
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .clamp(Duration::from_millis(100), DEFAULT_SINGLE_TIMEOUT);
            let info = blame_with_context(&git, &root, &rel, line, remaining, is_shallow);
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

    #[test]
    fn parses_locators_and_rejects_urls_and_columns() {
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
        assert_eq!(parse_locator("https://example.com/a:1"), None);
        assert_eq!(parse_locator("src/app.py:1234567890"), None);
        assert_eq!(parse_locator(":5"), None);
    }

    #[test]
    fn sanitizes_ansi_bidi_and_truncates() {
        assert_eq!(
            clean_text("\x1b[31mfix\x1b[0m\u{202e} bug\nnow", 160),
            "fix  bug now"
        );
        let long = "x".repeat(200);
        let cleaned = clean_text(&long, 160);
        assert_eq!(cleaned.chars().count(), 160);
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn converts_unix_epoch_to_iso_utc_date() {
        assert_eq!(unix_to_iso_date(0).as_deref(), Some("1970-01-01"));
        assert_eq!(
            unix_to_iso_date(1_766_620_800).as_deref(),
            Some("2025-12-25")
        );
        assert_eq!(
            unix_to_iso_date(1_709_164_800).as_deref(),
            Some("2024-02-29")
        );
    }

    #[test]
    fn blames_real_temp_git_repo_and_rejects_outside_paths() {
        let base = env::temp_dir().join(format!("evidex-git-blame-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let run = |args: &[&str]| {
            let st = Command::new("git")
                .args(args)
                .current_dir(&base)
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "t@example.com")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "t@example.com")
                .env("GIT_AUTHOR_DATE", "2026-12-01T12:00:00Z")
                .env("GIT_COMMITTER_DATE", "2026-12-01T12:00:00Z")
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-b", "main"]);
        fs::write(base.join("app.py"), "line1 = 1\nline2 = 2\n").unwrap();
        run(&["add", "app.py"]);
        run(&["commit", "-m", "initial commit"]);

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

        let batch = blame_locators(
            &base,
            &[
                "app.py:1".to_string(),
                "app.py:2".to_string(),
                "https://example.com/a:1".to_string(),
            ],
            MAX_LOCATORS,
            TOTAL_TIMEOUT,
        );
        assert_eq!(batch.len(), 2);
        assert!(batch.contains_key("app.py:1"));
        assert!(batch.contains_key("app.py:2"));

        let _ = fs::remove_dir_all(&base);
    }
}
