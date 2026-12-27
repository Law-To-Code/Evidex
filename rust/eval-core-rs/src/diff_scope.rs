//! Bounded, untrusted-patch parser and verification test-stub generator for
//! `evidex review-pack --diff` / `--diff-file`.
//!
//! Inspired by Meta Engineering's *Catching JiTTests* dual workflows (`intent_aware_risk`
//! and `dodgy_diff_delta`). All generated stubs are static templates for a human or
//! external runner to review — Evidex **never** executes them automatically.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Explicit bounds for untrusted unified-diff patches.
pub const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DIFF_FILES: usize = 256;
pub const MAX_HUNKS_PER_FILE: usize = 128;
pub const MAX_ADDED_LINES_PER_FILE: usize = 200;
pub const MAX_NEW_TABLES: usize = 64;
pub const MAX_LINE_LEN: usize = 512;
const GIT_DIFF_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffFile {
    pub path: String,
    pub hunks: usize,
    pub added_lines: Vec<String>,
    pub removed_count: usize,
    pub binary_skipped: bool,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffScope {
    pub files: Vec<DiffFile>,
    pub binary_files_skipped: usize,
    pub rejected_paths: Vec<String>,
    pub new_sql_tables: Vec<String>,
    pub new_tables_without_deletion_job: Vec<String>,
    pub truncated: bool,
}

/// Strip ANSI CSI/OSC/DCS/APC/PM/SOS, 2-byte ESC, control, and bidi chars; cap at `MAX_LINE_LEN`.
pub fn sanitize_text(s: &str) -> String {
    git_blame_rs::clean_text(s, MAX_LINE_LEN)
}

fn has_unsafe_path_char(s: &str) -> bool {
    s.chars().any(|ch| {
        matches!(
            ch,
            '\u{0000}'..='\u{001f}'
                | '\u{007f}'..='\u{009f}'
                | '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
    })
}

/// Strictly validate a raw relative path **before** any truncation or character stripping.
/// Rejects control/ANSI/bidi chars, overlong paths, absolute paths, `..`, backslashes, and drive letters.
fn validate_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.len() > MAX_LINE_LEN || has_unsafe_path_char(trimmed) {
        return None;
    }
    let path = trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed);
    if path.is_empty() || path == "/dev/null" {
        return None;
    }
    if path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return None;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    for seg in path.split('/') {
        if seg == ".." || seg.is_empty() {
            return None;
        }
    }
    Some(path.to_string())
}

/// Parse `diff --git a/<p1> b/<p2>` handling spaces inside paths safely.
fn parse_diff_git_header(rest: &str) -> (Option<&str>, Option<&str>) {
    // Prefer exact split when `rest` is `a/<x> b/<x>` (common case, handles spaces unambiguously).
    if let Some(after_a) = rest.strip_prefix("a/") {
        let len = after_a.len();
        if len >= 3 && (len - 3).is_multiple_of(2) {
            let half = (len - 3) / 2;
            if after_a.is_char_boundary(half)
                && after_a.is_char_boundary(half + 3)
                && &after_a[half..half + 3] == " b/"
                && after_a[..half] == after_a[half + 3..]
            {
                return (Some(&after_a[..half]), Some(&after_a[half + 3..]));
            }
        }
    }
    // Check `/dev/null` deletions/additions explicitly.
    if let Some(a) = rest.strip_suffix(" /dev/null") {
        return (Some(a), Some("/dev/null"));
    }
    if let Some(b) = rest.strip_prefix("/dev/null ") {
        return (Some("/dev/null"), Some(b));
    }
    // Fallback: require exactly one ` b/` boundary.
    let mut matches = rest.match_indices(" b/");
    let Some((idx, _)) = matches.next() else {
        return (None, None);
    };
    if matches.next().is_some() {
        // Ambiguous spaced rename header; let `---`/`+++` refine or reject.
        return (None, None);
    }
    (Some(&rest[..idx]), Some(&rest[idx + 1..]))
}

/// Validate a git commit range `<base>..<head>` or `<base>...<head>` without invoking a shell.
/// Disallows `:` (index/blob syntax), leading `-`, leading/trailing `.`, and embedded `..`.
pub fn validate_rev_range(spec: &str) -> Result<String, String> {
    let s = spec.trim();
    if s.is_empty()
        || s.starts_with('-')
        || has_unsafe_path_char(s)
        || s.chars().any(char::is_whitespace)
    {
        return Err("invalid --diff revision range".to_string());
    }
    let (left, sep, right) = if let Some((l, r)) = s.split_once("...") {
        (l, "...", r)
    } else if let Some((l, r)) = s.split_once("..") {
        (l, "..", r)
    } else {
        return Err("--diff must be formatted as <base>..<head>".to_string());
    };
    let ok_ref = |r: &str| {
        !r.is_empty()
            && !r.starts_with('-')
            && !r.starts_with('.')
            && !r.ends_with('.')
            && !r.contains("..")
            && r.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'_' | b'/' | b'@' | b'^' | b'~' | b'-')
            })
    };
    if !ok_ref(left) || !ok_ref(right) {
        return Err("invalid characters in --diff revision range".to_string());
    }
    Ok(format!("{left}{sep}{right}"))
}

/// Read an untrusted patch file from disk, refusing symlinks, non-regular files,
/// symlink-swap TOCTOU races, and files exceeding `MAX_DIFF_BYTES`.
pub fn read_diff_file(path: &Path) -> Result<String, String> {
    let pre = fs::symlink_metadata(path)
        .map_err(|e| format!("{}: cannot inspect patch file: {e}", path.display()))?;
    if pre.file_type().is_symlink() {
        return Err(format!("{}: refusing symlink patch file", path.display()));
    }
    if !pre.file_type().is_file() {
        return Err(format!(
            "{}: patch path must be a regular file",
            path.display()
        ));
    }
    if pre.len() > MAX_DIFF_BYTES as u64 {
        return Err(format!(
            "{}: patch file exceeds {} byte limit",
            path.display(),
            MAX_DIFF_BYTES
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o100_000 | 0o4_000); // O_NOFOLLOW | O_NONBLOCK (arm/aarch64)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000 | 0o4_000); // O_NOFOLLOW | O_NONBLOCK (x86_64/generic)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("{}: cannot stat opened patch file: {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err(format!(
            "{}: patch path must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(format!(
                "{}: patch file changed during open (possible symlink swap)",
                path.display()
            ));
        }
    }
    // Bound read directly on the opened fd so growing/procfs files cannot OOM.
    let mut bytes = Vec::new();
    file.take((MAX_DIFF_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_DIFF_BYTES {
        return Err(format!(
            "{}: patch file exceeds {} byte limit",
            path.display(),
            MAX_DIFF_BYTES
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_bounded(stream: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let _ = stream.take((limit + 1) as u64).read_to_end(&mut buf);
    if buf.len() > limit {
        buf.truncate(limit);
        (buf, true)
    } else {
        (buf, false)
    }
}

/// Run read-only `git diff` inside `source_root` with hardened flags (no ext-diff, no textconv,
/// no fsmonitor/hooks/pager, scrubbed `GIT_*` env, bounded output, and hard timeout).
pub fn read_git_diff(source_root: &Path, spec: &str) -> Result<String, String> {
    let range = validate_rev_range(spec)?;
    let root = fs::canonicalize(source_root).map_err(|e| format!("invalid --source-root: {e}"))?;
    if !root.is_dir() {
        return Err("--source-root must be a directory".to_string());
    }
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_EXTERNAL_DIFF", "")
        .env("LC_ALL", "C")
        .arg("-C")
        .arg(&root)
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.attributesFile=/dev/null")
        .arg("--no-replace-objects")
        .arg("diff")
        .arg("--no-ext-diff")
        .arg("--no-textconv")
        .arg("--unified=3")
        .arg("--no-color")
        .arg("--find-renames")
        .arg("--end-of-options")
        .arg(&range)
        .arg("--")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git diff: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        stdout_pipe.map_or((Vec::new(), false), |s| read_bounded(s, MAX_DIFF_BYTES))
    });
    let err_handle =
        thread::spawn(move || stderr_pipe.map_or((Vec::new(), false), |s| read_bounded(s, 8192)));

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() >= GIT_DIFF_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err("git diff timed out".to_string());
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("failed waiting on git diff: {e}"));
            }
        }
    };

    let (out_bytes, out_trunc) = out_handle.join().unwrap_or((Vec::new(), true));
    let (err_bytes, _) = err_handle.join().unwrap_or((Vec::new(), false));
    if out_trunc {
        return Err(format!(
            "git diff output exceeds {MAX_DIFF_BYTES} byte limit"
        ));
    }
    if !status.success() {
        let stderr = sanitize_text(&String::from_utf8_lossy(&err_bytes));
        return Err(format!("git diff failed: {stderr}"));
    }
    Ok(String::from_utf8_lossy(&out_bytes).into_owned())
}

fn is_sql_path(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".sql")
}

/// Extract safe SQL table identifier from an added `CREATE [GLOBAL|LOCAL] [TEMP|TEMPORARY|UNLOGGED] TABLE [IF NOT EXISTS] <name>` line.
fn detect_new_sql_table(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 || !tokens[0].eq_ignore_ascii_case("create") {
        return None;
    }
    let mut idx = 1usize;
    if tokens
        .get(idx)
        .is_some_and(|t| t.eq_ignore_ascii_case("global") || t.eq_ignore_ascii_case("local"))
    {
        idx += 1;
    }
    if tokens.get(idx).is_some_and(|t| {
        t.eq_ignore_ascii_case("temp")
            || t.eq_ignore_ascii_case("temporary")
            || t.eq_ignore_ascii_case("unlogged")
    }) {
        idx += 1;
    }
    if !tokens
        .get(idx)
        .is_some_and(|t| t.eq_ignore_ascii_case("table"))
    {
        return None;
    }
    idx += 1;
    if tokens
        .get(idx)
        .is_some_and(|t| t.eq_ignore_ascii_case("if"))
        && tokens
            .get(idx + 1)
            .is_some_and(|t| t.eq_ignore_ascii_case("not"))
        && tokens
            .get(idx + 2)
            .is_some_and(|t| t.eq_ignore_ascii_case("exists"))
    {
        idx += 3;
    }
    let raw = tokens.get(idx)?;
    let trimmed = raw
        .split('(')
        .next()
        .unwrap_or(raw)
        .rsplit('.')
        .next()
        .unwrap_or(raw)
        .trim_matches(|c: char| matches!(c, '"' | '`' | '[' | ']' | ';'));
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Parse an untrusted unified diff and cross-check any newly created SQL tables
/// against the **global** inventory's `deletion_jobs[].deletes` list.
pub fn parse_unified_diff(patch: &str, global_deleted_tables: &BTreeSet<String>) -> DiffScope {
    let mut files: Vec<DiffFile> = Vec::new();
    let mut rejected_paths: Vec<String> = Vec::new();
    let mut binary_files_skipped = 0usize;
    let mut truncated = false;
    let mut current: Option<DiffFile> = None;
    let mut new_tables: BTreeSet<String> = BTreeSet::new();
    let mut in_binary = false;
    let mut in_hunk = false;
    let mut section_rejected = false;

    let flush = |cur: &mut Option<DiffFile>, out: &mut Vec<DiffFile>, trunc: &mut bool| {
        if let Some(f) = cur.take() {
            if f.truncated {
                *trunc = true;
            }
            if out.len() >= MAX_DIFF_FILES {
                *trunc = true;
            } else {
                out.push(f);
            }
        }
    };

    for raw_line in patch.lines() {
        // Validate header paths on the RAW line BEFORE any truncation or control stripping.
        if let Some(rest) = raw_line.strip_prefix("diff --git ") {
            flush(&mut current, &mut files, &mut truncated);
            in_binary = false;
            in_hunk = false;
            section_rejected = false;
            if files.len() >= MAX_DIFF_FILES {
                truncated = true;
                break;
            }
            let (a_opt, b_opt) = parse_diff_git_header(rest);
            let a_ok = match a_opt {
                Some("/dev/null") => true,
                Some(a) => validate_rel_path(a).is_some(),
                None => false,
            };
            let b_valid = match b_opt {
                Some("/dev/null") => None,
                Some(b) => validate_rel_path(b),
                None => None,
            };
            if !a_ok {
                rejected_paths.push(sanitize_text(a_opt.unwrap_or(rest)));
                current = None;
                section_rejected = true;
                continue;
            }
            match b_valid {
                Some(path) => {
                    current = Some(DiffFile {
                        path,
                        hunks: 0,
                        added_lines: Vec::new(),
                        removed_count: 0,
                        binary_skipped: false,
                        truncated: false,
                    });
                }
                None => {
                    if b_opt != Some("/dev/null") {
                        rejected_paths.push(sanitize_text(b_opt.unwrap_or(rest)));
                    }
                    current = None;
                    section_rejected = true;
                }
            }
            continue;
        }
        if raw_line.starts_with("GIT binary patch")
            || (raw_line.starts_with("Binary files ") && raw_line.ends_with(" differ"))
        {
            in_binary = true;
            in_hunk = false;
            binary_files_skipped += 1;
            if let Some(ref mut f) = current {
                f.binary_skipped = true;
            }
            continue;
        }
        if !in_hunk && let Some(a_path) = raw_line.strip_prefix("--- ") {
            in_binary = false;
            let candidate = a_path.split('\t').next().unwrap_or(a_path).trim();
            if candidate != "/dev/null" && validate_rel_path(candidate).is_none() {
                rejected_paths.push(sanitize_text(candidate));
                current = None;
                section_rejected = true;
            }
            continue;
        }
        if !in_hunk && let Some(b_path) = raw_line.strip_prefix("+++ ") {
            in_binary = false;
            if section_rejected {
                continue;
            }
            let candidate = b_path.split('\t').next().unwrap_or(b_path).trim();
            if candidate == "/dev/null" {
                continue;
            }
            if let Some(valid) = validate_rel_path(candidate) {
                if current.is_none() && files.len() < MAX_DIFF_FILES {
                    current = Some(DiffFile {
                        path: valid,
                        hunks: 0,
                        added_lines: Vec::new(),
                        removed_count: 0,
                        binary_skipped: false,
                        truncated: false,
                    });
                } else if let Some(ref mut f) = current {
                    f.path = valid;
                }
            } else {
                rejected_paths.push(sanitize_text(candidate));
                current = None;
                section_rejected = true;
            }
            continue;
        }
        if in_binary {
            continue;
        }
        if raw_line.starts_with("@@ ") {
            in_hunk = true;
            if let Some(ref mut f) = current {
                if f.hunks < MAX_HUNKS_PER_FILE {
                    f.hunks += 1;
                } else {
                    f.truncated = true;
                    truncated = true;
                }
            }
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(raw_added) = raw_line.strip_prefix('+') {
            let added = sanitize_text(raw_added);
            // Only record added lines & SQL tables for accepted files within caps.
            if let Some(ref mut f) = current {
                if f.added_lines.len() < MAX_ADDED_LINES_PER_FILE {
                    if is_sql_path(&f.path)
                        && let Some(tbl) = detect_new_sql_table(&added)
                    {
                        if new_tables.contains(&tbl) || new_tables.len() < MAX_NEW_TABLES {
                            new_tables.insert(tbl);
                        } else {
                            truncated = true;
                        }
                    }
                    f.added_lines.push(added);
                } else {
                    f.truncated = true;
                    truncated = true;
                }
            }
        } else if raw_line.starts_with('-')
            && let Some(ref mut f) = current
        {
            f.removed_count += 1;
        }
    }
    flush(&mut current, &mut files, &mut truncated);

    let new_sql_tables: Vec<String> = new_tables.into_iter().collect();
    let new_tables_without_deletion_job: Vec<String> = new_sql_tables
        .iter()
        .filter(|t| !global_deleted_tables.contains(&t.to_ascii_lowercase()))
        .cloned()
        .collect();

    DiffScope {
        files,
        binary_files_skipped,
        rejected_paths,
        new_sql_tables,
        new_tables_without_deletion_job,
        truncated,
    }
}

/// Strictly restrict interpolated identifiers to `[A-Za-z0-9_]` (prevents SQL/Python/shell injection)
/// and prefix `_` if the first character is a digit so Python identifiers remain valid.
fn safe_ident(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect();
    if s.is_empty() {
        return "target_table".to_string();
    }
    if s.as_bytes()[0].is_ascii_digit() {
        s.insert(0, '_');
        s.truncate(64);
    }
    s
}

/// Escape an arbitrary string safely for JSON/Python/Rego double-quoted literals.
fn safe_quoted(raw: &str) -> String {
    let clean = sanitize_text(raw);
    serde_json::to_string(&clean).unwrap_or_else(|_| "\"\"".to_string())
}

impl DiffScope {
    pub fn to_json(&self) -> Value {
        json!({
            "files": self.files.iter().map(|f| json!({
                "path": f.path,
                "hunks": f.hunks,
                "added_count": f.added_lines.len(),
                "removed_count": f.removed_count,
                "binary_skipped": f.binary_skipped,
                "truncated": f.truncated,
            })).collect::<Vec<_>>(),
            "binary_files_skipped": self.binary_files_skipped,
            "rejected_paths": self.rejected_paths,
            "new_sql_tables": self.new_sql_tables,
            "new_tables_without_deletion_job": self.new_tables_without_deletion_job,
            "truncated": self.truncated,
        })
    }

    /// Generate strictly escaped, non-auto-executed verification test-template stubs.
    pub fn verification_stubs(&self) -> Value {
        let mut sql_stubs = Vec::new();
        let mut rego_stubs = Vec::new();
        let mut pytest_stubs = Vec::new();
        let mut http_stubs = Vec::new();
        let mut seen_idents = BTreeSet::new();

        for tbl in &self.new_tables_without_deletion_job {
            let ident = safe_ident(tbl);
            if !seen_idents.insert(ident.clone()) {
                continue;
            }
            let quoted = safe_quoted(&ident);
            sql_stubs.push(format!(
                "-- Template only (never auto-executed): verify deletion job removes rows from {ident}\nSELECT count(*) AS remaining_rows FROM \"{ident}\" WHERE deleted_at IS NULL;"
            ));
            rego_stubs.push(format!(
                "# Template only (never auto-executed): check global deletion_jobs cover {ident}\ndeny[msg] {{\n  not some_deletion_covers({quoted})\n  msg := sprintf(\"missing deletion job for table %s\", [{quoted}])\n}}"
            ));
            pytest_stubs.push(format!(
                "# Template only (never auto-executed)\ndef test_deletion_covers_{ident}(db_conn):\n    assert {quoted} in configured_deletion_tables(), \"uncovered table\"\n"
            ));
            http_stubs.push(json!({
                "note": "Offline HTTP fixture template only (never auto-executed)",
                "method": "DELETE",
                "path": format!("/api/dsr/{ident}/{{subject_id}}"),
                "expect_status": [200, 204],
                "verify_table_empty": ident,
            }));
        }

        if sql_stubs.is_empty()
            && let Some(first_file) = self.files.first()
        {
            let fq = safe_quoted(&first_file.path);
            pytest_stubs.push(format!(
                "# Template only (never auto-executed)\ndef test_diff_behavior_check():\n    changed = {fq}\n    assert changed, \"replace with behavioral assertion for diff\"\n"
            ));
        }

        json!({
            "auto_executed": false,
            "notice": "Static verification templates only. Evidex never executes these automatically; review and escape before running.",
            "sql": sql_stubs,
            "rego": rego_stubs,
            "pytest": pytest_stubs,
            "http_fixture": http_stubs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_patch_catches_uncovered_table_and_rejects_traversal_and_control_chars() {
        let patch = r#"diff --git a/db/migrations/002.sql b/db/migrations/002.sql
--- a/db/migrations/002.sql
+++ b/db/migrations/002.sql
@@ -1,0 +1,5 @@
+CREATE TABLE IF NOT EXISTS candidate_photos (
+  id bigint PRIMARY KEY,
+  photo_blob bytea
+);
+++literal_plus_prefix
diff --git a/../../etc/passwd b/../../etc/passwd
--- a/../../etc/passwd
+++ b/../../etc/passwd
@@ -1,1 +1,2 @@
+root:x:0:0
+CREATE TABLE evil_from_rejected (id int);
diff --git a/../../etc/my passwd b/../../etc/my passwd
Binary files a/../../etc/my passwd and b/../../etc/my passwd differ
diff --git a/../../etc/passwd b/safe.sql
--- a/../../etc/passwd
+++ b/safe.sql
@@ -1,1 +1,1 @@
+CREATE TABLE resurrected_evil (id int);
diff --git a/assets/logo.png b/assets/logo.png
Binary files a/assets/logo.png and b/assets/logo.png differ
"#;
        let mut deleted = BTreeSet::new();
        deleted.insert("candidates".to_string());
        let scope = parse_unified_diff(patch, &deleted);
        assert_eq!(scope.files.len(), 2);
        assert_eq!(scope.files[0].added_lines.len(), 5);
        assert_eq!(scope.binary_files_skipped, 2);
        assert!(scope.rejected_paths.len() >= 2);
        assert_eq!(scope.new_sql_tables, vec!["candidate_photos"]);
        assert_eq!(
            scope.new_tables_without_deletion_job,
            vec!["candidate_photos"]
        );

        let stubs = scope.verification_stubs();
        assert_eq!(stubs["auto_executed"], false);
        assert!(
            stubs["sql"][0]
                .as_str()
                .unwrap()
                .contains("\"candidate_photos\"")
        );
    }

    #[test]
    fn escapes_injected_identifiers_and_rejects_overlong_or_null_paths() {
        assert_eq!(sanitize_text("a\x1b[31mred\x1b[0m\u{202e}x"), "ared x");
        assert_eq!(
            sanitize_text("a\x1b]8;;https://evil\x07click\x1b]8;;\x07"),
            "aclick"
        );
        assert_eq!(sanitize_text("a\u{200f}b\u{061c}c\u{200b}d"), "a b c d");
        assert_eq!(safe_ident("users; DROP TABLE x; --"), "usersDROPTABLEx");
        assert_eq!(safe_ident("123users"), "_123users");
        assert!(validate_rel_path(&format!("a/{}/../../etc/passwd", "x".repeat(520))).is_none());
        assert!(validate_rel_path("a/foo\0bar.sql").is_none());
        assert!(validate_rev_range("main..feature/x").is_ok());
        assert!(validate_rev_range("a....b").is_err());
        assert!(validate_rev_range("HEAD..HEAD:path").is_err());
        assert!(validate_rev_range("--exec=evil..HEAD").is_err());
        assert!(validate_rev_range("HEAD;whoami..main").is_err());
    }

    #[test]
    fn read_diff_file_rejects_symlinks() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let tmp = std::env::temp_dir().join(format!("evidex-diff-sym-{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(&tmp).unwrap();
            let real = tmp.join("real.patch");
            let link = tmp.join("link.patch");
            fs::write(&real, "diff --git a/a.py b/a.py\n").unwrap();
            symlink(&real, &link).unwrap();
            assert!(read_diff_file(&link).is_err());
            let _ = fs::remove_dir_all(&tmp);
        }
    }
}
