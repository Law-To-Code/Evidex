//! Filesystem and Findings helpers mirroring `src/evidex/discover/readers/__init__.py`.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::build::scan_entry;
use crate::model::Findings;

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "site-packages",
    ".terraform",
    "dist",
    "build",
];

pub fn display_path(path: &Path) -> String {
    yaml_rs::py::py_path(path).to_string_lossy().into_owned()
}

pub fn os_strerror(err: &io::Error) -> String {
    if let Some(code) = err.raw_os_error() {
        let known = match code {
            1 => Some("Operation not permitted"),
            2 => Some("No such file or directory"),
            5 => Some("Input/output error"),
            13 => Some("Permission denied"),
            16 => Some("Device or resource busy"),
            17 => Some("File exists"),
            20 => Some("Not a directory"),
            21 => Some("Is a directory"),
            22 => Some("Invalid argument"),
            24 => Some("Too many open files"),
            28 => Some("No space left on device"),
            36 => Some("File name too long"),
            40 => Some("Too many levels of symbolic links"),
            _ => None,
        };
        if let Some(text) = known {
            return text.to_string();
        }
    }
    let text = err.to_string();
    text.split(" (os error").next().unwrap_or(&text).to_string()
}

pub fn problem_os(err: &io::Error) -> String {
    format!("could not be read ({})", os_strerror(err))
}

pub fn problem_name(type_name: &str) -> String {
    format!("could not be parsed ({type_name})")
}

pub fn inside(root: &Path, path: &Path) -> bool {
    let Ok(root_resolved) = fs::canonicalize(root) else {
        return false;
    };
    let Ok(path_resolved) = fs::canonicalize(path) else {
        return false;
    };
    path_resolved.starts_with(root_resolved)
}

fn py_suffix(path: &Path) -> String {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    match name.rfind('.') {
        Some(pos) if pos > 0 => name[pos..].to_lowercase(),
        _ => String::new(),
    }
}

pub(crate) fn path_cmp_key(path: &Path) -> Vec<Vec<u8>> {
    path.components()
        .map(|c| match c {
            Component::RootDir => b"/".to_vec(),
            Component::CurDir => b".".to_vec(),
            Component::ParentDir => b"..".to_vec(),
            Component::Normal(s) => s.as_encoded_bytes().to_vec(),
            Component::Prefix(p) => p.as_os_str().as_encoded_bytes().to_vec(),
        })
        .collect()
}

#[allow(clippy::collapsible_if)]
pub(crate) fn collect_walk_errors(dir: &Path, errors: &mut Vec<String>) {
    match fs::read_dir(dir) {
        Err(err) => {
            errors.push(format!("{}: {}", display_path(dir), os_strerror(&err)));
        }
        Ok(read_dir) => {
            let mut children: Vec<PathBuf> = read_dir
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect();
            children.sort();
            for child in children {
                if child.is_dir() && !is_symlink(&child) {
                    collect_walk_errors(&child, errors);
                }
            }
        }
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn collect_rglob(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.filter_map(Result::ok) {
        let path = entry.path();
        out.push(path.clone());
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
            collect_rglob(&path, out);
        }
    }
}

/// Files under root with one of the suffixes, sorted, skipping vendored and build folders.
pub fn walk(
    root_str: &str,
    suffixes: &[&str],
    mut errors: Option<&mut Vec<String>>,
) -> Vec<PathBuf> {
    let root = yaml_rs::py::py_path(Path::new(root_str));
    if root.is_file() {
        let suffix = py_suffix(&root);
        if suffixes.iter().any(|s| *s == suffix) {
            return vec![root];
        }
        return Vec::new();
    }
    if let Some(errs) = errors.as_deref_mut() {
        if !root.is_dir() {
            errs.push(format!(
                "{}: the folder does not exist or cannot be opened",
                display_path(&root)
            ));
        }
        collect_walk_errors(&root, errs);
    }
    let mut all = Vec::new();
    if root.is_dir() {
        collect_rglob(&root, &mut all);
    }
    let mut out = Vec::new();
    for p in all {
        if !p.is_file() {
            continue;
        }
        let suffix = py_suffix(&p);
        if !suffixes.iter().any(|s| *s == suffix) {
            continue;
        }
        let Ok(rel) = p.strip_prefix(&root) else {
            continue;
        };
        if rel.components().any(|c| match c {
            Component::Normal(s) => s.to_str().is_some_and(|name| SKIP_DIRS.contains(&name)),
            _ => false,
        }) {
            continue;
        }
        if !inside(&root, &p) {
            continue;
        }
        out.push(p);
    }
    out.sort_by_key(|p| path_cmp_key(p));
    out
}

pub fn locators(found: &Findings) -> Vec<String> {
    let mut out = Vec::new();
    for item in &found.stores {
        out.push(item.locator.clone());
        for value in item.notes.values() {
            out.push(value.clone());
        }
    }
    for item in &found.flows {
        out.push(item.locator.clone());
    }
    for item in &found.decisions {
        out.push(item.locator.clone());
    }
    for item in &found.deletions {
        out.push(item.locator.clone());
    }
    for item in &found.forms {
        out.push(item.locator.clone());
    }
    out
}

pub fn finish_files(
    found: &mut Findings,
    reader: &str,
    read: &[PathBuf],
    bad: &[(PathBuf, String)],
    errors: &[String],
) -> Findings {
    let locs = locators(found);
    let failed: std::collections::HashSet<String> =
        bad.iter().map(|(p, _)| display_path(p)).collect();
    let names: Vec<String> = read
        .iter()
        .map(|p| display_path(p))
        .filter(|n| !failed.contains(n))
        .collect();
    let mut held = std::collections::HashSet::new();
    for n in &names {
        if locs
            .iter()
            .any(|loc| loc == n || loc.starts_with(&format!("{n}:")))
        {
            held.insert(n.clone());
        }
    }
    for (path, problem) in bad {
        found.failures.push(crate::model::Failure::new(
            reader,
            display_path(path),
            problem.clone(),
        ));
    }
    for e in errors {
        let (target, why) = match e.split_once(": ") {
            Some((t, w)) => (t.to_string(), w.to_string()),
            None => (e.clone(), String::new()),
        };
        found.failures.push(crate::model::Failure::new(
            reader,
            target,
            if why.is_empty() {
                "could not be read".to_string()
            } else {
                why
            },
        ));
        found
            .not_seen
            .push(format!("a folder a reader could not list: {e}"));
    }
    found.scans.push(scan_entry(
        reader,
        "files",
        &names,
        &held,
        bad.len() + errors.len(),
    ));
    found.clone()
}

/// Read a file's text the way Python `Path.read_text(encoding="utf-8")` does
/// (strict UTF-8, universal newlines). `errors_replace` mirrors `errors="replace"`.
pub fn read_text_py(path: &Path, errors_replace: bool) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| problem_os(&e))?;
    let text = if errors_replace {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::from_utf8(bytes).map_err(|_| problem_name("UnicodeDecodeError"))?
    };
    Ok(normalize_newlines(&text))
}

pub fn normalize_newlines(raw: &str) -> String {
    if !raw.contains('\r') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn json_obj(pairs: &[(&str, Value)]) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), v.clone());
    }
    Value::Object(m)
}
