//! Evidence-bundle verification mirroring verify_bundle in src/evidex/bundle.py.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use yaml_rs::py::{canonical_bytes, py_path, py_repr, py_strip};

pub const FORMAT: &str = "evidex-bundle/1";
pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.sig";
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
];

#[derive(Debug, Default)]
pub struct Verification {
    pub ok: bool,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
    pub signed: bool,
    pub signature_checked: bool,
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

pub enum VerifyOutcome {
    Checked(Verification),
    /// Exact Python error text for parse, key-loading or IO cases.
    Fallback,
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

fn manifest_problem(manifest: &Value) -> Option<String> {
    let Some(obj) = manifest.as_object() else {
        return Some(format!("{MANIFEST} is not a JSON object"));
    };
    if obj.get("format").and_then(Value::as_str) != Some(FORMAT) {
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
        return resolve_with_symlinks(&next);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        return resolve_with_symlinks(parent).join(name);
    }
    path.to_path_buf()
}

fn load_public_key(path: &Path) -> Option<[u8; 32]> {
    let text = fs::read_to_string(path).ok()?;
    let mut b64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN PUBLIC KEY-----" {
            inside = true;
            continue;
        }
        if line == "-----END PUBLIC KEY-----" {
            break;
        }
        if inside {
            b64.push_str(line);
        }
    }
    if !inside {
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

fn check_signature(
    v: &mut Verification,
    manifest: &Value,
    sig_path: &Path,
    public_key: &Path,
) -> Result<(), ()> {
    let Some(raw_key) = load_public_key(public_key) else {
        return Err(());
    };
    let public_hex = format!(
        "ed25519:{}",
        raw_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let block = manifest.get("signature").and_then(Value::as_object);
    if block.is_none_or(|b| b.get("algorithm").and_then(Value::as_str) != Some("ed25519"))
        || !sig_path.is_file()
    {
        v.fail(
            "the signature is incomplete: the manifest and manifest.sig must both be there".into(),
        );
        return Ok(());
    }
    let block = block.unwrap();
    if block.get("public_key").and_then(Value::as_str) != Some(public_hex.as_str()) {
        v.fail("signed with a different key from the one you trust".into());
        return Ok(());
    }
    let Ok(sig_text) = fs::read_to_string(sig_path) else {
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
    let Ok(key) = VerifyingKey::from_bytes(&raw_key) else {
        return Err(());
    };
    if key.verify(&canonical_bytes(manifest), &signature).is_err() {
        v.fail("the signature does not match the manifest".into());
        return Ok(());
    }
    v.signature_checked = true;
    Ok(())
}

fn walk_entries(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let is_dir = fs::symlink_metadata(&path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        out.push(path.clone());
        if is_dir {
            walk_entries(&path, out)?;
        }
    }
    Ok(())
}

pub fn verify_bundle(folder: &Path, public_key: Option<&Path>) -> VerifyOutcome {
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
    let text = match fs::read_to_string(&manifest_path) {
        Ok(text) => text,
        Err(_) => return VerifyOutcome::Fallback,
    };
    let manifest: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return VerifyOutcome::Fallback,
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
            v.fail(format!("{name}: not a file this bundle may list"));
            continue;
        }
        if !listed.insert(name.to_string()) {
            v.fail(format!("{name}: listed more than once in {MANIFEST}"));
            continue;
        }
        if is_symlink(&path) {
            v.fail(format!(
                "{name}: is a link to another file, not a file in the bundle"
            ));
        } else if !path.is_file() {
            v.fail(format!("{name}: missing"));
        } else {
            let expected = eo.get("sha256").and_then(Value::as_str).unwrap_or("");
            match sha256_file(&path) {
                Ok(digest) if digest != expected => {
                    v.fail(format!("{name}: changed since the bundle was made"));
                }
                Err(_) => {
                    v.fail(format!("{name}: missing"));
                }
                _ => {}
            }
        }
    }

    let mut all: Vec<PathBuf> = Vec::new();
    if walk_entries(&root, &mut all).is_err() {
        return VerifyOutcome::Fallback;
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
            v.fail(format!("{rel_str}: a link added after the bundle was made"));
        } else if p.is_file() {
            v.fail(format!("{rel_str}: added after the bundle was made"));
        }
    }

    if let Some(inv_entry) = files
        .iter()
        .find(|e| e.get("role").and_then(Value::as_str) == Some("inventory"))
    {
        let inv_name = inv_entry.get("name").and_then(Value::as_str).unwrap_or("");
        let inv_path = root.join(inv_name);
        if inv_path.is_file() && !is_symlink(&inv_path) {
            let inv_doc = match yaml_rs::load_document(&inv_path) {
                Ok(doc) => doc,
                Err(_) => return VerifyOutcome::Fallback,
            };
            let recorded = manifest["report"]["inventory_hash"].as_str().unwrap_or("");
            if !inventory_hash_matches(&inv_doc, recorded) {
                v.fail("the report was not written from the inventory in this bundle".into());
            }
            for e in &files {
                if e.get("role").and_then(Value::as_str) == Some("history") {
                    let name = e.get("name").and_then(Value::as_str).unwrap_or("");
                    let hp = root.join(name);
                    if hp.is_file() && !is_symlink(&hp) {
                        match history_rs::read_history(&hp) {
                            Ok(entries) => {
                                for line in history_rs::unrecorded(&entries, &inv_doc) {
                                    v.fail(format!("confirmation history: {line}"));
                                }
                            }
                            Err(err) => v.fail(err),
                        }
                    }
                }
            }
        }
    }

    v.signed = manifest.get("signature").is_some() || sig_path.exists();
    match (v.signed, public_key) {
        (false, Some(_)) => v.fail("not signed, but you asked to check a signature".into()),
        (false, None) => v.notes.push(
            "not signed: the hashes show the files match the manifest, not who made it".into(),
        ),
        (true, None) => v.notes.push(
            "signed, but the signature was not checked: give --public-key with a key you trust"
                .into(),
        ),
        (true, Some(key)) => {
            if check_signature(&mut v, &manifest, &sig_path, key).is_err() {
                return VerifyOutcome::Fallback;
            }
        }
    }
    VerifyOutcome::Checked(v)
}
