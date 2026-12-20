//! The Rust port of `src/evidex/packs/__init__.py`.
//!
//! `binding_errors`, `validate_pack` and `load_pack` stay in Python: they call the
//! YAML/data-backed `evidex.core` loaders and `evidex._files` (`schema_errors`,
//! `load_document`). `is_signed_off` only reads the pack's own sign-off field, and
//! `rego_path` checks a file name and joins it beside the pack file.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use pycompat::{
    Kind, attr_get, decoded_path, decoded_str, kind, py_repr, subscript, truthy, type_name,
};
use serde_json::Value;

/// Port of `is_signed_off` (`src/evidex/packs/__init__.py:82`).
pub fn is_signed_off(pack: Value) -> Result<bool, String> {
    let meta = subscript(&pack, "pack")?;
    let sign_off = attr_get(&meta, "sign_off")?;
    Ok(sign_off.is_some_and(|value| kind(&value) != Kind::None))
}

/// Port of `rego_path` (`src/evidex/packs/__init__.py:86`).
pub fn rego_path(pack: Value, pack_path: Value) -> Result<Option<PathBuf>, String> {
    let meta = subscript(&pack, "pack")?;
    let raw_name = match attr_get(&meta, "rego")? {
        Some(value) if truthy(&value) => value,
        _ => return Ok(None),
    };
    let Some(name) = decoded_str(&raw_name) else {
        if kind(&raw_name) == Kind::Path {
            return Err(file_name_error(&raw_name));
        }
        return Err(path_argument_error(&raw_name));
    };
    if pure_name(&name) != name || name == "." || name == ".." {
        return Err(file_name_error(&raw_name));
    }
    let pack_path_text = match decoded_str(&pack_path) {
        Some(text) => text,
        None => match decoded_path(&pack_path) {
            Some(text) => text,
            None => return Err(path_argument_error(&pack_path)),
        },
    };
    let parent = pure_parent(&pack_path_text);
    Ok(Some(PathBuf::from(join_beside(&parent, &name))))
}

fn file_name_error(raw: &Value) -> String {
    format!(
        "ValueError: pack.rego must be a file name in the pack's folder, got {}",
        py_repr(raw)
    )
}

fn path_argument_error(value: &Value) -> String {
    format!(
        "TypeError: argument should be a str or an os.PathLike object where __fspath__ returns a str, not '{}'",
        type_name(value)
    )
}

/// The root prefix and non-empty, non-`.` components of a POSIX path, as `pathlib` parses it.
fn path_components(path: &str) -> (String, Vec<&str>) {
    let root = if path.starts_with("//") && !path.starts_with("///") {
        "//"
    } else if path.starts_with('/') {
        "/"
    } else {
        ""
    };
    let parts = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    (root.to_string(), parts)
}

/// `pathlib.PurePosixPath(path).name`.
fn pure_name(path: &str) -> String {
    let (_, parts) = path_components(path);
    parts
        .last()
        .map_or_else(String::new, |part| (*part).to_string())
}

/// `str(pathlib.PurePosixPath(path).parent)`.
fn pure_parent(path: &str) -> String {
    let (root, parts) = path_components(path);
    if parts.len() <= 1 {
        if root.is_empty() {
            ".".to_string()
        } else {
            root
        }
    } else {
        format!("{}{}", root, parts[..parts.len() - 1].join("/"))
    }
}

/// `str(Path(parent) / name)` for a validated single-component `name`.
fn join_beside(parent: &str, name: &str) -> String {
    match parent {
        "." => name.to_string(),
        "/" | "//" => format!("{parent}{name}"),
        _ => format!("{parent}/{name}"),
    }
}
