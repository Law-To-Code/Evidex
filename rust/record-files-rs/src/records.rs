//! Helpers for record files, mirroring src/evidex/_records.py.

use std::fs;
use std::path::Path;

use serde_json::{Map, Value};
use yaml_rs::py::{is_truthy, py_float, py_repr, py_str, py_strip};
use yaml_rs::{DumpOptions, LoadError, dump_yaml, load_document};

use crate::date::Date;
use crate::date::parse_date_iso;

#[derive(Debug, Clone)]
pub enum Error {
    /// A RecordError with its exact message.
    Record(String),
    /// A case that falls back to Python so its original error text is kept byte-for-byte.
    Fallback,
}

impl Error {
    pub fn record(message: impl Into<String>) -> Self {
        Error::Record(message.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Record(m) => f.write_str(m),
            Error::Fallback => f.write_str("fallback"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn is_truthy_pub(value: &Value) -> bool {
    is_truthy(value)
}

pub fn record_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Record(message.into()))
}

pub fn fallback<T>() -> Result<T> {
    Err(Error::Fallback)
}

pub fn py_number_str(n: &serde_json::Number) -> String {
    if n.is_f64() {
        n.as_f64().map(py_float).unwrap_or_else(|| n.to_string())
    } else {
        n.to_string()
    }
}

pub fn value_py_str(value: &Value) -> String {
    match value {
        Value::Number(n) => py_number_str(n),
        _ => py_str(value),
    }
}

pub fn normalize_path(path: &Path) -> std::path::PathBuf {
    yaml_rs::py::py_path(path)
}

pub fn read_record_file(path: &Path, fmt_key: &str, version: i64) -> Result<Map<String, Value>> {
    let path = normalize_path(path);
    let path = path.as_path();
    let display = path.to_string_lossy().into_owned();
    let doc = match load_document(path) {
        Ok(v) => v,
        Err(LoadError::TooLarge(msg)) => {
            return record_error(format!("{display}: not valid YAML or JSON ({msg})"));
        }
        Err(LoadError::Io(e)) => {
            let message = match e.kind() {
                std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
                std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
                std::io::ErrorKind::IsADirectory => "Is a directory".to_string(),
                std::io::ErrorKind::NotADirectory => "Not a directory".to_string(),
                _ => {
                    let text = e.to_string();
                    text.split(" (os error").next().unwrap_or(&text).to_string()
                }
            };
            return record_error(format!("{display}: cannot be read ({message})"));
        }
        Err(LoadError::Fallback(msg)) => {
            return record_error(format!("{display}: not valid YAML or JSON ({msg})"));
        }
    };
    let Some(map) = doc.as_object() else {
        return record_error(format!(
            "{display}: must be a mapping that starts with {fmt_key}: {version}"
        ));
    };
    let version_ok = match map.get(fmt_key) {
        Some(Value::Bool(true)) => version == 1,
        Some(Value::Number(n)) => n.as_f64() == Some(version as f64),
        _ => false,
    };
    if !version_ok {
        return record_error(format!(
            "{display}: {fmt_key}: this version of Evidex reads format {version}"
        ));
    }
    Ok(map.clone())
}

pub fn known(doc: &Map<String, Value>, keys: &[&str], where_: &str) -> Result<()> {
    let mut extra: Vec<&str> = doc
        .keys()
        .map(String::as_str)
        .filter(|k| !keys.contains(k))
        .collect();
    if !extra.is_empty() {
        extra.sort_unstable();
        return record_error(format!(
            "{where_}: unknown key(s) {}; use only {}",
            extra.join(", "),
            keys.join(", ")
        ));
    }
    Ok(())
}

pub fn text(
    doc: &Map<String, Value>,
    key: &str,
    where_: &str,
    required: bool,
) -> Result<Option<String>> {
    let value = doc.get(key);
    let missing = matches!(value, None | Some(Value::Null))
        || matches!(value, Some(Value::String(s)) if py_strip(s).is_empty());
    if missing {
        if required {
            return record_error(format!("{where_}: {key}: missing; give it as text"));
        }
        return Ok(None);
    }
    let value = value.unwrap();
    match value {
        Value::String(_) | Value::Number(_) => {}
        _ => return record_error(format!("{where_}: {key}: give it as text")),
    }
    let rendered = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => py_number_str(n),
        _ => unreachable!(),
    };
    Ok(Some(py_strip(&rendered).to_string()))
}

pub fn date(
    doc: &Map<String, Value>,
    key: &str,
    where_: &str,
    required: bool,
) -> Result<Option<Date>> {
    let value = doc.get(key);
    let missing = matches!(value, None | Some(Value::Null))
        || matches!(value, Some(Value::String(s)) if s.is_empty());
    if missing {
        if required {
            return record_error(format!(
                "{where_}: {key}: missing; give a date as YYYY-MM-DD"
            ));
        }
        return Ok(None);
    }
    let value = value.unwrap();
    let as_text = value_py_str(value);
    match parse_date_iso(&as_text) {
        Some(d) => Ok(Some(d)),
        None => record_error(format!(
            "{where_}: {key}: {} is not a date; use YYYY-MM-DD",
            py_repr(value)
        )),
    }
}

pub fn items(doc: &Map<String, Value>, key: &str, where_: &str) -> Result<Vec<Map<String, Value>>> {
    let value = doc.get(key);
    let value = match value {
        Some(v) if is_truthy(v) => v,
        _ => return Ok(Vec::new()),
    };
    let Value::Array(list) = value else {
        return record_error(format!("{where_}: {key}: give a list of entries"));
    };
    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let Some(obj) = entry.as_object() else {
            return record_error(format!("{where_}: {key}: give a list of entries"));
        };
        out.push(obj.clone());
    }
    Ok(out)
}

pub fn write_yaml(path: &Path, doc: &Value, header: &str) -> Result<()> {
    write_yaml_with_aliases(path, doc, header, &[])
}

pub fn write_yaml_with_aliases(
    path: &Path,
    doc: &Value,
    header: &str,
    aliases: &[Vec<Vec<yaml_rs::PathSegment>>],
) -> Result<()> {
    if yaml_rs::c_dumper_or_safe_fallback(doc) {
        return fallback();
    }
    let path = normalize_path(path);
    let path = path.as_path();
    let opts = DumpOptions {
        sort_keys: false,
        allow_unicode: true,
        width: 100,
        default_flow_style: Some(false),
    };
    let text = if aliases.is_empty() {
        dump_yaml(doc, opts)
    } else {
        yaml_rs::dump_yaml_with_aliases(doc, opts, aliases)
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return fallback();
    }
    let mut content = String::with_capacity(header.len() + text.len());
    content.push_str(header);
    content.push_str(&text);
    match fs::write(path, content.as_bytes()) {
        Ok(()) => Ok(()),
        Err(_) => fallback(),
    }
}
