//! The Rust port of `src/evidex/packs/law_status.py`.
//!
//! `law_status` stays in Python: its `on` argument is a `datetime.date`, which does not cross
//! the generated PyO3 binding (`TypeError: unsupported argument type date`). `is_draft` only
//! reads the pack's own fields.

#![forbid(unsafe_code)]

use pycompat::{attr_get, py_eq, subscript, truthy};
use serde_json::Value;

/// Port of `is_draft` (`src/evidex/packs/law_status.py:28`).
pub fn is_draft(pack: Value) -> Result<bool, String> {
    let meta = subscript(&pack, "pack")?;
    let raw = attr_get(&meta, "law_status")?;
    let status = match raw {
        Some(value) if truthy(&value) => attr_get(&value, "status")?,
        _ => None,
    };
    Ok(status.is_some_and(|status| py_eq(&status, &Value::String("draft".to_string()))))
}
