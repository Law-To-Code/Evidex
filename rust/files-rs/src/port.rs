//! The Rust port of `src/evidex/_files.py`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// Port of `load_yaml` (`src/evidex/_files.py:55`).
pub fn load_yaml(text: String) -> Result<serde_json::Value, String> {
    let _ = &text;
    unimplemented!("port `load_yaml` from src/evidex/_files.py")
}

/// Port of `load_document` (`src/evidex/_files.py:129`).
pub fn load_document(path: serde_json::Value) -> Result<serde_json::Value, String> {
    let _ = &path;
    unimplemented!("port `load_document` from src/evidex/_files.py")
}

/// Port of `schema_errors` (`src/evidex/_files.py:154`).
pub fn schema_errors(name: String, document: serde_json::Value) -> Result<Vec<String>, String> {
    let _ = (&name, &document);
    unimplemented!("port `schema_errors` from src/evidex/_files.py")
}
