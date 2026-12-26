//! Canonical hashing shared by record modules, mirroring evidex._canon.

use serde_json::Value;
use sha2::{Digest, Sha256};
use yaml_rs::py::canonical_bytes;

pub fn sha256_of(data: &Value) -> String {
    let digest = Sha256::digest(canonical_bytes(data));
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
