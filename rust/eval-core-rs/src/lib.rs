#![forbid(unsafe_code)]
//! Pure-Rust core for Evidex rule evaluation, rule packs, explanations, review packs,
//! benchmarks, setup checks, evidence-bundle writing, and automated runs.

pub mod bench;
pub mod bundle;
pub mod diff_scope;
pub mod distill;
pub mod evaluate;
pub mod explain;
pub mod facts;
pub mod packs;
pub mod pbes2;
pub mod report_ids;
pub mod review_pack;
pub mod run;
pub mod setup;

pub const EVIDEX_VERSION: &str = "0.1.0.dev0";

pub const READING_RULES: &[&str] = &[
    "This report is evidence for a person to review. It is not legal advice.",
    "Passed means the tool found evidence that the control is in place. It does not prove that the system complies with the law.",
    "Needs review is a question for a lawyer or privacy officer to answer. It is not a softer kind of failure.",
    "If a rule pack has not been checked by a lawyer, or a quote from the law has not been checked against the official text, the row says so.",
];

/// Format a `serde_json::Value` as `json.dumps(v, indent=2, ensure_ascii=False) + "\n"`.
pub fn format_json_pretty(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json_pretty(value, 0, &mut out);
    out.push('\n');
    out
}

fn write_json_pretty(value: &serde_json::Value, indent: usize, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => {
            if n.is_f64() {
                out.push_str(&yaml_rs::py::py_float(n.as_f64().unwrap_or(0.0)));
            } else {
                out.push_str(&n.to_string());
            }
        }
        serde_json::Value::String(s) => out.push_str(&yaml_rs::py::json_quote(s, false)),
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child = indent + 2;
            for (i, item) in items.iter().enumerate() {
                for _ in 0..child {
                    out.push(' ');
                }
                write_json_pretty(item, child, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push(' ');
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let child = indent + 2;
            for (i, (k, v)) in map.iter().enumerate() {
                for _ in 0..child {
                    out.push(' ');
                }
                out.push_str(&yaml_rs::py::json_quote(k, false));
                out.push_str(": ");
                write_json_pretty(v, child, out);
                if i + 1 < map.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            for _ in 0..indent {
                out.push(' ');
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;
    use sha2::{Digest, Sha256};

    use crate::bundle::{load_private_key, make_keys, public_hex};
    use crate::evaluate::blind_spots_for;
    use crate::explain::{normalise, sentence_count};
    use crate::packs::{is_signed_off, load_pack, status_words};
    use crate::report_ids::finding_id;
    use crate::setup::download_opa_with;

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn blind_spots_handles_empty_known_and_unknown_readers() {
        let empty = blind_spots_for(&[]);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0]["reader"], "none");
        assert_eq!(empty[0]["name"], "No reader ran");

        let unknown = blind_spots_for(&["future-reader".to_string()]);
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0]["reader"], "future-reader");
        assert!(
            unknown[0]["cannot_see"][0]
                .as_str()
                .unwrap()
                .contains("no published list")
        );
    }

    #[test]
    fn download_opa_checks_sha256_and_rejects_mismatch() {
        let tmp = std::env::temp_dir().join(format!("evidex-opa-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let dest = tmp.join("opa");
        let payload = b"fake-opa-binary";
        let good_sum = format!("{}  opa_linux_amd64_static\n", sha256_hex(payload));

        // Use a non-pinned version string so our test payload hash can pass checksum validation.
        let ok = download_opa_with(
            Some(&dest),
            "9.9.9-test",
            Some("opa_linux_amd64_static"),
            |url| {
                if url.ends_with(".sha256") {
                    Ok(good_sum.as_bytes().to_vec())
                } else {
                    Ok(payload.to_vec())
                }
            },
        );
        assert_eq!(ok.unwrap(), dest);
        assert!(dest.is_file());

        // Corrupted payload must fail and not overwrite dest.
        let bad_dest = tmp.join("opa-bad");
        let bad = download_opa_with(
            Some(&bad_dest),
            "9.9.9-test",
            Some("opa_linux_amd64_static"),
            |url| {
                if url.ends_with(".sha256") {
                    Ok(good_sum.as_bytes().to_vec())
                } else {
                    Ok(b"tampered".to_vec())
                }
            },
        );
        assert!(bad.is_err());
        assert!(!bad_dest.exists());

        // Non-hex checksum must fail.
        let invalid_sum = download_opa_with(
            Some(&bad_dest),
            "9.9.9-test",
            Some("opa_linux_amd64_static"),
            |url| {
                if url.ends_with(".sha256") {
                    Ok(b"not-a-hex-digest\n".to_vec())
                } else {
                    Ok(payload.to_vec())
                }
            },
        );
        assert!(invalid_sum.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn keygen_round_trip_and_encrypted_refusal() {
        let tmp = std::env::temp_dir().join(format!("evidex-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let key_base = tmp.join("k");
        let (priv_p, pub_p, fp) = make_keys(&key_base, false).unwrap();
        assert!(priv_p.is_file());
        assert!(pub_p.is_file());
        assert!(fp.starts_with("ed25519:"));
        let loaded = load_private_key(&priv_p).unwrap();
        assert_eq!(public_hex(&loaded.verifying_key()), fp);
        assert!(make_keys(&tmp.join("enc"), true).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn packs_preserve_unverified_lawyer_wording() {
        let pack_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packs")
            .join("eu-gdpr.yaml");
        let pack = load_pack(&pack_path).unwrap();
        assert!(!is_signed_off(&pack));
        assert_eq!(status_words("unverified"), "not yet checked by a lawyer");
    }

    #[test]
    fn explain_and_finding_id_helpers() {
        assert_eq!(normalise("  Hello,\u{00a0}world!  "), "Hello, world!");
        assert_eq!(sentence_count("One sentence."), 1);
        assert_eq!(sentence_count("One. Two."), 2);
        let id1 = finding_id(&json!({
            "law": "eu-gdpr",
            "rule_id": "eu-gdpr/A5-1-e",
            "evidence": [{"locator": "a.sql:1"}]
        }));
        let id2 = finding_id(&json!({
            "law": "eu-gdpr",
            "rule_id": "eu-gdpr/A5-1-e",
            "evidence": [{"locator": "a.sql:1"}]
        }));
        assert_eq!(id1, id2);
    }
}
