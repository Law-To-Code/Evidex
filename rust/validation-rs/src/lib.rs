#![forbid(unsafe_code)]
//! Pure-Rust ports for evidex validate and evidex verify.

pub mod bundle;
pub mod leak_lint;
pub mod pack;
pub mod report;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::VerifyOutcome;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("evidex-validation-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pack_binding_errors_match_rules() {
        let pack = json!({
            "pack": {"id": "eu-gdpr", "version": "1", "law": "eu-gdpr"},
            "rules": [{
                "id": "xx-bad/A1", "core_obligation": "not_a_type", "checks": ["nope"],
                "evaluate": {}
            }]
        });
        let errs = pack::binding_errors(&pack);
        assert!(
            errs.iter()
                .any(|e| e.contains("must start with the pack id"))
        );
        assert!(errs.iter().any(|e| e.contains("unknown core obligation")));
        assert!(errs.iter().any(|e| e.contains("unknown check")));
    }

    #[test]
    fn verifies_unsigned_bundle_and_detects_change() {
        let dir = temp_dir("bundle");
        for (name, body) in [
            (
                "report/report.json",
                "{\"run\": {\"inventory_hash\": \"sha256:fixture\"}}",
            ),
            (
                "inventory/inventory.yaml",
                "system: {name: X}\ndata_categories: []\nstores: []\n",
            ),
            ("pack/eu-gdpr.yaml", "id: eu-gdpr\n"),
        ] {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
        }
        let sha = |rel: &str| {
            use sha2::Digest as _;
            let data = fs::read(dir.join(rel)).unwrap();
            format!("sha256:{:x}", sha2::Sha256::digest(data))
        };
        let inv_doc = yaml_rs::load_document(&dir.join("inventory/inventory.yaml")).unwrap();
        let inv_hash = {
            use sha2::Digest as _;
            format!(
                "sha256:{:x}",
                sha2::Sha256::digest(yaml_rs::py::canonical_bytes(&inv_doc))
            )
        };
        let manifest = json!({
            "format": "evidex-bundle/1",
            "files": [
                {"role": "report", "name": "report/report.json", "sha256": sha("report/report.json")},
                {"role": "inventory", "name": "inventory/inventory.yaml", "sha256": sha("inventory/inventory.yaml")},
                {"role": "pack", "name": "pack/eu-gdpr.yaml", "sha256": sha("pack/eu-gdpr.yaml")}
            ],
            "report": {"inventory_hash": inv_hash}
        });
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        let VerifyOutcome::Checked(v) = bundle::verify_bundle(&dir, None) else {
            panic!("fallback")
        };
        assert!(v.ok, "{:?}", v.problems);
        fs::write(dir.join("extra.txt"), "x").unwrap();
        let VerifyOutcome::Checked(v) = bundle::verify_bundle(&dir, None) else {
            panic!("fallback")
        };
        assert!(!v.ok && v.problems.iter().any(|p| p.contains("added after")));
        let _ = fs::remove_dir_all(&dir);
    }
}
