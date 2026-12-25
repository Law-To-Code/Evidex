#![forbid(unsafe_code)]
//! PyYAML-compatible YAML/JSON document loading and dumping for pure-Rust Evidex.

mod emitter;
mod loader;
pub mod py;

pub use emitter::{DumpOptions, dump_yaml};
pub use loader::{
    LoadError, MAX_DOCUMENT_BYTES, MAX_YAML_VALUES, YAML_TOO_LARGE_MESSAGE, load_document,
    load_yaml,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn dump(value: &serde_json::Value) -> String {
        dump_yaml(
            value,
            DumpOptions {
                sort_keys: false,
                allow_unicode: true,
                width: 100,
                default_flow_style: Some(false),
            },
        )
    }

    #[test]
    fn loads_pyyaml_11_scalars_dates_and_duplicates() {
        let v = load_yaml("a: yes\nb: no\nc: on\nd: 012\nt: 2026-12-18\nq: 'yes'\na: 2\n").unwrap();
        assert_eq!(
            v,
            json!({
                "a": 2,
                "b": false,
                "c": true,
                "d": 10,
                "q": "yes",
                "t": "2026-12-18"
            })
        );
    }

    #[test]
    fn loads_anchors_aliases_and_merge_keys() {
        let v = load_yaml("base: &b {x: 1, y: 2}\nchild:\n  <<: *b\n  y: 3\nother: *b\n").unwrap();
        assert_eq!(
            v,
            json!({
                "base": {"x": 1, "y": 2},
                "child": {"x": 1, "y": 3},
                "other": {"x": 1, "y": 2}
            })
        );
    }

    #[test]
    fn refuses_alias_bombs() {
        let mut lines = vec!["a: &a [x, x, x, x, x, x, x, x, x, x]".to_string()];
        let mut prev = "a".to_string();
        for name in ["b", "c", "d", "e", "f", "g", "h", "i", "j"] {
            lines.push(format!(
                "{name}: &{name} [{}]",
                vec![format!("*{prev}"); 10].join(", ")
            ));
            prev = name.to_string();
        }
        let err = load_yaml(&format!("{}\n", lines.join("\n"))).unwrap_err();
        match err {
            LoadError::TooLarge(message) => assert!(message.contains("aliases")),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn dumps_pyyaml_bytes() {
        let doc = json!({
            "evidex_signoff": 1,
            "title": "Café pack",
            "started_on": "2026-12-18",
            "steps": [{"id": "step1", "role": "lawyer"}],
            "empty": [],
            "note": "line\nbreak",
            "quote": "a 'quote'",
            "yes": "yes",
        });
        let expected = concat!(
            "evidex_signoff: 1\n",
            "title: Café pack\n",
            "started_on: '2026-12-18'\n",
            "steps:\n",
            "- id: step1\n",
            "  role: lawyer\n",
            "empty: []\n",
            "note: 'line\n",
            "\n",
            "  break'\n",
            "quote: a 'quote'\n",
            "'yes': 'yes'\n",
        );
        assert_eq!(dump(&doc), expected);
    }

    #[test]
    fn loads_documents_by_suffix() {
        let dir: PathBuf =
            std::env::temp_dir().join(format!("evidex-yaml-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("a.yaml");
        fs::write(&yaml_path, "a: 1\n").unwrap();
        assert_eq!(load_document(&yaml_path).unwrap(), json!({"a": 1}));
        let json_path = dir.join("a.json");
        fs::write(&json_path, "{\"a\": [1, 2]}").unwrap();
        assert_eq!(load_document(&json_path).unwrap(), json!({"a": [1, 2]}));
        let _ = fs::remove_dir_all(&dir);
    }
}
