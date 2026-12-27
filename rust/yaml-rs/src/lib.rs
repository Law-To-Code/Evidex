#![forbid(unsafe_code)]
//! PyYAML-compatible YAML/JSON document loading and dumping for pure-Rust Evidex.

mod emitter;
mod loader;
pub mod py;

pub use emitter::{DumpOptions, PathSegment, dump_yaml, dump_yaml_with_aliases};
pub use loader::{
    LoadError, MAX_DOCUMENT_BYTES, MAX_YAML_VALUES, YAML_TOO_LARGE_MESSAGE, load_document,
    load_yaml,
};

/// True when evidex._files.dump_yaml would pick PyYAML's C dumper for this value and the
/// document has a key shape where the C and pure-Python emitters are known to differ.
pub fn c_dumper_or_safe_fallback(value: &serde_json::Value) -> bool {
    fn ascii_plain(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) => true,
            serde_json::Value::Number(_) => true,
            serde_json::Value::String(s) => {
                s.is_ascii() && s.chars().all(|c| ('\x20'..='\x7e').contains(&c))
            }
            serde_json::Value::Array(items) => items.iter().all(ascii_plain),
            serde_json::Value::Object(map) => map.iter().all(|(k, v)| {
                k.is_ascii() && k.chars().all(|c| ('\x20'..='\x7e').contains(&c)) && ascii_plain(v)
            }),
        }
    }
    fn has_divergent_key(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Array(items) => items.iter().any(has_divergent_key),
            serde_json::Value::Object(map) => map
                .iter()
                .any(|(k, v)| k.is_empty() || k.chars().count() >= 120 || has_divergent_key(v)),
            _ => false,
        }
    }
    ascii_plain(value) && has_divergent_key(value)
}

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
    fn dumps_anchors_and_aliases_for_shared_nodes() {
        let doc = json!({
            "updated_from": {"report_date": "2027-01-10", "inventory_hash": "sha256:x"},
            "items": [{
                "id": "f-1",
                "closed_by": {"report_date": "2027-01-10", "inventory_hash": "sha256:x"}
            }]
        });
        let groups = vec![vec![
            vec![PathSegment::Key("updated_from".into())],
            vec![
                PathSegment::Key("items".into()),
                PathSegment::Index(0),
                PathSegment::Key("closed_by".into()),
            ],
        ]];
        let opts = DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        };
        let out = dump_yaml_with_aliases(&doc, opts, &groups);
        assert!(out.contains("updated_from: &id001\n"), "{out}");
        assert!(out.contains("closed_by: *id001\n"), "{out}");
        assert_eq!(out, dump_yaml_with_aliases(&doc, opts, &[]).replace(
            "updated_from:\n  report_date: '2027-01-10'\n  inventory_hash: sha256:x\n",
            "updated_from: &id001\n  report_date: '2027-01-10'\n  inventory_hash: sha256:x\n",
        ).replace(
            "  closed_by:\n    report_date: '2027-01-10'\n    inventory_hash: sha256:x\n",
            "  closed_by: *id001\n",
        ));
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

    #[test]
    fn regression_yaml_resolver_and_parser_gaps() {
        assert_eq!(
            py::py_float(f64::from_bits(0xc3093b6e37e9d2e2)),
            "-887777373534812.2"
        );
        assert_eq!(py::py_repr_str("a\u{0085}b"), "'a\\x85b'");
        assert_eq!(py::decimal_digit_value('\u{0665}'), Some(5));
        assert_eq!(
            load_yaml("v: -.5\nw: +.5\n").unwrap(),
            json!({"v": "-.5", "w": "+.5"})
        );
        for bad in [
            "a: &x 1\nb: &x 2\n",
            "\ta: 1\n",
            "a: \u{0001}\n",
            "v: 2026-12-18 09:30:00+24:00\n",
            "v: !!float \".\"\n",
        ] {
            assert!(
                matches!(load_yaml(bad), Err(LoadError::Fallback(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn regression_alias_cap_sequence_counting() {
        let mut lines = vec!["a: &a [x, x, x, x, x, x, x, x, x, x]".to_string()];
        let mut prev = "a".to_string();
        for name in ["b", "c", "d", "e", "f"] {
            lines.push(format!(
                "{name}: &{name} [{}]",
                vec![format!("*{prev}"); 10].join(", ")
            ));
            prev = name.to_string();
        }
        assert!(matches!(
            load_yaml(&format!("{}\n", lines.join("\n"))),
            Err(LoadError::TooLarge(_))
        ));
    }

    #[test]
    fn regression_json_float_and_big_integer_precision() {
        let v = load_yaml("x: 1\n").unwrap();
        assert_eq!(v, json!({"x": 1}));
        let dir = std::env::temp_dir().join(format!("evidex-yaml-json-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.json");
        fs::write(
            &path,
            r#"{"f": 2.0951218323850843e-171, "n": 18446744073709551616}"#,
        )
        .unwrap();
        let doc = load_document(&path).unwrap();
        assert_eq!(doc["f"].as_f64(), Some(2.0951218323850843e-171));
        assert_eq!(doc["n"].to_string(), "18446744073709551616");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emitter_allow_unicode_false_and_c_dumper_fallback() {
        let opts = DumpOptions {
            sort_keys: false,
            allow_unicode: false,
            width: 100,
            default_flow_style: Some(false),
        };
        assert_eq!(dump_yaml(&json!({"a": "Café"}), opts), "a: \"Caf\\xE9\"\n");
        assert_eq!(
            dump_yaml(&json!({"a": "日本"}), opts),
            "a: \"\\u65E5\\u672C\"\n"
        );
        assert!(c_dumper_or_safe_fallback(&json!({"": 1})));
        assert!(c_dumper_or_safe_fallback(&json!({"a".repeat(128): 1})));
        assert!(!c_dumper_or_safe_fallback(&json!({"a": "Café"})));
    }
}
