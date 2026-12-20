//! The Rust port of `src/evidex/eval/__init__.py`.
//!
//! `package_name`, `inventory_hash` and `inventory_hash_matches` are ported. The rest stay in
//! Python: `run_rego` runs the OPA binary through subprocess and writes a temporary
//! capabilities file, `display_names` calls YAML-backed core loaders (`country_label`,
//! `country_names`, `notice_items`), `evaluate_pack` calls `eval.facts.build_facts` /
//! `run_checks` (still Python) and `run_rego`, `combine` calls YAML-backed core loaders
//! (`check_question`, `describe_check`), `shaky_checks` calls
//! `core.checks_a_failure_touches`, and `evaluate` takes a `datetime.date` argument that the
//! generated PyO3 binding rejects with `TypeError`. The hash functions call the `canon-rs` port
//! of `evidex._canon` (`sha256_of`, `legacy_sha256_of`).

#![forbid(unsafe_code)]

/// Port of `package_name` (`src/evidex/eval/__init__.py:140`).
pub fn package_name(pack_id: String) -> Result<String, String> {
    Ok(format!("evidex.packs.{}", pack_id.replace('-', "_")))
}

/// Port of `inventory_hash` (`src/evidex/eval/__init__.py:144`).
pub fn inventory_hash(inv: serde_json::Value) -> Result<String, String> {
    canon_rs::port::sha256_of(inv)
}

/// Port of `inventory_hash_matches` (`src/evidex/eval/__init__.py:148`).
pub fn inventory_hash_matches(inv: serde_json::Value, recorded: String) -> Result<bool, String> {
    let current = canon_rs::port::sha256_of(inv.clone())?;
    let legacy = canon_rs::port::legacy_sha256_of(inv)?;
    Ok(recorded == current || recorded == legacy)
}
