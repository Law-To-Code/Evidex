//! Offline shadow-mode rule distillation and promotion gate.
//!
//! Reads verified hash-chained confirmation `history` (and optional `inventory` / `answers` YAML),
//! strictly excludes holdout and withdrawn cases, and proposes Stage-1 (field token) and Stage-2
//! (table+field conjunction) candidate rules in **shadow-mode YAML** (`mode: shadow`,
//! `active: false`, `auto_apply: false`). Active rules and `packs/` are never modified.
//!
//! Promotion verification (`check_promote`) defends against label poisoning by requiring:
//! 1. Verified, non-empty, intact hash-chained `history` matching `source_history_tip`, with
//!    every rule citing non-empty, valid, non-withdrawn, confirmed `source_fact_hashes` whose
//!    `fact` matches the rule's `source_facts` and category.
//! 2. Mandatory `semantic_digest` matching the computed canonical rule digest.
//! 3. Passing holdout evaluation report (`ok == true`, finite `planted_recall >= 1.0`,
//!    `metrics_v2.brake_state == "observing"`, exact unsigned `metrics_v2.holdout_mismatches == 0`,
//!    and at least one evaluated case).
//! 4. Positive `action == "classify"` allowlist (any other action requires
//!    `--allow-protection-reduction` plus signed approval), normalized pattern/category semantic
//!    precedence checks against optional `--baseline-rules` AND internally across candidates.
//! 5. Approved role-separated `signoff` (`decision == "approved"`) bound to the candidate file,
//!    where **every approver** is pairwise distinct and distinct from **every author / confirmer /
//!    recorder** of the candidate's source history facts (normalized with NFKC, control/bidi
//!    stripping, Greek/Cyrillic homoglyph folding, and Turkish `İ` folding).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use discover_rs::ids::tokens;
use discover_rs::trace::TraceVersions;
use record_files_rs::signoff::{load_signoff, status as signoff_status};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

pub const DISTILL_FMT_KEY: &str = "evidex_distill";
pub const DISTILL_FORMAT: i64 = 1;
pub const MAX_CANDIDATE_RULES: usize = 500;
pub const MAX_HOLDOUT_IDS: usize = 10_000;
pub const MAX_SUPPORT_PARAM: usize = 1_000;
pub const DISTILL_NOTICE: &str = "Shadow-mode candidate rules only — never auto-applied. Promotion requires holdout recall check, semantic precedence check, and role-separated signoff.";

#[derive(Clone, Debug)]
pub struct ProposeOptions<'a> {
    pub history_path: &'a Path,
    pub inventory_path: Option<&'a Path>,
    pub answers_path: Option<&'a Path>,
    pub holdout_ids: &'a BTreeSet<String>,
    pub holdout_cases: Option<&'a [HoldoutCase]>,
    pub min_support: usize,
    pub pack_sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PromoteOptions<'a> {
    pub candidate_path: &'a Path,
    pub signoff_path: &'a Path,
    pub history_path: &'a Path,
    pub holdout_report_path: Option<&'a Path>,
    pub holdout_cases_path: Option<&'a Path>,
    pub baseline_rules_path: Option<&'a Path>,
    pub allow_protection_reduction: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldoutCase {
    pub id: String,
    pub table: Option<String>,
    pub column: String,
    pub expected_category: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowEvalMismatch {
    pub case_id: String,
    pub expected_category: Option<String>,
    pub matched_categories: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ShadowEvalResult {
    pub total_cases: usize,
    pub positive_cases: usize,
    pub matched_cases: usize,
    pub positive_matched: usize,
    pub recall: f64,
    pub mismatches: Vec<ShadowEvalMismatch>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromoteCheckResult {
    pub ok: bool,
    pub semantic_digest: String,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn is_control_or_bidi(c: char) -> bool {
    let cp = c as u32;
    (0x00..=0x1f).contains(&cp)
        || (0x7f..=0x9f).contains(&cp)
        || matches!(cp, 0x00ad | 0x034f | 0x061c | 0x180e | 0xfeff)
        || (0x200b..=0x200f).contains(&cp)
        || (0x2028..=0x202e).contains(&cp)
        || (0x2060..=0x2064).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
}

fn normalize_token_or_id(raw: &str) -> String {
    let norm: String = raw
        .nfkc()
        .filter(|c| !is_control_or_bidi(*c))
        .map(|c| if c == '\u{0130}' { 'i' } else { c })
        .collect();
    norm.trim()
        .to_lowercase()
        .chars()
        .map(|c| match c {
            // Cyrillic
            '\u{0430}' => 'a',
            '\u{0435}' => 'e',
            '\u{0456}' => 'i',
            '\u{043e}' => 'o',
            '\u{0443}' => 'y',
            '\u{0440}' => 'p',
            '\u{0441}' => 'c',
            '\u{0445}' => 'x',
            '\u{0434}' => 'd',
            // Greek
            '\u{03b1}' => 'a',
            '\u{03b2}' => 'b',
            '\u{03b5}' => 'e',
            '\u{03b6}' => 'z',
            '\u{03b7}' => 'h',
            '\u{03b9}' => 'i',
            '\u{03ba}' => 'k',
            '\u{03bc}' => 'm',
            '\u{03bd}' => 'v',
            '\u{03bf}' => 'o',
            '\u{03c1}' => 'p',
            '\u{03c4}' => 't',
            '\u{03c5}' => 'u',
            '\u{03c7}' => 'x',
            other => other,
        })
        .collect()
}

fn is_same_actor_id(a: &str, b: &str) -> bool {
    let na = normalize_token_or_id(a);
    let nb = normalize_token_or_id(b);
    !na.is_empty() && na == nb
}

fn normalize_holdout_key(raw: &str) -> String {
    let cleaned = normalize_token_or_id(raw);
    cleaned
        .split([':', '/', '.'])
        .map(|seg| seg.trim().trim_matches('"').trim_matches('\''))
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// Computes the canonical SHA-256 digest of a set of holdout IDs (normalized, deduplicated,
/// sorted). Returns `None` when the normalized set is empty.
pub fn holdout_ids_digest(ids: &BTreeSet<String>) -> Option<String> {
    let norm: BTreeSet<String> = ids
        .iter()
        .map(|h| normalize_holdout_key(h))
        .filter(|h| !h.is_empty())
        .collect();
    if norm.is_empty() {
        return None;
    }
    let arr: Vec<Value> = norm.into_iter().map(Value::String).collect();
    Some(sha256_hex(&yaml_rs::py::canonical_bytes(&Value::Array(
        arr,
    ))))
}

/// Computes the canonical SHA-256 digest of holdout case content (normalized `id`, `table`,
/// `column`, and `expected_category`), with rows sorted by normalized id. Returns `None` when
/// `cases` is empty.
pub fn holdout_cases_digest(cases: &[HoldoutCase]) -> Option<String> {
    if cases.is_empty() {
        return None;
    }
    let mut rows: Vec<(String, Value)> = cases
        .iter()
        .map(|c| {
            let norm_id = normalize_holdout_key(&c.id);
            let table = c
                .table
                .as_deref()
                .map(normalize_token_or_id)
                .map(Value::String)
                .unwrap_or(Value::Null);
            let expected = c
                .expected_category
                .as_deref()
                .map(normalize_token_or_id)
                .map(Value::String)
                .unwrap_or(Value::Null);
            let row = json!({
                "id": norm_id.clone(),
                "table": table,
                "column": Value::String(normalize_token_or_id(&c.column)),
                "expected_category": expected,
            });
            (norm_id, row)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let arr: Vec<Value> = rows.into_iter().map(|(_, row)| row).collect();
    Some(sha256_hex(&yaml_rs::py::canonical_bytes(&Value::Array(
        arr,
    ))))
}

/// Computes the semantic digest of a rule set independent of whitespace, comments, or YAML
/// key ordering.
pub fn semantic_rules_digest(stage1: &[Value], stage2: &[Value]) -> String {
    let normalize = |rules: &[Value]| -> Vec<Value> {
        let mut out: Vec<(String, Value)> = rules
            .iter()
            .filter_map(|r| {
                let obj = r.as_object()?;
                let pattern: Vec<Value> = obj
                    .get("pattern")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| Value::String(normalize_token_or_id(s)))
                            .collect()
                    })
                    .unwrap_or_default();
                let table_tok = obj
                    .get("table_token")
                    .and_then(Value::as_str)
                    .map(|s| Value::String(normalize_token_or_id(s)));
                let category = obj
                    .get("category")
                    .and_then(Value::as_str)
                    .map(normalize_token_or_id)
                    .unwrap_or_default();
                let action = obj
                    .get("action")
                    .and_then(Value::as_str)
                    .map(normalize_token_or_id)
                    .unwrap_or_default();
                let mut m = Map::new();
                m.insert("pattern".into(), Value::Array(pattern));
                if let Some(tt) = table_tok {
                    m.insert("table_token".into(), tt);
                }
                m.insert("category".into(), Value::String(category));
                m.insert("action".into(), Value::String(action));
                let v = Value::Object(m);
                let key = String::from_utf8_lossy(&yaml_rs::py::canonical_bytes(&v)).into_owned();
                Some((key, v))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    };
    let doc = json!({
        "stage1_rules": normalize(stage1),
        "stage2_rules": normalize(stage2),
    });
    sha256_hex(&yaml_rs::py::canonical_bytes(&doc))
}

/// Loads holdout IDs from a YAML/JSON list file or a benchmark `cases.yaml` (`holdout: true` or
/// `split: holdout`). Enforces [`MAX_HOLDOUT_IDS`] across unique entries.
pub fn load_holdout_ids(path: &Path) -> Result<BTreeSet<String>, String> {
    let doc = yaml_rs::load_document(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut ids = BTreeSet::new();
    let push = |set: &mut BTreeSet<String>, raw: &str| -> Result<(), String> {
        let s = normalize_holdout_key(raw);
        if s.is_empty() || set.contains(&s) {
            return Ok(());
        }
        if set.len() >= MAX_HOLDOUT_IDS {
            return Err(format!(
                "{}: holdout list exceeds {MAX_HOLDOUT_IDS} entries",
                path.display()
            ));
        }
        set.insert(s);
        Ok(())
    };
    if let Some(arr) = doc.as_array() {
        for v in arr {
            if let Some(s) = v.as_str() {
                push(&mut ids, s)?;
            }
        }
        return Ok(ids);
    }
    if let Some(obj) = doc.as_object() {
        if let Some(arr) = obj.get("holdout").and_then(Value::as_array) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    push(&mut ids, s)?;
                }
            }
        }
        if let Some(cases) = obj.get("cases").and_then(Value::as_array) {
            for c in cases {
                let Some(co) = c.as_object() else { continue };
                let split_holdout = co
                    .get("split")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("holdout"));
                let is_holdout =
                    co.get("holdout").and_then(Value::as_bool) == Some(true) || split_holdout;
                if is_holdout && let Some(cid) = co.get("id").and_then(Value::as_str) {
                    push(&mut ids, cid)?;
                }
            }
        }
    }
    Ok(ids)
}

/// Checks whether a fact or locator matches any excluded holdout ID, case- and quote-insensitively
/// across `:`, `/`, and `.` boundaries.
fn is_excluded_holdout(fact_or_target: &str, holdout_keys: &BTreeSet<String>) -> bool {
    let norm = normalize_holdout_key(fact_or_target);
    if norm.is_empty() || holdout_keys.is_empty() {
        return false;
    }
    if holdout_keys.contains(&norm) {
        return true;
    }
    let segs: Vec<&str> = norm.split('.').collect();
    for h in holdout_keys {
        if norm == *h {
            return true;
        }
        let hsegs: Vec<&str> = h.split('.').collect();
        if !hsegs.is_empty()
            && hsegs.len() <= segs.len()
            && (0..=segs.len() - hsegs.len()).any(|i| segs[i..i + hsegs.len()] == *hsegs)
        {
            return true;
        }
    }
    false
}

/// Parses a `data_categories:<cat>:<table.field>` fact ID into `(category, Option<table_token>, field_tokens)`.
fn parse_fact_tokens(fact: &str) -> Option<(String, Option<String>, Vec<String>, String)> {
    let rest = fact.strip_prefix("data_categories:")?;
    let mut parts = rest.splitn(3, ':');
    let cat = parts.next()?.trim();
    if cat.is_empty() {
        return None;
    }
    let detail = parts.next().map(str::trim).unwrap_or("");
    if detail.is_empty() {
        return None;
    }
    let (table_tok, field_raw) = match detail.rsplit_once('.') {
        Some((t, f)) => (tokens(t).into_iter().next(), f),
        None => (None, detail),
    };
    let field_toks = tokens(field_raw);
    if field_toks.is_empty() {
        return None;
    }
    Some((cat.to_string(), table_tok, field_toks, detail.to_string()))
}

/// Extracts `(table_token, field_tokens, raw_inner)` from a locator such as
/// `schema.sql:2 (candidates.work_email)` or `schema.sql:2 ("holdout_tbl"."cell_num") (note)`.
fn extract_locator_target(locator: &str) -> Option<(Option<String>, Vec<String>, String)> {
    let chars: Vec<char> = locator.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '(' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != ')' {
                j += 1;
            }
            if j < chars.len() {
                let inner: String = chars[i + 1..j].iter().collect();
                let inner = inner.trim();
                let looks_like_col = inner.contains('.')
                    || (!inner.is_empty()
                        && inner.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'"' | b'\'')
                        }));
                if looks_like_col && !inner.is_empty() {
                    let unquoted = inner.replace(['"', '\''], "");
                    let (table_tok, field_raw) = match unquoted.rsplit_once('.') {
                        Some((t, f)) => (tokens(t).into_iter().next(), f),
                        None => (None, unquoted.as_str()),
                    };
                    let field_toks = tokens(field_raw);
                    if !field_toks.is_empty() {
                        return Some((table_tok, field_toks, unquoted));
                    }
                }
            }
            i = j.saturating_add(1);
        } else {
            i += 1;
        }
    }
    None
}

struct InvEvidenceFact {
    value_sha256: String,
    category: String,
    table_tok: Option<String>,
    field_toks: Vec<String>,
    target_key: String,
}

fn load_inventory_evidence_map(path: &Path) -> Result<BTreeMap<String, InvEvidenceFact>, String> {
    let doc = yaml_rs::load_document(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Reuse history_rs::facts directly so value_sha256 matches history.jsonl byte-for-byte.
    let hist_facts = history_rs::facts(&doc);
    let mut out = BTreeMap::new();
    let Some(cats) = doc.get("data_categories").and_then(Value::as_array) else {
        return Ok(out);
    };
    for cat_val in cats {
        let Some(cat_obj) = cat_val.as_object() else {
            continue;
        };
        let Some(cat_id) = cat_obj.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(evidence) = cat_obj.get("evidence").and_then(Value::as_array) else {
            continue;
        };
        for (idx, ev_val) in evidence.iter().enumerate() {
            let Some(ev_obj) = ev_val.as_object() else {
                continue;
            };
            let Some(loc) = ev_obj.get("locator").and_then(Value::as_str) else {
                continue;
            };
            let Some((table_tok, field_toks, target_key)) = extract_locator_target(loc) else {
                continue;
            };
            let fact_path = format!("data_categories/{cat_id}/evidence/{idx}");
            let Some(hf) = hist_facts.get(&fact_path) else {
                continue;
            };
            let Some(val_hash) = hf.value_sha256.as_str() else {
                continue;
            };
            out.insert(
                fact_path,
                InvEvidenceFact {
                    value_sha256: val_hash.to_string(),
                    category: cat_id.to_string(),
                    table_tok,
                    field_toks,
                    target_key,
                },
            );
        }
    }
    Ok(out)
}

#[derive(Default)]
struct RuleAgg {
    fact_hashes: BTreeSet<String>,
    authors: BTreeSet<String>,
    facts: BTreeSet<String>,
}

fn value_looks_import_influenced(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj
        .get("source")
        .and_then(Value::as_str)
        .is_some_and(|s| s.to_ascii_lowercase().contains("import"))
    {
        return true;
    }
    if obj.get("from_import").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    obj.contains_key("imported_findings") || obj.contains_key("supporting_imports")
}

/// Proposes shadow-mode Stage-1 (field token) and Stage-2 (table+field conjunction) rules from
/// verified confirmation history, strictly excluding withdrawn, import-influenced, and holdout
/// facts.
pub fn propose_shadow_rules(opts: &ProposeOptions<'_>) -> Result<Value, String> {
    if opts.min_support == 0 || opts.min_support > MAX_SUPPORT_PARAM {
        return Err(format!(
            "min_support must be between 1 and {MAX_SUPPORT_PARAM}"
        ));
    }
    let entries = history_rs::read_history(opts.history_path)?;
    let source_history_tip = entries
        .last()
        .and_then(|e| e.get("hash"))
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string();

    let mut holdout_keys: BTreeSet<String> = opts
        .holdout_ids
        .iter()
        .map(|h| normalize_holdout_key(h))
        .filter(|h| !h.is_empty())
        .collect();
    if let Some(cases) = opts.holdout_cases {
        holdout_keys.extend(
            cases
                .iter()
                .map(|c| normalize_holdout_key(&c.id))
                .filter(|h| !h.is_empty()),
        );
    }

    let inv_map = match opts.inventory_path {
        Some(ip) => load_inventory_evidence_map(ip)?,
        None => BTreeMap::new(),
    };

    // Keep only the latest entry per fact so withdrawn facts are strictly excluded.
    let mut latest_by_fact: BTreeMap<String, Value> = BTreeMap::new();
    for entry in &entries {
        if let Some(fact) = entry.get("fact").and_then(Value::as_str) {
            latest_by_fact.insert(fact.to_string(), entry.clone());
        }
    }

    // Optional answers metadata: exclude import-influenced answers and capture all authors.
    let mut imported_influenced: BTreeSet<String> = BTreeSet::new();
    let mut answers_authors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(ap) = opts.answers_path {
        let doc = yaml_rs::load_document(ap).map_err(|e| format!("{}: {e}", ap.display()))?;
        if let Some(obj) = doc.as_object() {
            let doc_import = value_looks_import_influenced(&doc);
            let top_by = obj
                .get("answered_by")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(ans) = obj.get("answers").and_then(Value::as_object) {
                for (k, v) in ans {
                    let norm_k = normalize_holdout_key(k);
                    if doc_import || value_looks_import_influenced(v) {
                        imported_influenced.insert(k.clone());
                        imported_influenced.insert(norm_k);
                        continue;
                    }
                    let mut set = BTreeSet::new();
                    if let Some(b) = top_by {
                        set.insert(b.to_string());
                    }
                    if let Some(vo) = v.as_object() {
                        for key in ["answered_by", "by", "confirmed_by"] {
                            if let Some(b) = vo
                                .get(key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                set.insert(b.to_string());
                            }
                        }
                    }
                    if !set.is_empty() {
                        answers_authors
                            .entry(k.clone())
                            .or_default()
                            .extend(set.iter().cloned());
                        answers_authors.entry(norm_k).or_default().extend(set);
                    }
                }
            }
        }
    }

    let agg_cap = MAX_CANDIDATE_RULES.saturating_mul(4);
    let mut stage1_agg: BTreeMap<(Vec<String>, String), RuleAgg> = BTreeMap::new();
    let mut stage2_agg: BTreeMap<(String, Vec<String>, String), RuleAgg> = BTreeMap::new();
    let mut holdout_excluded = 0usize;
    let mut withdrawn_excluded = 0usize;
    let mut import_excluded = 0usize;

    for (fact, entry) in &latest_by_fact {
        let inv_ev = inv_map.get(fact);
        let excluded = is_excluded_holdout(fact, &holdout_keys)
            || inv_ev.is_some_and(|ev| is_excluded_holdout(&ev.target_key, &holdout_keys));
        if excluded {
            holdout_excluded += 1;
            continue;
        }
        if entry.get("action").and_then(Value::as_str) == Some("withdrawn") {
            withdrawn_excluded += 1;
            continue;
        }
        let fact_norm = normalize_holdout_key(fact);
        let target_norm = inv_ev.map(|ev| normalize_holdout_key(&ev.target_key));
        let is_imported = imported_influenced.contains(fact)
            || imported_influenced.contains(&fact_norm)
            || inv_ev.is_some_and(|ev| imported_influenced.contains(&ev.target_key))
            || target_norm
                .as_deref()
                .is_some_and(|t| imported_influenced.contains(t));
        if is_imported {
            import_excluded += 1;
            continue;
        }
        let Some(confirmed_by) = entry
            .get("confirmed_by")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let recorded_by = entry
            .get("recorded_by")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let hash = entry
            .get("hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let (cat, table_tok, field_toks) = if let Some(ev) = inv_ev {
            let entry_val_hash = entry
                .get("value_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            if entry_val_hash != ev.value_sha256 {
                return Err(format!(
                    "inventory mismatch for {fact}: value_sha256 in history ({entry_val_hash}) does not match inventory ({})",
                    ev.value_sha256
                ));
            }
            (
                ev.category.clone(),
                ev.table_tok.clone(),
                ev.field_toks.clone(),
            )
        } else if let Some((c, t, f, detail)) = parse_fact_tokens(fact) {
            if is_excluded_holdout(&detail, &holdout_keys) {
                holdout_excluded += 1;
                continue;
            }
            (c, t, f)
        } else {
            continue;
        };

        let mut fact_authors = BTreeSet::new();
        fact_authors.insert(confirmed_by.to_string());
        if let Some(rb) = recorded_by {
            fact_authors.insert(rb.to_string());
        }
        for key in [
            Some(fact.as_str()),
            Some(fact_norm.as_str()),
            target_norm.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(aa) = answers_authors.get(key) {
                fact_authors.extend(aa.iter().cloned());
            }
        }

        let s1_key = (field_toks.clone(), cat.clone());
        if stage1_agg.contains_key(&s1_key) || stage1_agg.len() < agg_cap {
            let s1 = stage1_agg.entry(s1_key).or_default();
            s1.fact_hashes.insert(hash.clone());
            s1.facts.insert(fact.clone());
            s1.authors.extend(fact_authors.iter().cloned());
        }

        if let Some(tt) = table_tok {
            let s2_key = (tt, field_toks, cat);
            if stage2_agg.contains_key(&s2_key) || stage2_agg.len() < agg_cap {
                let s2 = stage2_agg.entry(s2_key).or_default();
                s2.fact_hashes.insert(hash);
                s2.facts.insert(fact.clone());
                s2.authors.extend(fact_authors);
            }
        }
    }

    let mut stage1_rules = Vec::new();
    let mut stage2_rules = Vec::new();
    for ((pat, cat), agg) in stage1_agg {
        if agg.facts.len() < opts.min_support || stage1_rules.len() >= MAX_CANDIDATE_RULES {
            continue;
        }
        stage1_rules.push(json!({
            "id": format!("shadow:s1:{cat}:{}", pat.join("_")),
            "stage": 1,
            "pattern": pat,
            "category": cat,
            "action": "classify",
            "confidence": "low",
            "support": agg.facts.len(),
            "source_facts": agg.facts.into_iter().collect::<Vec<_>>(),
            "source_fact_hashes": agg.fact_hashes.into_iter().collect::<Vec<_>>(),
            "author_ids": agg.authors.into_iter().collect::<Vec<_>>(),
        }));
    }

    for ((tt, pat, cat), agg) in stage2_agg {
        if agg.facts.len() < opts.min_support
            || stage1_rules.len() + stage2_rules.len() >= MAX_CANDIDATE_RULES
        {
            continue;
        }
        stage2_rules.push(json!({
            "id": format!("shadow:s2:{cat}:{tt}:{}", pat.join("_")),
            "stage": 2,
            "table_token": tt,
            "pattern": pat,
            "category": cat,
            "action": "classify",
            "confidence": "low",
            "support": agg.facts.len(),
            "source_facts": agg.facts.into_iter().collect::<Vec<_>>(),
            "source_fact_hashes": agg.fact_hashes.into_iter().collect::<Vec<_>>(),
            "author_ids": agg.authors.into_iter().collect::<Vec<_>>(),
        }));
    }

    let sem_digest = semantic_rules_digest(&stage1_rules, &stage2_rules);
    let (holdout_digest, holdout_digest_kind) = match opts.holdout_cases {
        Some(cases) => (holdout_cases_digest(cases), "cases"),
        None => (holdout_ids_digest(&holdout_keys), "ids"),
    };
    let holdout_count = holdout_keys.len();
    let versions = TraceVersions::new(crate::EVIDEX_VERSION, opts.pack_sha256.clone());

    Ok(json!({
        DISTILL_FMT_KEY: DISTILL_FORMAT,
        "mode": "shadow",
        "active": false,
        "auto_apply": false,
        "notice": DISTILL_NOTICE,
        "versions": versions.to_json(),
        "source_history_tip": source_history_tip,
        "holdout_digest": holdout_digest,
        "holdout_digest_kind": holdout_digest_kind,
        "holdout_count": holdout_count,
        "holdout_excluded_count": holdout_excluded,
        "withdrawn_excluded_count": withdrawn_excluded,
        "import_excluded_count": import_excluded,
        "semantic_digest": sem_digest,
        "stage1_rules": stage1_rules,
        "stage2_rules": stage2_rules,
    }))
}

fn pattern_is_subslice(needle: &[String], haystack: &[String]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    (0..=haystack.len() - needle.len()).any(|i| haystack[i..i + needle.len()] == *needle)
}

fn extract_normalized_pattern(rule: &Value) -> Result<Vec<String>, String> {
    let rid = rule.get("id").and_then(Value::as_str).unwrap_or("?");
    let Some(arr) = rule.get("pattern").and_then(Value::as_array) else {
        return Err(format!(
            "rule {rid}: pattern must be a non-empty list of strings"
        ));
    };
    if arr.is_empty() {
        return Err(format!("rule {rid}: pattern cannot be empty"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("rule {rid}: pattern entries must be strings"));
        };
        let norm = normalize_token_or_id(s);
        if norm.is_empty() {
            return Err(format!("rule {rid}: pattern contains empty token"));
        }
        out.push(norm);
    }
    Ok(out)
}

fn rules_overlap_scope(tt_a: Option<&str>, tt_b: Option<&str>) -> bool {
    match (tt_a, tt_b) {
        (None, _) | (_, None) => true,
        (Some(a), Some(b)) => a == b,
    }
}

fn read_regular_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::fs;
    use std::io::Read as _;

    let raw = path.to_string_lossy();
    if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
        return Err(format!("{}: Is a directory", path.display()));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if pre.file_type().is_symlink() {
        return Err(format!("{}: refusing to read symlink", path.display()));
    }
    if pre.is_dir() {
        return Err(format!("{}: Is a directory", path.display()));
    }
    if !pre.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "{}: exceeds {max_bytes}-byte limit",
            path.display()
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(format!(
                "{}: file changed during open (possible symlink swap)",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "{}: exceeds {max_bytes}-byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

/// Loads bounded holdout cases from a YAML or JSON file using `O_NOFOLLOW` regular-file reads.
///
/// Accepts either a top-level list of case objects or an object with a `cases` list.
/// Each case requires a unique normalized `id`, a non-empty `column` (or `field`), an optional
/// `table`, and `expected_category` (non-empty string, or `null` for an explicit negative case).
pub fn load_holdout_cases(path: &Path) -> Result<Vec<HoldoutCase>, String> {
    let bytes = read_regular_bytes_bounded(path, yaml_rs::MAX_DOCUMENT_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("{}: invalid UTF-8: {e}", path.display()))?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let doc: Value = if is_json {
        serde_json::from_str(text).map_err(|e| format!("{}: {e}", path.display()))?
    } else {
        yaml_rs::load_yaml(text).map_err(|e| format!("{}: {e}", path.display()))?
    };
    let arr = if let Some(a) = doc.as_array() {
        a
    } else if let Some(a) = doc.get("cases").and_then(Value::as_array) {
        a
    } else {
        return Err(format!(
            "{}: holdout cases file must be a list or an object with a 'cases' list",
            path.display()
        ));
    };
    if arr.len() > MAX_HOLDOUT_IDS {
        return Err(format!(
            "{}: holdout cases exceed {MAX_HOLDOUT_IDS} entries",
            path.display()
        ));
    }
    let mut seen_ids = BTreeSet::new();
    let mut cases = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!(
                "{}: holdout case [{idx}] must be an object",
                path.display()
            ));
        };
        let Some(id_raw) = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!(
                "{}: holdout case [{idx}] missing non-empty 'id'",
                path.display()
            ));
        };
        let norm_id = normalize_holdout_key(id_raw);
        if norm_id.is_empty() {
            return Err(format!(
                "{}: holdout case [{idx}] id {id_raw:?} normalizes to empty",
                path.display()
            ));
        }
        if !seen_ids.insert(norm_id) {
            return Err(format!(
                "{}: duplicate holdout case id {id_raw:?} after normalization",
                path.display()
            ));
        }
        let table = match obj.get("table") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            Some(_) => {
                return Err(format!(
                    "{}: holdout case {id_raw:?}: 'table' must be a string or null",
                    path.display()
                ));
            }
        };
        let column_val = obj.get("column").or_else(|| obj.get("field"));
        let Some(column) = column_val
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!(
                "{}: holdout case {id_raw:?} missing non-empty 'column' (or 'field')",
                path.display()
            ));
        };
        let expected_category = match obj.get("expected_category") {
            Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let c = s.trim();
                if c.is_empty() {
                    return Err(format!(
                        "{}: holdout case {id_raw:?}: 'expected_category' cannot be empty",
                        path.display()
                    ));
                }
                Some(c.to_string())
            }
            _ => {
                return Err(format!(
                    "{}: holdout case {id_raw:?}: 'expected_category' must be a non-empty string or null",
                    path.display()
                ));
            }
        };
        cases.push(HoldoutCase {
            id: id_raw.to_string(),
            table,
            column: column.to_string(),
            expected_category,
        });
    }
    Ok(cases)
}

/// Deterministic bounded shadow rule evaluator for `distill propose` Stage-1 (column token
/// `pattern`) and Stage-2 (`table_token` + column token `pattern`) candidate rules.
pub fn evaluate_candidate_rules(
    stage1: &[Value],
    stage2: &[Value],
    holdout_cases: &[HoldoutCase],
) -> ShadowEvalResult {
    struct CompiledRule {
        id: String,
        table_token: Option<String>,
        pattern: Vec<String>,
        category: String,
        action: String,
    }

    let mut rules = Vec::new();
    for r in stage1.iter().chain(stage2.iter()).take(MAX_CANDIDATE_RULES) {
        let Ok(pattern) = extract_normalized_pattern(r) else {
            continue;
        };
        let id = r
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string();
        let table_token = r
            .get("table_token")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .filter(|s| !s.is_empty());
        let category = r
            .get("category")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .unwrap_or_default();
        let action = r
            .get("action")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .unwrap_or_default();
        rules.push(CompiledRule {
            id,
            table_token,
            pattern,
            category,
            action,
        });
    }

    let mut total_cases = 0usize;
    let mut positive_cases = 0usize;
    let mut matched_cases = 0usize;
    let mut positive_matched = 0usize;
    let mut mismatches = Vec::new();

    for case in holdout_cases.iter().take(MAX_HOLDOUT_IDS) {
        total_cases += 1;
        let col_toks: Vec<String> = tokens(&case.column)
            .into_iter()
            .map(|t| normalize_token_or_id(&t))
            .filter(|t| !t.is_empty())
            .collect();
        let table_toks: Vec<String> = case
            .table
            .as_deref()
            .map(|t| {
                tokens(t)
                    .into_iter()
                    .map(|s| normalize_token_or_id(&s))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut classify_cats = BTreeSet::new();
        let mut non_classify_hits = Vec::new();
        if !col_toks.is_empty() {
            for rule in &rules {
                let table_ok = match rule.table_token.as_deref() {
                    None => true,
                    Some(tt) => table_toks.iter().any(|t| t == tt),
                };
                if table_ok && pattern_is_subslice(&rule.pattern, &col_toks) {
                    if rule.action == "classify" {
                        if !rule.category.is_empty() {
                            classify_cats.insert(rule.category.clone());
                        }
                    } else {
                        non_classify_hits.push(format!("{} ({})", rule.id, rule.action));
                    }
                }
            }
        }
        let matched_list: Vec<String> = classify_cats.iter().cloned().collect();
        match case.expected_category.as_deref() {
            Some(exp_raw) => {
                positive_cases += 1;
                let exp = normalize_token_or_id(exp_raw);
                if col_toks.is_empty() {
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: Some(exp),
                        matched_categories: matched_list,
                        reason: "column produced no tokens".into(),
                    });
                } else if !non_classify_hits.is_empty() {
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: Some(exp),
                        matched_categories: matched_list,
                        reason: format!(
                            "matched non-classify rule(s): {}",
                            non_classify_hits.join(", ")
                        ),
                    });
                } else if classify_cats.is_empty() {
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: Some(exp),
                        matched_categories: matched_list,
                        reason: "no candidate rule matched".into(),
                    });
                } else if !classify_cats.contains(&exp) {
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: Some(exp),
                        matched_categories: matched_list,
                        reason: "predicted category did not match expected".into(),
                    });
                } else if classify_cats.len() > 1 {
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: Some(exp),
                        matched_categories: matched_list,
                        reason: "ambiguous candidate rules matched multiple categories".into(),
                    });
                } else {
                    matched_cases += 1;
                    positive_matched += 1;
                }
            }
            None => {
                if !classify_cats.is_empty() || !non_classify_hits.is_empty() {
                    let reason = if non_classify_hits.is_empty() {
                        "unexpected rule match on negative holdout case".to_string()
                    } else {
                        format!(
                            "unexpected non-classify rule match(es) on negative holdout case: {}",
                            non_classify_hits.join(", ")
                        )
                    };
                    mismatches.push(ShadowEvalMismatch {
                        case_id: case.id.clone(),
                        expected_category: None,
                        matched_categories: matched_list,
                        reason,
                    });
                } else {
                    matched_cases += 1;
                }
            }
        }
    }

    let recall = if positive_cases == 0 {
        if total_cases == 0 { 0.0 } else { 1.0 }
    } else {
        (positive_matched as f64) / (positive_cases as f64)
    };
    ShadowEvalResult {
        total_cases,
        positive_cases,
        matched_cases,
        positive_matched,
        recall,
        mismatches,
    }
}

/// Checks whether a shadow-mode candidate YAML may be promoted. Never modifies active rules.
pub fn check_promote(opts: &PromoteOptions<'_>) -> Result<PromoteCheckResult, String> {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();

    let cand = yaml_rs::load_document(opts.candidate_path)
        .map_err(|e| format!("{}: {e}", opts.candidate_path.display()))?;
    let Some(co) = cand.as_object() else {
        return Err(format!(
            "{}: candidate file must be a YAML/JSON object",
            opts.candidate_path.display()
        ));
    };
    if co.get(DISTILL_FMT_KEY).and_then(Value::as_i64) != Some(DISTILL_FORMAT) {
        problems.push(format!(
            "candidate missing {DISTILL_FMT_KEY}: {DISTILL_FORMAT}"
        ));
    }
    if co.get("mode").and_then(Value::as_str) != Some("shadow")
        || co.get("active").and_then(Value::as_bool) != Some(false)
        || co.get("auto_apply").and_then(Value::as_bool) != Some(false)
    {
        problems
            .push("candidate must declare mode: shadow, active: false, auto_apply: false".into());
    }

    let empty = Vec::new();
    let stage1 = match co.get("stage1_rules") {
        Some(Value::Array(a)) => a,
        None => &empty,
        Some(_) => {
            problems.push("candidate stage1_rules must be a list".into());
            &empty
        }
    };
    let stage2 = match co.get("stage2_rules") {
        Some(Value::Array(a)) => a,
        None => &empty,
        Some(_) => {
            problems.push("candidate stage2_rules must be a list".into());
            &empty
        }
    };
    let total_rules = stage1.len().saturating_add(stage2.len());
    if total_rules == 0 {
        problems.push("candidate contains no rules to promote".into());
    }
    if total_rules > MAX_CANDIDATE_RULES {
        problems.push(format!(
            "candidate has {total_rules} rules (exceeds {MAX_CANDIDATE_RULES}-rule limit)"
        ));
    }

    let semantic_digest = semantic_rules_digest(stage1, stage2);
    match co.get("semantic_digest").and_then(Value::as_str) {
        Some(claimed) if claimed == semantic_digest => {}
        Some(claimed) => problems.push(format!(
            "semantic_digest mismatch: candidate claims {claimed}, computed {semantic_digest}"
        )),
        None => problems.push("candidate missing required semantic_digest".into()),
    }

    // 1. Verify intact, non-empty hash-chained history and validate all source_fact_hashes.
    if !opts.history_path.exists() {
        problems.push(format!(
            "history file does not exist: {}",
            opts.history_path.display()
        ));
    }
    let history_entries = history_rs::read_history(opts.history_path)?;
    if history_entries.is_empty() {
        problems
            .push("history file is empty; promotion requires verified history provenance".into());
    }
    let actual_tip = history_entries
        .last()
        .and_then(|e| e.get("hash"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    match co.get("source_history_tip").and_then(Value::as_str) {
        Some(expected_tip) if expected_tip != "none" && expected_tip == actual_tip => {}
        Some(expected_tip) => problems.push(format!(
            "history tip mismatch: candidate built from {expected_tip}, history is at {actual_tip}"
        )),
        None => problems.push("candidate missing required source_history_tip".into()),
    }

    // Latest action per fact so withdrawn facts cannot be cited using an older confirmation hash.
    let mut latest_action: BTreeMap<String, String> = BTreeMap::new();
    let mut hash_to_entry: BTreeMap<String, &Value> = BTreeMap::new();
    for entry in &history_entries {
        if let Some(f) = entry.get("fact").and_then(Value::as_str)
            && let Some(a) = entry.get("action").and_then(Value::as_str)
        {
            latest_action.insert(f.to_string(), a.to_string());
        }
        if let Some(h) = entry.get("hash").and_then(Value::as_str) {
            hash_to_entry.insert(h.to_string(), entry);
        }
    }

    type ParsedRule = (String, Option<String>, Vec<String>, String, String);
    let mut rule_authors: BTreeSet<String> = BTreeSet::new();
    let mut parsed_candidates: Vec<ParsedRule> = Vec::new();
    for r in stage1.iter().chain(stage2.iter()).take(MAX_CANDIDATE_RULES) {
        let rid = r.get("id").and_then(Value::as_str).unwrap_or("?");
        let cpat = match extract_normalized_pattern(r) {
            Ok(p) => p,
            Err(e) => {
                problems.push(e);
                continue;
            }
        };
        let ccat = r
            .get("category")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .unwrap_or_default();
        if ccat.is_empty() {
            problems.push(format!("rule {rid}: category must be a non-empty string"));
            continue;
        }
        let cact = r
            .get("action")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .unwrap_or_default();
        if cact != "classify" {
            if opts.allow_protection_reduction && !cact.is_empty() {
                warnings.push(format!(
                    "candidate {rid} uses non-classify action {cact:?} — permitted under explicit signed approval"
                ));
            } else {
                problems.push(format!(
                    "candidate {rid} uses action {cact:?} (only \"classify\" allowed without --allow-protection-reduction)"
                ));
            }
        }
        let tt = r
            .get("table_token")
            .and_then(Value::as_str)
            .map(normalize_token_or_id)
            .filter(|s| !s.is_empty());

        // Require non-empty string-only source_fact_hashes referencing valid non-withdrawn history.
        let mut valid_facts_for_rule: BTreeSet<String> = BTreeSet::new();
        match r.get("source_fact_hashes").and_then(Value::as_array) {
            Some(hashes) if !hashes.is_empty() => {
                for hv in hashes {
                    let Some(hs) = hv.as_str() else {
                        problems.push(format!(
                            "rule {rid}: source_fact_hashes entries must be strings"
                        ));
                        continue;
                    };
                    let Some(entry) = hash_to_entry.get(hs) else {
                        problems.push(format!(
                            "rule {rid}: source_fact_hash {hs} not found in verified history"
                        ));
                        continue;
                    };
                    let fact_name = entry.get("fact").and_then(Value::as_str).unwrap_or("");
                    if latest_action.get(fact_name).map(String::as_str) == Some("withdrawn") {
                        problems.push(format!(
                            "rule {rid}: cited fact {fact_name:?} was later withdrawn in history"
                        ));
                    }
                    let cb = entry
                        .get("confirmed_by")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    if cb.is_empty() {
                        problems.push(format!(
                            "rule {rid}: cited history entry {hs} lacks confirmed_by"
                        ));
                    } else {
                        rule_authors.insert(cb.to_string());
                    }
                    if let Some(rb) = entry
                        .get("recorded_by")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        rule_authors.insert(rb.to_string());
                    }
                    // Verify fact category agrees when category is embedded in fact path.
                    if let Some(rest) = fact_name.strip_prefix("data_categories/") {
                        let fcat = rest.split('/').next().unwrap_or("");
                        if !fcat.is_empty() && normalize_token_or_id(fcat) != ccat {
                            problems.push(format!(
                                "rule {rid}: cited fact {fact_name:?} belongs to category {fcat:?}, not {ccat:?}"
                            ));
                        }
                    } else if let Some((fcat, _, _, _)) = parse_fact_tokens(fact_name)
                        && normalize_token_or_id(&fcat) != ccat
                    {
                        problems.push(format!(
                            "rule {rid}: cited fact {fact_name:?} belongs to category {fcat:?}, not {ccat:?}"
                        ));
                    }
                    valid_facts_for_rule.insert(fact_name.to_string());
                }
            }
            _ => problems.push(format!(
                "rule {rid}: missing or empty required source_fact_hashes"
            )),
        }
        if let Some(authors) = r.get("author_ids").and_then(Value::as_array) {
            for av in authors {
                if let Some(a) = av.as_str()
                    && !a.trim().is_empty()
                {
                    rule_authors.insert(a.trim().to_string());
                }
            }
        }
        if let Some(sf) = r.get("source_facts").and_then(Value::as_array) {
            for fv in sf {
                if let Some(fs) = fv.as_str()
                    && !valid_facts_for_rule.contains(fs)
                {
                    problems.push(format!(
                        "rule {rid}: source_facts entry {fs:?} is not backed by source_fact_hashes"
                    ));
                }
            }
        }

        parsed_candidates.push((rid.to_string(), tt, cpat, ccat, cact));
    }

    // Internal candidate consistency check (conflicts/shadowing among proposed rules).
    for i in 0..parsed_candidates.len() {
        for j in (i + 1)..parsed_candidates.len() {
            let (id_a, tt_a, pat_a, cat_a, _) = &parsed_candidates[i];
            let (id_b, tt_b, pat_b, cat_b, _) = &parsed_candidates[j];
            if cat_a != cat_b && rules_overlap_scope(tt_a.as_deref(), tt_b.as_deref()) {
                if pat_a == pat_b {
                    problems.push(format!(
                        "candidate conflict: {id_a} ({cat_a}) and {id_b} ({cat_b}) map the same pattern {pat_a:?}"
                    ));
                } else if pattern_is_subslice(pat_a, pat_b) || pattern_is_subslice(pat_b, pat_a) {
                    problems.push(format!(
                        "candidate shadowing: {id_a} ({pat_a:?} -> {cat_a}) overlaps {id_b} ({pat_b:?} -> {cat_b})"
                    ));
                }
            }
        }
    }

    // 2. Verify role-separated signoff bound to candidate file, pairwise distinct approvers,
    //    and reject author/confirmer/recorder self-approval (using normalized actor IDs).
    let so = load_signoff(opts.signoff_path).map_err(|e| e.to_string())?;
    let so_status = signoff_status(&so, Some(opts.candidate_path)).map_err(|e| e.to_string())?;
    let state = so_status
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if state != "approved" {
        problems.push(format!("signoff is not approved (state: {state})"));
    }
    if let Some(started_by) = so.get("started_by").and_then(Value::as_str)
        && rule_authors.iter().any(|a| is_same_actor_id(started_by, a))
    {
        warnings.push(format!(
            "signoff starter {started_by:?} matches a candidate history author/confirmer"
        ));
    }
    if let Some(decisions) = so.get("decisions").and_then(Value::as_array) {
        let mut approvers: Vec<String> = Vec::new();
        for d in decisions {
            if d.get("decision").and_then(Value::as_str) != Some("approved") {
                continue;
            }
            let Some(by) = d.get("by").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            if approvers.iter().any(|prev| is_same_actor_id(prev, by)) {
                problems.push(format!(
                    "label-poisoning defense: signoff approver {by:?} appears more than once after normalization"
                ));
            }
            approvers.push(by.to_string());
            for author in &rule_authors {
                if is_same_actor_id(by, author) {
                    problems.push(format!(
                        "label-poisoning defense: signoff approver {by:?} matches candidate author/confirmer {author:?}"
                    ));
                }
            }
        }
        if approvers.is_empty() {
            problems.push("signoff has no approved decisions".into());
        }
    } else {
        problems.push("signoff has no decisions".into());
    }

    // 3. Holdout recall & brake-state gate (required), bound to candidate & holdout digests.
    let cand_holdout_digest = match co.get("holdout_digest") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
        Some(other) => {
            problems.push(format!(
                "candidate holdout_digest must be a non-empty string or null (got {other})"
            ));
            None
        }
    };
    let cand_holdout_digest_kind = match co.get("holdout_digest_kind") {
        None | Some(Value::Null) => Some("ids"),
        Some(Value::String(s)) if s == "ids" => Some("ids"),
        Some(Value::String(s)) if s == "cases" => Some("cases"),
        Some(other) => {
            problems.push(format!(
                "candidate holdout_digest_kind must be \"ids\" or \"cases\" (got {other})"
            ));
            None
        }
    };
    match opts.holdout_report_path {
        None => {
            problems.push("holdout evaluation report is required (--holdout-report)".into());
        }
        Some(hp) => {
            let rep = yaml_rs::load_document(hp).map_err(|e| format!("{}: {e}", hp.display()))?;
            match rep.get("candidate_semantic_digest").and_then(Value::as_str) {
                Some(d) if d == semantic_digest => {}
                Some(d) => problems.push(format!(
                    "holdout report candidate_semantic_digest mismatch: report cites {d}, candidate is {semantic_digest}"
                )),
                None => problems
                    .push("holdout report missing required candidate_semantic_digest".into()),
            }
            if let Some(expected_hd) = cand_holdout_digest {
                match rep.get("holdout_digest").and_then(Value::as_str) {
                    Some(d) if d == expected_hd => {}
                    Some(d) => problems.push(format!(
                        "holdout report holdout_digest mismatch: report cites {d}, candidate is {expected_hd}"
                    )),
                    None => problems.push(
                        "holdout report missing required holdout_digest matching candidate".into(),
                    ),
                }
            }
            if rep.get("ok").and_then(Value::as_bool) != Some(true) {
                problems.push("holdout benchmark report did not pass (ok != true)".into());
            }
            match rep.get("planted_recall").and_then(Value::as_f64) {
                Some(pr) if pr.is_finite() && pr >= 1.0 => {}
                Some(pr) => problems.push(format!(
                    "holdout planted_recall regression ({pr:?} < 1.000)"
                )),
                None => problems.push("holdout report missing finite planted_recall".into()),
            }
            if let Some(v2) = rep.get("metrics_v2").and_then(Value::as_object) {
                let brake = v2
                    .get("brake_state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                if brake != "observing" {
                    problems.push(format!(
                        "holdout metrics_v2 brake_state is {brake:?} (must be \"observing\")"
                    ));
                }
                match v2.get("holdout_mismatches") {
                    Some(v) if !v.is_boolean() && v.as_u64() == Some(0) => {}
                    Some(v) => {
                        problems.push(format!("holdout_mismatches must be integer 0 (got {v})"))
                    }
                    None => {
                        problems.push("holdout report missing metrics_v2.holdout_mismatches".into())
                    }
                }
                let cases_ok = rep
                    .get("cases")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n >= 1)
                    || v2
                        .get("holdout_count")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| n >= 1);
                if !cases_ok {
                    problems.push(
                        "holdout report must record at least 1 evaluated case (cases or metrics_v2.holdout_count >= 1)".into(),
                    );
                }
            } else {
                problems.push(
                    "holdout report missing metrics_v2 (run `evidex benchmark --metrics v2`)"
                        .into(),
                );
            }
        }
    }

    // 3b. Optional deterministic shadow rule evaluation against actual holdout cases.
    if let Some(hcp) = opts.holdout_cases_path {
        let cases = load_holdout_cases(hcp)?;
        if cases.is_empty() {
            problems.push("holdout cases file contains no cases".into());
        } else {
            match cand_holdout_digest_kind {
                Some("cases") => {
                    if let Some(expected_hd) = cand_holdout_digest {
                        let actual_hd = holdout_cases_digest(&cases);
                        if actual_hd.as_deref() != Some(expected_hd) {
                            problems.push(format!(
                                "holdout cases holdout_digest mismatch: cases hash to {}, candidate requires {expected_hd}",
                                actual_hd.as_deref().unwrap_or("null")
                            ));
                        }
                    }
                }
                Some("ids") => {
                    if let Some(expected_hd) = cand_holdout_digest {
                        let case_ids: BTreeSet<String> =
                            cases.iter().map(|c| c.id.clone()).collect();
                        let actual_hd = holdout_ids_digest(&case_ids);
                        if actual_hd.as_deref() != Some(expected_hd) {
                            problems.push(format!(
                                "holdout cases holdout_digest mismatch: cases hash to {}, candidate requires {expected_hd}",
                                actual_hd.as_deref().unwrap_or("null")
                            ));
                        }
                    }
                    warnings.push(
                        "candidate holdout_digest_kind is \"ids\" (binds holdout IDs only); re-run `evidex distill propose` with --holdout-cases to bind case content".into(),
                    );
                }
                _ => {}
            }
            let eval = evaluate_candidate_rules(stage1, stage2, &cases);
            if !eval.recall.is_finite() || eval.recall < 1.0 {
                problems.push(format!(
                    "shadow rule evaluation recall regression ({:.3} < 1.000)",
                    eval.recall
                ));
            }
            for m in eval.mismatches.iter().take(20) {
                problems.push(format!(
                    "shadow rule evaluation mismatch for holdout case {}: {} (expected={:?}, matched={:?})",
                    m.case_id, m.reason, m.expected_category, m.matched_categories
                ));
            }
            if eval.mismatches.len() > 20 {
                problems.push(format!(
                    "shadow rule evaluation had {} additional mismatch(es)",
                    eval.mismatches.len() - 20
                ));
            }
        }
    }

    // 4. Semantic precedence checks against optional baseline rules.
    if let Some(bp) = opts.baseline_rules_path {
        let base = yaml_rs::load_document(bp).map_err(|e| format!("{}: {e}", bp.display()))?;
        let base_obj = base.as_object();
        let has_s1 = base_obj.is_some_and(|o| o.get("stage1_rules").is_some_and(Value::is_array));
        let has_s2 = base_obj.is_some_and(|o| o.get("stage2_rules").is_some_and(Value::is_array));
        if !has_s1 && !has_s2 {
            problems.push(format!(
                "{}: baseline rules file missing stage1_rules/stage2_rules lists",
                bp.display()
            ));
        }
        let base_s1 = base_obj
            .and_then(|o| o.get("stage1_rules"))
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let base_s2 = base_obj
            .and_then(|o| o.get("stage2_rules"))
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        if base_s1.len().saturating_add(base_s2.len()) > MAX_CANDIDATE_RULES {
            problems.push(format!(
                "baseline rules exceed {MAX_CANDIDATE_RULES}-rule limit"
            ));
        }

        for br in base_s1
            .iter()
            .chain(base_s2.iter())
            .take(MAX_CANDIDATE_RULES)
        {
            let bid = br.get("id").and_then(Value::as_str).unwrap_or("?");
            let bpat = match extract_normalized_pattern(br) {
                Ok(p) => p,
                Err(e) => {
                    problems.push(format!("baseline {e}"));
                    continue;
                }
            };
            let bcat = br
                .get("category")
                .and_then(Value::as_str)
                .map(normalize_token_or_id)
                .unwrap_or_default();
            let btt = br
                .get("table_token")
                .and_then(Value::as_str)
                .map(normalize_token_or_id)
                .filter(|s| !s.is_empty());

            for (cid, ctt, cpat, ccat, _) in &parsed_candidates {
                if *ccat == bcat || !rules_overlap_scope(ctt.as_deref(), btt.as_deref()) {
                    continue;
                }
                if *cpat == bpat {
                    problems.push(format!(
                        "semantic precedence conflict: candidate {cid} remaps pattern {cpat:?} from {bcat:?} ({bid}) to {ccat:?}"
                    ));
                } else if pattern_is_subslice(cpat, &bpat) || pattern_is_subslice(&bpat, cpat) {
                    problems.push(format!(
                        "semantic precedence shadowing: candidate {cid} ({cpat:?} -> {ccat}) overlaps baseline {bid} ({bpat:?} -> {bcat})"
                    ));
                }
            }
        }
    }

    Ok(PromoteCheckResult {
        ok: problems.is_empty(),
        semantic_digest,
        problems,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "evidex-distill-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_history(path: &Path, facts: &[(&str, &str, &str, &str)]) {
        let mut prev = Value::Null;
        let mut lines = Vec::new();
        for (i, (action, fact, confirmed_by, recorded_by)) in facts.iter().enumerate() {
            let mut body = Map::new();
            body.insert("seq".into(), Value::from((i + 1) as u64));
            body.insert("at".into(), Value::String("2026-12-18T00:00:00Z".into()));
            body.insert("action".into(), Value::String((*action).into()));
            body.insert("fact".into(), Value::String((*fact).into()));
            body.insert(
                "value_sha256".into(),
                Value::String(format!("sha256:{:064x}", i + 1)),
            );
            body.insert("confirmed_by".into(), Value::String((*confirmed_by).into()));
            body.insert("confirmed_on".into(), Value::String("2026-12-18".into()));
            body.insert("recorded_by".into(), Value::String((*recorded_by).into()));
            body.insert("prev".into(), prev.clone());
            let hash = history_rs::sha256_of(&Value::Object(body.clone()));
            body.insert("hash".into(), Value::String(hash.clone()));
            prev = Value::String(hash);
            lines.push(history_rs::json_line(&Value::Object(body)));
        }
        fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
    }

    fn write_approved_signoff(
        signoff_path: &Path,
        subject_path: &Path,
        approvers: &[(&str, &str)],
    ) {
        let roles: Vec<String> = approvers.iter().map(|(_, r)| (*r).to_string()).collect();
        let d = record_files_rs::date::Date {
            year: 2026,
            month: 12,
            day: 19,
        };
        record_files_rs::signoff::start(
            signoff_path,
            subject_path,
            "rule_pack",
            "Distill promote",
            &roles,
            "Coordinator",
            d,
        )
        .unwrap();
        for (idx, (by, role)) in approvers.iter().enumerate() {
            record_files_rs::signoff::decide(
                signoff_path,
                &format!("step{}", idx + 1),
                by,
                role,
                "approved",
                d,
                None,
            )
            .unwrap();
        }
    }

    #[test]
    fn propose_excludes_holdout_and_withdrawn_and_semantic_digest_ignores_formatting() {
        let dir = tmp_dir("propose");
        let hist = dir.join("history.jsonl");
        write_history(
            &hist,
            &[
                (
                    "confirmed",
                    "data_categories:email:candidates.work_email",
                    "Alice",
                    "Rec1",
                ),
                (
                    "confirmed",
                    "data_categories:phone:candidates.mobile_tel",
                    "Alice",
                    "Rec1",
                ),
                (
                    "withdrawn",
                    "data_categories:phone:candidates.mobile_tel",
                    "Alice",
                    "Rec1",
                ),
                (
                    "confirmed",
                    "data_categories:health:HOLDOUT_CASE.MED_NOTE",
                    "Alice",
                    "Rec1",
                ),
            ],
        );
        let mut holdout = BTreeSet::new();
        holdout.insert("holdout_case.med_note".to_string());
        let doc = propose_shadow_rules(&ProposeOptions {
            history_path: &hist,
            inventory_path: None,
            answers_path: None,
            holdout_ids: &holdout,
            holdout_cases: None,
            min_support: 1,
            pack_sha256: Some("sha256:pack".into()),
        })
        .unwrap();
        assert_eq!(doc["mode"], "shadow");
        assert_eq!(doc["active"], false);
        assert_eq!(doc["auto_apply"], false);
        assert_eq!(doc["holdout_excluded_count"], 1);
        assert_eq!(doc["holdout_count"], 1);
        assert!(
            doc["holdout_digest"]
                .as_str()
                .is_some_and(|s| s.starts_with("sha256:") && s.len() == 71)
        );
        assert!(
            !serde_json::to_string(&doc)
                .unwrap()
                .to_lowercase()
                .contains("holdout_case.med_note")
        );
        assert_eq!(doc["withdrawn_excluded_count"], 1);
        assert_eq!(doc["stage1_rules"].as_array().unwrap().len(), 1);
        assert_eq!(doc["stage2_rules"].as_array().unwrap().len(), 1);

        let d1 = semantic_rules_digest(
            doc["stage1_rules"].as_array().unwrap(),
            doc["stage2_rules"].as_array().unwrap(),
        );
        let reordered = json!([
            { "category": "EMAIL", "pattern": ["WORK", "EMAIL"], "action": "CLASSIFY", "extra_comment": "ignored" }
        ]);
        let d2 = semantic_rules_digest(
            reordered.as_array().unwrap(),
            doc["stage2_rules"].as_array().unwrap(),
        );
        assert_eq!(d1, d2);
        // A missing action no longer aliases an explicit "classify" action.
        let missing_action = json!([
            { "category": "EMAIL", "pattern": ["WORK", "EMAIL"] }
        ]);
        let d_missing = semantic_rules_digest(
            missing_action.as_array().unwrap(),
            doc["stage2_rules"].as_array().unwrap(),
        );
        assert_ne!(d1, d_missing);
        let empty_action = json!([
            { "category": "EMAIL", "pattern": ["WORK", "EMAIL"], "action": "" }
        ]);
        let d_empty = semantic_rules_digest(
            empty_action.as_array().unwrap(),
            doc["stage2_rules"].as_array().unwrap(),
        );
        assert_eq!(d_missing, d_empty);

        let cases = vec![HoldoutCase {
            id: "holdout_case.med_note".into(),
            table: Some("holdout_case".into()),
            column: "med_note".into(),
            expected_category: Some("health".into()),
        }];
        let cases_doc = propose_shadow_rules(&ProposeOptions {
            history_path: &hist,
            inventory_path: None,
            answers_path: None,
            holdout_ids: &holdout,
            holdout_cases: Some(&cases),
            min_support: 1,
            pack_sha256: None,
        })
        .unwrap();
        assert_eq!(cases_doc["holdout_digest_kind"], "cases");
        assert_eq!(cases_doc["holdout_count"], 1);
        assert_eq!(
            cases_doc["holdout_digest"].as_str(),
            holdout_cases_digest(&cases).as_deref()
        );
        assert_eq!(cases_doc["holdout_excluded_count"], 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn holdout_cases_digest_normalizes_and_binds_case_content() {
        let base = vec![HoldoutCase {
            id: "Holdout_Tbl.Cell_Num".into(),
            table: Some("Holdout_Tbl".into()),
            column: "Cell_Num".into(),
            expected_category: Some("Government_ID".into()),
        }];
        let same = vec![HoldoutCase {
            id: "holdout_tbl.cell_num".into(),
            table: Some("holdout_tbl".into()),
            column: "cell_num".into(),
            expected_category: Some("government_id".into()),
        }];
        assert_eq!(holdout_cases_digest(&base), holdout_cases_digest(&same));
        assert!(holdout_cases_digest(&[]).is_none());
        let digest = holdout_cases_digest(&base).unwrap();
        assert!(digest.starts_with("sha256:") && digest.len() == 71);

        let changed_category = vec![HoldoutCase {
            expected_category: Some("contact_details".into()),
            ..base[0].clone()
        }];
        assert_ne!(
            holdout_cases_digest(&base),
            holdout_cases_digest(&changed_category)
        );
        let changed_column = vec![HoldoutCase {
            column: "work_email".into(),
            ..base[0].clone()
        }];
        assert_ne!(
            holdout_cases_digest(&base),
            holdout_cases_digest(&changed_column)
        );
        let negative = vec![HoldoutCase {
            expected_category: None,
            ..base[0].clone()
        }];
        assert_ne!(
            holdout_cases_digest(&base),
            holdout_cases_digest(&negative)
        );

        let two = vec![
            base[0].clone(),
            HoldoutCase {
                id: "another.case".into(),
                table: None,
                column: "email".into(),
                expected_category: None,
            },
        ];
        let reversed = vec![two[1].clone(), two[0].clone()];
        assert_eq!(holdout_cases_digest(&two), holdout_cases_digest(&reversed));
    }

    #[test]
    fn check_promote_blocks_self_approval_holdout_failure_action_drop_and_missing_provenance() {
        let dir = tmp_dir("promote");
        let hist = dir.join("history.jsonl");
        write_history(
            &hist,
            &[(
                "confirmed",
                "data_categories:email:candidates.work_email",
                "Alice",
                "Rec1",
            )],
        );
        let cand_doc = propose_shadow_rules(&ProposeOptions {
            history_path: &hist,
            inventory_path: None,
            answers_path: None,
            holdout_ids: &BTreeSet::new(),
            holdout_cases: None,
            min_support: 1,
            pack_sha256: None,
        })
        .unwrap();
        assert!(cand_doc["holdout_digest"].is_null());
        assert_eq!(cand_doc["holdout_count"], 0);
        let cand_digest = cand_doc["semantic_digest"].as_str().unwrap().to_string();
        let cand_path = dir.join("candidate.json");
        fs::write(&cand_path, serde_json::to_string_pretty(&cand_doc).unwrap()).unwrap();

        let bad_holdout = dir.join("holdout-bad.json");
        fs::write(
            &bad_holdout,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 1,
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 1 }
            }))
            .unwrap(),
        )
        .unwrap();
        let self_so = dir.join("signoff-self.yaml");
        write_approved_signoff(&self_so, &cand_path, &[("аlісе", "lawyer"), ("Bob", "dpo")]);
        let baseline = dir.join("baseline.json");
        fs::write(
            &baseline,
            serde_json::to_string(&json!({
                "stage1_rules": [{ "id": "b1", "pattern": ["work", "email", "domain"], "category": "other" }],
                "stage2_rules": []
            }))
            .unwrap(),
        )
        .unwrap();

        let res = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &self_so,
            history_path: &hist,
            holdout_report_path: Some(&bad_holdout),
            holdout_cases_path: None,
            baseline_rules_path: Some(&baseline),
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!res.ok);
        assert!(res.problems.iter().any(|p| p.contains("label-poisoning")));
        assert!(
            res.problems
                .iter()
                .any(|p| p.contains("candidate_semantic_digest"))
        );
        assert!(res.problems.iter().any(|p| p.contains("planted_recall")));
        assert!(
            res.problems
                .iter()
                .any(|p| p.contains("holdout_mismatches"))
        );
        assert!(res.problems.iter().any(|p| p.contains("shadowing")));

        // Protection reduction (action: "DROP") refused even without --baseline-rules.
        let mut drop_doc = cand_doc.clone();
        drop_doc["stage1_rules"][0]["action"] = json!("DROP");
        drop_doc["semantic_digest"] = json!(semantic_rules_digest(
            drop_doc["stage1_rules"].as_array().unwrap(),
            drop_doc["stage2_rules"].as_array().unwrap()
        ));
        let drop_path = dir.join("drop.json");
        fs::write(&drop_path, serde_json::to_string_pretty(&drop_doc).unwrap()).unwrap();
        let good_holdout = dir.join("holdout-good.json");
        fs::write(
            &good_holdout,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 2,
                "planted_recall": 1.0,
                "candidate_semantic_digest": cand_digest,
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 1 }
            }))
            .unwrap(),
        )
        .unwrap();
        let drop_so = dir.join("drop-so.yaml");
        write_approved_signoff(&drop_so, &drop_path, &[("Bob", "lawyer"), ("Cara", "dpo")]);
        let drop_res = check_promote(&PromoteOptions {
            candidate_path: &drop_path,
            signoff_path: &drop_so,
            history_path: &hist,
            holdout_report_path: Some(&good_holdout),
            holdout_cases_path: None,
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!drop_res.ok);
        assert!(
            drop_res
                .problems
                .iter()
                .any(|p| p.contains("only \"classify\" allowed"))
        );

        // Stripped provenance (no source_fact_hashes / semantic_digest / source_history_tip) refused.
        let mut stripped = cand_doc;
        let obj = stripped.as_object_mut().unwrap();
        obj.remove("semantic_digest");
        obj.remove("source_history_tip");
        obj["stage1_rules"][0]["source_fact_hashes"] = json!([]);
        let stripped_path = dir.join("stripped.json");
        fs::write(&stripped_path, serde_json::to_string(&stripped).unwrap()).unwrap();
        let stripped_so = dir.join("stripped-so.yaml");
        write_approved_signoff(
            &stripped_so,
            &stripped_path,
            &[("Bob", "lawyer"), ("Cara", "dpo")],
        );
        let stripped_res = check_promote(&PromoteOptions {
            candidate_path: &stripped_path,
            signoff_path: &stripped_so,
            history_path: &hist,
            holdout_report_path: Some(&good_holdout),
            holdout_cases_path: None,
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!stripped_res.ok);
        assert!(
            stripped_res
                .problems
                .iter()
                .any(|p| p.contains("semantic_digest"))
        );
        assert!(
            stripped_res
                .problems
                .iter()
                .any(|p| p.contains("source_history_tip"))
        );
        assert!(
            stripped_res
                .problems
                .iter()
                .any(|p| p.contains("source_fact_hashes"))
        );

        // Distinct approvers + clean holdout + no baseline conflict succeeds.
        let good_so = dir.join("signoff-good.yaml");
        write_approved_signoff(&good_so, &cand_path, &[("Bob", "lawyer"), ("Cara", "dpo")]);
        let ok_res = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &good_so,
            history_path: &hist,
            holdout_report_path: Some(&good_holdout),
            holdout_cases_path: None,
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(ok_res.ok, "{:?}", ok_res.problems);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_promote_enforces_digest_bindings_and_shadow_rule_evaluator() {
        let dir = tmp_dir("digest-and-shadow");
        let hist = dir.join("history.jsonl");
        write_history(
            &hist,
            &[(
                "confirmed",
                "data_categories:contact_details:candidates.work_email",
                "Alice",
                "Rec1",
            )],
        );
        let mut holdout = BTreeSet::new();
        holdout.insert("holdout_tbl.work_email".to_string());
        holdout.insert("holdout_tbl.unrelated_col".to_string());
        let cand_doc = propose_shadow_rules(&ProposeOptions {
            history_path: &hist,
            inventory_path: None,
            answers_path: None,
            holdout_ids: &holdout,
            holdout_cases: None,
            min_support: 1,
            pack_sha256: None,
        })
        .unwrap();
        let cand_digest = cand_doc["semantic_digest"].as_str().unwrap().to_string();
        let cand_hd = cand_doc["holdout_digest"].as_str().unwrap().to_string();
        let cand_path = dir.join("candidate.json");
        fs::write(&cand_path, serde_json::to_string_pretty(&cand_doc).unwrap()).unwrap();
        let so_path = dir.join("signoff.yaml");
        write_approved_signoff(&so_path, &cand_path, &[("Bob", "lawyer"), ("Cara", "dpo")]);

        // 1. Missing candidate_semantic_digest and missing holdout_digest refused.
        let rep_missing = dir.join("rep-missing.json");
        fs::write(
            &rep_missing,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 2,
                "planted_recall": 1.0,
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 2 }
            }))
            .unwrap(),
        )
        .unwrap();
        let r_missing = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &so_path,
            history_path: &hist,
            holdout_report_path: Some(&rep_missing),
            holdout_cases_path: None,
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_missing.ok);
        assert!(
            r_missing
                .problems
                .iter()
                .any(|p| p.contains("missing required candidate_semantic_digest"))
        );
        assert!(
            r_missing
                .problems
                .iter()
                .any(|p| p.contains("missing required holdout_digest"))
        );

        // 2. Mismatched candidate_semantic_digest and holdout_digest refused.
        let rep_wrong = dir.join("rep-wrong.json");
        fs::write(
            &rep_wrong,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 2,
                "planted_recall": 1.0,
                "candidate_semantic_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "holdout_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 2 }
            }))
            .unwrap(),
        )
        .unwrap();
        let r_wrong = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &so_path,
            history_path: &hist,
            holdout_report_path: Some(&rep_wrong),
            holdout_cases_path: None,
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_wrong.ok);
        assert!(
            r_wrong
                .problems
                .iter()
                .any(|p| p.contains("candidate_semantic_digest mismatch"))
        );
        assert!(
            r_wrong
                .problems
                .iter()
                .any(|p| p.contains("holdout_digest mismatch"))
        );

        // 3. Matching digests + passing holdout cases succeed.
        let rep_ok = dir.join("rep-ok.json");
        fs::write(
            &rep_ok,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 2,
                "planted_recall": 1.0,
                "candidate_semantic_digest": cand_digest,
                "holdout_digest": cand_hd,
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 2 }
            }))
            .unwrap(),
        )
        .unwrap();
        let cases_ok = dir.join("cases-ok.json");
        fs::write(
            &cases_ok,
            serde_json::to_string(&json!([
                { "id": "holdout_tbl.work_email", "table": "holdout_tbl", "column": "primary_work_email", "expected_category": "contact_details" },
                { "id": "holdout_tbl.unrelated_col", "table": "holdout_tbl", "column": "status_flag", "expected_category": null }
            ]))
            .unwrap(),
        )
        .unwrap();
        let r_ok = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &so_path,
            history_path: &hist,
            holdout_report_path: Some(&rep_ok),
            holdout_cases_path: Some(&cases_ok),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(r_ok.ok, "{:?}", r_ok.problems);
        assert!(
            r_ok.warnings
                .iter()
                .any(|w| w.contains("ids") && w.contains("--holdout-cases")),
            "{:?}",
            r_ok.warnings
        );

        // 3a. PR31 candidate without holdout_digest_kind defaults to "ids" and still warns.
        let mut legacy_doc = cand_doc.clone();
        legacy_doc
            .as_object_mut()
            .unwrap()
            .remove("holdout_digest_kind");
        let legacy_path = dir.join("candidate-legacy.json");
        fs::write(
            &legacy_path,
            serde_json::to_string_pretty(&legacy_doc).unwrap(),
        )
        .unwrap();
        let legacy_so = dir.join("signoff-legacy.yaml");
        write_approved_signoff(
            &legacy_so,
            &legacy_path,
            &[("Bob", "lawyer"), ("Cara", "dpo")],
        );
        let r_legacy = check_promote(&PromoteOptions {
            candidate_path: &legacy_path,
            signoff_path: &legacy_so,
            history_path: &hist,
            holdout_report_path: Some(&rep_ok),
            holdout_cases_path: Some(&cases_ok),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(r_legacy.ok, "{:?}", r_legacy.problems);
        assert!(
            r_legacy
                .warnings
                .iter()
                .any(|w| w.contains("holdout_digest_kind")),
            "{:?}",
            r_legacy.warnings
        );

        // 3b. Candidate proposed with --holdout-cases binds case content.
        let bound_cases = vec![
            HoldoutCase {
                id: "holdout_tbl.work_email".into(),
                table: Some("holdout_tbl".into()),
                column: "primary_work_email".into(),
                expected_category: Some("contact_details".into()),
            },
            HoldoutCase {
                id: "holdout_tbl.unrelated_col".into(),
                table: Some("holdout_tbl".into()),
                column: "status_flag".into(),
                expected_category: None,
            },
        ];
        let cases_cand_doc = propose_shadow_rules(&ProposeOptions {
            history_path: &hist,
            inventory_path: None,
            answers_path: None,
            holdout_ids: &holdout,
            holdout_cases: Some(&bound_cases),
            min_support: 1,
            pack_sha256: None,
        })
        .unwrap();
        assert_eq!(cases_cand_doc["holdout_digest_kind"], "cases");
        let cases_cand_hd = cases_cand_doc["holdout_digest"].as_str().unwrap();
        let cases_cand_sem = cases_cand_doc["semantic_digest"].as_str().unwrap();
        assert_eq!(
            Some(cases_cand_hd),
            holdout_cases_digest(&bound_cases).as_deref()
        );
        let cases_cand_path = dir.join("candidate-cases.json");
        fs::write(
            &cases_cand_path,
            serde_json::to_string_pretty(&cases_cand_doc).unwrap(),
        )
        .unwrap();
        let cases_so = dir.join("signoff-cases.yaml");
        write_approved_signoff(
            &cases_so,
            &cases_cand_path,
            &[("Bob", "lawyer"), ("Cara", "dpo")],
        );
        let cases_rep = dir.join("rep-cases.json");
        fs::write(
            &cases_rep,
            serde_json::to_string(&json!({
                "ok": true,
                "cases": 2,
                "planted_recall": 1.0,
                "candidate_semantic_digest": cases_cand_sem,
                "holdout_digest": cases_cand_hd,
                "metrics_v2": { "brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 2 }
            }))
            .unwrap(),
        )
        .unwrap();
        let r_cases = check_promote(&PromoteOptions {
            candidate_path: &cases_cand_path,
            signoff_path: &cases_so,
            history_path: &hist,
            holdout_report_path: Some(&cases_rep),
            holdout_cases_path: Some(&cases_ok),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(r_cases.ok, "{:?}", r_cases.problems);
        assert!(
            !r_cases
                .warnings
                .iter()
                .any(|w| w.contains("holdout_digest_kind")),
            "{:?}",
            r_cases.warnings
        );

        // 3c. Tampering with case content while keeping the same ids is refused for kind cases.
        let cases_tampered = dir.join("cases-tampered.json");
        fs::write(
            &cases_tampered,
            serde_json::to_string(&json!([
                { "id": "holdout_tbl.work_email", "table": "holdout_tbl", "column": "primary_work_email", "expected_category": "government_id" },
                { "id": "holdout_tbl.unrelated_col", "table": "holdout_tbl", "column": "status_flag", "expected_category": null }
            ]))
            .unwrap(),
        )
        .unwrap();
        let r_tampered = check_promote(&PromoteOptions {
            candidate_path: &cases_cand_path,
            signoff_path: &cases_so,
            history_path: &hist,
            holdout_report_path: Some(&cases_rep),
            holdout_cases_path: Some(&cases_tampered),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_tampered.ok);
        assert!(
            r_tampered
                .problems
                .iter()
                .any(|p| p.contains("holdout cases holdout_digest mismatch")),
            "{:?}",
            r_tampered.problems
        );

        // 3d. Unknown holdout_digest_kind is refused.
        let mut bad_kind_doc = cases_cand_doc.clone();
        bad_kind_doc["holdout_digest_kind"] = json!("content");
        let bad_kind_path = dir.join("candidate-bad-kind.json");
        fs::write(
            &bad_kind_path,
            serde_json::to_string_pretty(&bad_kind_doc).unwrap(),
        )
        .unwrap();
        let bad_kind_so = dir.join("signoff-bad-kind.yaml");
        write_approved_signoff(
            &bad_kind_so,
            &bad_kind_path,
            &[("Bob", "lawyer"), ("Cara", "dpo")],
        );
        let r_bad_kind = check_promote(&PromoteOptions {
            candidate_path: &bad_kind_path,
            signoff_path: &bad_kind_so,
            history_path: &hist,
            holdout_report_path: Some(&cases_rep),
            holdout_cases_path: Some(&cases_ok),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_bad_kind.ok);
        assert!(
            r_bad_kind
                .problems
                .iter()
                .any(|p| p.contains("holdout_digest_kind")),
            "{:?}",
            r_bad_kind.problems
        );

        // 4. Holdout cases failing shadow evaluation (wrong category or missed rule) refused.
        let cases_fail = dir.join("cases-fail.json");
        fs::write(
            &cases_fail,
            serde_json::to_string(&json!([
                { "id": "holdout_tbl.work_email", "table": "holdout_tbl", "column": "primary_work_email", "expected_category": "government_id" },
                { "id": "holdout_tbl.unrelated_col", "table": "holdout_tbl", "column": "status_flag", "expected_category": "health" }
            ]))
            .unwrap(),
        )
        .unwrap();
        let r_fail = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &so_path,
            history_path: &hist,
            holdout_report_path: Some(&rep_ok),
            holdout_cases_path: Some(&cases_fail),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_fail.ok);
        assert!(
            r_fail
                .problems
                .iter()
                .any(|p| p.contains("recall regression"))
        );
        assert!(
            r_fail
                .problems
                .iter()
                .any(|p| p.contains("predicted category did not match expected"))
        );
        assert!(
            r_fail
                .problems
                .iter()
                .any(|p| p.contains("no candidate rule matched"))
        );

        // 5. Holdout cases whose IDs don't match candidate.holdout_digest refused.
        let cases_bad_id = dir.join("cases-bad-id.json");
        fs::write(
            &cases_bad_id,
            serde_json::to_string(&json!([
                { "id": "other.work_email", "table": "other", "column": "work_email", "expected_category": "contact_details" }
            ]))
            .unwrap(),
        )
        .unwrap();
        let r_bad_id = check_promote(&PromoteOptions {
            candidate_path: &cand_path,
            signoff_path: &so_path,
            history_path: &hist,
            holdout_report_path: Some(&rep_ok),
            holdout_cases_path: Some(&cases_bad_id),
            baseline_rules_path: None,
            allow_protection_reduction: false,
        })
        .unwrap();
        assert!(!r_bad_id.ok);
        assert!(
            r_bad_id
                .problems
                .iter()
                .any(|p| p.contains("holdout cases holdout_digest mismatch"))
        );

        // 6. Symlink holdout-cases refused.
        #[cfg(unix)]
        {
            let link = dir.join("cases-link.json");
            std::os::unix::fs::symlink(&cases_ok, &link).unwrap();
            let err = check_promote(&PromoteOptions {
                candidate_path: &cand_path,
                signoff_path: &so_path,
                history_path: &hist,
                holdout_report_path: Some(&rep_ok),
                holdout_cases_path: Some(&link),
                baseline_rules_path: None,
                allow_protection_reduction: false,
            })
            .unwrap_err();
            assert!(err.contains("symlink"), "{err}");
        }

        // 7. Direct evaluate_candidate_rules check for stage-2 table_token matching and non-classify drop.
        let s1 = vec![json!({
            "id": "s1-drop",
            "pattern": ["secret", "token"],
            "category": "credentials",
            "action": "drop"
        })];
        let s2 = vec![json!({
            "id": "s2-phone",
            "table_token": "patients",
            "pattern": ["cell"],
            "category": "contact_details",
            "action": "classify"
        })];
        let eval_res = evaluate_candidate_rules(
            &s1,
            &s2,
            &[
                HoldoutCase {
                    id: "c1".into(),
                    table: Some("patients".into()),
                    column: "cell_num".into(),
                    expected_category: Some("contact_details".into()),
                },
                HoldoutCase {
                    id: "c2".into(),
                    table: Some("orders".into()),
                    column: "cell_num".into(),
                    expected_category: None,
                },
                HoldoutCase {
                    id: "c3".into(),
                    table: None,
                    column: "api_secret_token".into(),
                    expected_category: Some("credentials".into()),
                },
            ],
        );
        assert_eq!(eval_res.total_cases, 3);
        assert_eq!(eval_res.positive_cases, 2);
        assert_eq!(eval_res.matched_cases, 2);
        assert_eq!(eval_res.positive_matched, 1);
        assert_eq!(eval_res.recall, 0.5);
        assert_eq!(eval_res.mismatches.len(), 1);
        assert!(eval_res.mismatches[0].reason.contains("non-classify"));

        let _ = fs::remove_dir_all(&dir);
    }
}
