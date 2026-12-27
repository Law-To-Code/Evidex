//! Context-rich evidence briefs and circular-field masking for discovery leads.
//!
//! Pure structure-only metadata: never reads or emits sampled data values.
//! Inspired by Meta Engineering's PAI asset-classification architecture
//! (*context beats prompts*, masked circular fields, and counterfactual masking).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::classify;
use crate::ids::tokens;
use crate::model::Collected;

/// Maximum nesting depth allowed when masking untrusted JSON values.
pub const MAX_MASK_DEPTH: usize = 64;

/// Unambiguous human-verdict, answer, and review-link keys stripped at any depth.
///
/// Ambiguous keys such as `"status"` and `"note"` are NOT in this list; they are
/// path-scoped in [`mask_recursive`] so non-verdict metadata (e.g. `law_status.status`,
/// `known_changes[].status`, `currency.status`, HTTP page `status`, Terraform rule
/// `status: "Enabled"`) is preserved.
pub const CIRCULAR_FIELDS: &[&str] = &[
    "accepted_by",
    "accepted_on",
    "answered",
    "answered_by",
    "answered_on",
    "answers",
    "answers_file",
    "confirmed",
    "confirmed_by",
    "confirmed_on",
    "history",
    "holds_personal_data",
    "imported_findings",
    "linked_by",
    "linked_on",
    "linked_to",
    "linked_to_missing_rule",
    "linked_to_renamed_rule",
    "review_status",
    "risk_acceptances",
    "signoffs",
    "supporting_imports",
    "verdict",
];

/// Keys identifying an object as a review/import/acceptance record where `"status"`
/// and `"note"` carry human verdicts and must be masked.
const VERDICT_RECORD_MARKERS: &[&str] = &[
    "accepted_by",
    "accepted_on",
    "confirmed",
    "confirmed_by",
    "linked_by",
    "linked_on",
    "linked_to",
    "review_status",
    "rule_id",
    "supporting_imports",
    "verdict",
];

const PEOPLE_TABLES: &[&str] = &[
    "account",
    "accounts",
    "applicant",
    "applicants",
    "application",
    "applications",
    "candidate",
    "candidates",
    "contact",
    "contacts",
    "customer",
    "customers",
    "employee",
    "employees",
    "member",
    "members",
    "patient",
    "patients",
    "people",
    "person",
    "persons",
    "profile",
    "profiles",
    "student",
    "students",
    "staff",
    "user",
    "users",
];

const NON_PEOPLE_TABLES: &[&str] = &[
    "asset",
    "assets",
    "cache",
    "caches",
    "catalog",
    "catalogue",
    "config",
    "configs",
    "flag",
    "flags",
    "metric",
    "metrics",
    "migration",
    "migrations",
    "product",
    "products",
    "queue",
    "queues",
    "setting",
    "settings",
    "sku",
    "skus",
    "telemetry",
];

/// Unambiguous duration/time-unit suffixes used to spot technical duration columns
/// (such as `ttl_secs`, `age_ms`, `cache_duration`).
const DURATION_SUFFIXES: &[&str] = &[
    "sec", "secs", "second", "seconds", "ms", "millis", "ttl", "timeout", "duration", "days",
    "hours", "minutes", "mins", "bytes",
];

const NOISY_ENTITIES: &[&str] = &["PERSON", "LOCATION", "NRP"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignalPolarity {
    Supporting,
    Contradicting,
}

impl SignalPolarity {
    pub fn as_str(self) -> &'static str {
        match self {
            SignalPolarity::Supporting => "supporting",
            SignalPolarity::Contradicting => "contradicting",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignalKind {
    NamePattern,
    TableContext,
    ColumnType,
    SiblingColumn,
    ValueEntity,
    UnitSuffix,
    NonPeopleTable,
    TypeMismatch,
}

impl SignalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SignalKind::NamePattern => "name_pattern",
            SignalKind::TableContext => "table_context",
            SignalKind::ColumnType => "column_type",
            SignalKind::SiblingColumn => "sibling_column",
            SignalKind::ValueEntity => "value_entity",
            SignalKind::UnitSuffix => "unit_suffix",
            SignalKind::NonPeopleTable => "non_people_table",
            SignalKind::TypeMismatch => "type_mismatch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    pub kind: SignalKind,
    pub polarity: SignalPolarity,
    /// Positive integer weight (magnitude); polarity determines sign.
    pub weight: i32,
    /// Short provenance tag (e.g. `sql:schema.sql:12` or `table:cache_entries`).
    pub source: String,
    /// Structure-only explanation (never contains raw data values).
    pub detail: String,
}

impl Signal {
    pub fn signed_weight(&self) -> i32 {
        match self.polarity {
            SignalPolarity::Supporting => self.weight,
            SignalPolarity::Contradicting => -self.weight,
        }
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "kind": self.kind.as_str(),
            "polarity": self.polarity.as_str(),
            "weight": self.weight,
            "source": self.source,
            "detail": self.detail,
        })
    }
}

/// Structure-only evidence brief explaining a single discovery classification lead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBrief {
    pub table: String,
    pub column: String,
    pub col_type: String,
    pub locator: String,
    pub source: String,
    pub category: String,
    pub confidence: String,
    pub net_score: i32,
    pub supporting: Vec<Signal>,
    pub contradicting: Vec<Signal>,
    /// True when masking the single strongest supporting signal drops the net score to <= 0.
    pub fragile: bool,
    /// Names of circular fields stripped from any upstream record (for auditability).
    pub masked_fields: Vec<String>,
    /// Explicit reasons to escalate this lead to a human reviewer.
    pub escalation_reasons: Vec<String>,
}

impl EvidenceBrief {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "table": self.table,
            "column": self.column,
            "col_type": self.col_type,
            "locator": self.locator,
            "source": self.source,
            "category": self.category,
            "confidence": self.confidence,
            "net_score": self.net_score,
            "supporting": self.supporting.iter().map(Signal::to_json).collect::<Vec<_>>(),
            "contradicting": self.contradicting.iter().map(Signal::to_json).collect::<Vec<_>>(),
            "fragile": self.fragile,
            "masked_fields": self.masked_fields,
            "escalation_reasons": self.escalation_reasons,
        })
    }
}

/// Typed wrapper guaranteeing circular human-verdict fields have been stripped.
///
/// Use this type instead of raw `serde_json::Value` at classification, benchmark,
/// and unconfirmed review-pack boundaries so prior confirmations cannot leak back in.
#[derive(Clone, Debug, PartialEq)]
pub struct UnconfirmedInventory {
    inner: Value,
    masked_fields: Vec<String>,
}

impl UnconfirmedInventory {
    /// Construct by running [`mask_circular_fields`] on any untrusted inventory JSON.
    pub fn from_raw(value: &Value) -> Self {
        let (inner, masked_fields) = mask_circular_fields(value);
        Self {
            inner,
            masked_fields,
        }
    }

    pub fn as_value(&self) -> &Value {
        &self.inner
    }

    pub fn masked_fields(&self) -> &[String] {
        &self.masked_fields
    }

    pub fn into_value(self) -> Value {
        self.inner
    }
}

/// Typed wrapper for an inventory that may carry human confirmations and review verdicts.
///
/// Convert via [`ConfirmedInventory::mask`] before passing to any classification or
/// lead-generation step.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfirmedInventory {
    inner: Value,
}

impl ConfirmedInventory {
    pub fn new(value: Value) -> Self {
        Self { inner: value }
    }

    pub fn as_value(&self) -> &Value {
        &self.inner
    }

    pub fn mask(&self) -> UnconfirmedInventory {
        UnconfirmedInventory::from_raw(&self.inner)
    }

    pub fn into_value(self) -> Value {
        self.inner
    }
}

/// Recursively remove circular human-verdict fields from an inventory JSON value.
///
/// Path-scopes ambiguous keys (`"status"`, `"note"`, `"open_questions"`, and
/// questionnaire `"provenance"` fields) so non-verdict metadata is preserved.
/// Stops recursing past [`MAX_MASK_DEPTH`] to protect against deeply nested inputs.
///
/// Returns `(masked_value, sorted_unique_removed_field_names)`.
pub fn mask_circular_fields(value: &Value) -> (Value, Vec<String>) {
    let mut removed = BTreeSet::new();
    let masked = mask_recursive(value, None, 0, &mut removed);
    (masked, removed.into_iter().collect())
}

fn is_verdict_object(map: &Map<String, Value>) -> bool {
    VERDICT_RECORD_MARKERS.iter().any(|k| map.contains_key(*k))
}

fn is_questionnaire_provenance(map: &Map<String, Value>) -> bool {
    let source = map.get("source").and_then(Value::as_str);
    let collector = map.get("collector").and_then(Value::as_str);
    source == Some("user_answer") || collector == Some("questionnaire")
}

fn mask_recursive(
    value: &Value,
    parent_key: Option<&str>,
    depth: usize,
    removed: &mut BTreeSet<String>,
) -> Value {
    if depth >= MAX_MASK_DEPTH {
        removed.insert("_depth_limit_truncated".to_string());
        return Value::Null;
    }
    match value {
        Value::Object(map) => {
            let verdict_obj = is_verdict_object(map);
            let in_coverage = parent_key == Some("coverage");
            let in_questionnaire_prov =
                parent_key == Some("provenance") && is_questionnaire_provenance(map);

            let mut out = Map::new();
            for (k, v) in map {
                if CIRCULAR_FIELDS.contains(&k.as_str()) {
                    removed.insert(k.clone());
                    continue;
                }
                if verdict_obj && matches!(k.as_str(), "status" | "note") {
                    removed.insert(k.clone());
                    continue;
                }
                if in_coverage && k == "open_questions" {
                    removed.insert("coverage.open_questions".to_string());
                    continue;
                }
                if in_questionnaire_prov
                    && matches!(k.as_str(), "source" | "collector" | "locator" | "note")
                {
                    removed.insert(format!("provenance.{k}"));
                    continue;
                }
                out.insert(
                    k.clone(),
                    mask_recursive(v, Some(k.as_str()), depth + 1, removed),
                );
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| mask_recursive(v, parent_key, depth + 1, removed))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Normalize a SQL/ORM column type to its base type token (lowercased, whitespace-collapsed,
/// stripped of array brackets, length/precision suffixes, and trailing constraints in any order).
fn base_type(col_type: &str) -> String {
    let mut s = col_type
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    loop {
        let mut changed = false;
        for suffix in [
            " not null",
            " null",
            " primary key",
            " unique",
            " unsigned",
            "[]",
        ] {
            if let Some(stripped) = s.strip_suffix(suffix) {
                s = stripped.trim().to_string();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let s = s.split('(').next().unwrap_or(&s).trim();
    s.to_string()
}

fn is_bool_type(col_type: &str) -> bool {
    let raw = col_type.trim().to_ascii_lowercase();
    if raw.starts_with("tinyint(1)") || raw.starts_with("bit(1)") {
        return true;
    }
    matches!(base_type(col_type).as_str(), "bool" | "boolean" | "bit")
}

fn is_interval_type(col_type: &str) -> bool {
    let b = base_type(col_type);
    b == "interval" || b.starts_with("interval ") || b == "timedelta"
}

fn is_date_type(col_type: &str) -> bool {
    let b = base_type(col_type);
    matches!(
        b.as_str(),
        "date"
            | "datetime"
            | "datetime2"
            | "smalldatetime"
            | "timestamp"
            | "timestamptz"
            | "timestamp with time zone"
            | "timestamp without time zone"
    )
}

fn is_text_type(col_type: &str, category: &str) -> bool {
    let b = base_type(col_type);
    let text = matches!(
        b.as_str(),
        "char"
            | "nchar"
            | "varchar"
            | "nvarchar"
            | "character varying"
            | "character"
            | "text"
            | "tinytext"
            | "mediumtext"
            | "longtext"
            | "clob"
            | "nclob"
            | "string"
            | "str"
    );
    if text {
        return true;
    }
    if category == "cv_document" && matches!(b.as_str(), "bytea" | "blob" | "mediumblob" | "bytes")
    {
        return true;
    }
    matches!(category, "interview_notes" | "contact_details")
        && matches!(b.as_str(), "json" | "jsonb")
}

fn is_numeric_type(col_type: &str) -> bool {
    let b = base_type(col_type);
    matches!(
        b.as_str(),
        "int"
            | "int2"
            | "int4"
            | "int8"
            | "integer"
            | "bigint"
            | "smallint"
            | "tinyint"
            | "mediumint"
            | "serial"
            | "bigserial"
            | "smallserial"
            | "float"
            | "float4"
            | "float8"
            | "double"
            | "double precision"
            | "real"
            | "decimal"
            | "numeric"
            | "number"
            | "money"
    )
}

fn type_signals(category: &str, col_type: &str, locator: &str) -> Vec<Signal> {
    if col_type.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let is_contact_or_text = matches!(
        category,
        "name" | "contact_details" | "government_id" | "cv_document" | "interview_notes"
    );
    let is_birth_date_or_age = category == "date_of_birth";

    if is_contact_or_text && is_bool_type(col_type) {
        out.push(Signal {
            kind: SignalKind::TypeMismatch,
            polarity: SignalPolarity::Contradicting,
            weight: 3,
            source: locator.to_string(),
            detail: format!("boolean column type contradicts text category '{category}'"),
        });
    } else if is_contact_or_text && is_text_type(col_type, category) {
        out.push(Signal {
            kind: SignalKind::ColumnType,
            polarity: SignalPolarity::Supporting,
            weight: 1,
            source: locator.to_string(),
            detail: format!("text/compatible column type matches category '{category}'"),
        });
    } else if is_birth_date_or_age && is_bool_type(col_type) {
        out.push(Signal {
            kind: SignalKind::TypeMismatch,
            polarity: SignalPolarity::Contradicting,
            weight: 3,
            source: locator.to_string(),
            detail: format!("boolean column type contradicts category '{category}'"),
        });
    } else if is_birth_date_or_age && is_interval_type(col_type) {
        out.push(Signal {
            kind: SignalKind::UnitSuffix,
            polarity: SignalPolarity::Contradicting,
            weight: 3,
            source: locator.to_string(),
            detail: "interval/duration column type contradicts personal birth date or age"
                .to_string(),
        });
    } else if is_birth_date_or_age && is_date_type(col_type) {
        out.push(Signal {
            kind: SignalKind::ColumnType,
            polarity: SignalPolarity::Supporting,
            weight: 2,
            source: locator.to_string(),
            detail: format!("date/timestamp column type supports '{category}'"),
        });
    } else if is_birth_date_or_age && is_numeric_type(col_type) {
        out.push(Signal {
            kind: SignalKind::ColumnType,
            polarity: SignalPolarity::Supporting,
            weight: 1,
            source: locator.to_string(),
            detail: "numeric column type is compatible with age/birth year (but also durations)"
                .to_string(),
        });
    }
    out
}

fn value_hit_signal(
    category: &str,
    hits: &BTreeMap<String, u64>,
    sampled: u64,
    locator: &str,
) -> Option<(Signal, &'static str)> {
    if sampled == 0 || hits.is_empty() {
        return None;
    }
    let mut best_share = 0.0_f64;
    let mut best_entity: Option<&str> = None;
    for cat in core_data_rs::DATA_CATEGORIES {
        if cat.id != category {
            continue;
        }
        for entity in cat.entities {
            if let Some(&count) = hits.get(*entity) {
                let share = (count as f64) / (sampled as f64);
                if NOISY_ENTITIES.contains(entity) && share < 0.5 {
                    continue;
                }
                if share > best_share {
                    best_share = share;
                    best_entity = Some(*entity);
                }
            }
        }
    }
    let entity = best_entity?;
    let (weight, conf) = if best_share >= 0.5 {
        (4, "high")
    } else if best_share >= 0.1 {
        (2, "medium")
    } else {
        (1, "low")
    };
    let pct = ((best_share * 100.0).round() as u64).min(100);
    Some((
        Signal {
            kind: SignalKind::ValueEntity,
            polarity: SignalPolarity::Supporting,
            weight,
            source: locator.to_string(),
            detail: format!("sampled value pattern '{entity}' matched ~{pct}% of {sampled} rows"),
        },
        conf,
    ))
}

fn score_to_confidence(
    net_score: i32,
    has_contradiction: bool,
    fragile: bool,
    weak_only_no_context: bool,
    base_conf: &str,
) -> String {
    if has_contradiction || net_score <= 1 || weak_only_no_context {
        "low".to_string()
    } else if !fragile && (net_score >= 5 || base_conf == "high") {
        "high".to_string()
    } else {
        "medium".to_string()
    }
}

fn is_fragile_under_masking(supporting: &[Signal], contradicting: &[Signal]) -> bool {
    let total_contra: i32 = contradicting.iter().map(|s| s.weight).sum();
    let total_supp: i32 = supporting.iter().map(|s| s.weight).sum();
    let Some(max_supp) = supporting.iter().map(|s| s.weight).max() else {
        return true;
    };
    // Masking the single strongest supporting signal: fragile if remaining evidence cannot stay positive.
    (total_supp - max_supp - total_contra) <= 0
}

type TableKey = (String, String, String);

/// Build deterministic, structure-only evidence briefs for every classified column match.
///
/// The brief never reads raw sampled values and records contradicting signals,
/// counterfactual fragility, and human-escalation triggers.
pub fn build_evidence_briefs(collected: &Collected) -> Vec<EvidenceBrief> {
    build_evidence_briefs_with_masked(collected, &[])
}

/// Same as [`build_evidence_briefs`], recording circular fields stripped from upstream JSON.
pub fn build_evidence_briefs_with_masked(
    collected: &Collected,
    masked_fields: &[String],
) -> Vec<EvidenceBrief> {
    // Precompute per-column classifications and per-table indexes once (O(C), keyed by source+store+table).
    let mut col_named: Vec<BTreeMap<String, String>> = Vec::with_capacity(collected.columns.len());
    let mut table_strong_cats: BTreeMap<TableKey, Vec<(String, String)>> = BTreeMap::new();
    let mut table_duration_cols: BTreeMap<TableKey, Vec<String>> = BTreeMap::new();

    for col in &collected.columns {
        let tkey: TableKey = (col.source.clone(), col.store.clone(), col.table.clone());
        let named: BTreeMap<String, String> = classify::by_name(col).into_iter().collect();
        for (cat, conf) in &named {
            if conf == "medium" || conf == "high" {
                table_strong_cats
                    .entry(tkey.clone())
                    .or_default()
                    .push((col.name.clone(), cat.clone()));
            }
        }
        let toks = tokens(&col.name);
        if toks
            .last()
            .is_some_and(|t| DURATION_SUFFIXES.contains(&t.as_str()))
        {
            table_duration_cols
                .entry(tkey)
                .or_default()
                .push(col.name.clone());
        }
        col_named.push(named);
    }

    let mut briefs = Vec::new();
    let mut masked_sorted: Vec<String> = masked_fields.to_vec();
    masked_sorted.sort();
    masked_sorted.dedup();

    let empty_hits = BTreeMap::new();
    for (col, named) in collected.columns.iter().zip(col_named.iter()) {
        let tkey: TableKey = (col.source.clone(), col.store.clone(), col.table.clone());
        let key = (col.table.clone(), col.name.clone());
        let hits = collected.entity_hits.get(&key).unwrap_or(&empty_hits);
        let sampled = collected.sampled.get(&key).copied().unwrap_or(0);

        // Precompute value-hit signals once per column.
        let mut value_signals: BTreeMap<String, (Signal, &'static str)> = BTreeMap::new();
        if sampled > 0 && !hits.is_empty() {
            for cat in core_data_rs::DATA_CATEGORIES {
                if let Some(vs) = value_hit_signal(cat.id, hits, sampled, &col.locator) {
                    value_signals.insert(cat.id.to_string(), vs);
                }
            }
        }

        let mut candidate_cats: BTreeSet<String> = named.keys().cloned().collect();
        candidate_cats.extend(value_signals.keys().cloned());

        let col_toks = tokens(&col.name);
        let table_toks = tokens(&col.table);
        let is_people_table = table_toks
            .iter()
            .any(|t| PEOPLE_TABLES.contains(&t.as_str()));
        // Never mark a compound people+technical table (e.g. user_settings, job_applications)
        // as non-people so TableContext and NonPeopleTable cannot collide.
        let is_non_people_table = !is_people_table
            && table_toks
                .iter()
                .any(|t| NON_PEOPLE_TABLES.contains(&t.as_str()));
        let has_duration_suffix = col_toks
            .last()
            .is_some_and(|t| DURATION_SUFFIXES.contains(&t.as_str()));
        let has_other_duration_sibling = table_duration_cols
            .get(&tkey)
            .is_some_and(|cols| cols.iter().any(|sn| sn != &col.name));
        let strong_siblings = table_strong_cats.get(&tkey);

        for cat in candidate_cats {
            let mut supporting = Vec::new();
            let mut contradicting = Vec::new();
            let mut base_conf = "low";
            let mut has_strong_value_hit = false;

            let name_conf = named.get(&cat).map(String::as_str);
            if let Some(nc) = name_conf {
                let w = match nc {
                    "high" => 3,
                    "medium" => 2,
                    _ => 1,
                };
                if matches!(nc, "medium" | "high") {
                    base_conf = nc;
                }
                supporting.push(Signal {
                    kind: SignalKind::NamePattern,
                    polarity: SignalPolarity::Supporting,
                    weight: w,
                    source: col.locator.clone(),
                    detail: format!("column name '{}' matched '{cat}' ({nc})", col.name),
                });
            }

            if let Some((sig, vconf)) = value_signals.get(&cat) {
                if *vconf == "high" || (*vconf == "medium" && base_conf == "low") {
                    base_conf = *vconf;
                }
                if matches!(*vconf, "medium" | "high") {
                    has_strong_value_hit = true;
                }
                supporting.push(sig.clone());
            }

            if is_people_table {
                supporting.push(Signal {
                    kind: SignalKind::TableContext,
                    polarity: SignalPolarity::Supporting,
                    weight: 2,
                    source: format!("table:{}", col.table),
                    detail: format!("table '{}' matches people-record context", col.table),
                });
            }

            if let Some(sibs) = strong_siblings {
                let mut strong_sib_cats: BTreeSet<&str> = BTreeSet::new();
                for (sib_name, sib_cat) in sibs {
                    if sib_name != &col.name {
                        strong_sib_cats.insert(sib_cat.as_str());
                    }
                }
                if !strong_sib_cats.is_empty() {
                    let preview: Vec<&str> = strong_sib_cats.iter().copied().take(3).collect();
                    supporting.push(Signal {
                        kind: SignalKind::SiblingColumn,
                        polarity: SignalPolarity::Supporting,
                        weight: 1,
                        source: format!("table:{}", col.table),
                        detail: format!(
                            "table '{}' has sibling personal-data columns ({})",
                            col.table,
                            preview.join(", ")
                        ),
                    });
                }
            }

            for sig in type_signals(&cat, &col.col_type, &col.locator) {
                match sig.polarity {
                    SignalPolarity::Supporting => supporting.push(sig),
                    SignalPolarity::Contradicting => contradicting.push(sig),
                }
            }

            // Contradicting duration/unit signals: only downgrade weak matches or explicit
            // duration-suffixed columns (never downgrade strong `date_of_birth DATE` due to
            // unrelated sibling metadata like `schema_version`).
            if has_duration_suffix
                && matches!(
                    cat.as_str(),
                    "date_of_birth" | "name" | "assessment_result" | "location"
                )
            {
                contradicting.push(Signal {
                    kind: SignalKind::UnitSuffix,
                    polarity: SignalPolarity::Contradicting,
                    weight: 3,
                    source: col.locator.clone(),
                    detail: format!(
                        "column '{}' carries a duration/unit suffix contradicting '{cat}'",
                        col.name
                    ),
                });
            } else if cat == "date_of_birth"
                && name_conf == Some("low")
                && has_other_duration_sibling
                && !is_people_table
            {
                contradicting.push(Signal {
                    kind: SignalKind::UnitSuffix,
                    polarity: SignalPolarity::Contradicting,
                    weight: 2,
                    source: format!("table:{}", col.table),
                    detail: format!(
                        "non-people table '{}' contains duration-unit sibling columns",
                        col.table
                    ),
                });
            }

            let is_weak_match =
                name_conf == Some("low") || (name_conf.is_none() && base_conf == "low");
            if is_non_people_table && is_weak_match {
                contradicting.push(Signal {
                    kind: SignalKind::NonPeopleTable,
                    polarity: SignalPolarity::Contradicting,
                    weight: 3,
                    source: format!("table:{}", col.table),
                    detail: format!(
                        "table '{}' matches non-people technical context for weak match '{cat}'",
                        col.table
                    ),
                });
            }

            // Deterministic signal ordering.
            supporting.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.source.cmp(&b.source)));
            contradicting.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.source.cmp(&b.source)));

            let net_score: i32 = supporting.iter().map(Signal::signed_weight).sum::<i32>()
                + contradicting.iter().map(Signal::signed_weight).sum::<i32>();
            let fragile = is_fragile_under_masking(&supporting, &contradicting);
            let weak_only_no_context = is_weak_match && !is_people_table && !has_strong_value_hit;
            let confidence = score_to_confidence(
                net_score,
                !contradicting.is_empty(),
                fragile,
                weak_only_no_context,
                base_conf,
            );

            let mut escalation_reasons = Vec::new();
            if !contradicting.is_empty() {
                escalation_reasons.push("contradicting_signal".to_string());
            }
            if fragile {
                escalation_reasons.push("fragile_counterfactual".to_string());
            }
            if confidence == "low" {
                escalation_reasons.push("low_confidence".to_string());
            }

            briefs.push(EvidenceBrief {
                table: col.table.clone(),
                column: col.name.clone(),
                col_type: col.col_type.clone(),
                locator: col.locator.clone(),
                source: col.source.clone(),
                category: cat,
                confidence,
                net_score,
                supporting,
                contradicting,
                fragile,
                masked_fields: masked_sorted.clone(),
                escalation_reasons,
            });
        }
    }

    briefs.sort_by(|a, b| {
        a.table
            .cmp(&b.table)
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.locator.cmp(&b.locator))
    });
    briefs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Column;
    use serde_json::json;

    fn col(table: &str, name: &str, col_type: &str, locator: &str) -> Column {
        Column::new(table, name, col_type, locator, "sql", "sql", "db")
    }

    #[test]
    fn ambiguous_age_in_cache_table_vs_candidates_table() {
        let mut cache = Collected::new("cache", "db", "schema.sql:1", "sql", "sql");
        cache
            .columns
            .push(col("cache_entries", "age", "integer", "schema.sql:2"));
        cache
            .columns
            .push(col("cache_entries", "ttl_secs", "integer", "schema.sql:3"));

        let cache_briefs = build_evidence_briefs(&cache);
        let age_cache = cache_briefs
            .iter()
            .find(|b| {
                b.table == "cache_entries" && b.column == "age" && b.category == "date_of_birth"
            })
            .expect("expected cache_entries.age brief");
        assert!(!age_cache.contradicting.is_empty());
        assert_eq!(age_cache.confidence, "low");
        assert!(age_cache.fragile);
        assert!(
            age_cache
                .escalation_reasons
                .contains(&"contradicting_signal".to_string())
        );

        let mut people = Collected::new("hr", "db", "hr.sql:1", "sql", "sql");
        people
            .columns
            .push(col("candidates", "age", "integer", "hr.sql:2"));
        people
            .columns
            .push(col("candidates", "email", "varchar(255)", "hr.sql:3"));

        let people_briefs = build_evidence_briefs(&people);
        let age_people = people_briefs
            .iter()
            .find(|b| b.table == "candidates" && b.column == "age" && b.category == "date_of_birth")
            .expect("expected candidates.age brief");
        assert!(age_people.contradicting.is_empty());
        assert!(!age_people.fragile);
        assert_eq!(age_people.confidence, "high");
        assert!(age_people.escalation_reasons.is_empty());
    }

    #[test]
    fn compound_people_tables_never_collide_with_non_people_signal() {
        let mut c = Collected::new("hr", "db", "hr.sql:1", "sql", "sql");
        c.columns
            .push(col("job_applications", "notes", "text", "hr.sql:2"));
        c.columns
            .push(col("user_settings", "age", "integer", "hr.sql:3"));
        let briefs = build_evidence_briefs(&c);
        for b in &briefs {
            assert!(
                !b.contradicting
                    .iter()
                    .any(|s| s.kind == SignalKind::NonPeopleTable),
                "unexpected NonPeopleTable contradiction on {}.{}",
                b.table,
                b.column
            );
            assert!(
                b.supporting
                    .iter()
                    .any(|s| s.kind == SignalKind::TableContext),
                "expected TableContext support on {}.{}",
                b.table,
                b.column
            );
        }
    }

    #[test]
    fn strong_date_of_birth_not_downgraded_by_schema_version_sibling() {
        let mut c = Collected::new("crm", "db", "crm.sql:1", "sql", "sql");
        c.columns
            .push(col("leads", "date_of_birth", "date", "crm.sql:2"));
        c.columns
            .push(col("leads", "schema_version", "integer", "crm.sql:3"));
        let briefs = build_evidence_briefs(&c);
        let dob = briefs
            .iter()
            .find(|b| b.column == "date_of_birth" && b.category == "date_of_birth")
            .expect("expected date_of_birth brief");
        assert!(dob.contradicting.is_empty());
        assert_ne!(dob.confidence, "low");
    }

    #[test]
    fn interval_type_contradicts_age_instead_of_matching_int() {
        let mut c = Collected::new("ev", "db", "ev.sql:1", "sql", "sql");
        c.columns.push(col("events", "age", "interval", "ev.sql:2"));
        let briefs = build_evidence_briefs(&c);
        let b = briefs
            .iter()
            .find(|b| b.column == "age" && b.category == "date_of_birth")
            .expect("expected events.age brief");
        assert!(
            b.contradicting
                .iter()
                .any(|s| s.kind == SignalKind::UnitSuffix)
        );
        assert!(
            !b.supporting
                .iter()
                .any(|s| s.kind == SignalKind::ColumnType)
        );
        assert_eq!(b.confidence, "low");
    }

    #[test]
    fn weak_age_integer_without_context_stays_low_confidence() {
        let mut c = Collected::new("ev", "db", "ev.sql:1", "sql", "sql");
        c.columns.push(col("events", "age", "integer", "ev.sql:2"));
        let briefs = build_evidence_briefs(&c);
        let b = briefs
            .iter()
            .find(|b| b.column == "age" && b.category == "date_of_birth")
            .expect("expected events.age brief");
        assert_eq!(b.confidence, "low");
        assert!(b.escalation_reasons.contains(&"low_confidence".to_string()));
    }

    #[test]
    fn unit_suffix_contradicts_age_secs() {
        let mut c = Collected::new("db", "db", "s.sql:1", "sql", "sql");
        c.columns
            .push(col("events", "age_secs", "integer", "s.sql:2"));
        let briefs = build_evidence_briefs(&c);
        let b = briefs
            .iter()
            .find(|b| b.column == "age_secs" && b.category == "date_of_birth")
            .expect("expected age_secs brief");
        assert!(
            b.contradicting
                .iter()
                .any(|s| s.kind == SignalKind::UnitSuffix)
        );
        assert_eq!(b.confidence, "low");
        assert!(b.net_score < 0);
    }

    #[test]
    fn boolean_type_contradicts_email_and_dob() {
        let mut c = Collected::new("db", "db", "s.sql:1", "sql", "sql");
        c.columns.push(col("users", "email", "boolean", "s.sql:2"));
        c.columns
            .push(col("users", "date_of_birth", "bit(1)", "s.sql:3"));
        let briefs = build_evidence_briefs(&c);
        for name in ["email", "date_of_birth"] {
            let b = briefs
                .iter()
                .find(|b| b.column == name)
                .expect("expected brief");
            assert!(
                b.contradicting
                    .iter()
                    .any(|s| s.kind == SignalKind::TypeMismatch)
            );
        }
    }

    #[test]
    fn single_signal_weak_field_is_fragile() {
        let mut c = Collected::new("db", "db", "s.sql:1", "sql", "sql");
        c.columns.push(col("records", "notes", "blob", "s.sql:2"));
        let briefs = build_evidence_briefs(&c);
        let b = briefs
            .iter()
            .find(|b| b.column == "notes")
            .expect("expected notes brief");
        assert_eq!(b.supporting.len(), 1);
        assert!(b.fragile);
        assert!(
            b.escalation_reasons
                .contains(&"fragile_counterfactual".to_string())
        );
    }

    #[test]
    fn unclassified_unit_sibling_contradicts_age_in_neutral_table() {
        let mut events = Collected::new("ev", "db", "ev.sql:1", "sql", "sql");
        events
            .columns
            .push(col("events", "age", "integer", "ev.sql:2"));
        events
            .columns
            .push(col("events", "ttl_secs", "integer", "ev.sql:3"));

        let briefs = build_evidence_briefs(&events);
        let age = briefs
            .iter()
            .find(|b| b.table == "events" && b.column == "age" && b.category == "date_of_birth")
            .expect("expected events.age brief");
        assert!(
            age.contradicting
                .iter()
                .any(|s| s.kind == SignalKind::UnitSuffix)
        );
        assert_eq!(age.confidence, "low");
        assert!(age.fragile);
    }

    #[test]
    fn sibling_context_does_not_leak_across_sources() {
        let mut c = Collected::new("multi", "db", "s.sql:1", "sql", "sql");
        c.columns.push(Column::new(
            "events", "age", "integer", "a.sql:1", "sql", "sql", "store_a",
        ));
        c.columns.push(Column::new(
            "events", "ttl_secs", "integer", "b.sql:1", "sql", "sql", "store_b",
        ));
        let briefs = build_evidence_briefs(&c);
        let age = briefs
            .iter()
            .find(|b| b.column == "age" && b.category == "date_of_birth")
            .expect("expected events.age brief");
        assert!(
            !age.contradicting
                .iter()
                .any(|s| s.kind == SignalKind::UnitSuffix)
        );
    }

    #[test]
    fn mask_circular_fields_preserves_non_verdict_status_and_strips_verdicts() {
        let inv_a = json!({
            "law_status": { "status": "in_force" },
            "pages": [{ "url": "https://example.test", "status": 200 }],
            "coverage": { "open_questions": ["q1"], "files_read": 3 },
            "provenance": { "source": "user_answer", "collector": "questionnaire", "locator": "cases.yaml#c1" },
            "finding": { "rule_id": "eu-gdpr/A13", "status": "linked", "note": "checked" },
            "imported_findings": [{ "id": "imp-1", "status": "linked", "note": "checked", "linked_to": ["eu-gdpr/A13"] }],
            "risk_acceptances": [{ "rule_id": "eu-gdpr/A32", "status": "active", "accepted_by": "Sam", "accepted_on": "2026-12-01", "note": "risk" }],
            "columns": [{
                "table": "candidates",
                "name": "email",
                "confirmed": true,
                "confirmed_by": "Sam Lee",
                "holds_personal_data": true
            }],
            "answers": { "q1": true }
        });
        let inv_b = json!({
            "law_status": { "status": "in_force" },
            "pages": [{ "url": "https://example.test", "status": 200 }],
            "coverage": { "open_questions": [], "files_read": 3 },
            "provenance": { "source": "user_answer", "collector": "questionnaire", "locator": "cases.yaml#c2" },
            "finding": { "rule_id": "eu-gdpr/A13", "status": "candidate", "note": "other" },
            "imported_findings": [{ "id": "imp-2", "status": "candidate", "note": "other", "linked_to": [] }],
            "risk_acceptances": [{ "rule_id": "eu-gdpr/A32", "status": "expired", "accepted_by": "Other", "accepted_on": "2025-01-01", "note": "old" }],
            "columns": [{
                "table": "candidates",
                "name": "email",
                "confirmed": false,
                "confirmed_by": "Other Reviewer",
                "holds_personal_data": false
            }],
            "answers": { "q1": false }
        });
        let (masked_a, removed_a) = mask_circular_fields(&inv_a);
        let (masked_b, removed_b) = mask_circular_fields(&inv_b);
        assert_eq!(masked_a, masked_b);
        assert_eq!(removed_a, removed_b);
        // Non-verdict status fields are preserved.
        assert_eq!(masked_a["law_status"]["status"], "in_force");
        assert_eq!(masked_a["pages"][0]["status"], 200);
        assert_eq!(masked_a["coverage"]["files_read"], 3);
        // Whole verdict arrays and scoped status/note fields are stripped.
        assert!(masked_a.get("imported_findings").is_none());
        assert!(masked_a.get("risk_acceptances").is_none());
        assert!(removed_a.contains(&"coverage.open_questions".to_string()));
        assert!(removed_a.contains(&"provenance.source".to_string()));
        assert!(removed_a.contains(&"status".to_string()));
        assert!(removed_a.contains(&"note".to_string()));
        assert!(removed_a.contains(&"confirmed".to_string()));
        assert!(removed_a.contains(&"holds_personal_data".to_string()));
    }

    #[test]
    fn briefs_are_deterministic_regardless_of_column_order() {
        let mut c1 = Collected::new("hr", "db", "hr.sql:1", "sql", "sql");
        c1.columns
            .push(col("candidates", "email", "text", "hr.sql:2"));
        c1.columns
            .push(col("candidates", "age", "integer", "hr.sql:3"));

        let mut c2 = Collected::new("hr", "db", "hr.sql:1", "sql", "sql");
        c2.columns
            .push(col("candidates", "age", "integer", "hr.sql:3"));
        c2.columns
            .push(col("candidates", "email", "text", "hr.sql:2"));

        assert_eq!(build_evidence_briefs(&c1), build_evidence_briefs(&c2));
    }

    #[test]
    fn mask_circular_fields_caps_deep_nesting() {
        let mut deep = json!({ "confirmed": true });
        for _ in 0..(MAX_MASK_DEPTH + 10) {
            deep = json!({ "nested": deep });
        }
        let (_masked, removed) = mask_circular_fields(&deep);
        assert!(removed.contains(&"_depth_limit_truncated".to_string()));
    }

    #[test]
    fn base_type_strips_trailing_constraints_in_any_order() {
        assert_eq!(base_type("INT NOT NULL UNIQUE"), "int");
        assert_eq!(base_type("INTEGER NOT NULL PRIMARY KEY"), "integer");
        assert_eq!(base_type("VARCHAR(255) UNIQUE NOT NULL"), "varchar");
        assert_eq!(base_type("BIGINT UNSIGNED NOT NULL PRIMARY KEY"), "bigint");
        assert_eq!(base_type("BOOLEAN NOT NULL"), "boolean");
        assert_eq!(base_type("INT NOT  NULL"), "int");
        assert_eq!(base_type("BOOLEAN\tNOT\tNULL"), "boolean");
        assert_eq!(base_type("TEXT[][]"), "text");
        assert!(is_bool_type("BOOLEAN NOT NULL UNIQUE"));
        assert!(is_bool_type("BOOLEAN NOT  NULL"));
    }

    #[test]
    fn typed_inventory_wrappers_strip_circular_fields() {
        let confirmed = ConfirmedInventory::new(json!({
            "columns": [{ "table": "candidates", "name": "email", "confirmed": true }],
            "law_status": { "status": "in_force" },
            "answers": { "q1": true }
        }));
        let unconfirmed = confirmed.mask();
        assert!(unconfirmed.as_value().get("answers").is_none());
        assert_eq!(unconfirmed.as_value()["law_status"]["status"], "in_force");
        assert!(
            unconfirmed
                .as_value()
                .get("columns")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("confirmed"))
                .is_none()
        );
        assert!(unconfirmed.masked_fields().contains(&"answers".to_string()));
        assert!(
            unconfirmed
                .masked_fields()
                .contains(&"confirmed".to_string())
        );
    }
}
