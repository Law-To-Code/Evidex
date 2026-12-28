//! PrivacyLib-inspired typed 5-op adapter IR (`Collect`, `Read`, `Write`, `Transfer`, `Delete`).
//!
//! Each discovery reader translates its findings once into this internal IR, preserving legally
//! decisive typed attributes (for example hard-delete vs. soft-delete vs. anonymization vs.
//! pseudonymization vs. TTL expiry, and internal RPC vs. controller-to-processor vs. cross-border
//! transfer) alongside explicit blind-spot provenance. Where context is missing or ambiguous, the
//! IR applies the strictest fallback (`Unknown`) so downstream checks never silently assume a
//! safe mode.
//!
//! This module is internal to discovery and does not change default inventory or report JSON.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Map, Value};

use crate::ids::slug;
use crate::model::{Collected, Findings};

/// Hard ceiling on normalized operations retained in a single [`AdapterProgram`].
pub const MAX_IR_OPS: usize = 100_000;
/// Hard ceiling on blind spots retained in a single [`AdapterProgram`].
pub const MAX_IR_BLIND_SPOTS: usize = 10_000;
/// Hard ceiling on automated-decision side-channel notes retained in a single [`AdapterProgram`].
pub const MAX_IR_DECISIONS: usize = 10_000;

/// The five common offline auditing operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpKind {
    Collect,
    Read,
    Write,
    Transfer,
    Delete,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::Collect => "collect",
            OpKind::Read => "read",
            OpKind::Write => "write",
            OpKind::Transfer => "transfer",
            OpKind::Delete => "delete",
        }
    }
}

/// Legally decisive classification of an outbound transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TransferScope {
    /// Destination role or jurisdiction could not be confirmed (strictest fallback).
    #[default]
    Unknown,
    /// Verified loopback-only local call within the same host/system boundary.
    InternalRpc,
    /// Disclosure to a processor acting on behalf of the controller.
    ControllerToProcessor,
    /// Transfer outside the home jurisdiction requiring transfer-mechanism review.
    CrossBorder,
}

impl TransferScope {
    pub fn as_str(self) -> &'static str {
        match self {
            TransferScope::Unknown => "unknown",
            TransferScope::InternalRpc => "internal_rpc",
            TransferScope::ControllerToProcessor => "controller_to_processor",
            TransferScope::CrossBorder => "cross_border",
        }
    }

    pub fn from_label(label: Option<&str>) -> Self {
        match label.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("internal" | "internal_rpc" | "same_system") => TransferScope::InternalRpc,
            Some("processor" | "controller_to_processor") => TransferScope::ControllerToProcessor,
            Some("cross_border" | "international" | "outside_eea" | "third_country") => {
                TransferScope::CrossBorder
            }
            _ => TransferScope::Unknown,
        }
    }

    /// Returns `true` for every scope except confirmed [`TransferScope::InternalRpc`].
    pub fn is_external(self) -> bool {
        !matches!(self, TransferScope::InternalRpc)
    }

    /// Strictest fallback: `CrossBorder`, `Unknown`, and `ControllerToProcessor` without an
    /// explicit `cross_border == Some(false)` confirmation require Chapter V review.
    pub fn requires_cross_border_review(self, cross_border: Option<bool>) -> bool {
        if cross_border == Some(true) {
            return true;
        }
        match self {
            TransferScope::InternalRpc => false,
            TransferScope::ControllerToProcessor => cross_border != Some(false),
            TransferScope::CrossBorder | TransferScope::Unknown => true,
        }
    }
}

/// Legally decisive classification of a deletion or retention mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum DeleteMode {
    /// Deletion mechanism could not be confirmed (strictest fallback).
    #[default]
    Unknown,
    /// Irreversible row/object removal explicitly confirmed as hard deletion.
    HardDelete,
    /// Logical flag or tombstone (`deleted_at`); underlying personal data remains stored.
    SoftDelete,
    /// Pseudonymization (GDPR Art. 4(5)): data remains personal data and is NOT anonymization.
    Pseudonymization,
    /// Transformation intended to strip identifiers (never certified anonymous by Evidex).
    Anonymization,
    /// Scheduled storage lifecycle expiry (`ttl_days`).
    TtlExpiry,
}

impl DeleteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DeleteMode::Unknown => "unknown",
            DeleteMode::HardDelete => "hard_delete",
            DeleteMode::SoftDelete => "soft_delete",
            DeleteMode::Pseudonymization => "pseudonymization",
            DeleteMode::Anonymization => "anonymization",
            DeleteMode::TtlExpiry => "ttl_expiry",
        }
    }

    pub fn from_label(label: Option<&str>) -> Self {
        match label.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("hard" | "hard_delete") => DeleteMode::HardDelete,
            Some("soft" | "soft_delete" | "tombstone" | "mark_deleted") => DeleteMode::SoftDelete,
            Some("pseudonymize" | "pseudonymization" | "pseudonymise" | "pseudonymisation") => {
                DeleteMode::Pseudonymization
            }
            Some("anonymize" | "anonymization" | "anonymise" | "anonymisation") => {
                DeleteMode::Anonymization
            }
            Some("ttl" | "ttl_expiry" | "lifecycle" | "expire" | "expiry") => DeleteMode::TtlExpiry,
            _ => DeleteMode::Unknown,
        }
    }

    /// Strictest fallback: only confirmed [`DeleteMode::HardDelete`] counts as complete erasure
    /// evidence. Soft-delete, pseudonymization, anonymization, TTL expiry, and unknown modes
    /// remain review items.
    pub fn is_erasure_complete(self) -> bool {
        matches!(self, DeleteMode::HardDelete)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Provenance {
    pub source: String,
    pub locator: String,
    pub collector: String,
    pub confidence: String,
}

impl Provenance {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("source".into(), Value::String(self.source.clone()));
        m.insert("locator".into(), Value::String(self.locator.clone()));
        m.insert("collector".into(), Value::String(self.collector.clone()));
        m.insert("confidence".into(), Value::String(self.confidence.clone()));
        Value::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindSpot {
    pub reader: String,
    pub locator: String,
    pub reason: String,
    pub category: String,
}

impl BlindSpot {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("reader".into(), Value::String(self.reader.clone()));
        m.insert("locator".into(), Value::String(self.locator.clone()));
        m.insert("reason".into(), Value::String(self.reason.clone()));
        m.insert("category".into(), Value::String(self.category.clone()));
        Value::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionNote {
    pub id: String,
    pub component: String,
    pub score: String,
    pub output: String,
    pub human_review_step: Option<bool>,
    pub provenance: Provenance,
}

impl DecisionNote {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::String(self.id.clone()));
        m.insert("component".into(), Value::String(self.component.clone()));
        m.insert("score".into(), Value::String(self.score.clone()));
        m.insert("output".into(), Value::String(self.output.clone()));
        m.insert(
            "human_review_step".into(),
            self.human_review_step.map_or(Value::Null, Value::Bool),
        );
        m.insert("provenance".into(), self.provenance.to_json());
        Value::Object(m)
    }
}

/// One normalized operation with its legally decisive typed attributes.
#[derive(Clone, Debug, PartialEq)]
pub enum AdapterOp {
    Collect {
        form_id: String,
        fields: Vec<(String, u32)>,
        notice_link: Option<String>,
        notice_link_seen: Option<bool>,
        page_complete: bool,
        provenance: Provenance,
    },
    Read {
        store_id: String,
        table: String,
        column: String,
        col_type: String,
        sampled_count: u64,
        entity_hits: BTreeMap<String, u64>,
        provenance: Provenance,
    },
    Write {
        store_id: String,
        store_type: String,
        provider: String,
        region: Option<String>,
        country: Option<String>,
        public: Option<bool>,
        encryption_at_rest: Option<bool>,
        ttl_days: Option<i64>,
        erasure_lock: Option<Value>,
        notes: BTreeMap<String, String>,
        provenance: Provenance,
    },
    Transfer {
        flow_id: String,
        host: String,
        fields: Vec<String>,
        destination_country: Option<String>,
        cross_border: Option<bool>,
        scope: TransferScope,
        provenance: Provenance,
    },
    Delete {
        job_id: String,
        targets: Vec<String>,
        after_days: Option<i64>,
        mode: DeleteMode,
        provenance: Provenance,
    },
}

impl AdapterOp {
    pub fn kind(&self) -> OpKind {
        match self {
            AdapterOp::Collect { .. } => OpKind::Collect,
            AdapterOp::Read { .. } => OpKind::Read,
            AdapterOp::Write { .. } => OpKind::Write,
            AdapterOp::Transfer { .. } => OpKind::Transfer,
            AdapterOp::Delete { .. } => OpKind::Delete,
        }
    }

    pub fn provenance(&self) -> &Provenance {
        match self {
            AdapterOp::Collect { provenance, .. }
            | AdapterOp::Read { provenance, .. }
            | AdapterOp::Write { provenance, .. }
            | AdapterOp::Transfer { provenance, .. }
            | AdapterOp::Delete { provenance, .. } => provenance,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("op".into(), Value::String(self.kind().as_str().into()));
        match self {
            AdapterOp::Collect {
                form_id,
                fields,
                notice_link,
                notice_link_seen,
                page_complete,
                provenance,
            } => {
                m.insert("form_id".into(), Value::String(form_id.clone()));
                m.insert(
                    "fields".into(),
                    Value::Array(
                        fields
                            .iter()
                            .map(|(name, line)| {
                                let mut fm = Map::new();
                                fm.insert("name".into(), Value::String(name.clone()));
                                fm.insert("line".into(), Value::from(*line));
                                Value::Object(fm)
                            })
                            .collect(),
                    ),
                );
                m.insert(
                    "notice_link".into(),
                    notice_link
                        .as_deref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                m.insert(
                    "notice_link_seen".into(),
                    notice_link_seen.map_or(Value::Null, Value::Bool),
                );
                m.insert("page_complete".into(), Value::Bool(*page_complete));
                m.insert("provenance".into(), provenance.to_json());
            }
            AdapterOp::Read {
                store_id,
                table,
                column,
                col_type,
                sampled_count,
                entity_hits,
                provenance,
            } => {
                m.insert("store_id".into(), Value::String(store_id.clone()));
                m.insert("table".into(), Value::String(table.clone()));
                m.insert("column".into(), Value::String(column.clone()));
                m.insert("col_type".into(), Value::String(col_type.clone()));
                m.insert("sampled_count".into(), Value::from(*sampled_count));
                let mut hits = Map::new();
                for (k, v) in entity_hits {
                    hits.insert(k.clone(), Value::from(*v));
                }
                m.insert("entity_hits".into(), Value::Object(hits));
                m.insert("provenance".into(), provenance.to_json());
            }
            AdapterOp::Write {
                store_id,
                store_type,
                provider,
                region,
                country,
                public,
                encryption_at_rest,
                ttl_days,
                erasure_lock,
                notes,
                provenance,
            } => {
                m.insert("store_id".into(), Value::String(store_id.clone()));
                m.insert("store_type".into(), Value::String(store_type.clone()));
                m.insert("provider".into(), Value::String(provider.clone()));
                m.insert(
                    "region".into(),
                    region
                        .as_deref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                m.insert(
                    "country".into(),
                    country
                        .as_deref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                m.insert("public".into(), public.map_or(Value::Null, Value::Bool));
                m.insert(
                    "encryption_at_rest".into(),
                    encryption_at_rest.map_or(Value::Null, Value::Bool),
                );
                m.insert("ttl_days".into(), ttl_days.map_or(Value::Null, Value::from));
                m.insert(
                    "erasure_lock".into(),
                    erasure_lock.clone().unwrap_or(Value::Null),
                );
                let mut nm = Map::new();
                for (k, v) in notes {
                    nm.insert(k.clone(), Value::String(v.clone()));
                }
                m.insert("notes".into(), Value::Object(nm));
                m.insert("provenance".into(), provenance.to_json());
            }
            AdapterOp::Transfer {
                flow_id,
                host,
                fields,
                destination_country,
                cross_border,
                scope,
                provenance,
            } => {
                m.insert("flow_id".into(), Value::String(flow_id.clone()));
                m.insert("host".into(), Value::String(host.clone()));
                m.insert(
                    "fields".into(),
                    Value::Array(fields.iter().map(|s| Value::String(s.clone())).collect()),
                );
                m.insert(
                    "destination_country".into(),
                    destination_country
                        .as_deref()
                        .map_or(Value::Null, |s| Value::String(s.to_string())),
                );
                m.insert(
                    "cross_border".into(),
                    cross_border.map_or(Value::Null, Value::Bool),
                );
                m.insert("scope".into(), Value::String(scope.as_str().into()));
                m.insert(
                    "requires_cross_border_review".into(),
                    Value::Bool(scope.requires_cross_border_review(*cross_border)),
                );
                m.insert("provenance".into(), provenance.to_json());
            }
            AdapterOp::Delete {
                job_id,
                targets,
                after_days,
                mode,
                provenance,
            } => {
                m.insert("job_id".into(), Value::String(job_id.clone()));
                m.insert(
                    "targets".into(),
                    Value::Array(targets.iter().map(|s| Value::String(s.clone())).collect()),
                );
                m.insert(
                    "after_days".into(),
                    after_days.map_or(Value::Null, Value::from),
                );
                m.insert("mode".into(), Value::String(mode.as_str().into()));
                m.insert(
                    "erasure_complete".into(),
                    Value::Bool(mode.is_erasure_complete()),
                );
                m.insert("provenance".into(), provenance.to_json());
            }
        }
        Value::Object(m)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdapterSummary {
    pub collect: usize,
    pub read: usize,
    pub write: usize,
    pub transfer: usize,
    pub delete: usize,
    pub unknown_delete_modes: usize,
    pub unknown_transfer_scopes: usize,
    pub decisions: usize,
    pub blind_spots: usize,
    pub truncated: bool,
    pub dropped_ops: usize,
    pub dropped_decisions: usize,
    pub dropped_blind_spots: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdapterProgram {
    ops: Vec<AdapterOp>,
    decisions: Vec<DecisionNote>,
    blind_spots: Vec<BlindSpot>,
    truncated: bool,
    dropped_ops: usize,
    dropped_decisions: usize,
    dropped_blind_spots: usize,
    truncated_categories: BTreeSet<String>,
}

impl AdapterProgram {
    pub fn ops(&self) -> &[AdapterOp] {
        &self.ops
    }

    pub fn decisions(&self) -> &[DecisionNote] {
        &self.decisions
    }

    pub fn blind_spots(&self) -> &[BlindSpot] {
        &self.blind_spots
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn push_op(&mut self, op: AdapterOp) {
        if self.ops.len() >= MAX_IR_OPS {
            self.dropped_ops = self.dropped_ops.saturating_add(1);
            self.mark_truncated("ops", "adapter op budget reached");
            return;
        }
        self.ops.push(op);
    }

    pub fn push_blind_spot(&mut self, spot: BlindSpot) {
        if self.blind_spots.len() >= MAX_IR_BLIND_SPOTS {
            self.dropped_blind_spots = self.dropped_blind_spots.saturating_add(1);
            self.truncated = true;
            self.truncated_categories.insert("blind_spots".into());
            return;
        }
        self.blind_spots.push(spot);
    }

    pub fn push_decision(&mut self, note: DecisionNote) {
        if self.decisions.len() >= MAX_IR_DECISIONS {
            self.dropped_decisions = self.dropped_decisions.saturating_add(1);
            self.mark_truncated("decisions", "adapter decision budget reached");
            return;
        }
        self.decisions.push(note);
    }

    fn mark_truncated(&mut self, category: &str, reason: &str) {
        self.truncated = true;
        if self.truncated_categories.insert(category.to_string())
            && self.blind_spots.len() < MAX_IR_BLIND_SPOTS
        {
            self.blind_spots.push(BlindSpot {
                reader: "five_op".into(),
                locator: String::new(),
                reason: reason.into(),
                category: format!("truncated_{category}"),
            });
        }
    }

    pub fn merge(&mut self, other: AdapterProgram) {
        for bs in other.blind_spots {
            self.push_blind_spot(bs);
        }
        for op in other.ops {
            self.push_op(op);
        }
        for d in other.decisions {
            self.push_decision(d);
        }
        if other.truncated {
            self.truncated = true;
            self.dropped_ops = self.dropped_ops.saturating_add(other.dropped_ops);
            self.dropped_decisions = self
                .dropped_decisions
                .saturating_add(other.dropped_decisions);
            self.dropped_blind_spots = self
                .dropped_blind_spots
                .saturating_add(other.dropped_blind_spots);
            self.truncated_categories.extend(other.truncated_categories);
        }
    }

    pub fn ops_of(&self, kind: OpKind) -> Vec<&AdapterOp> {
        self.ops.iter().filter(|op| op.kind() == kind).collect()
    }

    /// Returns operations associated with `store_id` (slug-normalized), matching:
    /// - `Read` and `Write` ops whose slugged `store_id` matches;
    /// - `Delete` ops whose `targets` explicitly reference a table owned by `store_id` (via
    ///   `Read` ops), or match `store_id` directly when no other store owns a table by that name.
    pub fn ops_for_store(&self, store_id: &str) -> Vec<&AdapterOp> {
        let want = slug(store_id);
        let mut tables_by_store: HashMap<String, HashSet<String>> = HashMap::new();
        let mut table_owners: HashMap<String, HashSet<String>> = HashMap::new();
        for op in &self.ops {
            if let AdapterOp::Read {
                store_id: sid,
                table,
                ..
            } = op
            {
                let s = slug(sid);
                let t = table.to_ascii_lowercase();
                tables_by_store
                    .entry(s.clone())
                    .or_default()
                    .insert(t.clone());
                table_owners.entry(t).or_default().insert(s);
            }
        }
        let own_tables = tables_by_store.get(&want);
        self.ops
            .iter()
            .filter(|op| match op {
                AdapterOp::Read { store_id: sid, .. } | AdapterOp::Write { store_id: sid, .. } => {
                    slug(sid) == want
                }
                AdapterOp::Delete { targets, .. } => targets.iter().any(|t| {
                    let tl = t.to_ascii_lowercase();
                    if own_tables.is_some_and(|set| set.contains(&tl)) {
                        return true;
                    }
                    let owned_by_other = table_owners
                        .get(&tl)
                        .is_some_and(|owners| owners.iter().any(|o| o != &want));
                    !owned_by_other && slug(t) == want
                }),
                _ => false,
            })
            .collect()
    }

    /// Returns `Delete` ops targeting a specific SQL table name (case-insensitive).
    pub fn delete_ops_for_table(&self, table: &str) -> Vec<&AdapterOp> {
        let want = table.to_ascii_lowercase();
        self.ops
            .iter()
            .filter(|op| match op {
                AdapterOp::Delete { targets, .. } => {
                    targets.iter().any(|t| t.to_ascii_lowercase() == want)
                }
                _ => false,
            })
            .collect()
    }

    /// Returns synthetic `Delete { mode: TtlExpiry }` observations derived from `Write` ops
    /// that carry a non-negative `ttl_days`, deduplicated per slugged `store_id` so configured
    /// expiry stays separate from active deletion jobs and never emits duplicate `job_id`s.
    pub fn ttl_delete_ops(&self) -> Vec<AdapterOp> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for op in &self.ops {
            if let AdapterOp::Write {
                store_id,
                ttl_days: Some(days),
                provenance,
                ..
            } = op
                && *days >= 0
            {
                let sid = slug(store_id);
                if seen.insert(sid.clone()) {
                    out.push(AdapterOp::Delete {
                        job_id: format!("ttl:{sid}"),
                        targets: vec![sid],
                        after_days: Some(*days),
                        mode: DeleteMode::TtlExpiry,
                        provenance: provenance.clone(),
                    });
                }
            }
        }
        out
    }

    pub fn summary(&self) -> AdapterSummary {
        let mut s = AdapterSummary {
            decisions: self.decisions.len(),
            blind_spots: self.blind_spots.len(),
            truncated: self.truncated,
            dropped_ops: self.dropped_ops,
            dropped_decisions: self.dropped_decisions,
            dropped_blind_spots: self.dropped_blind_spots,
            ..AdapterSummary::default()
        };
        for op in &self.ops {
            match op {
                AdapterOp::Collect { .. } => s.collect += 1,
                AdapterOp::Read { .. } => s.read += 1,
                AdapterOp::Write { .. } => s.write += 1,
                AdapterOp::Transfer { scope, .. } => {
                    s.transfer += 1;
                    if *scope == TransferScope::Unknown {
                        s.unknown_transfer_scopes += 1;
                    }
                }
                AdapterOp::Delete { mode, .. } => {
                    s.delete += 1;
                    if *mode == DeleteMode::Unknown {
                        s.unknown_delete_modes += 1;
                    }
                }
            }
        }
        s
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("format".into(), Value::String("evidex-five-op-ir/1".into()));
        m.insert("truncated".into(), Value::Bool(self.truncated));
        m.insert("dropped_ops".into(), Value::from(self.dropped_ops));
        m.insert(
            "dropped_decisions".into(),
            Value::from(self.dropped_decisions),
        );
        m.insert(
            "dropped_blind_spots".into(),
            Value::from(self.dropped_blind_spots),
        );
        m.insert(
            "ops".into(),
            Value::Array(self.ops.iter().map(AdapterOp::to_json).collect()),
        );
        m.insert(
            "decisions".into(),
            Value::Array(self.decisions.iter().map(DecisionNote::to_json).collect()),
        );
        m.insert(
            "blind_spots".into(),
            Value::Array(self.blind_spots.iter().map(BlindSpot::to_json).collect()),
        );
        Value::Object(m)
    }
}

/// Translates schema/sample reader outputs (`Collected`) into normalized `Write` and `Read` ops
/// plus explicit blind spots. Store IDs are slug-normalized to match `build_inventory`.
pub fn from_collected(collected: &[Collected]) -> AdapterProgram {
    let mut program = AdapterProgram::default();
    for c in collected {
        let store_id = slug(&c.store_id);
        let store_prov = Provenance {
            source: c.source.clone(),
            locator: c.store_locator.clone(),
            collector: c.collector.clone(),
            confidence: "medium".into(),
        };
        program.push_op(AdapterOp::Write {
            store_id,
            store_type: c.store_type.clone(),
            provider: String::new(),
            region: None,
            country: None,
            public: None,
            encryption_at_rest: None,
            ttl_days: None,
            erasure_lock: None,
            notes: BTreeMap::new(),
            provenance: store_prov,
        });
        for col in &c.columns {
            let key = (col.table.clone(), col.name.clone());
            let sampled_count = c.sampled.get(&key).copied().unwrap_or(0);
            let entity_hits = c.entity_hits.get(&key).cloned().unwrap_or_default();
            program.push_op(AdapterOp::Read {
                store_id: slug(&col.store),
                table: col.table.clone(),
                column: col.name.clone(),
                col_type: col.col_type.clone(),
                sampled_count,
                entity_hits,
                provenance: Provenance {
                    source: col.source.clone(),
                    locator: col.locator.clone(),
                    collector: col.collector.clone(),
                    confidence: "medium".into(),
                },
            });
        }
        for table in &c.unreadable {
            program.push_blind_spot(BlindSpot {
                reader: c.collector.clone(),
                locator: format!("{} (table {table})", c.store_locator),
                reason: "could not be read".into(),
                category: "unreadable_table".into(),
            });
        }
        for col in &c.not_sampled {
            program.push_blind_spot(BlindSpot {
                reader: c.collector.clone(),
                locator: c.store_locator.clone(),
                reason: format!("column could not be sampled: {col}"),
                category: "not_sampled".into(),
            });
        }
        for note in &c.not_seen {
            program.push_blind_spot(BlindSpot {
                reader: c.collector.clone(),
                locator: c.store_locator.clone(),
                reason: note.clone(),
                category: "not_seen".into(),
            });
        }
        for f in &c.failures {
            program.push_blind_spot(BlindSpot {
                reader: f.reader.clone(),
                locator: f.target.clone(),
                reason: f.problem.clone(),
                category: "read_failure".into(),
            });
        }
    }
    program
}

/// Translates code/IaC/UI reader outputs (`Findings`) into normalized `Write`, `Transfer`,
/// `Delete`, and `Collect` ops, plus decision side-channel notes and blind spots.
pub fn from_findings(findings: &Findings) -> AdapterProgram {
    let mut program = AdapterProgram::default();
    for s in &findings.stores {
        program.push_op(AdapterOp::Write {
            store_id: slug(&s.id),
            store_type: s.store_type.clone(),
            provider: s.provider.clone(),
            region: s.region.clone(),
            country: s.country.clone(),
            public: s.public,
            encryption_at_rest: s.encryption_at_rest,
            ttl_days: s.ttl_days,
            erasure_lock: s.erasure_lock.clone(),
            notes: s.notes.clone(),
            provenance: Provenance {
                source: "iac".into(),
                locator: s.locator.clone(),
                collector: "iac-terraform".into(),
                confidence: s.confidence.clone(),
            },
        });
    }
    for f in &findings.flows {
        let scope = infer_transfer_scope(&f.host);
        program.push_op(AdapterOp::Transfer {
            flow_id: f.id.clone(),
            host: f.host.clone(),
            fields: f.fields.clone(),
            destination_country: None,
            cross_border: None,
            scope,
            provenance: Provenance {
                source: f.source.clone(),
                locator: f.locator.clone(),
                collector: f.collector.clone(),
                confidence: f.confidence.clone(),
            },
        });
    }
    for d in &findings.deletions {
        let mode = infer_delete_mode(&d.id);
        program.push_op(AdapterOp::Delete {
            job_id: d.id.clone(),
            targets: d.tables.clone(),
            after_days: d.after_days,
            mode,
            provenance: Provenance {
                source: "code".into(),
                locator: d.locator.clone(),
                collector: "code-python".into(),
                confidence: d.confidence.clone(),
            },
        });
    }
    for form in &findings.forms {
        program.push_op(AdapterOp::Collect {
            form_id: form.id.clone(),
            fields: form.fields.clone(),
            notice_link: form.notice_link.clone(),
            notice_link_seen: match form.notice_link.as_deref() {
                Some(s) if !s.is_empty() => Some(true),
                _ if form.page_complete => Some(false),
                _ => None,
            },
            page_complete: form.page_complete,
            provenance: Provenance {
                source: "ui".into(),
                locator: form.locator.clone(),
                collector: form.collector.clone(),
                confidence: form.confidence.clone(),
            },
        });
    }
    for dec in &findings.decisions {
        program.push_decision(DecisionNote {
            id: dec.id.clone(),
            component: dec.component.clone(),
            score: dec.score.clone(),
            output: dec.output.clone(),
            human_review_step: dec.human_review_step,
            provenance: Provenance {
                source: "code".into(),
                locator: dec.locator.clone(),
                collector: "code-python".into(),
                confidence: dec.confidence.clone(),
            },
        });
    }
    for path in &findings.unreadable {
        program.push_blind_spot(BlindSpot {
            reader: "findings".into(),
            locator: path.clone(),
            reason: "unreadable file".into(),
            category: "unreadable_file".into(),
        });
    }
    for u in &findings.unresolved {
        program.push_blind_spot(BlindSpot {
            reader: "code-python".into(),
            locator: u.clone(),
            reason: "unresolved outbound destination".into(),
            category: "unresolved_call".into(),
        });
    }
    for note in &findings.not_seen {
        program.push_blind_spot(BlindSpot {
            reader: "findings".into(),
            locator: String::new(),
            reason: note.clone(),
            category: "not_seen".into(),
        });
    }
    for fail in &findings.failures {
        program.push_blind_spot(BlindSpot {
            reader: fail.reader.clone(),
            locator: fail.target.clone(),
            reason: fail.problem.clone(),
            category: "read_failure".into(),
        });
    }
    program
}

/// Builds a combined [`AdapterProgram`] from both schema/sample and code/IaC/UI readers.
pub fn build_program(collected: &[Collected], findings: Option<&Findings>) -> AdapterProgram {
    let mut program = from_collected(collected);
    if let Some(f) = findings {
        program.merge(from_findings(f));
    }
    program
}

/// Translates an existing Evidex inventory JSON document into the 5-op IR so downstream checks
/// can inspect discovered and confirmed inventories uniformly.
pub fn from_inventory(inv: &Value) -> AdapterProgram {
    let mut program = AdapterProgram::default();

    if let Some(stores) = inv.get("stores").and_then(Value::as_array) {
        for s in stores {
            let Some(id) = s.get("id").and_then(Value::as_str) else {
                continue;
            };
            program.push_op(AdapterOp::Write {
                store_id: slug(id),
                store_type: s
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                provider: s
                    .get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                region: s.get("region").and_then(Value::as_str).map(str::to_string),
                country: s.get("country").and_then(Value::as_str).map(str::to_string),
                public: s.get("public").and_then(Value::as_bool),
                encryption_at_rest: s.get("encryption_at_rest").and_then(Value::as_bool),
                ttl_days: s.get("ttl_days").and_then(Value::as_i64),
                erasure_lock: s.get("erasure_lock").filter(|v| !v.is_null()).cloned(),
                notes: BTreeMap::new(),
                provenance: read_prov(s.get("provenance")),
            });
        }
    }
    if let Some(flows) = inv.get("flows").and_then(Value::as_array) {
        for f in flows {
            let Some(id) = f.get("id").and_then(Value::as_str) else {
                continue;
            };
            let host = f
                .get("destination")
                .or_else(|| f.get("to"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let destination_country = f
                .get("destination_country")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let explicit_cb = f.get("cross_border").and_then(Value::as_bool);
            let scope = if explicit_cb == Some(true) {
                TransferScope::CrossBorder
            } else if let Some(s) = f.get("transfer_scope").and_then(Value::as_str) {
                let parsed = TransferScope::from_label(Some(s));
                if destination_country.is_some() && parsed == TransferScope::InternalRpc {
                    TransferScope::Unknown
                } else {
                    parsed
                }
            } else if f.get("role").and_then(Value::as_str) == Some("processor") {
                TransferScope::ControllerToProcessor
            } else if destination_country.is_some() {
                TransferScope::Unknown
            } else {
                infer_transfer_scope(host)
            };
            let fields = f
                .get("data_categories")
                .or_else(|| f.get("categories"))
                .or_else(|| f.get("fields"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            program.push_op(AdapterOp::Transfer {
                flow_id: id.to_string(),
                host: host.to_string(),
                fields,
                destination_country,
                cross_border: explicit_cb,
                scope,
                provenance: read_prov(f.get("provenance")),
            });
        }
    }
    if let Some(jobs) = inv.get("deletion_jobs").and_then(Value::as_array) {
        for j in jobs {
            let Some(id) = j.get("id").and_then(Value::as_str) else {
                continue;
            };
            let targets = j
                .get("deletes")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let mode = j
                .get("delete_mode")
                .or_else(|| j.get("mode"))
                .and_then(Value::as_str)
                .map(|s| DeleteMode::from_label(Some(s)))
                .unwrap_or_else(|| infer_delete_mode(id));
            program.push_op(AdapterOp::Delete {
                job_id: id.to_string(),
                targets,
                after_days: j.get("after_days").and_then(Value::as_i64),
                mode,
                provenance: read_prov(j.get("provenance")),
            });
        }
    }
    if let Some(cps) = inv.get("collection_points").and_then(Value::as_array) {
        for cp in cps {
            let Some(id) = cp.get("id").and_then(Value::as_str) else {
                continue;
            };
            let fields = cp
                .get("fields")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| (s.to_string(), 0u32))
                        .collect()
                })
                .unwrap_or_default();
            let notice_link_seen = cp.get("notice_link_seen").and_then(Value::as_bool);
            let page_complete = cp
                .get("page_complete")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| notice_link_seen.is_some());
            program.push_op(AdapterOp::Collect {
                form_id: id.to_string(),
                fields,
                notice_link: cp
                    .get("notice_link")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                notice_link_seen,
                page_complete,
                provenance: read_prov(cp.get("provenance")),
            });
        }
    }
    if let Some(decs) = inv.get("automated_decisions").and_then(Value::as_array) {
        for d in decs {
            let Some(id) = d.get("id").and_then(Value::as_str) else {
                continue;
            };
            program.push_decision(DecisionNote {
                id: id.to_string(),
                component: d
                    .get("component")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                score: d
                    .get("score")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                output: d
                    .get("output")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                human_review_step: d.get("human_review_step").and_then(Value::as_bool),
                provenance: read_prov(d.get("provenance")),
            });
        }
    }
    if let Some(cov) = inv.get("coverage").and_then(Value::as_object) {
        if let Some(not_seen) = cov.get("not_seen").and_then(Value::as_array) {
            for item in not_seen {
                if let Some(reason) = item.as_str() {
                    program.push_blind_spot(BlindSpot {
                        reader: "inventory".into(),
                        locator: String::new(),
                        reason: reason.to_string(),
                        category: "not_seen".into(),
                    });
                }
            }
        }
        if let Some(failures) = cov.get("read_failures").and_then(Value::as_array) {
            for f in failures {
                let Some(obj) = f.as_object() else {
                    continue;
                };
                program.push_blind_spot(BlindSpot {
                    reader: obj
                        .get("reader")
                        .and_then(Value::as_str)
                        .unwrap_or("inventory")
                        .to_string(),
                    locator: obj
                        .get("target")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    reason: obj
                        .get("problem")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    category: "read_failure".into(),
                });
            }
        }
    }
    program
}

fn read_prov(v: Option<&Value>) -> Provenance {
    let Some(obj) = v.and_then(Value::as_object) else {
        return Provenance::default();
    };
    Provenance {
        source: obj
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        locator: obj
            .get("locator")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        collector: obj
            .get("collector")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        confidence: obj
            .get("confidence")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    }
}

/// Extracts a bare lowercase hostname from a host or URL string. Returns `None` if userinfo (`@`)
/// or malformed syntax is present so ambiguous strings fail closed to [`TransferScope::Unknown`].
fn extract_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((_scheme, rest)) => rest,
        None => trimmed,
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        addr
    } else if authority.matches(':').count() == 1 {
        authority.split_once(':')?.0
    } else {
        authority
    };
    let lowered = host.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        None
    } else {
        Some(lowered)
    }
}

/// Without explicit legal role/region metadata, only clearly loopback hosts are treated as
/// `InternalRpc`; everything else (including `*.internal` and `*.svc.cluster.local`) stays
/// `Unknown` (strictest fallback) until confirmed.
fn infer_transfer_scope(host: &str) -> TransferScope {
    let Some(h) = extract_hostname(host) else {
        return TransferScope::Unknown;
    };
    if matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1") {
        TransferScope::InternalRpc
    } else {
        TransferScope::Unknown
    }
}

/// Token-boundary deletion-mode hint. Negated, non-deletion, or multi-mode identifiers fail
/// closed to [`DeleteMode::Unknown`], and this helper never infers [`DeleteMode::HardDelete`].
fn infer_delete_mode(job_id: &str) -> DeleteMode {
    let tokens: Vec<String> = job_id
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "non" | "not" | "no" | "un" | "de" | "without" | "disable" | "disabled"
        )
    }) {
        return DeleteMode::Unknown;
    }
    let mut matched: Option<DeleteMode> = None;
    let mut set_mode = |m: DeleteMode| -> bool {
        match matched {
            None => {
                matched = Some(m);
                true
            }
            Some(prev) if prev == m => true,
            Some(_) => false,
        }
    };
    for (idx, tok) in tokens.iter().enumerate() {
        let ok = match tok.as_str() {
            "soft" => {
                tokens.get(idx + 1).map(String::as_str) == Some("delete")
                    && set_mode(DeleteMode::SoftDelete)
            }
            "tombstone" | "softdelete" => set_mode(DeleteMode::SoftDelete),
            "hard" if tokens.get(idx + 1).map(String::as_str) == Some("delete") => {
                // Never infer HardDelete from a job name alone; treat mixed names as Unknown.
                return DeleteMode::Unknown;
            }
            "pseudonymize" | "pseudonymise" | "pseudonymization" | "pseudonymisation" => {
                set_mode(DeleteMode::Pseudonymization)
            }
            "anonymize" | "anonymise" | "anonymization" | "anonymisation" => {
                set_mode(DeleteMode::Anonymization)
            }
            "ttl" | "lifecycle" => set_mode(DeleteMode::TtlExpiry),
            _ => true,
        };
        if !ok {
            return DeleteMode::Unknown;
        }
    }
    matched.unwrap_or(DeleteMode::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Column, DecisionFinding, DeletionFinding, Failure, FlowFinding, FormFinding, StoreFinding,
    };
    use serde_json::json;

    #[test]
    fn preserves_legally_decisive_modes_and_strictest_fallbacks() {
        assert!(DeleteMode::HardDelete.is_erasure_complete());
        assert!(!DeleteMode::SoftDelete.is_erasure_complete());
        assert!(!DeleteMode::Pseudonymization.is_erasure_complete());
        assert!(!DeleteMode::Anonymization.is_erasure_complete());
        assert!(!DeleteMode::TtlExpiry.is_erasure_complete());
        assert!(!DeleteMode::Unknown.is_erasure_complete());

        assert_eq!(DeleteMode::from_label(Some("delete")), DeleteMode::Unknown);
        assert_eq!(DeleteMode::from_label(Some("erase")), DeleteMode::Unknown);
        assert_eq!(
            DeleteMode::from_label(Some("hard_delete")),
            DeleteMode::HardDelete
        );
        assert_eq!(
            DeleteMode::from_label(Some("pseudonymize")),
            DeleteMode::Pseudonymization
        );
        assert_eq!(
            DeleteMode::from_label(Some("anonymize")),
            DeleteMode::Anonymization
        );

        assert!(!TransferScope::InternalRpc.is_external());
        assert!(!TransferScope::InternalRpc.requires_cross_border_review(None));
        assert!(TransferScope::InternalRpc.requires_cross_border_review(Some(true)));
        assert!(TransferScope::ControllerToProcessor.is_external());
        assert!(TransferScope::ControllerToProcessor.requires_cross_border_review(None));
        assert!(TransferScope::ControllerToProcessor.requires_cross_border_review(Some(true)));
        assert!(!TransferScope::ControllerToProcessor.requires_cross_border_review(Some(false)));
        assert!(TransferScope::CrossBorder.requires_cross_border_review(None));
        assert!(TransferScope::Unknown.requires_cross_border_review(None));

        assert_eq!(
            TransferScope::from_label(Some("vendor")),
            TransferScope::Unknown
        );
        assert_eq!(
            TransferScope::from_label(Some("cross_border")),
            TransferScope::CrossBorder
        );
    }

    #[test]
    fn infer_helpers_resist_url_and_substring_bypasses() {
        assert_eq!(
            infer_transfer_scope("localhost"),
            TransferScope::InternalRpc
        );
        assert_eq!(
            infer_transfer_scope("http://localhost:8080/api"),
            TransferScope::InternalRpc
        );
        assert_eq!(
            infer_transfer_scope("https://[::1]:8443/health"),
            TransferScope::InternalRpc
        );
        assert_eq!(
            infer_transfer_scope("https://attacker.example/foo.internal"),
            TransferScope::Unknown
        );
        assert_eq!(
            infer_transfer_scope("https://attacker.example/?next=a.svc.cluster.local"),
            TransferScope::Unknown
        );
        assert_eq!(
            infer_transfer_scope("evil.com/.internal"),
            TransferScope::Unknown
        );
        assert_eq!(
            infer_transfer_scope("http://internal@evil.com"),
            TransferScope::Unknown
        );
        assert_eq!(
            infer_transfer_scope("localhost.attacker.example"),
            TransferScope::Unknown
        );
        assert_eq!(
            infer_transfer_scope("auth.internal"),
            TransferScope::Unknown
        );

        assert_eq!(infer_delete_mode("de_anonymize_users"), DeleteMode::Unknown);
        assert_eq!(infer_delete_mode("un_anonymize"), DeleteMode::Unknown);
        assert_eq!(infer_delete_mode("unredacted_export"), DeleteMode::Unknown);
        assert_eq!(infer_delete_mode("settlement_cleanup"), DeleteMode::Unknown);
        assert_eq!(infer_delete_mode("non_soft_delete"), DeleteMode::Unknown);
        assert_eq!(
            infer_delete_mode("export_expired_report"),
            DeleteMode::Unknown
        );
        assert_eq!(
            infer_delete_mode("soft_delete_then_hard_delete"),
            DeleteMode::Unknown
        );
        assert_eq!(
            infer_delete_mode("soft_delete_candidate"),
            DeleteMode::SoftDelete
        );
        assert_eq!(
            infer_delete_mode("pseudonymize_users"),
            DeleteMode::Pseudonymization
        );
        assert_eq!(
            infer_delete_mode("anonymize_logs"),
            DeleteMode::Anonymization
        );
    }

    #[test]
    fn builds_five_ops_with_blind_spots_store_table_mapping_and_ttl_dedup() {
        let mut c = Collected::new(
            "My DB",
            "relational_database",
            "schema.sql",
            "ddl",
            "sql-ddl",
        );
        c.columns.push(Column::new(
            "candidates",
            "email",
            "text",
            "schema.sql:2",
            "ddl",
            "sql-ddl",
            "My DB",
        ));
        c.columns.push(Column::new(
            "backups",
            "path",
            "text",
            "schema.sql:9",
            "ddl",
            "sql-ddl",
            "My DB",
        ));
        c.unreadable.push("secret_table".into());
        c.failures
            .push(Failure::new("sql-ddl", "broken.sql", "syntax error"));

        let f = Findings {
            stores: vec![
                StoreFinding {
                    id: "backups".into(),
                    store_type: "object_store".into(),
                    locator: "infra/s3.tf:1".into(),
                    provider: "aws".into(),
                    region: Some("us-east-1".into()),
                    country: Some("US".into()),
                    public: Some(false),
                    encryption_at_rest: Some(true),
                    ttl_days: Some(365),
                    erasure_lock: Some(json!({"enabled": true})),
                    confidence: "high".into(),
                    notes: BTreeMap::new(),
                },
                StoreFinding {
                    id: "backups".into(),
                    store_type: "object_store".into(),
                    locator: "infra/s3.tf:20".into(),
                    provider: "aws".into(),
                    ttl_days: Some(365),
                    confidence: "high".into(),
                    ..StoreFinding::default()
                },
            ],
            flows: vec![
                FlowFinding {
                    id: "f_ext".into(),
                    host: "api.vendor.example".into(),
                    locator: "app/mail.py:12".into(),
                    fields: vec!["email".into()],
                    confidence: "medium".into(),
                    source: "code".into(),
                    collector: "code-python".into(),
                },
                FlowFinding {
                    id: "f_int".into(),
                    host: "127.0.0.1".into(),
                    locator: "app/auth.py:5".into(),
                    fields: vec!["user_id".into()],
                    confidence: "medium".into(),
                    source: "code".into(),
                    collector: "code-python".into(),
                },
            ],
            deletions: vec![
                DeletionFinding {
                    id: "soft_delete_candidate".into(),
                    locator: "jobs/del.py:1".into(),
                    tables: vec!["candidates".into(), "backups".into()],
                    after_days: Some(30),
                    confidence: "medium".into(),
                },
                DeletionFinding {
                    id: "purge_job".into(),
                    locator: "jobs/purge.py:1".into(),
                    tables: vec!["other_table".into()],
                    after_days: None,
                    confidence: "medium".into(),
                },
            ],
            forms: vec![FormFinding {
                id: "apply_form".into(),
                locator: "templates/apply.html:4".into(),
                fields: vec![("email".into(), 5)],
                notice_link: Some("/privacy".into()),
                page_complete: true,
                confidence: "medium".into(),
                collector: "ui-templates".into(),
            }],
            decisions: vec![DecisionFinding {
                id: "rank".into(),
                locator: "app/rank.py:9".into(),
                component: "scorer".into(),
                score: "fit".into(),
                output: "reject".into(),
                human_review_step: Some(false),
                confidence: "medium".into(),
            }],
            unresolved: vec!["app/env.py:3".into()],
            ..Findings::default()
        };

        let prog = build_program(&[c], Some(&f));
        let sum = prog.summary();
        assert_eq!(sum.collect, 1);
        assert_eq!(sum.read, 2);
        assert_eq!(sum.write, 3);
        assert_eq!(sum.transfer, 2);
        assert_eq!(sum.delete, 2);
        assert_eq!(sum.unknown_delete_modes, 1);
        assert_eq!(sum.unknown_transfer_scopes, 1);
        assert_eq!(sum.decisions, 1);
        assert_eq!(sum.blind_spots, 3);
        assert!(!sum.truncated);

        // TTL expiry deduplicated across duplicate Write ops for the same store.
        let ttls = prog.ttl_delete_ops();
        assert_eq!(ttls.len(), 1);
        assert!(matches!(
            &ttls[0],
            AdapterOp::Delete {
                mode: DeleteMode::TtlExpiry,
                after_days: Some(365),
                ..
            }
        ));

        // Slugged store query matches owned tables ("candidates", "backups") on "my_db"
        // and does NOT falsely attribute SQL table "backups" to object store "backups".
        assert_eq!(prog.ops_for_store("my_db").len(), 4);
        assert_eq!(prog.ops_for_store("backups").len(), 2);
        assert_eq!(prog.delete_ops_for_table("candidates").len(), 1);

        let j1 = prog.to_json();
        let j2 = prog.to_json();
        assert_eq!(j1, j2);
        assert_eq!(j1["format"], "evidex-five-op-ir/1");
    }

    #[test]
    fn from_inventory_matches_schema_fields_and_decisions_and_failures() {
        let inv = json!({
            "stores": [{"id": "s1", "type": "object_store", "ttl_days": 90}],
            "flows": [
                {"id": "f1", "to": "https://vendor.test", "data_categories": ["email"], "role": "processor", "cross_border": true},
                {"id": "f2", "to": "localhost", "data_categories": ["email"], "destination_country": "US"}
            ],
            "deletion_jobs": [
                {"id": "j1", "deletes": ["s1"], "delete_mode": "pseudonymization"},
                {"id": "j2", "deletes": ["s1"], "delete_mode": "hard_delete"}
            ],
            "collection_points": [{"id": "cp1", "fields": ["email"], "notice_link_seen": true}],
            "automated_decisions": [{"id": "d1", "component": "scorer", "human_review_step": false}],
            "coverage": {
                "not_seen": ["backups"],
                "read_failures": [{"reader": "sql-ddl", "target": "bad.sql", "problem": "parse"}]
            }
        });
        let prog = from_inventory(&inv);
        let sum = prog.summary();
        assert_eq!(sum.write, 1);
        assert_eq!(sum.transfer, 2);
        assert_eq!(sum.delete, 2);
        assert_eq!(sum.collect, 1);
        assert_eq!(sum.decisions, 1);
        assert_eq!(sum.blind_spots, 2);

        let j = prog.to_json();
        let ops = j["ops"].as_array().unwrap();
        assert!(ops.iter().any(|o| {
            o["flow_id"] == "f1"
                && o["scope"] == "cross_border"
                && o["requires_cross_border_review"] == true
                && o["fields"] == json!(["email"])
        }));
        assert!(ops.iter().any(|o| {
            o["flow_id"] == "f2"
                && o["scope"] == "unknown"
                && o["destination_country"] == "US"
                && o["requires_cross_border_review"] == true
        }));
        assert!(ops.iter().any(|o| {
            o["job_id"] == "j1" && o["mode"] == "pseudonymization" && o["erasure_complete"] == false
        }));
        assert!(ops.iter().any(|o| {
            o["job_id"] == "j2" && o["mode"] == "hard_delete" && o["erasure_complete"] == true
        }));
        assert!(ops.iter().any(|o| {
            o["form_id"] == "cp1" && o["notice_link_seen"] == true && o["page_complete"] == true
        }));
    }

    #[test]
    fn enforces_per_category_budgets_with_markers_and_drop_counts() {
        let mut prog = AdapterProgram::default();
        for i in 0..(MAX_IR_OPS + 3) {
            prog.push_op(AdapterOp::Collect {
                form_id: format!("f{i}"),
                fields: Vec::new(),
                notice_link: None,
                notice_link_seen: None,
                page_complete: false,
                provenance: Provenance::default(),
            });
        }
        for i in 0..(MAX_IR_DECISIONS + 2) {
            prog.push_decision(DecisionNote {
                id: format!("d{i}"),
                component: "c".into(),
                score: "s".into(),
                output: "o".into(),
                human_review_step: None,
                provenance: Provenance::default(),
            });
        }
        assert!(prog.is_truncated());
        let sum = prog.summary();
        assert_eq!(sum.collect, MAX_IR_OPS);
        assert_eq!(sum.dropped_ops, 3);
        assert_eq!(sum.decisions, MAX_IR_DECISIONS);
        assert_eq!(sum.dropped_decisions, 2);
        assert!(
            prog.blind_spots()
                .iter()
                .any(|b| b.category == "truncated_ops")
        );
        assert!(
            prog.blind_spots()
                .iter()
                .any(|b| b.category == "truncated_decisions")
        );
    }

    #[test]
    fn hireflow_produces_all_five_ops_without_altering_inventory() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("benchmark")
            .join("hireflow");
        let ddl = vec![root.join("app/db/schema.sql").display().to_string()];
        let code = vec![root.join("app").display().to_string()];
        let iac = vec![root.join("infra").display().to_string()];
        let ui = vec![root.join("app/templates").display().to_string()];
        let src = crate::run::FileSources {
            name: "HireFlow",
            ddl: &ddl,
            sqlite: &[],
            models: &[],
            code: &code,
            iac: &iac,
            ui: &ui,
            answers: &[],
            store: None,
            sample: 0,
            detector: None,
            scanned_on: Some("2026-12-18"),
            version: Some("1.0"),
        };
        let (inv_a, qs_a) = crate::run::discover_sources(&src, &[]).unwrap();
        let (inv_b, qs_b, ir) = crate::run::discover_sources_with_ir(&src, &[]).unwrap();
        assert_eq!(
            serde_json::to_string(&inv_a).unwrap(),
            serde_json::to_string(&inv_b).unwrap()
        );
        assert_eq!(qs_a.len(), qs_b.len());
        let sum = ir.summary();
        assert!(sum.collect > 0, "{sum:?}");
        assert!(sum.read > 0, "{sum:?}");
        assert!(sum.write > 0, "{sum:?}");
        assert!(sum.transfer > 0, "{sum:?}");
        assert!(sum.delete > 0, "{sum:?}");
        assert!(!sum.truncated);
    }
}
