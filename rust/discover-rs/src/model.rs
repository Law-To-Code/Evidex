//! Data structures mirroring `src/evidex/discover/__init__.py` and `readers/__init__.py`.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub table: String,
    pub name: String,
    pub col_type: String,
    pub locator: String,
    pub source: String,
    pub collector: String,
    pub store: String,
}

impl Column {
    pub fn new(
        table: impl Into<String>,
        name: impl Into<String>,
        col_type: impl Into<String>,
        locator: impl Into<String>,
        source: impl Into<String>,
        collector: impl Into<String>,
        store: impl Into<String>,
    ) -> Self {
        Self {
            table: table.into(),
            name: name.into(),
            col_type: col_type.into(),
            locator: locator.into(),
            source: source.into(),
            collector: collector.into(),
            store: store.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Match {
    pub category: String,
    pub column: Column,
    pub confidence: String,
    pub basis: String,
}

#[derive(Clone, Debug, Default)]
pub struct Failure {
    pub reader: String,
    pub target: String,
    pub problem: String,
}

impl Failure {
    pub fn new(
        reader: impl Into<String>,
        target: impl Into<String>,
        problem: impl Into<String>,
    ) -> Self {
        Self {
            reader: reader.into(),
            target: target.into(),
            problem: problem.into(),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("reader".into(), Value::String(self.reader.clone()));
        m.insert("target".into(), Value::String(self.target.clone()));
        m.insert("problem".into(), Value::String(self.problem.clone()));
        Value::Object(m)
    }
}

#[derive(Clone, Debug)]
pub struct Collected {
    pub store_id: String,
    pub store_type: String,
    pub store_locator: String,
    pub source: String,
    pub collector: String,
    pub columns: Vec<Column>,
    pub entity_hits: BTreeMap<(String, String), BTreeMap<String, u64>>,
    pub sampled: BTreeMap<(String, String), u64>,
    pub unreadable: Vec<String>,
    pub not_sampled: Vec<String>,
    pub live: bool,
    pub failures: Vec<Failure>,
    pub not_seen: Vec<String>,
}

impl Collected {
    pub fn new(
        store_id: impl Into<String>,
        store_type: impl Into<String>,
        store_locator: impl Into<String>,
        source: impl Into<String>,
        collector: impl Into<String>,
    ) -> Self {
        Self {
            store_id: store_id.into(),
            store_type: store_type.into(),
            store_locator: store_locator.into(),
            source: source.into(),
            collector: collector.into(),
            columns: Vec::new(),
            entity_hits: BTreeMap::new(),
            sampled: BTreeMap::new(),
            unreadable: Vec::new(),
            not_sampled: Vec::new(),
            live: false,
            failures: Vec::new(),
            not_seen: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct StoreFinding {
    pub id: String,
    pub store_type: String,
    pub locator: String,
    pub provider: String,
    pub region: Option<String>,
    pub country: Option<String>,
    pub public: Option<bool>,
    pub encryption_at_rest: Option<bool>,
    pub ttl_days: Option<i64>,
    pub erasure_lock: Option<Value>,
    pub confidence: String,
    pub notes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct FlowFinding {
    pub id: String,
    pub host: String,
    pub locator: String,
    pub fields: Vec<String>,
    pub confidence: String,
    pub source: String,
    pub collector: String,
}

#[derive(Clone, Debug, Default)]
pub struct DecisionFinding {
    pub id: String,
    pub locator: String,
    pub component: String,
    pub score: String,
    pub output: String,
    pub human_review_step: Option<bool>,
    pub confidence: String,
}

#[derive(Clone, Debug, Default)]
pub struct DeletionFinding {
    pub id: String,
    pub locator: String,
    pub tables: Vec<String>,
    pub after_days: Option<i64>,
    pub confidence: String,
}

#[derive(Clone, Debug, Default)]
pub struct FormFinding {
    pub id: String,
    pub locator: String,
    pub fields: Vec<(String, u32)>,
    pub notice_link: Option<String>,
    pub page_complete: bool,
    pub confidence: String,
    pub collector: String,
}

#[derive(Clone, Debug, Default)]
pub struct Findings {
    pub stores: Vec<StoreFinding>,
    pub flows: Vec<FlowFinding>,
    pub decisions: Vec<DecisionFinding>,
    pub deletions: Vec<DeletionFinding>,
    pub forms: Vec<FormFinding>,
    pub readers_run: Vec<String>,
    pub files_read: usize,
    pub unreadable: Vec<String>,
    pub unresolved: Vec<String>,
    pub not_seen: Vec<String>,
    pub failures: Vec<Failure>,
    pub scans: Vec<Value>,
}

impl Findings {
    pub fn extend(&mut self, other: Findings) {
        self.stores.extend(other.stores);
        self.flows.extend(other.flows);
        self.decisions.extend(other.decisions);
        self.deletions.extend(other.deletions);
        self.forms.extend(other.forms);
        self.readers_run.extend(other.readers_run);
        self.files_read += other.files_read;
        self.unreadable.extend(other.unreadable);
        self.unresolved.extend(other.unresolved);
        self.not_seen.extend(other.not_seen);
        self.failures.extend(other.failures);
        self.scans.extend(other.scans);
    }
}

#[derive(Debug, Clone)]
pub enum Error {
    /// A ValueError/AnswerError-style message printed as `discover: {msg}`.
    Message(String),
    /// A LiveSourceError printed as `discover: {msg}. Nothing was written.`
    Live(String),
    /// A case that falls back to the Python CLI for an exact message.
    Fallback,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Message(m) | Error::Live(m) => f.write_str(m),
            Error::Fallback => f.write_str("fallback"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<std::io::Error> for Error {
    fn from(_err: std::io::Error) -> Self {
        Error::Fallback
    }
}
