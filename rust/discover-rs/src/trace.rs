//! Opt-in replayable classification trace sidecar (`matched_rule`, `decision_trace`, `versions`).
//!
//! Emits deterministic provenance sidecars without changing default `inventory.yaml` bytes.
//! Re-running discovery with pinned `versions` reproduces identical trace JSON bytes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::classify::{NOISY_ENTITIES, PEOPLE_TABLES, WEAK, contains, rank};
use crate::ids::tokens;
use crate::model::{Collected, Column, Match};

pub const TRACE_SCHEMA_VERSION: &str = "evidex-trace/1";

/// Pinned version metadata enabling deterministic replay verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceVersions {
    pub evidex_version: String,
    pub pack_sha256: Option<String>,
    pub classifier_catalog_version: String,
    pub schema_version: String,
}

impl TraceVersions {
    pub fn new(evidex_version: impl Into<String>, pack_sha256: Option<String>) -> Self {
        Self {
            evidex_version: evidex_version.into(),
            pack_sha256,
            classifier_catalog_version: classifier_catalog_digest(),
            schema_version: TRACE_SCHEMA_VERSION.to_string(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "evidex_version".into(),
            Value::String(self.evidex_version.clone()),
        );
        m.insert(
            "pack_sha256".into(),
            self.pack_sha256
                .as_deref()
                .map_or(Value::Null, |s| Value::String(s.to_string())),
        );
        m.insert(
            "classifier_catalog_version".into(),
            Value::String(self.classifier_catalog_version.clone()),
        );
        m.insert(
            "schema_version".into(),
            Value::String(self.schema_version.clone()),
        );
        Value::Object(m)
    }
}

/// Deterministic SHA-256 digest of the compiled classifier catalog (`DATA_CATEGORIES`,
/// `WEAK`, `PEOPLE_TABLES`, and `NOISY_ENTITIES`).
pub fn classifier_catalog_digest() -> String {
    let mut cats = Vec::new();
    for cat in core_data_rs::DATA_CATEGORIES {
        let mut m = Map::new();
        m.insert("id".into(), Value::String(cat.id.to_string()));
        m.insert(
            "names".into(),
            Value::Array(
                cat.names
                    .iter()
                    .map(|p| {
                        Value::Array(p.iter().map(|s| Value::String((*s).to_string())).collect())
                    })
                    .collect(),
            ),
        );
        m.insert(
            "entities".into(),
            Value::Array(
                cat.entities
                    .iter()
                    .map(|s| Value::String((*s).to_string()))
                    .collect(),
            ),
        );
        cats.push(Value::Object(m));
    }
    let mut doc = Map::new();
    doc.insert("categories".into(), Value::Array(cats));
    doc.insert(
        "weak".into(),
        Value::Array(WEAK.iter().map(|s| Value::String((*s).into())).collect()),
    );
    doc.insert(
        "people_tables".into(),
        Value::Array(
            PEOPLE_TABLES
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );
    doc.insert(
        "noisy_entities".into(),
        Value::Array(
            NOISY_ENTITIES
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );
    record_files_rs::canon::sha256_of(&Value::Object(doc))
}

/// One replayable classification decision record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    pub store_id: String,
    pub table: String,
    pub column: String,
    pub locator: String,
    pub category: String,
    pub confidence: String,
    pub basis: String,
    pub matched_rule: String,
    pub decision_trace: Vec<String>,
}

impl TraceEntry {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("store_id".into(), Value::String(self.store_id.clone()));
        m.insert("table".into(), Value::String(self.table.clone()));
        m.insert("column".into(), Value::String(self.column.clone()));
        m.insert("locator".into(), Value::String(self.locator.clone()));
        m.insert("category".into(), Value::String(self.category.clone()));
        m.insert("confidence".into(), Value::String(self.confidence.clone()));
        m.insert("basis".into(), Value::String(self.basis.clone()));
        m.insert(
            "matched_rule".into(),
            Value::String(self.matched_rule.clone()),
        );
        m.insert(
            "decision_trace".into(),
            Value::Array(
                self.decision_trace
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        Value::Object(m)
    }
}

pub(crate) fn by_name_with_trace(column: &Column) -> Vec<(String, String, String, Vec<String>)> {
    let toks = tokens(&column.name);
    let mut best_len = 0usize;
    let mut best: Vec<(String, Vec<String>)> = Vec::new();
    for cat in core_data_rs::DATA_CATEGORIES {
        for pattern in cat.names {
            let pat: Vec<String> = pattern.iter().map(|s| (*s).to_string()).collect();
            if contains(&toks, pattern) {
                if pattern.len() > best_len {
                    best_len = pattern.len();
                    best = vec![(cat.id.to_string(), pat)];
                } else if pattern.len() == best_len && best.iter().all(|(c, _)| c != cat.id) {
                    best.push((cat.id.to_string(), pat));
                }
            }
        }
    }
    let mut out = Vec::new();
    for (cat_id, pattern) in best {
        let weak = pattern.len() == 1 && WEAK.contains(&pattern[0].as_str());
        let conf = if weak { "low" } else { "medium" };
        let rule = format!("name:{cat_id}:{}", pattern.join("_"));
        let steps = vec![
            format!("tokens=[{}]", toks.join(",")),
            format!("name_match={cat_id}:{conf} (weak={weak})"),
        ];
        out.push((cat_id, conf.to_string(), rule, steps));
    }
    if out.is_empty() && toks == vec!["name".to_string()] {
        let table_toks = tokens(&column.table);
        if table_toks
            .iter()
            .any(|t| PEOPLE_TABLES.contains(&t.as_str()))
        {
            let steps = vec![
                format!("tokens=[{}]", toks.join(",")),
                format!("people_table_match=name:medium (table={})", column.table),
            ];
            out.push((
                "name".to_string(),
                "medium".to_string(),
                "name:people_table:name".to_string(),
                steps,
            ));
        }
    }
    out
}

pub(crate) fn value_categories_with_trace(
    hits: &BTreeMap<String, u64>,
    sampled: u64,
) -> Vec<(String, String, Vec<String>, Vec<String>)> {
    let mut out: BTreeMap<String, (String, BTreeSet<String>, Vec<String>)> = BTreeMap::new();
    let mut entity_to_cat: BTreeMap<&str, &str> = BTreeMap::new();
    for cat in core_data_rs::DATA_CATEGORIES {
        for entity in cat.entities {
            entity_to_cat.insert(entity, cat.id);
        }
    }
    for (entity, count) in hits {
        let Some(cat) = entity_to_cat.get(entity.as_str()) else {
            continue;
        };
        if sampled == 0 {
            continue;
        }
        let share = (*count as f64) / (sampled as f64);
        if NOISY_ENTITIES.contains(&entity.as_str()) && share < 0.5 {
            continue;
        }
        let conf = if share >= 0.5 {
            "high"
        } else if share >= 0.1 {
            "medium"
        } else {
            "low"
        };
        let step = format!("value_hit={entity}:{count}/{sampled}->{conf}");
        let entry = out
            .entry((*cat).to_string())
            .or_insert_with(|| (String::new(), BTreeSet::new(), Vec::new()));
        entry.1.insert(entity.clone());
        entry.2.push(step);
        if rank(conf) > rank(&entry.0) {
            entry.0 = conf.to_string();
        }
    }
    out.into_iter()
        .map(|(cat, (conf, ents, steps))| (cat, conf, ents.into_iter().collect(), steps))
        .collect()
}

/// Runs classification mirroring `classify::classify` and returns deterministic replay traces.
pub fn classify_with_trace(collected: &Collected) -> (Vec<Match>, Vec<TraceEntry>) {
    let mut matches = Vec::new();
    let mut traces = Vec::new();
    for col in &collected.columns {
        let named_raw = by_name_with_trace(col);
        let named: BTreeMap<String, (String, String, Vec<String>)> = named_raw
            .into_iter()
            .map(|(c, conf, rule, steps)| (c, (conf, rule, steps)))
            .collect();
        let key = (col.table.clone(), col.name.clone());
        let empty = BTreeMap::new();
        let hits = collected.entity_hits.get(&key).unwrap_or(&empty);
        let sampled = collected.sampled.get(&key).copied().unwrap_or(0);
        let valued: BTreeMap<String, (String, Vec<String>, Vec<String>)> =
            value_categories_with_trace(hits, sampled)
                .into_iter()
                .map(|(c, conf, ents, steps)| (c, (conf, ents, steps)))
                .collect();
        let mut cats: BTreeSet<String> = BTreeSet::new();
        cats.extend(named.keys().cloned());
        cats.extend(valued.keys().cloned());
        for cat in cats {
            let (conf, basis, matched_rule, mut steps) = match (named.get(&cat), valued.get(&cat)) {
                (Some((nc, nrule, nsteps)), Some((vc, vents, vsteps))) => {
                    let chosen = if rank(vc) >= 2 {
                        vc.clone()
                    } else {
                        nc.clone()
                    };
                    let mut s = nsteps.clone();
                    s.extend(vsteps.iter().cloned());
                    (
                        chosen,
                        "name+values",
                        format!("{nrule}+values:{}", vents.join("+")),
                        s,
                    )
                }
                (Some((nc, nrule, nsteps)), None) => {
                    let mut s = nsteps.clone();
                    s.push(format!("values_sampled={sampled}"));
                    (nc.clone(), "name", nrule.clone(), s)
                }
                (None, Some((vc, vents, vsteps))) => (
                    vc.clone(),
                    "values",
                    format!("values:{cat}:{}", vents.join("+")),
                    vsteps.clone(),
                ),
                (None, None) => continue,
            };
            steps.push(format!("winner={cat}:{conf} via {basis}"));
            matches.push(Match {
                category: cat.clone(),
                column: col.clone(),
                confidence: conf.clone(),
                basis: basis.to_string(),
            });
            traces.push(TraceEntry {
                store_id: crate::ids::slug(&collected.store_id),
                table: col.table.clone(),
                column: col.name.clone(),
                locator: col.locator.clone(),
                category: cat,
                confidence: conf,
                basis: basis.to_string(),
                matched_rule,
                decision_trace: steps,
            });
        }
    }
    traces.sort_by(|a, b| trace_sort_key(a).cmp(&trace_sort_key(b)));
    (matches, traces)
}

fn trace_sort_key(e: &TraceEntry) -> (&str, &str, &str, &str, &str, &str, &str, &str, &[String]) {
    (
        e.store_id.as_str(),
        e.table.as_str(),
        e.column.as_str(),
        e.locator.as_str(),
        e.category.as_str(),
        e.confidence.as_str(),
        e.basis.as_str(),
        e.matched_rule.as_str(),
        e.decision_trace.as_slice(),
    )
}

/// Builds a canonical, deterministic `evidex-trace/1` JSON sidecar across all collected sources.
pub fn build_trace_document(collected: &[Collected], versions: &TraceVersions) -> Value {
    let mut all_traces = Vec::new();
    for c in collected {
        let (_, traces) = classify_with_trace(c);
        all_traces.extend(traces);
    }
    all_traces.sort_by(|a, b| trace_sort_key(a).cmp(&trace_sort_key(b)));
    let mut doc = Map::new();
    doc.insert("format".into(), Value::String(TRACE_SCHEMA_VERSION.into()));
    doc.insert(
        "notice".into(),
        Value::String(
            "Replayable classification trace for human review; not legal advice or a compliance guarantee."
                .into(),
        ),
    );
    doc.insert("versions".into(), versions.to_json());
    doc.insert(
        "entries".into(),
        Value::Array(all_traces.iter().map(TraceEntry::to_json).collect()),
    );
    Value::Object(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::classify;

    #[test]
    fn trace_matches_classify_and_replays_deterministically() {
        let mut c = Collected::new("pg", "relational_database", "schema.sql", "ddl", "sql-ddl");
        c.columns.push(Column::new(
            "candidates",
            "email",
            "text",
            "schema.sql:2",
            "ddl",
            "sql-ddl",
            "pg",
        ));
        c.columns.push(Column::new(
            "candidates",
            "name",
            "text",
            "schema.sql:3",
            "ddl",
            "sql-ddl",
            "pg",
        ));
        c.columns.push(Column::new(
            "candidates",
            "notes",
            "text",
            "schema.sql:4",
            "ddl",
            "sql-ddl",
            "pg",
        ));
        c.columns.push(Column::new(
            "candidates",
            "extra",
            "text",
            "schema.sql:5",
            "ddl",
            "sql-ddl",
            "pg",
        ));
        // name+values (high share upgrades confidence)
        c.sampled.insert(("candidates".into(), "email".into()), 10);
        c.entity_hits
            .entry(("candidates".into(), "email".into()))
            .or_default()
            .insert("EMAIL_ADDRESS".into(), 8);
        // noisy entity below 50% share dropped
        c.sampled.insert(("candidates".into(), "notes".into()), 10);
        c.entity_hits
            .entry(("candidates".into(), "notes".into()))
            .or_default()
            .insert("PERSON".into(), 2);
        // values-only match
        c.sampled.insert(("candidates".into(), "extra".into()), 10);
        c.entity_hits
            .entry(("candidates".into(), "extra".into()))
            .or_default()
            .insert("PHONE_NUMBER".into(), 3);
        let plain = classify(&c);
        let (traced, entries) = classify_with_trace(&c);
        assert_eq!(plain.len(), traced.len());
        for (a, b) in plain.iter().zip(traced.iter()) {
            assert_eq!(a.category, b.category);
            assert_eq!(a.confidence, b.confidence);
            assert_eq!(a.basis, b.basis);
        }
        assert!(
            entries
                .iter()
                .any(|e| e.matched_rule == "name:people_table:name")
        );
        assert!(entries.iter().any(|e| {
            e.matched_rule == "name:contact_details:email+values:EMAIL_ADDRESS"
                && e.confidence == "high"
                && e.basis == "name+values"
        }));
        assert!(entries.iter().any(
            |e| e.matched_rule == "values:contact_details:PHONE_NUMBER" && e.basis == "values"
        ));
        assert!(
            !entries
                .iter()
                .any(|e| e.column == "notes" && e.basis.contains("values"))
        );

        let v = TraceVersions::new("0.1.0", Some("sha256:abc".into()));
        let d1 = build_trace_document(&[c.clone()], &v);
        let d2 = build_trace_document(&[c], &v);
        assert_eq!(
            yaml_rs::py::canonical_bytes(&d1),
            yaml_rs::py::canonical_bytes(&d2)
        );
        assert_eq!(d1["versions"]["schema_version"], "evidex-trace/1");
        assert!(
            d1["versions"]["classifier_catalog_version"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
    }

    #[test]
    fn classify_and_trace_parity_across_edge_cases() {
        use crate::classify::by_name;

        let col = |table: &str, name: &str, loc: &str| {
            Column::new(table, name, "text", loc, "ddl", "sql-ddl", "pg")
        };

        // Weak single-token match vs multi-token longest match
        let weak_col = col("candidates", "notes", "s.sql:1");
        assert_eq!(
            by_name(&weak_col),
            vec![("interview_notes".into(), "low".into())]
        );
        let long_col = col("candidates", "interview_notes", "s.sql:2");
        assert_eq!(
            by_name(&long_col),
            vec![("interview_notes".into(), "medium".into())]
        );

        // PEOPLE_TABLES `name` vs non-people table `name`
        let people_name = col("candidates", "name", "s.sql:3");
        assert_eq!(
            by_name(&people_name),
            vec![("name".into(), "medium".into())]
        );
        let other_name = col("widgets", "name", "s.sql:4");
        assert!(by_name(&other_name).is_empty());

        // Tie ordering across two categories matching single-token patterns
        let tie_col = col("candidates", "dob_email", "s.sql:5");
        let tie_plain = by_name(&tie_col);
        let tie_traced = by_name_with_trace(&tie_col);
        assert_eq!(tie_plain.len(), 2);
        assert_eq!(tie_plain[0], ("contact_details".into(), "medium".into()));
        assert_eq!(tie_plain[1], ("date_of_birth".into(), "medium".into()));
        assert_eq!(
            tie_plain,
            tie_traced
                .iter()
                .map(|(cat, conf, _, _)| (cat.clone(), conf.clone()))
                .collect::<Vec<_>>()
        );

        // Full classify vs classify_with_trace parity including noisy entity below & above 0.5
        let mut c = Collected::new("pg", "relational_database", "s.sql", "ddl", "sql-ddl");
        c.columns.extend([
            tie_col,
            weak_col,
            long_col,
            people_name,
            other_name,
            col("misc", "noisy_below", "s.sql:6"),
            col("misc", "noisy_equal", "s.sql:7"),
            col("misc", "noisy_above", "s.sql:8"),
        ]);
        c.sampled.insert(("misc".into(), "noisy_below".into()), 10);
        c.entity_hits
            .entry(("misc".into(), "noisy_below".into()))
            .or_default()
            .insert("PERSON".into(), 4);
        c.sampled.insert(("misc".into(), "noisy_equal".into()), 10);
        c.entity_hits
            .entry(("misc".into(), "noisy_equal".into()))
            .or_default()
            .insert("PERSON".into(), 5);
        c.sampled.insert(("misc".into(), "noisy_above".into()), 10);
        c.entity_hits
            .entry(("misc".into(), "noisy_above".into()))
            .or_default()
            .insert("LOCATION".into(), 7);

        let plain = classify(&c);
        let (traced, entries) = classify_with_trace(&c);
        assert_eq!(plain.len(), traced.len());
        for (a, b) in plain.iter().zip(traced.iter()) {
            assert_eq!(a.column.table, b.column.table);
            assert_eq!(a.column.name, b.column.name);
            assert_eq!(a.category, b.category);
            assert_eq!(a.confidence, b.confidence);
            assert_eq!(a.basis, b.basis);
        }
        assert!(!entries.iter().any(|e| e.column == "noisy_below"));
        assert!(
            entries.iter().any(|e| e.column == "noisy_equal"
                && e.category == "name"
                && e.confidence == "high")
        );
        assert!(
            entries
                .iter()
                .any(|e| e.column == "noisy_above" && e.confidence == "high")
        );

        // Verify entries are sorted by trace_sort_key
        let mut sorted = entries.clone();
        sorted.sort_by(|a, b| trace_sort_key(a).cmp(&trace_sort_key(b)));
        assert_eq!(entries, sorted);
    }
}
