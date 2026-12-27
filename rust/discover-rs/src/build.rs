//! Port of `src/evidex/discover/build.py`.

use std::collections::{BTreeSet, HashSet};

use serde_json::{Map, Value};

use crate::classify::{classify, unclassified};
use crate::ids::slug;
use crate::model::{Collected, Match};

pub const NOT_SEEN_ALWAYS: &[&str] = &[
    "data flows to outside services in code or network traffic (no code-flow or traffic collector yet)",
    "storage regions, encryption, backups and lifecycle rules in infrastructure code (no IaC collector yet)",
    "notices, consent boxes and rights links in the user interface (no UI capture yet)",
    "documents such as the privacy notice, records of processing, DPIA and contracts (not read yet)",
    "batch jobs, vendor-side processing, paper records and code outside the scanned paths",
];

pub fn scan_entry(
    reader: &str,
    unit: &str,
    read: &[String],
    held_something: &HashSet<String>,
    failed: usize,
) -> Value {
    let empty: Vec<String> = read
        .iter()
        .filter(|r| !held_something.contains(*r))
        .cloned()
        .collect();
    let mut m = Map::new();
    m.insert("reader".into(), Value::String(reader.to_string()));
    m.insert("unit".into(), Value::String(unit.to_string()));
    m.insert("read".into(), Value::from(read.len()));
    m.insert("held_nothing".into(), Value::from(empty.len()));
    m.insert(
        "held_nothing_examples".into(),
        Value::Array(
            empty
                .iter()
                .take(20)
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    m.insert("failed".into(), Value::from(failed));
    Value::Object(m)
}

fn locator_has_line(locator: &str) -> bool {
    match locator.rsplit_once(':') {
        Some((_, tail)) => !tail.is_empty() && tail.chars().all(|c| c.is_numeric()),
        None => false,
    }
}

pub fn build_inventory(
    system_name: &str,
    collected: &[Collected],
    scanned_on: Option<&str>,
    version: Option<&str>,
) -> Value {
    let mut stores: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut store_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut cats: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut cat_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut unclassified_cols: Vec<String> = Vec::new();
    let mut sampled_any = false;
    let mut classified: Vec<Vec<Match>> = Vec::new();

    for found in collected {
        if !store_index.contains_key(&found.store_id) {
            let mut prov = Map::new();
            prov.insert("source".into(), Value::String(found.source.clone()));
            prov.insert("locator".into(), Value::String(found.store_locator.clone()));
            prov.insert("collector".into(), Value::String(found.collector.clone()));
            prov.insert("confidence".into(), Value::String("medium".into()));
            prov.insert("confirmed_by".into(), Value::Null);
            let mut store = Map::new();
            store.insert("id".into(), Value::String(slug(&found.store_id)));
            store.insert("type".into(), Value::String(found.store_type.clone()));
            store.insert("region".into(), Value::Null);
            store.insert("encryption_at_rest".into(), Value::Null);
            store.insert("ttl_days".into(), Value::Null);
            store.insert("provenance".into(), Value::Object(prov));
            let idx = stores.len();
            stores.push((found.store_id.clone(), store));
            store_index.insert(found.store_id.clone(), idx);
        }
        let sidx = store_index[&found.store_id];
        let store = &mut stores[sidx].1;
        let is_rel = store.get("type").and_then(Value::as_str) == Some("relational_database");
        if is_rel && found.store_type != "relational_database" {
            store.insert("type".into(), Value::String(found.store_type.clone()));
        }
        if !found.sampled.is_empty() {
            sampled_any = true;
        }
        let matches = classify(found);
        for m in &matches {
            if !cat_index.contains_key(&m.category) {
                let mut cat = Map::new();
                cat.insert("id".into(), Value::String(m.category.clone()));
                cat.insert("stores".into(), Value::Array(Vec::new()));
                cat.insert("evidence".into(), Value::Array(Vec::new()));
                let idx = cats.len();
                cats.push((m.category.clone(), cat));
                cat_index.insert(m.category.clone(), idx);
            }
            let cidx = cat_index[&m.category];
            let store_id = stores[sidx]
                .1
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            {
                let cat = &mut cats[cidx].1;
                let store_list = cat.get_mut("stores").and_then(Value::as_array_mut).unwrap();
                if !store_list
                    .iter()
                    .any(|v| v.as_str() == Some(store_id.as_str()))
                {
                    store_list.push(Value::String(store_id));
                }
            }
            let locator = &m.column.locator;
            let where_ = if locator.contains(':') && !locator_has_line(locator) {
                locator.clone()
            } else {
                format!("{locator} ({}.{})", m.column.table, m.column.name)
            };
            let collector = if m.basis == "name" {
                found.collector.clone()
            } else {
                format!("{}+values", found.collector)
            };
            let mut ev = Map::new();
            ev.insert("source".into(), Value::String(m.column.source.clone()));
            ev.insert("locator".into(), Value::String(where_));
            ev.insert("collector".into(), Value::String(collector));
            ev.insert("confidence".into(), Value::String(m.confidence.clone()));
            ev.insert("confirmed_by".into(), Value::Null);
            cats[cidx]
                .1
                .get_mut("evidence")
                .and_then(Value::as_array_mut)
                .unwrap()
                .push(Value::Object(ev));
        }
        unclassified_cols.extend(
            unclassified(found, &matches)
                .into_iter()
                .map(|c| format!("{}.{}", c.table, c.name)),
        );
        classified.push(matches);
    }

    let mut system = Map::new();
    system.insert("name".into(), Value::String(system_name.to_string()));
    let scanned = match scanned_on {
        Some(s) => s.to_string(),
        None => record_files_rs::date::today().isoformat(),
    };
    system.insert("scanned_at".into(), Value::String(scanned));
    if let Some(v) = version {
        system.insert("version".into(), Value::String(v.to_string()));
    }
    let mut scope = Map::new();
    let repos: BTreeSet<String> = collected
        .iter()
        .filter(|f| !f.live)
        .map(|f| f.store_locator.clone())
        .collect();
    scope.insert(
        "repos".into(),
        Value::Array(repos.into_iter().map(Value::String).collect()),
    );
    let live: BTreeSet<String> = collected
        .iter()
        .filter(|f| f.live)
        .map(|f| f.store_locator.clone())
        .collect();
    if !live.is_empty() {
        scope.insert(
            "environments".into(),
            Value::Array(live.into_iter().map(Value::String).collect()),
        );
    }
    system.insert("scan_scope".into(), Value::Object(scope));

    let mut not_seen: Vec<Value> = Vec::new();
    if !sampled_any {
        not_seen.push(Value::String(
            "values stored in columns (no samples were read, so only column names were checked)"
                .into(),
        ));
    }
    not_seen.extend(NOT_SEEN_ALWAYS.iter().map(|s| Value::String((*s).into())));
    let mut failures: Vec<Value> = Vec::new();
    let mut scans: Vec<Value> = Vec::new();
    for (found, matches) in collected.iter().zip(classified.iter()) {
        for f in &found.failures {
            failures.push(f.to_value());
        }
        let mut unreadable_sorted = found.unreadable.clone();
        unreadable_sorted.sort();
        for t in &unreadable_sorted {
            let mut m = Map::new();
            m.insert("reader".into(), Value::String(found.collector.clone()));
            m.insert(
                "target".into(),
                Value::String(format!("{} (table {})", found.store_locator, t)),
            );
            m.insert("problem".into(), Value::String("could not be read".into()));
            failures.push(Value::Object(m));
        }
        not_seen.extend(found.not_seen.iter().map(|s| Value::String(s.clone())));
        not_seen.extend(
            found
                .failures
                .iter()
                .map(|f| Value::String(format!("a file a reader could not read: {}", f.target))),
        );
        let tables: Vec<String> = {
            let set: BTreeSet<String> = found.columns.iter().map(|c| c.table.clone()).collect();
            set.into_iter().collect()
        };
        let held: HashSet<String> = matches.iter().map(|m| m.column.table.clone()).collect();
        let mut scan = scan_entry(
            &found.collector,
            "tables",
            &tables,
            &held,
            found.unreadable.len() + found.failures.len(),
        );
        if let Some(obj) = scan.as_object_mut() {
            obj.insert("source".into(), Value::String(found.store_locator.clone()));
        }
        scans.push(scan);
        if !found.not_sampled.is_empty() {
            let cols = found.not_sampled.join("; ");
            not_seen.insert(
                0,
                Value::String(format!(
                    "values in columns of {} that could not be sampled: {cols}",
                    found.store_locator
                )),
            );
        }
        if !found.unreadable.is_empty() {
            let tables = unreadable_sorted.join(", ");
            not_seen.insert(
                0,
                Value::String(format!(
                    "tables in {} that could not be read: {tables}",
                    found.store_locator
                )),
            );
        }
    }

    let mut data_categories: Vec<Value> = cats.into_values_ordered();
    data_categories.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });
    let mut store_values: Vec<Value> = stores.into_iter().map(|(_, m)| Value::Object(m)).collect();
    store_values.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });

    let collectors_run: BTreeSet<String> = collected.iter().map(|f| f.collector.clone()).collect();
    let unclassified_set: BTreeSet<String> = unclassified_cols.into_iter().collect();
    let mut coverage = Map::new();
    coverage.insert(
        "collectors_run".into(),
        Value::Array(collectors_run.into_iter().map(Value::String).collect()),
    );
    coverage.insert(
        "columns_seen".into(),
        Value::from(collected.iter().map(|f| f.columns.len()).sum::<usize>()),
    );
    coverage.insert(
        "unclassified_columns".into(),
        Value::Array(unclassified_set.into_iter().map(Value::String).collect()),
    );
    coverage.insert("not_seen".into(), Value::Array(not_seen));
    coverage.insert("open_questions".into(), Value::Array(Vec::new()));
    coverage.insert("answered".into(), Value::Array(Vec::new()));
    coverage.insert("scans".into(), Value::Array(scans));
    coverage.insert("read_failures".into(), Value::Array(failures));

    let mut out = Map::new();
    out.insert("system".into(), Value::Object(system));
    out.insert("data_categories".into(), Value::Array(data_categories));
    out.insert("stores".into(), Value::Array(store_values));
    out.insert("coverage".into(), Value::Object(coverage));
    Value::Object(out)
}

trait IntoOrderedValues {
    fn into_values_ordered(self) -> Vec<Value>;
}

impl IntoOrderedValues for Vec<(String, Map<String, Value>)> {
    fn into_values_ordered(self) -> Vec<Value> {
        self.into_iter().map(|(_, m)| Value::Object(m)).collect()
    }
}
