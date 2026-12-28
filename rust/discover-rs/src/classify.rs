//! Port of `src/evidex/discover/classify.py`.

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::tokens;
use crate::model::{Collected, Column, Match};

pub(crate) const WEAK: &[&str] = &[
    "notes",
    "comments",
    "remarks",
    "feedback",
    "score",
    "rating",
    "location",
    "geo",
    "contact",
    "age",
    "grade",
    "experience",
    "references",
    "decision",
    "outcome",
    "tax",
    "belief",
    "faith",
    "orientation",
    "school",
    "cookie",
    "login",
    "sex",
    "lat",
    "lon",
    "lng",
    "tel",
    "zip",
    "city",
    "photo",
    "video",
];

pub(crate) const PEOPLE_TABLES: &[&str] = &[
    "candidate",
    "candidates",
    "applicant",
    "applicants",
    "employee",
    "employees",
    "user",
    "users",
    "customer",
    "customers",
    "person",
    "people",
    "persons",
    "member",
    "members",
    "contact",
    "contacts",
    "patient",
    "patients",
    "student",
    "students",
    "staff",
    "profile",
    "profiles",
    "account",
    "accounts",
];

pub(crate) const NOISY_ENTITIES: &[&str] = &["PERSON", "LOCATION", "NRP"];

pub(crate) fn contains(seq: &[String], pattern: &[&str]) -> bool {
    let n = pattern.len();
    if n == 0 || seq.len() < n {
        return false;
    }
    (0..=seq.len() - n).any(|i| {
        seq[i..i + n]
            .iter()
            .zip(pattern.iter())
            .all(|(a, b)| a == b)
    })
}

/// Return (category, confidence) pairs for a column, from its name and its table's name.
pub fn by_name(column: &Column) -> Vec<(String, String)> {
    let toks = tokens(&column.name);
    let mut best_len = 0usize;
    let mut best: Vec<(String, Vec<String>)> = Vec::new();
    for cat in core_data_rs::DATA_CATEGORIES {
        for pattern in cat.names {
            let pat: Vec<String> = pattern.iter().map(|s| (*s).to_string()).collect();
            if contains(&toks, pattern) {
                if pattern.len() > best_len {
                    best_len = pattern.len();
                    best = vec![(cat.id.to_string(), pat.clone())];
                } else if pattern.len() == best_len && best.iter().all(|(c, _)| c != cat.id) {
                    best.push((cat.id.to_string(), pat));
                }
            }
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (cat_id, pattern) in best {
        let weak = pattern.len() == 1 && WEAK.contains(&pattern[0].as_str());
        out.push((cat_id, if weak { "low" } else { "medium" }.to_string()));
    }
    if out.is_empty() && toks == vec!["name".to_string()] {
        let table_toks = tokens(&column.table);
        if table_toks
            .iter()
            .any(|t| PEOPLE_TABLES.contains(&t.as_str()))
        {
            out.push(("name".to_string(), "medium".to_string()));
        }
    }
    out
}

pub(crate) fn rank(conf: &str) -> i32 {
    match conf {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => 0,
    }
}

fn value_categories(hits: &BTreeMap<String, u64>, sampled: u64) -> Vec<(String, String)> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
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
        if rank(conf) > rank(out.get(*cat).map(String::as_str).unwrap_or("")) {
            out.insert((*cat).to_string(), conf.to_string());
        }
    }
    out.into_iter().collect()
}

pub fn classify(collected: &Collected) -> Vec<Match> {
    let mut matches = Vec::new();
    for col in &collected.columns {
        let named: BTreeMap<String, String> = by_name(col).into_iter().collect();
        let key = (col.table.clone(), col.name.clone());
        let empty = BTreeMap::new();
        let hits = collected.entity_hits.get(&key).unwrap_or(&empty);
        let sampled = collected.sampled.get(&key).copied().unwrap_or(0);
        let valued: BTreeMap<String, String> =
            value_categories(hits, sampled).into_iter().collect();
        let mut cats: BTreeSet<String> = BTreeSet::new();
        cats.extend(named.keys().cloned());
        cats.extend(valued.keys().cloned());
        for cat in cats {
            let (conf, basis) = match (named.get(&cat), valued.get(&cat)) {
                (Some(nc), Some(vc)) => (
                    if rank(vc) >= 2 {
                        vc.clone()
                    } else {
                        nc.clone()
                    },
                    "name+values",
                ),
                (Some(nc), None) => (nc.clone(), "name"),
                (None, Some(vc)) => (vc.clone(), "values"),
                (None, None) => continue,
            };
            matches.push(Match {
                category: cat,
                column: col.clone(),
                confidence: conf,
                basis: basis.to_string(),
            });
        }
    }
    matches
}

/// Columns no rule matched, leaving out keys and timestamps.
pub fn unclassified(collected: &Collected, matches: &[Match]) -> Vec<Column> {
    let hit: BTreeSet<(String, String, String)> = matches
        .iter()
        .map(|m| {
            (
                m.column.table.clone(),
                m.column.name.clone(),
                m.column.locator.clone(),
            )
        })
        .collect();
    let skip_tokens = [
        "id", "uuid", "created", "updated", "deleted", "at", "version", "pk", "fk",
    ];
    let mut out = Vec::new();
    for col in &collected.columns {
        if hit.contains(&(col.table.clone(), col.name.clone(), col.locator.clone())) {
            continue;
        }
        let toks = tokens(&col.name);
        if !toks.is_empty()
            && (matches!(toks.last().map(String::as_str), Some("id" | "uuid" | "pk"))
                || toks.iter().all(|t| skip_tokens.contains(&t.as_str())))
        {
            continue;
        }
        out.push(col.clone());
    }
    out
}
