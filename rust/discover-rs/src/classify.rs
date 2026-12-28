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
    crate::trace::by_name_with_trace(column)
        .into_iter()
        .map(|(cat, conf, _, _)| (cat, conf))
        .collect()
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
    crate::trace::value_categories_with_trace(hits, sampled)
        .into_iter()
        .map(|(cat, conf, _, _)| (cat, conf))
        .collect()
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
