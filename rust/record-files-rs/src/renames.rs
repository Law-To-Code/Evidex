//! Renamed rule id resolution mirroring src/evidex/renames.py.

use std::collections::HashSet;

use serde_json::Value;

pub fn resolve(report: &Value, rule_id: &str) -> (String, Option<Value>) {
    let rows: HashSet<String> = report
        .get("findings")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|f| f.get("rule_id").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if rows.contains(rule_id) {
        return (rule_id.to_string(), None);
    }
    let mut entry: Option<Value> = None;
    if let Some(renames) = report.get("renamed_rules").and_then(Value::as_array) {
        for r in renames {
            if r.get("from").and_then(Value::as_str) == Some(rule_id) {
                entry = Some(r.clone());
            }
        }
    }
    if let Some(e) = entry
        && let Some(to) = e.get("to").and_then(Value::as_str)
        && rows.contains(to)
    {
        return (to.to_string(), Some(e));
    }
    (rule_id.to_string(), None)
}
