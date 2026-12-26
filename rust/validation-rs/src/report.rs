//! Pure-Rust validator for Evidex JSON reports (mirrors `src/evidex/report/__init__.py`
//! and `src/evidex/schemas/report.schema.json`).

use serde_json::{Map, Value};

const READING_RULES: &[&str] = &[
    "This report is evidence for a person to review. It is not legal advice.",
    "Passed means the tool found evidence that the control is in place. It does not prove that the system complies with the law.",
    "Needs review is a question for a lawyer or privacy officer to answer. It is not a softer kind of failure.",
    "If a rule pack has not been checked by a lawyer, or a quote from the law has not been checked against the official text, the row says so.",
];

const CITATION_STATUSES: &[&str] = &[
    "official_text",
    "unofficial_translation",
    "text_extraction",
    "unverified",
];

fn has_only_keys(obj: &Map<String, Value>, allowed: &[&str]) -> bool {
    obj.keys().all(|k| allowed.contains(&k.as_str()))
}

fn is_str(v: Option<&Value>) -> bool {
    v.is_some_and(Value::is_string)
}

fn is_non_empty_str(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}

fn is_opt_str_or_null(obj: &Map<String, Value>, key: &str) -> bool {
    matches!(obj.get(key), None | Some(Value::Null | Value::String(_)))
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = &s[r];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse::<u32>().ok()
        } else {
            None
        }
    };
    let (Some(y), Some(m), Some(d)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    if y < 1 || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    d <= max_d
}

fn is_hex_pattern(s: &str, prefix: &str, hex_len: usize) -> bool {
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    rest.len() == hex_len
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_currency(v: &Value) -> bool {
    let Some(c) = v.as_object() else {
        return false;
    };
    if !has_only_keys(
        c,
        &[
            "status",
            "checked_on",
            "newest_source_read_on",
            "max_source_age_days",
            "warnings",
        ],
    ) {
        return false;
    }
    if !matches!(
        c.get("status").and_then(Value::as_str),
        Some("current" | "notice" | "out_of_date")
    ) {
        return false;
    }
    if !c
        .get("checked_on")
        .and_then(Value::as_str)
        .is_some_and(is_iso_date)
    {
        return false;
    }
    match c.get("newest_source_read_on") {
        Some(Value::Null) => {}
        Some(Value::String(s)) if is_iso_date(s) => {}
        _ => return false,
    }
    if !c
        .get("max_source_age_days")
        .and_then(Value::as_i64)
        .is_some_and(|n| n >= 1)
    {
        return false;
    }
    let Some(warnings) = c.get("warnings").and_then(Value::as_array) else {
        return false;
    };
    warnings.iter().all(|w| {
        w.as_object().is_some_and(|wo| {
            has_only_keys(wo, &["level", "code", "message"])
                && matches!(
                    wo.get("level").and_then(Value::as_str),
                    Some("notice" | "out_of_date")
                )
                && is_str(wo.get("code"))
                && is_non_empty_str(wo.get("message"))
        })
    })
}

fn valid_card(v: &Value) -> bool {
    let Some(c) = v.as_object() else {
        return false;
    };
    if !has_only_keys(
        c,
        &[
            "language",
            "plain_english",
            "why_it_matters",
            "what_to_do",
            "effort",
            "misconceptions",
            "written_by",
            "reviewed_by",
            "reviewed_on",
        ],
    ) {
        return false;
    }
    let Some(lang) = c.get("language").and_then(Value::as_str) else {
        return false;
    };
    if !valid_bcp47(lang)
        || !is_non_empty_str(c.get("plain_english"))
        || !is_non_empty_str(c.get("why_it_matters"))
        || !is_non_empty_str(c.get("written_by"))
    {
        return false;
    }
    let Some(wtd) = c.get("what_to_do").and_then(Value::as_array) else {
        return false;
    };
    if wtd.is_empty() || !wtd.iter().all(|x| is_non_empty_str(Some(x))) {
        return false;
    }
    let Some(misc) = c.get("misconceptions").and_then(Value::as_array) else {
        return false;
    };
    if !misc.iter().all(|x| is_non_empty_str(Some(x))) {
        return false;
    }
    let Some(eff) = c.get("effort").and_then(Value::as_object) else {
        return false;
    };
    if !has_only_keys(eff, &["size", "note"])
        || !matches!(
            eff.get("size").and_then(Value::as_str),
            Some("small" | "medium" | "large")
        )
        || !is_str(eff.get("note"))
    {
        return false;
    }
    if !matches!(
        c.get("reviewed_by"),
        Some(Value::Null) | Some(Value::String(_))
    ) {
        return false;
    }
    match c.get("reviewed_on") {
        Some(Value::Null) => true,
        Some(Value::String(s)) => is_iso_date(s),
        _ => false,
    }
}

fn valid_bcp47(lang: &str) -> bool {
    let mut parts = lang.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if !(2..=3).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    parts.all(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn valid_accepted_risk(v: &Value) -> bool {
    let Some(a) = v.as_object() else {
        return false;
    };
    has_only_keys(
        a,
        &[
            "status",
            "record",
            "accepted_by",
            "role",
            "reason",
            "accepted_on",
            "review_by",
            "note",
        ],
    ) && matches!(
        a.get("status").and_then(Value::as_str),
        Some("accepted" | "expired" | "lapsed" | "not_yet_given")
    ) && is_str(a.get("record"))
        && is_non_empty_str(a.get("accepted_by"))
        && is_non_empty_str(a.get("role"))
        && is_non_empty_str(a.get("reason"))
        && a.get("accepted_on")
            .and_then(Value::as_str)
            .is_some_and(is_iso_date)
        && a.get("review_by")
            .and_then(Value::as_str)
            .is_some_and(is_iso_date)
        && is_non_empty_str(a.get("note"))
}

fn valid_renamed_rules(v: &Value) -> bool {
    let Some(list) = v.as_array() else {
        return false;
    };
    list.iter().all(|entry| {
        let Some(o) = entry.as_object() else {
            return false;
        };
        has_only_keys(o, &["law", "from", "to", "date", "reason"])
            && is_str(o.get("law"))
            && is_str(o.get("from"))
            && is_str(o.get("to"))
            && o.get("date")
                .and_then(Value::as_str)
                .is_some_and(is_iso_date)
            && o.get("reason").is_none_or(Value::is_string)
    })
}

fn valid_risk_acceptances(v: &Value) -> bool {
    let Some(list) = v.as_array() else {
        return false;
    };
    list.iter().all(|entry| {
        let Some(o) = entry.as_object() else {
            return false;
        };
        has_only_keys(
            o,
            &[
                "record",
                "rule_id",
                "finding_id",
                "renamed_to",
                "status",
                "review_by",
                "note",
            ],
        ) && is_str(o.get("record"))
            && is_str(o.get("rule_id"))
            && matches!(
                o.get("finding_id"),
                None | Some(Value::Null) | Some(Value::String(_))
            )
            && o.get("renamed_to").is_none_or(Value::is_string)
            && matches!(
                o.get("status").and_then(Value::as_str),
                Some(
                    "accepted"
                        | "expired"
                        | "lapsed"
                        | "not_yet_given"
                        | "not_needed"
                        | "no_such_rule"
                        | "duplicate"
                )
            )
            && o.get("review_by")
                .is_none_or(|d| d.as_str().is_some_and(is_iso_date))
            && is_non_empty_str(o.get("note"))
    })
}

fn valid_explanations(v: &Value) -> bool {
    let Some(arr) = v.as_array() else {
        return false;
    };
    arr.iter().all(|item| {
        let Some(o) = item.as_object() else {
            return false;
        };
        has_only_keys(o, &["language", "written_by", "claims"])
            && is_str(o.get("language"))
            && is_non_empty_str(o.get("written_by"))
            && o.get("claims")
                .and_then(Value::as_array)
                .is_some_and(|claims| {
                    !claims.is_empty()
                        && claims.iter().all(|c| {
                            let Some(co) = c.as_object() else {
                                return false;
                            };
                            has_only_keys(co, &["text", "cites"])
                                && is_non_empty_str(co.get("text"))
                                && co
                                    .get("cites")
                                    .and_then(Value::as_array)
                                    .is_some_and(|cites| {
                                        !cites.is_empty()
                                            && cites.iter().all(|ct| {
                                                let Some(cto) = ct.as_object() else {
                                                    return false;
                                                };
                                                has_only_keys(cto, &["ref", "quote"])
                                                    && is_str(cto.get("ref"))
                                                    && is_non_empty_str(cto.get("quote"))
                                            })
                                    })
                        })
                })
    })
}

fn valid_imported_finding(v: &Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    has_only_keys(
        o,
        &[
            "id",
            "tool",
            "tool_rule",
            "message",
            "location",
            "level",
            "linked_by",
            "role",
            "linked_on",
            "note",
            "failure_mode",
            "introducing_commit",
            "skeptic_note",
            "in_last_import",
        ],
    ) && o
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| is_hex_pattern(s, "imp-", 16))
        && is_str(o.get("tool"))
        && is_str(o.get("tool_rule"))
        && o.get("message").is_none_or(Value::is_string)
        && o.get("location").is_none_or(Value::is_string)
        && o.get("level").is_none_or(Value::is_string)
        && is_str(o.get("linked_by"))
        && is_str(o.get("role"))
        && o.get("linked_on")
            .and_then(Value::as_str)
            .is_some_and(is_iso_date)
        && o.get("note").is_none_or(Value::is_string)
        && o.get("failure_mode")
            .is_none_or(|x| x.as_str().is_some_and(|s| s.chars().count() <= 120))
        && o.get("introducing_commit")
            .is_none_or(|x| x.as_str().is_some_and(|s| s.chars().count() <= 64))
        && o.get("skeptic_note")
            .is_none_or(|x| x.as_str().is_some_and(|s| s.chars().count() <= 500))
        && o.get("in_last_import").is_some_and(Value::is_boolean)
}

fn valid_finding(f: &Map<String, Value>) -> bool {
    if let Some(ex) = f.get("explanations")
        && !valid_explanations(ex)
    {
        return false;
    }
    if let Some(si) = f.get("supporting_imports")
        && !si
            .as_array()
            .is_some_and(|a| a.iter().all(valid_imported_finding))
    {
        return false;
    }
    for key in ["rule_id", "law", "article", "core_obligation"] {
        if !is_str(f.get(key)) {
            return false;
        }
    }
    let Some(result) = f.get("result").and_then(Value::as_str) else {
        return false;
    };
    if !core_data_rs::RESULTS.contains(&result) {
        return false;
    }
    let Some(cit) = f.get("citation_status").and_then(Value::as_str) else {
        return false;
    };
    if !CITATION_STATUSES.contains(&cit) {
        return false;
    }
    if !f.get("pack_signed_off").is_some_and(Value::is_boolean) {
        return false;
    }
    let Some(ev) = f.get("evidence").and_then(Value::as_array) else {
        return false;
    };
    if !ev.iter().all(|e| {
        e.as_object().is_some_and(|eo| {
            is_str(eo.get("locator"))
                && eo.get("fact_id").is_none_or(Value::is_string)
                && eo.get("excerpt").is_none_or(Value::is_string)
                && eo.get("confirmed_by").is_none_or(Value::is_string)
        })
    }) {
        return false;
    }
    if !is_opt_str_or_null(f, "gap")
        || !is_opt_str_or_null(f, "review_question")
        || !is_opt_str_or_null(f, "not_applicable_reason")
        || !is_opt_str_or_null(f, "coverage_note")
    {
        return false;
    }
    match result {
        "passed" if ev.is_empty() => return false,
        "failed" if !is_non_empty_str(f.get("gap")) => return false,
        "needs_review" if !is_non_empty_str(f.get("review_question")) => return false,
        "not_applicable" if !is_non_empty_str(f.get("not_applicable_reason")) => return false,
        _ => {}
    }
    if let Some(rr) = f.get("review_reasons")
        && !rr
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string))
    {
        return false;
    }
    if let Some(na) = f.get("not_assessed")
        && !na.as_array().is_some_and(|a| {
            a.iter().all(|x| {
                x.as_str().is_some_and(|s| {
                    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                })
            })
        })
    {
        return false;
    }
    if let Some(cards) = f.get("cards")
        && !cards.as_array().is_some_and(|a| a.iter().all(valid_card))
    {
        return false;
    }
    if let Some(fid) = f.get("finding_id")
        && !fid.as_str().is_some_and(|s| is_hex_pattern(s, "f-", 16))
    {
        return false;
    }
    if let Some(fp) = f.get("facts_fingerprint")
        && !fp
            .as_str()
            .is_some_and(|s| is_hex_pattern(s, "sha256:", 64))
    {
        return false;
    }
    if let Some(acc) = f.get("accepted_risk")
        && !valid_accepted_risk(acc)
    {
        return false;
    }
    if let Some(checks) = f.get("checks")
        && !checks.as_array().is_some_and(|a| {
            a.iter().all(|c| {
                c.as_object().is_some_and(|co| {
                    is_str(co.get("id"))
                        && matches!(
                            co.get("outcome").and_then(Value::as_str),
                            Some("found" | "missing" | "unclear" | "not_run")
                        )
                })
            })
        })
    {
        return false;
    }
    if let Some(cps) = f.get("counterparts")
        && !cps.as_array().is_some_and(|a| {
            a.iter().all(|c| {
                c.as_object().is_some_and(|co| {
                    is_str(co.get("law"))
                        && is_opt_str_or_null(co, "article")
                        && matches!(
                            co.get("relationship").and_then(Value::as_str),
                            Some(
                                "equivalent"
                                    | "related"
                                    | "intersects"
                                    | "subset"
                                    | "superset"
                                    | "stricter"
                                    | "less_strict"
                                    | "no_counterpart"
                            )
                        )
                        && matches!(
                            co.get("confidence").and_then(Value::as_str),
                            Some("high" | "medium" | "low")
                        )
                        && co.get("reviewed").is_some_and(Value::is_boolean)
                        && is_str(co.get("text"))
                })
            })
        })
    {
        return false;
    }
    if let Some(ad) = f.get("against_draft")
        && !ad.is_boolean()
    {
        return false;
    }
    true
}

fn is_non_neg_int(v: Option<&Value>) -> bool {
    v.and_then(Value::as_u64).is_some()
}

fn is_int(v: Option<&Value>) -> bool {
    v.is_some_and(|x| x.is_i64() || x.is_u64())
}

fn is_opt_int_or_null(obj: &Map<String, Value>, key: &str) -> bool {
    matches!(obj.get(key), None | Some(Value::Null)) || is_int(obj.get(key))
}

fn is_opt_non_neg_int_or_null(obj: &Map<String, Value>, key: &str) -> bool {
    matches!(obj.get(key), None | Some(Value::Null)) || is_non_neg_int(obj.get(key))
}

fn is_opt_date_or_null(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => is_iso_date(s),
        _ => false,
    }
}

fn valid_signoffs(v: &Value) -> bool {
    v.as_array().is_some_and(|arr| {
        arr.iter().all(|item| {
            let Some(o) = item.as_object() else {
                return false;
            };
            has_only_keys(
                o,
                &[
                    "kind",
                    "title",
                    "subject_sha256",
                    "state",
                    "steps",
                    "decided",
                    "people",
                    "text",
                ],
            ) && matches!(
                o.get("kind").and_then(Value::as_str),
                Some("rule_pack" | "impact_assessment" | "other")
            ) && is_str(o.get("title"))
                && o.get("subject_sha256")
                    .and_then(Value::as_str)
                    .is_some_and(|s| is_hex_pattern(s, "sha256:", 64))
                && matches!(
                    o.get("state").and_then(Value::as_str),
                    Some(
                        "approved"
                            | "rejected"
                            | "not_approved"
                            | "in_progress"
                            | "subject_changed"
                            | "subject_missing"
                    )
                )
                && o.get("steps")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n >= 2)
                && is_non_neg_int(o.get("decided"))
                && o.get("people")
                    .and_then(Value::as_array)
                    .is_some_and(|p| p.iter().all(Value::is_string))
                && is_str(o.get("text"))
        })
    })
}

fn valid_periodic_duties(v: &Value) -> bool {
    v.as_array().is_some_and(|arr| {
        arr.iter().all(|item| {
            let Some(o) = item.as_object() else {
                return false;
            };
            has_only_keys(
                o,
                &[
                    "id",
                    "title",
                    "every_days",
                    "basis",
                    "law",
                    "article",
                    "owner",
                    "state",
                    "acts_counted",
                    "left_out_no_person",
                    "left_out_after_check_date",
                    "checked_on",
                    "last_done",
                    "next_due",
                    "longest_gap_days",
                    "text",
                ],
            ) && is_str(o.get("id"))
                && is_str(o.get("title"))
                && o.get("every_days")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n >= 1)
                && o.get("basis").is_none_or(Value::is_string)
                && is_opt_str_or_null(o, "law")
                && is_opt_str_or_null(o, "article")
                && is_opt_str_or_null(o, "owner")
                && matches!(
                    o.get("state").and_then(Value::as_str),
                    Some("on_time" | "gapped" | "overdue" | "unknown")
                )
                && o.get("acts_counted").is_none_or(Value::is_u64)
                && o.get("left_out_no_person").is_none_or(Value::is_u64)
                && o.get("left_out_after_check_date").is_none_or(Value::is_u64)
                && o.get("checked_on")
                    .and_then(Value::as_str)
                    .is_some_and(is_iso_date)
                && is_opt_date_or_null(o, "last_done")
                && is_opt_date_or_null(o, "next_due")
                && is_opt_int_or_null(o, "longest_gap_days")
                && is_str(o.get("text"))
        })
    })
}

fn valid_retention_schedule(v: &Value) -> bool {
    v.as_array().is_some_and(|arr| {
        arr.iter().all(|item| {
            let Some(o) = item.as_object() else {
                return false;
            };
            has_only_keys(
                o,
                &[
                    "category",
                    "store",
                    "state",
                    "period_days",
                    "starts",
                    "ttl_days",
                    "lock",
                    "lock_days",
                    "erasure_conflict",
                    "exceptions_named",
                    "confirmed",
                    "text",
                ],
            ) && is_str(o.get("category"))
                && is_opt_str_or_null(o, "store")
                && matches!(
                    o.get("state").and_then(Value::as_str),
                    Some(
                        "matches"
                            | "expiry_longer"
                            | "expiry_shorter"
                            | "no_expiry_seen"
                            | "different_start"
                            | "not_scheduled"
                            | "not_in_inventory"
                    )
                )
                && is_opt_non_neg_int_or_null(o, "period_days")
                && o.get("starts").is_none_or(Value::is_string)
                && is_opt_int_or_null(o, "ttl_days")
                && matches!(o.get("lock"), None | Some(Value::Null | Value::String(_)))
                && o.get("lock").and_then(Value::as_str).is_none_or(|s| {
                    matches!(
                        s,
                        "within_period" | "longer_than_period" | "legal_hold" | "length_unknown"
                    )
                })
                && is_opt_int_or_null(o, "lock_days")
                && o.get("erasure_conflict").is_none_or(Value::is_boolean)
                && o.get("exceptions_named").is_none_or(Value::is_boolean)
                && o.get("confirmed").is_none_or(Value::is_boolean)
                && is_str(o.get("text"))
        })
    })
}

fn valid_crosswalks(v: &Value) -> bool {
    v.as_array().is_some_and(|arr| {
        arr.iter().all(|item| {
            let Some(o) = item.as_object() else {
                return false;
            };
            is_str(o.get("from"))
                && is_str(o.get("to"))
                && is_non_neg_int(o.get("links"))
                && is_non_neg_int(o.get("reviewed"))
                && is_non_neg_int(o.get("not_reviewed"))
                && o.get("no_counterpart").is_none_or(Value::is_u64)
                && is_str(o.get("note"))
        })
    })
}

fn valid_imported_findings_summary(v: &Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    is_non_neg_int(o.get("linked"))
        && is_non_neg_int(o.get("candidates"))
        && o.get("linked_to_missing_rule")
            .is_none_or(|x| x.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
        && o.get("linked_to_renamed_rule")
            .is_none_or(|x| x.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
        && is_str(o.get("note"))
}

/// Returns `true` when `report` satisfies `report.schema.json` + `READING_RULES`.
pub fn is_valid_report(report: &Value) -> bool {
    let Some(obj) = report.as_object() else {
        return false;
    };
    if let Some(v) = obj.get("signoffs")
        && !valid_signoffs(v)
    {
        return false;
    }
    if let Some(v) = obj.get("periodic_duties")
        && !valid_periodic_duties(v)
    {
        return false;
    }
    if let Some(v) = obj.get("retention_schedule")
        && !valid_retention_schedule(v)
    {
        return false;
    }
    if let Some(v) = obj.get("crosswalks")
        && !valid_crosswalks(v)
    {
        return false;
    }
    if let Some(v) = obj.get("imported_findings")
        && !valid_imported_findings_summary(v)
    {
        return false;
    }
    if let Some(v) = obj.get("renamed_rules")
        && !valid_renamed_rules(v)
    {
        return false;
    }
    if let Some(v) = obj.get("risk_acceptances")
        && !valid_risk_acceptances(v)
    {
        return false;
    }
    let Some(rr) = obj.get("reading_rules").and_then(Value::as_array) else {
        return false;
    };
    if rr.len() < 3 || !rr.iter().all(Value::is_string) {
        return false;
    }
    if !READING_RULES
        .iter()
        .all(|req| rr.iter().any(|item| item.as_str() == Some(*req)))
    {
        return false;
    }
    if let Some(sys) = obj.get("system")
        && !sys
            .as_object()
            .is_some_and(|m| m.values().all(Value::is_string))
    {
        return false;
    }
    if let Some(laws) = obj.get("laws")
        && !laws
            .as_object()
            .is_some_and(|m| m.values().all(Value::is_object))
    {
        return false;
    }
    if let Some(wc) = obj.get("web_checks")
        && !wc.as_array().is_some_and(|a| {
            a.iter()
                .all(|x| x.as_object().is_some_and(|o| o.contains_key("site")))
        })
    {
        return false;
    }
    let Some(run) = obj.get("run").and_then(Value::as_object) else {
        return false;
    };
    if !is_str(run.get("tool_version"))
        || !is_str(run.get("inventory_hash"))
        || !run
            .get("date")
            .and_then(Value::as_str)
            .is_some_and(is_iso_date)
    {
        return false;
    }
    let Some(packs) = run.get("packs").and_then(Value::as_array) else {
        return false;
    };
    for p_val in packs {
        let Some(p) = p_val.as_object() else {
            return false;
        };
        if !is_str(p.get("id"))
            || !is_str(p.get("version_of_text"))
            || !matches!(
                p.get("sign_off_status").and_then(Value::as_str),
                Some("signed_off" | "not_signed_off")
            )
        {
            return false;
        }
        if let Some(cur) = p.get("currency")
            && !valid_currency(cur)
        {
            return false;
        }
        if let Some(ls) = p.get("law_status") {
            let Some(lso) = ls.as_object() else {
                return false;
            };
            if !matches!(
                lso.get("status").and_then(Value::as_str),
                Some("draft" | "enacted" | "in_force" | "repealed" | "not_recorded")
            ) || !is_str(lso.get("plain"))
            {
                return false;
            }
            for dk in ["adopted_on", "applies_from", "repealed_on"] {
                if let Some(dv) = lso.get(dk)
                    && !dv.as_str().is_some_and(is_iso_date)
                {
                    return false;
                }
            }
        }
    }
    let Some(scopes) = obj.get("scope_decisions").and_then(Value::as_array) else {
        return false;
    };
    if !scopes.iter().all(|s| {
        s.as_object().is_some_and(|so| {
            is_str(so.get("pack"))
                && matches!(
                    so.get("applies").and_then(Value::as_str),
                    Some("yes" | "no" | "needs_review")
                )
                && is_str(so.get("reason"))
                && is_opt_str_or_null(so, "citation")
                && is_opt_str_or_null(so, "review_question")
        })
    }) {
        return false;
    }
    let Some(findings) = obj.get("findings").and_then(Value::as_array) else {
        return false;
    };
    if !findings
        .iter()
        .all(|f| f.as_object().is_some_and(valid_finding))
    {
        return false;
    }
    let Some(cov) = obj.get("coverage").and_then(Value::as_object) else {
        return false;
    };
    if !cov
        .get("not_seen")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().all(Value::is_string))
    {
        return false;
    }
    for k in ["open_questions", "checks_not_run"] {
        if let Some(v) = cov.get(k)
            && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
        {
            return false;
        }
    }
    let Some(bs) = cov.get("blind_spots").and_then(Value::as_array) else {
        return false;
    };
    if !bs.iter().all(|b| {
        b.as_object().is_some_and(|bo| {
            has_only_keys(bo, &["reader", "name", "cannot_see"])
                && is_str(bo.get("reader"))
                && is_str(bo.get("name"))
                && bo
                    .get("cannot_see")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty() && a.iter().all(|x| is_non_empty_str(Some(x))))
        })
    }) {
        return false;
    }
    if let Some(rf) = cov.get("read_failures")
        && !rf.as_array().is_some_and(|a| {
            a.iter().all(|x| {
                x.as_object().is_some_and(|xo| {
                    has_only_keys(xo, &["reader", "target", "problem"])
                        && is_str(xo.get("reader"))
                        && is_str(xo.get("target"))
                        && is_str(xo.get("problem"))
                })
            })
        })
    {
        return false;
    }
    if let Some(scans) = cov.get("scans")
        && !scans.as_array().is_some_and(|a| {
            a.iter().all(|x| {
                x.as_object().is_some_and(|xo| {
                    is_str(xo.get("reader"))
                        && matches!(
                            xo.get("unit").and_then(Value::as_str),
                            Some("tables" | "files" | "pages")
                        )
                        && xo.get("source").is_none_or(Value::is_string)
                        && xo.get("read").is_some_and(Value::is_u64)
                        && xo.get("held_nothing").is_some_and(Value::is_u64)
                        && xo.get("failed").is_some_and(Value::is_u64)
                        && xo.get("held_nothing_examples").is_none_or(|e| {
                            e.as_array()
                                .is_some_and(|ea| ea.iter().all(Value::is_string))
                        })
                })
            })
        })
    {
        return false;
    }
    let Some(summary) = obj.get("summary_by_law").and_then(Value::as_object) else {
        return false;
    };
    summary.values().all(|v| {
        v.as_object().is_some_and(|m| {
            ["passed", "failed", "needs_review", "not_applicable"]
                .iter()
                .all(|k| m.get(*k).and_then(Value::as_i64).is_some_and(|n| n >= 0))
        })
    })
}
