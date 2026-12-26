//! Port of `src/evidex/scope/questions.py`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::findings::UNRESOLVED_CALL;
use yaml_rs::py::{is_truthy, py_repr, py_str};

#[derive(Clone, Debug)]
pub struct Question {
    pub id: String,
    pub text: String,
    pub feeds: Vec<String>,
    pub example: Value,
    pub note: String,
    pub about: Vec<String>,
}

impl Question {
    fn new(id: &str, text: &str, feeds: &[&str], example: Value, note: &str) -> Self {
        Self {
            id: id.to_string(),
            text: text.to_string(),
            feeds: feeds.iter().map(|s| (*s).to_string()).collect(),
            example,
            note: note.to_string(),
            about: Vec::new(),
        }
    }
}

fn hint(cat_id: &str) -> String {
    core_data_rs::DATA_CATEGORIES
        .iter()
        .find(|c| c.id == cat_id)
        .map(|c| c.question_hint.to_string())
        .unwrap_or_else(|| cat_id.replace('_', " "))
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}

fn truthy(v: Option<&Value>) -> bool {
    v.is_some_and(is_truthy)
}

fn str_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => py_str(v),
    }
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    get(v, key).map(str_of)
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

fn arr_strings(items: &[&str]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|s| Value::String((*s).to_string()))
            .collect(),
    )
}

pub fn questions(inv: &Value) -> Vec<Question> {
    let empty_map = Value::Object(Map::new());
    let org_raw = get(inv, "organisation");
    let org = match org_raw {
        Some(v) if is_truthy(v) => v,
        _ => &empty_map,
    };
    let mut out: Vec<Question> = Vec::new();
    let answered: BTreeSet<String> = get(inv, "coverage")
        .and_then(|c| get(c, "answered"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let ask = |q: Question, out: &mut Vec<Question>| {
        if !answered.contains(&q.id) {
            out.push(q);
        }
    };

    if !truthy(get(org, "establishments")) {
        ask(
            Question::new(
                "org.establishments",
                "In which countries does the company have an office or legal entity, and is each the head office, a branch or a subsidiary?",
                &["lawful_basis", "cross_border_transfer"],
                Value::Array(vec![obj(vec![
                    ("country", Value::String("DE".into())),
                    ("role", Value::String("head_office".into())),
                ])]),
                "Use two-letter country codes.",
            ),
            &mut out,
        );
    }
    if !truthy(get(org, "role")) {
        ask(
            Question::new(
                "org.role",
                "For this system, does the company decide why and how the data is used (controller), act on a client's instructions (processor), or both?",
                &[
                    "lawful_basis",
                    "processor_contract",
                    "records_of_processing",
                ],
                Value::String("controller".into()),
                "",
            ),
            &mut out,
        );
    }
    if !org.as_object().is_some_and(|m| m.contains_key("offers_to")) {
        ask(
            Question::new(
                "org.offers_to",
                "Which countries does the company aim this service at on purpose, for example with job ads, a language version or local currency?",
                &["lawful_basis"],
                arr_strings(&["DE", "FR"]),
                "List none if it aims at no country outside its own.",
            ),
            &mut out,
        );
    }
    if !truthy(get(org, "headcount_band")) {
        ask(
            Question::new(
                "org.headcount_band",
                "How many people does the company employ?",
                &["records_of_processing", "dpo"],
                Value::String("50-249".into()),
                "",
            ),
            &mut out,
        );
    }
    if !org
        .as_object()
        .is_some_and(|m| m.contains_key("dpo_appointed"))
    {
        ask(
            Question::new(
                "org.dpo_appointed",
                "Has the company named a data protection officer, and if so, how can people reach them?",
                &["dpo", "notice"],
                obj(vec![
                    ("appointed", Value::Bool(true)),
                    ("contact", Value::String("dpo@example.com".into())),
                ]),
                "",
            ),
            &mut out,
        );
    }
    if !truthy(get(inv, "data_subjects")) {
        ask(
            Question::new(
                "data_subjects",
                "Whose data does the system hold, in which countries do they live, and could any of them be under 18?",
                &["children_data", "lawful_basis", "cross_border_transfer"],
                Value::Array(vec![obj(vec![
                    ("id", Value::String("candidate".into())),
                    ("category", Value::String("job applicants".into())),
                    ("countries", arr_strings(&["DE", "FR"])),
                    ("is_child_possible", Value::Bool(false)),
                ])]),
                "",
            ),
            &mut out,
        );
    }
    let data_categories = get(inv, "data_categories")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !truthy(get(inv, "purposes")) {
        let found = {
            let ids: Vec<String> = data_categories
                .iter()
                .filter_map(|c| get(c, "id").map(str_of))
                .collect();
            if ids.is_empty() {
                "none found yet".to_string()
            } else {
                ids.join(", ")
            }
        };
        ask(
            Question::new(
                "purposes",
                "What does the company use the data for, which data does each purpose use, and what legal reason does it rely on for each, such as consent or a contract?",
                &["lawful_basis", "consent", "notice", "records_of_processing"],
                Value::Array(vec![obj(vec![
                    ("id", Value::String("recruitment".into())),
                    (
                        "description",
                        Value::String("assessing applications".into()),
                    ),
                    ("lawful_basis_claimed", Value::String("consent".into())),
                    ("data_categories", arr_strings(&["name", "cv_document"])),
                ])]),
                &format!("Data categories found: {found}."),
            ),
            &mut out,
        );
    }
    let no_period: Vec<String> = data_categories
        .iter()
        .filter(|c| !truthy(get(c, "retention")))
        .filter_map(|c| get(c, "id").map(str_of))
        .collect();
    if !no_period.is_empty() {
        let mut note = format!(
            "Kinds of data without a period yet: {}.",
            no_period
                .iter()
                .map(|cid| format!("{cid} ({})", hint(cid)))
                .collect::<Vec<_>>()
                .join("; ")
        );
        let del_jobs = get(inv, "deletion_jobs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for j in &del_jobs {
            let id = opt_str(j, "id").unwrap_or_default();
            let cats_val = get(j, "data_categories").cloned().unwrap_or(Value::Null);
            let cats: Vec<String> = if is_truthy(&cats_val) {
                cats_val
                    .as_array()
                    .map(|a| a.iter().map(str_of).collect())
                    .unwrap_or_default()
            } else {
                get(j, "deletes")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(str_of).collect())
                    .unwrap_or_default()
            };
            let after = match get(j, "after_days") {
                Some(v) if !v.is_null() => format!(" after {} days", str_of(v)),
                _ => String::new(),
            };
            note.push_str(&format!(
                " Found in code: {id} deletes {}{after}.",
                cats.join(", ")
            ));
        }
        let mut example = Map::new();
        for cid in no_period.iter().take(2) {
            example.insert(
                cid.clone(),
                obj(vec![
                    (
                        "period",
                        Value::String("6 months after the application is closed".into()),
                    ),
                    ("deleted_by", Value::String("nightly cleanup job".into())),
                ]),
            );
        }
        out.push(Question::new(
            "retention",
            "How long does the company keep each kind of data below, and what deletes it when that time is up?",
            &["retention", "data_subject_rights", "notice"],
            Value::Object(example),
            &note,
        ));
    }
    let linked: BTreeSet<String> = data_categories
        .iter()
        .flat_map(|c| {
            get(c, "stores")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .collect();
    let stores = get(inv, "stores")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for store in &stores {
        let found_val = get(store, "found_fields").cloned().unwrap_or(Value::Null);
        let found = if is_truthy(&found_val) {
            found_val.as_object().cloned().unwrap_or_default()
        } else {
            Map::new()
        };
        let store_id = opt_str(store, "id").unwrap_or_default();
        let holds_none = matches!(get(store, "holds_personal_data"), Some(Value::Null));
        let holds_default = get(store, "holds_personal_data").is_none();
        let unknown_content =
            (holds_none || (holds_default && false)) && !linked.contains(&store_id);
        // Python get("holds_personal_data", True) is None: missing -> True -> not None.
        let unknown_content = unknown_content && !holds_default;
        let needs = matches!(get(store, "region"), None | Some(Value::Null))
            || matches!(get(store, "encryption_at_rest"), None | Some(Value::Null))
            || matches!(get(store, "public"), None | Some(Value::Null))
            || (!found.is_empty() && matches!(get(store, "country"), None | Some(Value::Null)))
            || unknown_content;
        if needs {
            let seen = found
                .iter()
                .map(|(k, v)| format!("{k}: {}", str_of(v)))
                .collect::<Vec<_>>()
                .join("; ");
            let store_type = get(store, "type").map(str_of).unwrap_or_default();
            let kind = if store_type.contains("database") {
                "database"
            } else {
                "store"
            };
            let mut text = format!(
                "Where is the {store_id} {kind} hosted (provider, region and country), is it stored encrypted, and can anyone read it without signing in?"
            );
            if unknown_content {
                text.push_str(" Which kinds of data are kept in it?");
            }
            let mut example_pairs = vec![
                ("type", Value::String("postgres".into())),
                ("region", Value::String("eu-central-1".into())),
                ("country", Value::String("DE".into())),
                ("encryption_at_rest", Value::Bool(true)),
                ("public", Value::Bool(false)),
            ];
            if unknown_content {
                example_pairs.push((
                    "data_categories",
                    Value::Array(vec![Value::String("cv_document".into())]),
                ));
            }
            let note = if !found.is_empty() {
                format!(
                    "The infrastructure code shows {seen}. Answer only what is missing or wrong; confirm the rest under confirm_findings."
                )
            } else {
                String::new()
            };
            ask(
                Question::new(
                    &format!("store.{store_id}"),
                    &text,
                    &["security", "cross_border_transfer"],
                    obj(example_pairs),
                    &note,
                ),
                &mut out,
            );
        }
    }
    let found_ids = data_categories
        .iter()
        .filter_map(|c| get(c, "id").map(str_of))
        .collect::<Vec<_>>();
    let mut other_note = format!(
        "List none if there is nowhere else. Use data kinds already found: {}.",
        if found_ids.is_empty() {
            "none found yet".to_string()
        } else {
            found_ids.join(", ")
        }
    );
    let any_found_fields = stores.iter().any(|s| truthy(get(s, "found_fields")));
    if any_found_fields {
        let ids: Vec<String> = stores
            .iter()
            .filter(|s| {
                truthy(get(s, "found_fields"))
                    || get(s, "provenance")
                        .and_then(|p| get(p, "source"))
                        .and_then(Value::as_str)
                        == Some("iac")
            })
            .filter_map(|s| get(s, "id").map(str_of))
            .collect();
        other_note.push_str(&format!(
            " Already found in infrastructure code, so leave out: {}.",
            ids.join(", ")
        ));
    }
    ask(
        Question::new(
            "other_stores",
            "Where else does the system keep personal data that a database schema does not show, such as file buckets for CVs, backups or spreadsheets? For each: where is it hosted, is it stored encrypted, can anyone read it without signing in, and which kinds of data are in it?",
            &["security", "cross_border_transfer", "retention"],
            Value::Array(vec![obj(vec![
                ("id", Value::String("cv_bucket".into())),
                ("type", Value::String("object_store".into())),
                ("region", Value::String("eu-central-1".into())),
                ("country", Value::String("DE".into())),
                ("encryption_at_rest", Value::Bool(true)),
                ("public", Value::Bool(false)),
                (
                    "data_categories",
                    Value::Array(vec![Value::String("cv_document".into())]),
                ),
            ])]),
            &other_note,
        ),
        &mut out,
    );
    let flows = get(inv, "flows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let code_flows: Vec<Value> = flows
        .iter()
        .filter(|f| {
            !matches!(
                get(f, "provenance")
                    .and_then(|p| get(p, "source"))
                    .and_then(Value::as_str),
                Some("user_answer")
            )
        })
        .cloned()
        .collect();
    let unresolved: Vec<String> = get(inv, "coverage")
        .and_then(|c| get(c, "not_seen"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|line| line.starts_with(&format!("{UNRESOLVED_CALL}: ")))
                .filter_map(|line| line.split_once(": ").map(|(_, b)| b.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let mut recipients_note = "List none if no outside service receives personal data. Leave mechanism and derogation_claimed empty if there is no arrangement.".to_string();
    if !code_flows.is_empty() {
        let items: Vec<String> = code_flows
            .iter()
            .map(|f| {
                format!(
                    "{} ({})",
                    opt_str(f, "id").unwrap_or_default(),
                    opt_str(f, "to").unwrap_or_default()
                )
            })
            .collect();
        recipients_note.push_str(&format!(
            " Already found in code, so list only others: {}.",
            items.join(", ")
        ));
    }
    if !unresolved.is_empty() {
        recipients_note.push_str(&format!(
            " The code also calls addresses it could not work out, so please say where these go: {}.",
            unresolved.join("; ")
        ));
    }
    ask(
        Question::new(
            "recipients",
            "Which outside companies or services receive data from the system (for example CV parsing, background checks, e-mail, analytics), in which country, and what legal safeguard covers sending the data there (for example standard contract clauses)?",
            &["cross_border_transfer", "processor_contract", "notice"],
            Value::Array(vec![obj(vec![
                ("id", Value::String("cv_parser".into())),
                ("to", Value::String("CV-parsing SaaS".into())),
                (
                    "data_categories",
                    Value::Array(vec![Value::String("cv_document".into())]),
                ),
                ("destination_country", Value::String("US".into())),
                (
                    "mechanism",
                    Value::String("standard contractual clauses".into()),
                ),
                ("derogation_claimed", Value::Null),
            ])]),
            &recipients_note,
        ),
        &mut out,
    );
    for flow in &code_flows {
        let has_country = truthy(get(flow, "destination_country"));
        let has_mechanism_key = flow
            .as_object()
            .is_some_and(|m| m.contains_key("mechanism"));
        let has_cats = truthy(get(flow, "data_categories"));
        if !has_country || !has_mechanism_key || !has_cats {
            let sends = {
                let cats: Vec<String> = get(flow, "data_categories")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(str_of).collect())
                    .unwrap_or_default();
                if cats.is_empty() {
                    "something the reader could not tell".to_string()
                } else {
                    cats.join(", ")
                }
            };
            let example_cats = match get(flow, "data_categories").cloned() {
                Some(v) if is_truthy(&v) => v,
                _ => Value::Array(vec![Value::String("cv_document".into())]),
            };
            let locator = get(flow, "provenance")
                .and_then(|p| get(p, "locator"))
                .map(str_of)
                .unwrap_or_default();
            let note = format!(
                "Found at {locator}; it appears to send: {sends}. Leave mechanism and derogation_claimed empty if there is no arrangement."
            );
            ask(
                Question::new(
                    &format!("flow.{}", opt_str(flow, "id").unwrap_or_default()),
                    &format!(
                        "The code sends data to {}. Which company runs it, in which country is the data handled, and what legal safeguard covers sending the data there?",
                        opt_str(flow, "to").unwrap_or_default()
                    ),
                    &["cross_border_transfer", "processor_contract"],
                    obj(vec![
                        ("vendor", Value::String("CV-parsing vendor".into())),
                        ("destination_country", Value::String("IN".into())),
                        ("mechanism", Value::Null),
                        ("derogation_claimed", Value::Null),
                        ("data_categories", example_cats),
                    ]),
                    &note,
                ),
                &mut out,
            );
        }
    }
    let decisions = get(inv, "automated_decisions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let code_decisions: Vec<Value> = decisions
        .iter()
        .filter(|d| {
            !matches!(
                get(d, "provenance")
                    .and_then(|p| get(p, "source"))
                    .and_then(Value::as_str),
                Some("user_answer")
            )
        })
        .cloned()
        .collect();
    let mut ad_note = "List none if every decision about a person is made or checked by a person. contest_channel: can the person give their view and challenge the decision? significant_effect: does the decision have a legal effect on the person, or affect them as seriously (for example losing a job chance)? exception_claimed: contract, authorised_by_law, explicit_consent, or empty.".to_string();
    if !code_decisions.is_empty() {
        let ids: Vec<String> = code_decisions
            .iter()
            .map(|d| opt_str(d, "id").unwrap_or_default())
            .collect();
        ad_note.push_str(&format!(
            " Already found in code, so list only others: {}.",
            ids.join(", ")
        ));
    }
    ask(
        Question::new(
            "automated_decisions",
            "Does the system make any decision about a person with no person involved, such as rejecting an application below a score? If so, what goes in and can a person review it?",
            &["automated_decision_making"],
            Value::Array(vec![obj(vec![
                ("id", Value::String("auto_reject".into())),
                ("component", Value::String("screening service".into())),
                (
                    "inputs",
                    Value::Array(vec![Value::String("assessment_result".into())]),
                ),
                ("output", Value::String("application rejected".into())),
                ("human_review_step", Value::Bool(false)),
                ("contest_channel", Value::Bool(false)),
                ("significant_effect", Value::Bool(true)),
                ("exception_claimed", Value::Null),
            ])]),
            &ad_note,
        ),
        &mut out,
    );
    for d in &code_decisions {
        let sig_none = matches!(get(d, "significant_effect"), Some(Value::Null) | None);
        let contest_none = matches!(get(d, "contest_channel"), Some(Value::Null) | None);
        let no_exception = !d
            .as_object()
            .is_some_and(|m| m.contains_key("exception_claimed"));
        if sig_none || contest_none || no_exception {
            let step = if matches!(get(d, "human_review_step"), Some(Value::Bool(false))) {
                "with no human step seen in that branch"
            } else {
                "and may involve a person"
            };
            let locator = get(d, "provenance")
                .and_then(|p| get(p, "locator"))
                .map(str_of)
                .unwrap_or_default();
            let output = opt_str(d, "output").unwrap_or_else(|| "None".into());
            ask(
                Question::new(
                    &format!("decision.{}", opt_str(d, "id").unwrap_or_default()),
                    &format!(
                        "The code at {locator} sets {output} from a score, {step}. Does this decision affect people seriously, can they give their view and challenge it, and does the company rely on an exception for it?"
                    ),
                    &["automated_decision_making"],
                    obj(vec![
                        ("significant_effect", Value::Bool(true)),
                        ("contest_channel", Value::Bool(false)),
                        ("exception_claimed", Value::Null),
                    ]),
                    "significant_effect: a legal effect, or one as serious, such as losing a job chance. Add human_review_step: true if a person checks every such decision before it takes effect. exception_claimed: contract, authorised_by_law, explicit_consent, or empty.",
                ),
                &mut out,
            );
        }
    }
    let has_notice = get(inv, "documents")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .any(|d| get(d, "kind").and_then(Value::as_str) == Some("notice"))
        })
        .unwrap_or(false);
    if !has_notice {
        let items = core_data_rs::NOTICE_ITEMS
            .iter()
            .map(|i| format!("{} ({})", i.id, i.text))
            .collect::<Vec<_>>()
            .join("; ");
        let note = format!(
            "Items: {items}. Answer none if there is no notice. Set already_informed only if people have all this information before the system collects anything.{}",
            forms_note(inv)
        );
        ask(
            Question::new(
                "notice",
                "Where do people read the privacy notice for this system (a link or a file), do they see it before they submit their data, and which of the items below does it contain?",
                &["notice"],
                obj(vec![
                    (
                        "path_or_url",
                        Value::String("https://example.com/privacy".into()),
                    ),
                    ("shown_before_submit", Value::Bool(true)),
                    (
                        "items_present",
                        arr_strings(&["controller_identity", "purposes_and_legal_basis"]),
                    ),
                    ("already_informed", Value::Bool(false)),
                ]),
                &note,
            ),
            &mut out,
        );
    }
    let leads = findings_to_confirm(inv);
    if !leads.is_empty() {
        let reject = leads[0]
            .split_once(": ")
            .map(|(a, _)| a)
            .unwrap_or(&leads[0]);
        let mut q = Question::new(
            "confirm_findings",
            "The tool read the code, infrastructure and templates and found the items below. Which of them are wrong?",
            &[
                "security",
                "cross_border_transfer",
                "automated_decision_making",
                "notice",
                "retention",
            ],
            obj(vec![(
                "reject",
                Value::Array(vec![Value::String(reject.to_string())]),
            )]),
            "Answer none if all are right. Every item you do not reject is stored as confirmed by you, and a failure may then rest on it.",
        );
        q.about = leads;
        out.push(q);
    }
    let mut guesses: Vec<String> = Vec::new();
    for cat in &data_categories {
        let cid = opt_str(cat, "id").unwrap_or_default();
        if let Some(evidence) = get(cat, "evidence").and_then(Value::as_array) {
            for e in evidence {
                let confirmed = truthy(get(e, "confirmed_by"));
                let confidence = get(e, "confidence").and_then(Value::as_str);
                if !confirmed && confidence != Some("high") {
                    let loc = opt_str(e, "locator").unwrap_or_default();
                    guesses.push(format!("{loc}: {}", hint(&cid)));
                }
            }
        }
    }
    if !guesses.is_empty() {
        let reject = guesses[0]
            .split_once(": ")
            .map(|(a, _)| a)
            .unwrap_or(&guesses[0]);
        let mut q = Question::new(
            "confirm_categories",
            "These guesses come from column names only. Which of them are wrong?",
            &["sensitive_data"],
            obj(vec![(
                "reject",
                Value::Array(vec![Value::String(reject.to_string())]),
            )]),
            "Answer none if all are right. Every guess you do not reject is stored as confirmed.",
        );
        q.about = guesses;
        out.push(q);
    }
    out
}

fn forms_note(inv: &Value) -> String {
    let forms = get(inv, "collection_points")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if forms.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    for f in &forms {
        let seen = get(f, "notice_link_seen");
        let link = if seen.is_some_and(is_truthy) {
            format!(
                "links to {}",
                opt_str(f, "notice_link").unwrap_or_else(|| "None".into())
            )
        } else if matches!(seen, Some(Value::Bool(false))) {
            "has no link to a privacy notice".to_string()
        } else {
            "may link to a notice in a part the reader could not find".to_string()
        };
        let locator = get(f, "provenance")
            .and_then(|p| get(p, "locator"))
            .map(str_of)
            .unwrap_or_default();
        parts.push(format!(
            "{} ({locator}) {link}",
            opt_str(f, "id").unwrap_or_default()
        ));
    }
    format!(" Forms found in templates: {}.", parts.join("; "))
}

pub fn unconfirmed(item: &Value) -> bool {
    let prov = match get(item, "provenance") {
        Some(v) if is_truthy(v) => v,
        _ => {
            return {
                // provenance missing -> {} -> source != user_answer and not confirmed_by -> true
                true
            };
        }
    };
    let source = get(prov, "source").and_then(Value::as_str);
    source != Some("user_answer") && !truthy(get(prov, "confirmed_by"))
}

pub fn found_items(inv: &Value) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let stores = get(inv, "stores")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for s in &stores {
        let found_val = get(s, "found_fields").cloned().unwrap_or(Value::Null);
        let found = if is_truthy(&found_val) {
            found_val.as_object().cloned().unwrap_or_default()
        } else {
            Map::new()
        };
        let confirmed = get(s, "confirmed").and_then(|c| get(c, "confirmed_by"));
        if !found.is_empty() && !truthy(confirmed) {
            let id = opt_str(s, "id").unwrap_or_default();
            let keys: Vec<String> = found.keys().cloned().collect();
            let what = keys
                .iter()
                .map(|k| {
                    let v = get(s, k).cloned().unwrap_or(Value::Null);
                    format!("{k} {}", py_repr(&v))
                })
                .collect::<Vec<_>>()
                .join("; ");
            let where_ = found
                .iter()
                .map(|(k, v)| {
                    let val = get(s, k).cloned().unwrap_or(Value::Null);
                    format!("{k} {} ({})", py_repr(&val), py_str(v))
                })
                .collect::<Vec<_>>()
                .join("; ");
            out.push((format!("store:{id}"), what, where_));
        }
    }
    let flows = get(inv, "flows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for f in &flows {
        if unconfirmed(f) {
            let prov = get(f, "provenance").cloned().unwrap_or(Value::Null);
            out.push((
                format!("flow:{}", opt_str(f, "id").unwrap_or_default()),
                format!(
                    "the code sends data to {}",
                    opt_str(f, "to").unwrap_or_else(|| "None".into())
                ),
                opt_str(&prov, "locator").unwrap_or_default(),
            ));
        }
    }
    let decisions = get(inv, "automated_decisions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for d in &decisions {
        if unconfirmed(d) {
            let step = if matches!(get(d, "human_review_step"), Some(Value::Bool(false))) {
                "no human step seen"
            } else {
                "a person may be involved"
            };
            let prov = get(d, "provenance").cloned().unwrap_or(Value::Null);
            out.push((
                format!("decision:{}", opt_str(d, "id").unwrap_or_default()),
                format!(
                    "sets {} from a score, {step}",
                    opt_str(d, "output").unwrap_or_else(|| "None".into())
                ),
                opt_str(&prov, "locator").unwrap_or_default(),
            ));
        }
    }
    let jobs = get(inv, "deletion_jobs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for j in &jobs {
        if unconfirmed(j) {
            let deletes = get(j, "deletes")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(str_of).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            let prov = get(j, "provenance").cloned().unwrap_or(Value::Null);
            out.push((
                format!("job:{}", opt_str(j, "id").unwrap_or_default()),
                format!("deletes from {deletes}"),
                opt_str(&prov, "locator").unwrap_or_default(),
            ));
        }
    }
    let forms = get(inv, "collection_points")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for f in &forms {
        if unconfirmed(f) {
            let link = match get(f, "notice_link_seen") {
                Some(Value::Bool(true)) => {
                    format!(
                        "links to {}",
                        opt_str(f, "notice_link").unwrap_or_else(|| "None".into())
                    )
                }
                Some(Value::Bool(false)) => "no link to a privacy notice on the page".to_string(),
                _ => "link not known".to_string(),
            };
            let fields = get(f, "fields")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(str_of).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            let prov = get(f, "provenance").cloned().unwrap_or(Value::Null);
            out.push((
                format!("form:{}", opt_str(f, "id").unwrap_or_default()),
                format!("collects {fields}; {link}"),
                opt_str(&prov, "locator").unwrap_or_default(),
            ));
        }
    }
    out
}

/// One line per reader finding a person has not confirmed yet: 'id: what was found'.
pub fn findings_to_confirm(inv: &Value) -> Vec<String> {
    found_items(inv)
        .into_iter()
        .map(|(key, what, where_)| {
            if key.starts_with("store:") {
                format!("{key}: {where_}")
            } else {
                format!("{key}: {what} ({where_})")
            }
        })
        .collect()
}

pub fn finding_statements(inv: &Value) -> Vec<(String, String)> {
    let mut items: BTreeMap<String, Value> = BTreeMap::new();
    for (section, prefix) in [
        ("flows", "flow"),
        ("automated_decisions", "decision"),
        ("deletion_jobs", "job"),
    ] {
        if let Some(list) = get(inv, section).and_then(Value::as_array) {
            for item in list {
                let key = format!("{prefix}:{}", opt_str(item, "id").unwrap_or_default());
                items.insert(key, item.clone());
            }
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, what, _) in found_items(inv) {
        let empty = Value::Object(Map::new());
        let item = items.get(&key).unwrap_or(&empty);
        let mut extra: Vec<String> = Vec::new();
        if let Some(cats) = get(item, "data_categories")
            && is_truthy(cats)
        {
            let joined = cats
                .as_array()
                .map(|a| a.iter().map(str_of).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            extra.push(format!("data: {joined}"));
        }
        if let Some(inputs) = get(item, "inputs")
            && is_truthy(inputs)
        {
            let joined = inputs
                .as_array()
                .map(|a| a.iter().map(str_of).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            extra.push(format!("reads: {joined}"));
        }
        if let Some(after) = get(item, "after_days")
            && !after.is_null()
        {
            extra.push(format!("after {} days", str_of(after)));
        }
        let suffix = if extra.is_empty() {
            String::new()
        } else {
            format!(" ({})", extra.join("; "))
        };
        out.push((format!("{key}: {what}{suffix}"), key));
    }
    out
}

fn strip_line_once(locator: &str) -> String {
    let chars: Vec<char> = locator.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ':' {
            let mut j = i + 1;
            while j < chars.len() && is_decimal(chars[j]) {
                j += 1;
            }
            if j > i + 1 {
                // Lookahead (?= \(|$)
                let ok = j == chars.len()
                    || (j + 1 == chars.len() && chars[j] == '\n')
                    || (chars[j] == ' ' && j + 1 < chars.len() && chars[j + 1] == '(');
                if ok {
                    let mut out: String = chars[..i].iter().collect();
                    out.extend(chars[j..].iter());
                    return out;
                }
            }
        }
        i += 1;
    }
    locator.to_string()
}

fn is_decimal(ch: char) -> bool {
    unicode_general_category::get_general_category(ch)
        == unicode_general_category::GeneralCategory::DecimalNumber
}

pub fn guess_statements(inv: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let cats = get(inv, "data_categories")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for cat in &cats {
        let cid = opt_str(cat, "id").unwrap_or_default();
        if let Some(evidence) = get(cat, "evidence").and_then(Value::as_array) {
            for e in evidence {
                if !truthy(get(e, "confirmed_by"))
                    && get(e, "confidence").and_then(Value::as_str) != Some("high")
                {
                    let locator = opt_str(e, "locator").unwrap_or_default();
                    let statement = format!("{}: {cid}", strip_line_once(&locator));
                    let key = statement.clone();
                    if let Some(existing) = out.iter_mut().find(|(k, _)| *k == statement) {
                        existing.1 = locator;
                    } else {
                        out.push((key, locator));
                    }
                }
            }
        }
    }
    out
}

pub fn questions_document(qs: &[Question]) -> Value {
    let items: Vec<Value> = qs
        .iter()
        .map(|q| {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(q.id.clone()));
            m.insert("question".into(), Value::String(q.text.clone()));
            m.insert(
                "needed_for".into(),
                Value::Array(q.feeds.iter().cloned().map(Value::String).collect()),
            );
            if !q.note.is_empty() {
                m.insert("note".into(), Value::String(q.note.clone()));
            }
            if !q.about.is_empty() {
                m.insert(
                    "about".into(),
                    Value::Array(q.about.iter().cloned().map(Value::String).collect()),
                );
            }
            m.insert("example_answer".into(), q.example.clone());
            Value::Object(m)
        })
        .collect();
    let mut doc = Map::new();
    doc.insert("note".into(), Value::String("These are questions only a person at the company can answer. Write the answers in a new YAML file with three parts: answered_by (your name and role), answered_on (today's date, YYYY-MM-DD) and answers (each question's id, then the answer, shaped like its example_answer). Then run `evidex discover` again with --answers and that file. The report names the person in answered_by as the one who confirmed each answer.".into()));
    doc.insert("questions".into(), Value::Array(items));
    Value::Object(doc)
}
