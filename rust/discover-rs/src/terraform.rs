//! Port of `src/evidex/discover/readers/terraform.py`.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::hcl::{Block, HValue, HclError, hvalue_py_str, parse_hcl};
use crate::ids::slug;
use crate::model::{Findings, StoreFinding};
use crate::walk::{display_path, finish_files, normalize_newlines, problem_name, problem_os, walk};

const PUBLIC_ACLS: &[&str] = &["public-read", "public-read-write", "authenticated-read"];
const GCS_PUBLIC_MEMBERS: &[&str] = &["allUsers", "allAuthenticatedUsers"];
const GCS_PUBLIC_ACLS: &[&str] = &["publicRead", "publicReadWrite", "authenticatedRead"];

fn truthy(v: &HValue) -> bool {
    match v {
        HValue::Null => false,
        HValue::Bool(b) => *b,
        HValue::Int(n) => *n != 0,
        HValue::Float(f) => *f != 0.0,
        HValue::Str(s) => !s.is_empty(),
        HValue::Expr(s) => !s.is_empty(),
        HValue::List(items) => !items.is_empty(),
        HValue::Object(pairs) => !pairs.is_empty(),
        HValue::Blocks(blocks) => !blocks.is_empty(),
    }
}

fn int_json(n: i128) -> Value {
    serde_json::from_str(&n.to_string()).unwrap_or(Value::Null)
}

fn as_string(v: &HValue) -> Option<&str> {
    match v {
        HValue::Str(s) => Some(s),
        _ => None,
    }
}

fn refers(value: Option<&HValue>, rtype: &str, label: &str) -> bool {
    let text = hvalue_py_str(value);
    let bare = format!("{rtype}.{label}");
    text.contains(&format!("{bare}.")) || text == bare || text.contains(&format!("${{{bare}."))
}

#[derive(Clone)]
struct Module {
    resources: Vec<(PathBuf, Block)>,
    variables: Vec<(String, HValue)>,
    locals: Vec<(String, HValue)>,
    providers: Vec<(String, Vec<Block>)>,
}

fn set_kv(pairs: &mut Vec<(String, HValue)>, key: String, value: HValue) {
    if let Some(existing) = pairs.iter_mut().find(|(k, _)| *k == key) {
        existing.1 = value;
    } else {
        pairs.push((key, value));
    }
}

fn find_kv<'a>(pairs: &'a [(String, HValue)], key: &str) -> Option<&'a HValue> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

impl Module {
    fn new(files: Vec<(PathBuf, Vec<Block>)>) -> Self {
        let mut m = Module {
            resources: Vec::new(),
            variables: Vec::new(),
            locals: Vec::new(),
            providers: Vec::new(),
        };
        for (path, blocks) in files {
            for b in blocks {
                if b.type_ == "resource" && b.labels.len() == 2 {
                    m.resources.push((path.clone(), b));
                } else if b.type_ == "variable" && !b.labels.is_empty() {
                    let val = b.get("default").cloned().unwrap_or(HValue::Null);
                    set_kv(&mut m.variables, b.labels[0].clone(), val);
                } else if b.type_ == "locals" {
                    for (k, v) in &b.attrs {
                        set_kv(&mut m.locals, k.clone(), v.clone());
                    }
                } else if b.type_ == "provider" && !b.labels.is_empty() {
                    let name = b.labels[0].clone();
                    if let Some((_, list)) = m.providers.iter_mut().find(|(k, _)| *k == name) {
                        list.push(b);
                    } else {
                        m.providers.push((name, vec![b]));
                    }
                }
            }
        }
        m
    }

    fn resolve(&self, value: Option<&HValue>) -> HValue {
        let mut current: Option<HValue> = value.cloned();
        for _ in 0..5 {
            let Some(v) = current.clone() else {
                return HValue::Null;
            };
            let text: String = match &v {
                HValue::Expr(s) => s.clone(),
                HValue::Str(s)
                    if s.starts_with("${") && s.ends_with('}') && s.matches("${").count() == 1 =>
                {
                    yaml_rs::py::py_strip(&s[2..s.len() - 1]).to_string()
                }
                _ => {
                    if matches!(&v, HValue::Str(s) if s.contains("${")) {
                        return HValue::Null;
                    }
                    return v;
                }
            };
            if let Some(key) = text.strip_prefix("var.")
                && let Some(next) = find_kv(&self.variables, key)
            {
                current = Some(next.clone());
                continue;
            }
            if let Some(key) = text.strip_prefix("local.")
                && let Some(next) = find_kv(&self.locals, key)
            {
                current = Some(next.clone());
                continue;
            }
            return HValue::Null;
        }
        HValue::Null
    }

    fn of_type(&self, rtype: &str) -> Vec<(PathBuf, Block)> {
        self.resources
            .iter()
            .filter(|(_, b)| b.labels.first().map(String::as_str) == Some(rtype))
            .cloned()
            .collect()
    }

    fn attached(
        &self,
        rtype: &str,
        target_type: &str,
        label: &str,
        key: &str,
    ) -> Vec<(PathBuf, Block)> {
        self.of_type(rtype)
            .into_iter()
            .filter(|(_, b)| refers(b.get(key), target_type, label))
            .collect()
    }

    fn provider_region(&self, name: &str, res: &Block) -> HValue {
        let alias = match res.get("provider") {
            Some(v) if truthy(v) => hvalue_py_str(Some(v)),
            _ => String::new(),
        };
        let wanted = alias.strip_prefix(&format!("{name}.")).map(str::to_string);
        if let Some((_, list)) = self.providers.iter().find(|(k, _)| k == name) {
            for p in list {
                let p_alias = self.resolve(p.get("alias"));
                let matches = match &wanted {
                    Some(w) => matches!(&p_alias, HValue::Str(s) if s == w),
                    None => matches!(p_alias, HValue::Null),
                };
                if matches {
                    return self.resolve(p.get("region"));
                }
            }
        }
        HValue::Null
    }
}

fn where_(path: &Path, line: u32) -> String {
    format!("{}:{line}", display_path(path))
}

fn py_lower_replace_spaces(s: &str) -> String {
    let lowered: String = s.chars().flat_map(char::to_lowercase).collect();
    lowered.replace(' ', "")
}

fn region(provider: &str, region_val: &HValue) -> (Option<String>, Option<String>) {
    let Some(s) = as_string(region_val) else {
        return (None, None);
    };
    if s.is_empty() {
        return (None, None);
    }
    let key = py_lower_replace_spaces(s);
    let country = core_data_rs::region_country(provider, &key).map(str::to_string);
    (Some(s.to_string()), country)
}

fn set_note(f: &mut StoreFinding, key: &str, value: String) {
    f.notes.insert(key.to_string(), value);
}

fn aws_buckets(module: &Module) -> Vec<StoreFinding> {
    let mut out = Vec::new();
    for (path, b) in module.of_type("aws_s3_bucket") {
        let label = b.labels[1].clone();
        let r1 = module.resolve(b.get("region"));
        let region_val = if truthy(&r1) {
            r1
        } else {
            module.provider_region("aws", &b)
        };
        let (region_name, country) = region("aws", &region_val);
        let mut f = StoreFinding {
            id: slug(&label),
            store_type: "object_store".into(),
            locator: where_(&path, b.line),
            provider: "aws".into(),
            region: region_name.clone(),
            country,
            confidence: "medium".into(),
            ..Default::default()
        };
        if let Some(rn) = &region_name {
            if !rn.is_empty() {
                let loc = f.locator.clone();
                set_note(&mut f, "region", format!("{}: region {rn}", loc));
            }
        }
        let mut acl = module.resolve(b.get("acl"));
        let mut acl_at = f.locator.clone();
        for (p, r) in module.attached("aws_s3_bucket_acl", "aws_s3_bucket", &label, "bucket") {
            let new_acl = module.resolve(r.get("acl"));
            if truthy(&new_acl) {
                acl = new_acl;
            }
            acl_at = where_(&p, r.line);
        }
        if let HValue::Str(s) = &acl
            && PUBLIC_ACLS.contains(&s.as_str())
        {
            f.public = Some(true);
            set_note(&mut f, "public", format!("{acl_at}: ACL {s}"));
        }
        for (p, r) in module.attached("aws_s3_bucket_policy", "aws_s3_bucket", &label, "bucket") {
            let text = hvalue_py_str(r.get("policy"))
                .replace(' ', "")
                .replace('"', "")
                .replace('=', ":");
            if text.contains("Effect:Allow")
                && (text.contains("Principal:*") || text.contains("AWS:*"))
            {
                f.public = Some(true);
                set_note(
                    &mut f,
                    "public",
                    format!("{}: bucket policy allows anyone", where_(&p, r.line)),
                );
            }
        }
        for (p, r) in module.attached(
            "aws_s3_bucket_public_access_block",
            "aws_s3_bucket",
            &label,
            "bucket",
        ) {
            let keys = [
                "block_public_acls",
                "ignore_public_acls",
                "block_public_policy",
                "restrict_public_buckets",
            ];
            if keys
                .iter()
                .all(|k| matches!(module.resolve(r.get(k)), HValue::Bool(true)))
            {
                f.public = Some(false);
                set_note(
                    &mut f,
                    "public",
                    format!("{}: all public access blocked", where_(&p, r.line)),
                );
            }
        }
        let sse = module.attached(
            "aws_s3_bucket_server_side_encryption_configuration",
            "aws_s3_bucket",
            &label,
            "bucket",
        );
        if !sse.is_empty()
            || !b
                .children("server_side_encryption_configuration")
                .is_empty()
        {
            let loc = if !sse.is_empty() {
                where_(&sse[0].0, sse[0].1.line)
            } else {
                f.locator.clone()
            };
            f.encryption_at_rest = Some(true);
            set_note(
                &mut f,
                "encryption_at_rest",
                format!("{loc}: server-side encryption configured"),
            );
        } else {
            f.encryption_at_rest = Some(true);
            set_note(
                &mut f,
                "encryption_at_rest",
                "no setting found; S3 encrypts new objects by default since January 2023".into(),
            );
        }
        let mut days: Vec<i128> = Vec::new();
        for (_, r) in module.attached(
            "aws_s3_bucket_lifecycle_configuration",
            "aws_s3_bucket",
            &label,
            "bucket",
        ) {
            for rule in r.children("rule") {
                if matches!(module.resolve(rule.get("status")), HValue::Str(ref s) if s == "Enabled")
                {
                    for e in rule.children("expiration") {
                        if let HValue::Int(d) = module.resolve(e.get("days")) {
                            days.push(d);
                        }
                    }
                }
            }
        }
        for rule in b.children("lifecycle_rule") {
            if matches!(module.resolve(rule.get("enabled")), HValue::Bool(true)) {
                for e in rule.children("expiration") {
                    if let HValue::Int(d) = module.resolve(e.get("days")) {
                        days.push(d);
                    }
                }
            }
        }
        if let Some(min_days) = days.into_iter().min() {
            f.ttl_days = i64::try_from(min_days).ok();
            let loc = f.locator.clone();
            set_note(
                &mut f,
                "ttl_days",
                format!("{}: objects expire after {min_days} days", loc),
            );
        }
        aws_lock(module, &b, &label, &mut f);
        out.push(f);
    }
    out
}

fn aws_lock(module: &Module, b: &Block, label: &str, f: &mut StoreFinding) {
    let mut rules: Vec<(String, Block)> = Vec::new();
    for (p, r) in module.attached(
        "aws_s3_bucket_object_lock_configuration",
        "aws_s3_bucket",
        label,
        "bucket",
    ) {
        for rule in r.children("rule") {
            rules.push((where_(&p, r.line), rule.clone()));
        }
    }
    for c in b.children("object_lock_configuration") {
        for rule in c.children("rule") {
            rules.push((f.locator.clone(), rule.clone()));
        }
    }
    for (where_s, rule) in rules {
        for d in rule.children("default_retention") {
            let mode = module.resolve(d.get("mode"));
            let mut days = module.resolve(d.get("days"));
            let mut years = module.resolve(d.get("years"));
            for v in [&mut days, &mut years] {
                if let HValue::Str(s) = v.clone() {
                    let trimmed = yaml_rs::py::py_strip(&s);
                    if !trimmed.is_empty()
                        && trimmed.is_ascii()
                        && trimmed.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(n) = trimmed.parse::<i128>()
                    {
                        *v = HValue::Int(n);
                    }
                }
            }
            let n: Option<i128> = match &days {
                HValue::Int(d) => Some(*d),
                _ => match &years {
                    HValue::Int(y) => Some(*y * 365),
                    _ => None,
                },
            };
            let mode_str = if truthy(&mode) {
                mode.py_str()
            } else {
                "unknown".to_string()
            };
            let mut lock = Map::new();
            lock.insert("kind".into(), Value::String("object_lock".into()));
            lock.insert("mode".into(), Value::String(mode_str));
            lock.insert("days".into(), n.map(int_json).unwrap_or(Value::Null));
            f.erasure_lock = Some(Value::Object(lock));
            let length = match n {
                Some(d) => format!("{d} days"),
                None => "a length that could not be read".to_string(),
            };
            let mode_fmt = if truthy(&mode) {
                mode.py_str()
            } else {
                String::new()
            };
            let note = format!("{where_s}: object lock {mode_fmt} for {length}").replace("  ", " ");
            set_note(f, "erasure_lock", note);
        }
    }
    let mut holds: Vec<String> = Vec::new();
    for (p, r) in module.attached("aws_s3_object", "aws_s3_bucket", label, "bucket") {
        let resolved = module.resolve(r.get("object_lock_legal_hold_status"));
        let raw = if truthy(&resolved) {
            resolved.py_str()
        } else {
            String::new()
        };
        if raw.to_uppercase() == "ON" {
            holds.push(where_(&p, r.line));
        }
    }
    if !holds.is_empty() {
        let mut lock = match &f.erasure_lock {
            Some(Value::Object(m)) => m.clone(),
            _ => {
                let mut m = Map::new();
                m.insert("kind".into(), Value::String("legal_hold".into()));
                m.insert("mode".into(), Value::String("legal_hold".into()));
                m.insert("days".into(), Value::Null);
                m
            }
        };
        lock.insert("legal_hold".into(), Value::Bool(true));
        f.erasure_lock = Some(Value::Object(lock));
        set_note(
            f,
            "erasure_lock",
            format!("{}: legal hold on an object in the bucket", holds[0]),
        );
    }
}

fn gcs_lock(module: &Module, b: &Block, f: &mut StoreFinding) {
    for rp in b.children("retention_policy") {
        let mut secs = module.resolve(rp.get("retention_period"));
        if let HValue::Str(s) = &secs {
            let trimmed = yaml_rs::py::py_strip(s);
            if !trimmed.is_empty()
                && trimmed.is_ascii()
                && trimmed.bytes().all(|c| c.is_ascii_digit())
                && let Ok(n) = trimmed.parse::<i128>()
            {
                secs = HValue::Int(n);
            }
        }
        let locked = matches!(module.resolve(rp.get("is_locked")), HValue::Bool(true));
        let days: Option<i128> = match secs {
            HValue::Int(n) => Some(-((-n).div_euclid(86400))),
            _ => None,
        };
        let mut lock = Map::new();
        lock.insert("kind".into(), Value::String("retention_policy".into()));
        lock.insert(
            "mode".into(),
            Value::String(if locked { "locked" } else { "unlocked" }.into()),
        );
        lock.insert("days".into(), days.map(int_json).unwrap_or(Value::Null));
        f.erasure_lock = Some(Value::Object(lock));
        let length = match days {
            Some(d) => format!("{d} days"),
            None => "a length that could not be read".to_string(),
        };
        let suffix = if locked { ", locked" } else { "" };
        set_note(
            f,
            "erasure_lock",
            format!("{}: retention policy of {length}{suffix}", f.locator),
        );
    }
    if matches!(
        module.resolve(b.get("default_event_based_hold")),
        HValue::Bool(true)
    ) {
        let mut lock = match &f.erasure_lock {
            Some(Value::Object(m)) => m.clone(),
            _ => {
                let mut m = Map::new();
                m.insert("kind".into(), Value::String("legal_hold".into()));
                m.insert("mode".into(), Value::String("event_based_hold".into()));
                m.insert("days".into(), Value::Null);
                m
            }
        };
        lock.insert("legal_hold".into(), Value::Bool(true));
        f.erasure_lock = Some(Value::Object(lock));
        set_note(
            f,
            "erasure_lock",
            format!(
                "{}: new objects are held until the hold is released",
                f.locator
            ),
        );
    }
}

fn aws_databases(module: &Module) -> Vec<StoreFinding> {
    let mut out = Vec::new();
    for rtype in ["aws_db_instance", "aws_rds_cluster"] {
        for (path, b) in module.of_type(rtype) {
            let r1 = module.resolve(b.get("region"));
            let region_val = if truthy(&r1) {
                r1
            } else {
                module.provider_region("aws", &b)
            };
            let (region_name, country) = region("aws", &region_val);
            let mut f = StoreFinding {
                id: slug(&b.labels[1]),
                store_type: "relational_database".into(),
                locator: where_(&path, b.line),
                provider: "aws".into(),
                region: region_name.clone(),
                country,
                confidence: "medium".into(),
                ..Default::default()
            };
            if let Some(rn) = &region_name {
                if !rn.is_empty() {
                    let loc = f.locator.clone();
                    set_note(&mut f, "region", format!("{}: region {rn}", loc));
                }
            }
            let enc = module.resolve(b.get("storage_encrypted"));
            if b.get("storage_encrypted").is_none() {
                f.encryption_at_rest = Some(false);
                let loc = f.locator.clone();
                set_note(
                    &mut f,
                    "encryption_at_rest",
                    format!("{loc}: storage_encrypted not set; it defaults to false"),
                );
            } else if let HValue::Bool(value) = enc {
                f.encryption_at_rest = Some(value);
                let loc = f.locator.clone();
                set_note(
                    &mut f,
                    "encryption_at_rest",
                    format!(
                        "{}: storage_encrypted = {}",
                        loc,
                        if value { "true" } else { "false" }
                    ),
                );
            }
            let pub_val = module.resolve(b.get("publicly_accessible"));
            if rtype == "aws_db_instance" && b.get("publicly_accessible").is_none() {
                f.public = Some(false);
                let loc = f.locator.clone();
                set_note(
                    &mut f,
                    "public",
                    format!("{}: publicly_accessible not set; it defaults to false", loc),
                );
            } else if let HValue::Bool(value) = pub_val {
                f.public = Some(value);
                let loc = f.locator.clone();
                set_note(
                    &mut f,
                    "public",
                    format!(
                        "{}: publicly_accessible = {}",
                        loc,
                        if value { "true" } else { "false" }
                    ),
                );
            }
            out.push(f);
        }
    }
    out
}

fn gcp_findings(module: &Module) -> Vec<StoreFinding> {
    let mut out = Vec::new();
    for (path, b) in module.of_type("google_storage_bucket") {
        let label = b.labels[1].clone();
        let (region_name, country) = region("gcp", &module.resolve(b.get("location")));
        let mut f = StoreFinding {
            id: slug(&label),
            store_type: "object_store".into(),
            locator: where_(&path, b.line),
            provider: "gcp".into(),
            region: region_name.as_ref().map(|s| s.to_lowercase()),
            country,
            confidence: "medium".into(),
            ..Default::default()
        };
        if let Some(rn) = &region_name {
            if !rn.is_empty() {
                let loc = f.locator.clone();
                set_note(&mut f, "region", format!("{}: location {rn}", loc));
            }
        }
        f.encryption_at_rest = Some(true);
        set_note(
            &mut f,
            "encryption_at_rest",
            "Google Cloud Storage always encrypts data at rest".into(),
        );
        for (rtype, key) in [
            ("google_storage_bucket_iam_member", "member"),
            ("google_storage_bucket_iam_binding", "members"),
        ] {
            for (p, r) in module.attached(rtype, "google_storage_bucket", &label, "bucket") {
                let raw = r.get(key);
                let members = match raw {
                    Some(HValue::List(items)) => items.clone(),
                    Some(v) => vec![v.clone()],
                    None => vec![HValue::Null],
                };
                let is_public = members.iter().any(|m| {
                    matches!(module.resolve(Some(m)), HValue::Str(s) if GCS_PUBLIC_MEMBERS.contains(&s.as_str()))
                });
                if is_public {
                    f.public = Some(true);
                    set_note(
                        &mut f,
                        "public",
                        format!("{}: access granted to all users", where_(&p, r.line)),
                    );
                }
            }
        }
        for (p, r) in module.attached(
            "google_storage_bucket_acl",
            "google_storage_bucket",
            &label,
            "bucket",
        ) {
            let resolved = module.resolve(r.get("predefined_acl"));
            if matches!(&resolved, HValue::Str(s) if GCS_PUBLIC_ACLS.contains(&s.as_str())) {
                f.public = Some(true);
                set_note(
                    &mut f,
                    "public",
                    format!(
                        "{}: predefined ACL {}",
                        where_(&p, r.line),
                        hvalue_py_str(r.get("predefined_acl"))
                    ),
                );
            }
        }
        if matches!(module.resolve(b.get("public_access_prevention")), HValue::Str(ref s) if s == "enforced")
        {
            f.public = Some(false);
            let loc = f.locator.clone();
            set_note(
                &mut f,
                "public",
                format!("{}: public access prevention enforced", loc),
            );
        }
        let mut ages: Vec<i128> = Vec::new();
        for rule in b.children("lifecycle_rule") {
            if rule.children("action").iter().any(
                |a| matches!(module.resolve(a.get("type")), HValue::Str(ref s) if s == "Delete"),
            ) {
                for c in rule.children("condition") {
                    if let HValue::Int(a) = module.resolve(c.get("age")) {
                        ages.push(a);
                    }
                }
            }
        }
        gcs_lock(module, &b, &mut f);
        if let Some(min_age) = ages.into_iter().min() {
            f.ttl_days = i64::try_from(min_age).ok();
            let loc = f.locator.clone();
            set_note(
                &mut f,
                "ttl_days",
                format!("{}: objects deleted after {min_age} days", loc),
            );
        }
        out.push(f);
    }
    for (path, b) in module.of_type("google_sql_database_instance") {
        let (region_name, country) = region("gcp", &module.resolve(b.get("region")));
        let mut f = StoreFinding {
            id: slug(&b.labels[1]),
            store_type: "relational_database".into(),
            locator: where_(&path, b.line),
            provider: "gcp".into(),
            region: region_name.clone(),
            country,
            confidence: "medium".into(),
            ..Default::default()
        };
        if let Some(rn) = &region_name {
            if !rn.is_empty() {
                let loc = f.locator.clone();
                set_note(&mut f, "region", format!("{}: region {rn}", loc));
            }
        }
        f.encryption_at_rest = Some(true);
        set_note(
            &mut f,
            "encryption_at_rest",
            "Cloud SQL always encrypts data at rest".into(),
        );
        for s in b.children("settings") {
            for ip in s.children("ip_configuration") {
                for net in ip.children("authorized_networks") {
                    if matches!(module.resolve(net.get("value")), HValue::Str(ref v) if v == "0.0.0.0/0")
                    {
                        f.public = Some(true);
                        set_note(
                            &mut f,
                            "public",
                            format!("{}: open to any address", where_(&path, net.line)),
                        );
                    }
                }
            }
        }
        out.push(f);
    }
    out
}

fn azure_findings(module: &Module) -> Vec<StoreFinding> {
    let mut out = Vec::new();
    for (path, b) in module.of_type("azurerm_storage_account") {
        let label = b.labels[1].clone();
        let (region_name, country) = region("azure", &module.resolve(b.get("location")));
        let mut f = StoreFinding {
            id: slug(&label),
            store_type: "object_store".into(),
            locator: where_(&path, b.line),
            provider: "azure".into(),
            region: region_name.clone(),
            country,
            confidence: "medium".into(),
            ..Default::default()
        };
        if let Some(rn) = &region_name {
            if !rn.is_empty() {
                let loc = f.locator.clone();
                set_note(&mut f, "region", format!("{}: location {rn}", loc));
            }
        }
        f.encryption_at_rest = Some(true);
        set_note(
            &mut f,
            "encryption_at_rest",
            "Azure Storage always encrypts data at rest".into(),
        );
        if matches!(
            module.resolve(b.get("allow_nested_items_to_be_public")),
            HValue::Bool(false)
        ) {
            f.public = Some(false);
            let loc = f.locator.clone();
            set_note(
                &mut f,
                "public",
                format!("{}: public access to containers turned off", loc),
            );
        }
        for key in ["storage_account_name", "storage_account_id"] {
            for (p, r) in module.attached(
                "azurerm_storage_container",
                "azurerm_storage_account",
                &label,
                key,
            ) {
                let resolved = module.resolve(r.get("container_access_type"));
                if matches!(&resolved, HValue::Str(s) if s == "blob" || s == "container") {
                    f.public = Some(true);
                    set_note(
                        &mut f,
                        "public",
                        format!(
                            "{}: container access type {}",
                            where_(&p, r.line),
                            hvalue_py_str(r.get("container_access_type"))
                        ),
                    );
                }
            }
        }
        out.push(f);
    }
    out
}

pub fn read_terraform(root: &str) -> Findings {
    let mut found = Findings {
        readers_run: vec!["iac-terraform".into()],
        ..Default::default()
    };
    let mut by_dir: Vec<(PathBuf, Vec<(PathBuf, Vec<Block>)>)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let paths = walk(root, &[".tf"], Some(&mut errors));
    let mut bad: Vec<(PathBuf, String)> = Vec::new();
    for path in &paths {
        found.files_read += 1;
        let display = display_path(path);
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                let prob = problem_os(&e);
                found.unreadable.push(format!("{display}: {prob}"));
                bad.push((path.clone(), prob));
                continue;
            }
        };
        let text = match String::from_utf8(bytes) {
            Ok(s) => normalize_newlines(&s),
            Err(_) => {
                let prob = problem_name("UnicodeDecodeError");
                found.unreadable.push(format!("{display}: {prob}"));
                bad.push((path.clone(), prob));
                continue;
            }
        };
        match parse_hcl(&text) {
            Ok(blocks) => {
                let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
                if let Some((_, files)) = by_dir.iter_mut().find(|(d, _)| *d == dir) {
                    files.push((path.clone(), blocks));
                } else {
                    by_dir.push((dir, vec![(path.clone(), blocks)]));
                }
            }
            Err(HclError(msg)) => {
                found.unreadable.push(format!("{display}: {msg}"));
                bad.push((path.clone(), problem_name("HclError")));
            }
        }
    }
    for (_, files) in by_dir {
        let module = Module::new(files);
        found.stores.extend(aws_buckets(&module));
        found.stores.extend(aws_databases(&module));
        found.stores.extend(gcp_findings(&module));
        found.stores.extend(azure_findings(&module));
    }
    finish_files(&mut found, "iac-terraform", &paths, &bad, &errors)
}
