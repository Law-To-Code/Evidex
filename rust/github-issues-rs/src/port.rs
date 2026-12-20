//! The Rust port of `src/evidex/github_issues.py`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value, json};

const API: &str = "https://api.github.com";
const MANAGED: &str = "overdue";

/// Port of `check_repo` (`src/evidex/github_issues.py:37`).
pub fn check_repo(repo: String) -> Result<String, String> {
    if !repo_shape(&repo) || repo.contains("..") {
        return Err(format!(
            "evidex.github_issues.SyncError: {repo:?} is not a repository name; use owner/name"
        ));
    }
    Ok(repo)
}

fn repo_shape(repo: &str) -> bool {
    // Python's `$` also matches just before one trailing newline.
    let trimmed = repo.strip_suffix('\n').unwrap_or(repo);
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let is_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    !owner.is_empty() && !name.is_empty() && owner.chars().all(is_char) && name.chars().all(is_char)
}

/// Port of `plan_actions` (`src/evidex/github_issues.py:82`).
pub fn plan_actions(
    payloads: serde_json::Value,
    existing: serde_json::Value,
) -> Result<Vec<serde_json::Value>, String> {
    let items = payload_items(&payloads)?;
    let mut out = Vec::new();
    for p in &items {
        // `existing.get(...)` is resolved before the argument `p["id"]`.
        let existing_obj = existing
            .as_object()
            .ok_or_else(|| attr_error(&existing, "get"))?;
        let p_obj = p.as_object().ok_or_else(|| type_error(p))?;
        let id = p_obj.get("id").ok_or_else(|| key_error("id"))?;
        if id.is_array() || id.is_object() {
            return Err("TypeError: unhashable type".to_string());
        }
        let issue = match id {
            Value::String(key) => existing_obj.get(key),
            _ => None,
        };
        let issue = match issue {
            None | Some(Value::Null) => {
                let state = p_obj.get("state").ok_or_else(|| key_error("state"))?;
                if state.as_str() == Some("open") {
                    out.push(json!({
                        "action": "create", "id": id.clone(), "number": null, "payload": p.clone()
                    }));
                }
                continue;
            }
            Some(v) => v,
        };
        let issue_obj = issue.as_object().ok_or_else(|| attr_error(issue, "get"))?;
        let have = have_labels(issue_obj)?;
        let p_labels_value = p_obj.get("labels").ok_or_else(|| key_error("labels"))?;
        let (p_labels, first_label) = p_label_list(p_labels_value)?;
        let mut want_set: BTreeSet<String> = have.iter().cloned().collect();
        want_set.remove(MANAGED);
        want_set.remove(&first_label);
        want_set.extend(p_labels);
        let want_labels: Vec<String> = want_set.into_iter().collect();

        let mut same = py_eq_opt(
            issue_obj.get("title"),
            p_obj.get("title").ok_or_else(|| key_error("title"))?,
        );
        if same {
            let p_body = p_obj.get("body").ok_or_else(|| key_error("body"))?;
            same = py_body_eq(issue_obj.get("body"), p_body);
        }
        if same {
            let p_state = p_obj.get("state").ok_or_else(|| key_error("state"))?;
            same = py_eq_opt(issue_obj.get("state"), p_state);
        }
        if same && want_labels == have {
            continue;
        }
        let p_state = p_obj.get("state").ok_or_else(|| key_error("state"))?;
        let action = if py_eq_opt(issue_obj.get("state"), p_state) {
            "update"
        } else if p_state.as_str() == Some("closed") {
            "close"
        } else {
            "reopen"
        };
        let number = issue_obj.get("number").ok_or_else(|| key_error("number"))?;
        out.push(json!({
            "action": action,
            "id": id.clone(),
            "number": number.clone(),
            "payload": p.clone(),
            "labels": want_labels,
        }));
    }
    Ok(out)
}

fn payload_items(payloads: &Value) -> Result<Vec<Value>, String> {
    match payloads {
        Value::Array(items) => Ok(items.clone()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        Value::Object(o) => {
            if o.len() == 1
                && let Some(items) = o
                    .get("$tuple")
                    .or_else(|| o.get("$set"))
                    .and_then(Value::as_array)
            {
                return Ok(items.clone());
            }
            if o.len() == 1
                && let Some(Value::Object(inner)) = o.get("$object")
            {
                return Ok(inner.keys().map(|k| Value::String(k.clone())).collect());
            }
            Ok(o.keys().map(|k| Value::String(k.clone())).collect())
        }
        _ => Err(format!(
            "TypeError: '{}' object is not iterable",
            type_name(payloads)
        )),
    }
}

fn key_error(key: &str) -> String {
    format!("KeyError: '{key}'")
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

fn type_error(v: &Value) -> String {
    match v {
        Value::String(_) => "TypeError: string indices must be integers, not 'str'".to_string(),
        Value::Array(_) => {
            "TypeError: list indices must be integers or slices, not str".to_string()
        }
        _ => format!("TypeError: '{}' object is not subscriptable", type_name(v)),
    }
}

fn attr_error(v: &Value, attr: &str) -> String {
    format!(
        "AttributeError: '{}' object has no attribute '{attr}'",
        type_name(v)
    )
}

fn have_labels(issue: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(labels) = issue.get("labels") else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    match labels {
        Value::Array(items) => {
            for item in items {
                if let Value::Object(fields) = item {
                    let name = fields.get("name").ok_or_else(|| key_error("name"))?;
                    names.push(label_name(name)?);
                } else {
                    names.push(python_str(item));
                }
            }
        }
        Value::String(s) => names.extend(s.chars().map(|c| c.to_string())),
        Value::Object(o) => names.extend(o.keys().cloned()),
        _ => return Err("TypeError: object is not iterable".to_string()),
    }
    names.sort();
    Ok(names)
}

fn label_name(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Array(_) | Value::Object(_) => Err("TypeError: unhashable type".to_string()),
        other => Ok(python_str(other)),
    }
}

fn p_label_list(v: &Value) -> Result<(Vec<String>, String), String> {
    let (labels, message) = match v {
        Value::Array(items) => (
            items
                .iter()
                .map(label_name)
                .collect::<Result<Vec<String>, String>>()?,
            "IndexError: list index out of range",
        ),
        Value::String(s) => (
            s.chars().map(|c| c.to_string()).collect(),
            "IndexError: string index out of range",
        ),
        Value::Object(_) => return Err("KeyError: 0".to_string()),
        _ => {
            return Err(format!(
                "TypeError: '{}' object is not subscriptable",
                type_name(v)
            ));
        }
    };
    let first = labels.first().cloned().ok_or_else(|| message.to_string())?;
    Ok((labels, first))
}

fn python_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(b) => (if *b { "True" } else { "False" }).to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn py_eq_opt(opt: Option<&Value>, other: &Value) -> bool {
    match opt {
        None => matches!(other, Value::Null),
        Some(v) => v == other,
    }
}

fn py_body_eq(opt: Option<&Value>, p_body: &Value) -> bool {
    let truthy = opt.is_some_and(|v| match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    });
    if truthy {
        opt == Some(p_body)
    } else {
        p_body.as_str() == Some("")
    }
}

/// Port of `allowed_hosts` (`src/evidex/github_issues.py:139`).
///
/// `api` defaults to `API` in the source.
pub fn allowed_hosts(api: Option<String>) -> Result<Vec<serde_json::Value>, String> {
    let api = api.unwrap_or_else(|| API.to_string());
    let u = urlsplit(&api)?;
    let mut hosts = vec![json!({"$tuple": [u.hostname_or_empty(), u.port_or(443)?]})];
    if let Some(proxy) = https_proxy() {
        let proxy_url = if proxy.contains("://") {
            proxy
        } else {
            format!("http://{proxy}")
        };
        let p = urlsplit(&proxy_url)?;
        if let Some(host) = p.hostname.clone().filter(|h| !h.is_empty()) {
            let default = if p.scheme == "https" { 443 } else { 80 };
            hosts.push(json!({"$tuple": [host, p.port_or(default)?]}));
        }
    }
    Ok(hosts)
}

struct SplitUrl {
    scheme: String,
    hostname: Option<String>,
    port: Option<String>,
}

impl SplitUrl {
    fn hostname_or_empty(&self) -> String {
        self.hostname.clone().unwrap_or_default()
    }

    fn port_or(&self, default: u16) -> Result<u16, String> {
        let Some(raw) = &self.port else {
            return Ok(default);
        };
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "ValueError: Port could not be cast to integer value as '{raw}'"
            ));
        }
        match raw.parse::<u32>() {
            Ok(0) => Ok(default),
            Ok(port) if port <= 65535 => Ok(port as u16),
            _ => Err("ValueError: Port out of range 0-65535".to_string()),
        }
    }
}

fn urlsplit(url: &str) -> Result<SplitUrl, String> {
    let mut s: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .replace(['\t', '\r', '\n'], "");
    let mut scheme = String::new();
    if let Some(i) = s.find(':')
        && i > 0
        && s[..i]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && s[..i].chars().all(is_scheme_char)
    {
        scheme = s[..i].to_ascii_lowercase();
        s = s[i + 1..].to_string();
    }
    let Some(after) = s.strip_prefix("//") else {
        return Ok(SplitUrl {
            scheme,
            hostname: None,
            port: None,
        });
    };
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let netloc = &after[..end];
    if (netloc.contains('[') && !netloc.contains(']'))
        || (netloc.contains(']') && !netloc.contains('['))
    {
        return Err("ValueError: Invalid IPv6 URL".to_string());
    }
    let hostinfo = match netloc.rfind('@') {
        Some(i) => &netloc[i + 1..],
        None => netloc,
    };
    let (host_part, port_part) = if let Some(open) = hostinfo.find('[') {
        let bracketed = &hostinfo[open + 1..];
        let (host, rest) = match bracketed.find(']') {
            Some(j) => (&bracketed[..j], &bracketed[j + 1..]),
            None => (bracketed, ""),
        };
        let port = match rest.find(':') {
            Some(k) => &rest[k + 1..],
            None => "",
        };
        (host, port)
    } else {
        match hostinfo.find(':') {
            Some(k) => (&hostinfo[..k], &hostinfo[k + 1..]),
            None => (hostinfo, ""),
        }
    };
    let hostname = if host_part.is_empty() {
        None
    } else {
        Some(match host_part.find('%') {
            Some(j) => format!(
                "{}{}{}",
                host_part[..j].to_lowercase(),
                '%',
                &host_part[j + 1..]
            ),
            None => host_part.to_lowercase(),
        })
    };
    let port = if port_part.is_empty() {
        None
    } else {
        Some(port_part.to_string())
    };
    Ok(SplitUrl {
        scheme,
        hostname,
        port,
    })
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

fn proxy_key(name: &str) -> Option<String> {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() <= 5 || chars[chars.len() - 6] != '_' {
        return None;
    }
    let tail: String = chars[chars.len() - 5..].iter().collect();
    if tail.to_lowercase() != "proxy" {
        return None;
    }
    Some(
        chars[..chars.len() - 6]
            .iter()
            .collect::<String>()
            .to_lowercase(),
    )
}

fn https_proxy() -> Option<String> {
    let mut proxies: HashMap<String, String> = HashMap::new();
    let mut lower = Vec::new();
    for (name, value) in std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
    {
        let Some(key) = proxy_key(&name) else {
            continue;
        };
        if !value.is_empty() {
            proxies.insert(key.clone(), value.clone());
        }
        if name.ends_with("_proxy") {
            lower.push((key, value));
        }
    }
    if std::env::var_os("REQUEST_METHOD").is_some() {
        proxies.remove("http");
    }
    for (key, value) in lower {
        if value.is_empty() {
            proxies.remove(&key);
        } else {
            proxies.insert(key, value);
        }
    }
    proxies.get("https").cloned()
}
