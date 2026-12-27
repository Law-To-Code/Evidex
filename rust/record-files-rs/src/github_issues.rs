//! GitHub issue sync helpers mirroring src/evidex/github_issues.py (pure logic plus an injected
//! HTTP caller so the transport can enforce the allowed-host allowlist).

use std::collections::HashSet;

use serde_json::{Map, Value};
use yaml_rs::py::{is_truthy, py_repr_str, py_str};

use crate::records::{Error, Result, fallback, record_error};

pub const API: &str = "https://api.github.com";
pub const MANAGED: &[&str] = &["overdue"];
pub const MAX_RESPONSE_BYTES: usize = 10_000_000;

/// A callable HTTP transport returning the decoded JSON body (or None for an empty body).
pub type HttpCall<'a> = dyn FnMut(&str, &str, &str, Option<&Value>) -> Result<Option<Value>> + 'a;

fn repo_shape(repo: &str) -> bool {
    // Python's `$` in a regex also matches just before one trailing newline.
    let trimmed = repo.strip_suffix('\n').unwrap_or(repo);
    let mut parts = trimmed.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    !owner.is_empty() && !name.is_empty() && owner.chars().all(ok_char) && name.chars().all(ok_char)
}

/// Port of `check_repo` (`src/evidex/github_issues.py:37`).
pub fn check_repo(repo: &str) -> Result<String> {
    if !repo_shape(repo) || repo.contains("..") {
        return record_error(format!(
            "{} is not a repository name; use owner/name",
            py_repr_str(repo)
        ));
    }
    Ok(repo.to_string())
}

/// Python's `urllib.parse.quote(text, safe='')`.
pub fn quote_component(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// The item id in an issue body's hidden marker, using Python's `re.search` leftmost semantics.
pub fn marker_id(body: &str) -> Option<String> {
    const PREFIX: &str = "<!-- evidex-plan-item: ";
    let mut from = 0usize;
    while let Some(rel) = body[from..].find(PREFIX) {
        let start = from + rel;
        let rest = &body[start + PREFIX.len()..];
        let rest_bytes = rest.as_bytes();
        if rest_bytes.len() >= 18 + 4
            && rest_bytes[0] == b'f'
            && rest_bytes[1] == b'-'
            && rest_bytes[2..18]
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            && &rest_bytes[18..22] == b" -->"
        {
            return Some(rest[..18].to_string());
        }
        // Advance one character past the start to mirror regex search trying every position.
        let step = body[start..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        from = start + step;
    }
    None
}

/// Port of `existing_issues` (`src/evidex/github_issues.py:64`) with an injected HTTP caller.
pub fn existing_issues(
    repo: &str,
    token: &str,
    label: &str,
    call: &mut HttpCall<'_>,
    api: &str,
) -> Result<Map<String, Value>> {
    let mut found = Map::new();
    let mut page: u32 = 1;
    loop {
        let url = format!(
            "{api}/repos/{repo}/issues?state=all&labels={}&per_page=100&page={page}",
            quote_component(label)
        );
        let response = call("GET", &url, token, None)?;
        let batch: Vec<Value> = match response {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items,
            Some(_) => return fallback(),
        };
        for issue_val in &batch {
            let Some(issue) = issue_val.as_object() else {
                return fallback();
            };
            if issue.contains_key("pull_request") {
                continue;
            }
            let body = match issue.get("body") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) => s.as_str(),
                Some(v) if !is_truthy(v) => "",
                Some(_) => return fallback(),
            };
            if let Some(id) = marker_id(body)
                && !found.contains_key(&id)
            {
                found.insert(id, issue_val.clone());
            }
        }
        if batch.len() < 100 || page >= 50 {
            return Ok(found);
        }
        page += 1;
    }
}

fn label_names(issue: &Map<String, Value>) -> Result<Vec<String>> {
    let labels = match issue.get("labels") {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(Value::Null) => return fallback(),
        Some(_) => return fallback(),
    };
    let mut have: Vec<String> = Vec::with_capacity(labels.len());
    for lbl in labels {
        if let Some(obj) = lbl.as_object() {
            let name = obj.get("name").ok_or(Error::Fallback)?;
            have.push(py_str(name));
        } else {
            have.push(py_str(lbl));
        }
    }
    have.sort();
    Ok(have)
}

fn body_matches(issue_body: Option<&Value>, payload_body: &str) -> bool {
    match issue_body {
        None | Some(Value::Null) => payload_body.is_empty(),
        Some(Value::String(s)) => s == payload_body,
        Some(v) if !is_truthy(v) => payload_body.is_empty(),
        Some(_) => false,
    }
}

/// Port of `plan_actions` (`src/evidex/github_issues.py:82`).
pub fn plan_actions(payloads: &[Value], existing: &Map<String, Value>) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for p_val in payloads {
        let Some(p) = p_val.as_object() else {
            return fallback();
        };
        let id_val = p.get("id").ok_or(Error::Fallback)?;
        let id = match id_val {
            Value::String(s) => s.clone(),
            _ => return fallback(),
        };
        let issue_opt = match existing.get(&id) {
            None | Some(Value::Null) => None,
            Some(issue_val) => {
                let Some(issue) = issue_val.as_object() else {
                    return fallback();
                };
                Some(issue)
            }
        };
        let p_state = p
            .get("state")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?;
        let Some(issue) = issue_opt else {
            if p_state == "open" {
                let mut item = Map::new();
                item.insert("action".into(), Value::String("create".into()));
                item.insert("id".into(), id_val.clone());
                item.insert("number".into(), Value::Null);
                item.insert("payload".into(), p_val.clone());
                out.push(Value::Object(item));
            }
            continue;
        };
        let have_labels = label_names(issue)?;
        let p_labels = p
            .get("labels")
            .and_then(Value::as_array)
            .ok_or(Error::Fallback)?;
        let mut p_label_strings: Vec<String> = Vec::with_capacity(p_labels.len());
        for lbl in p_labels {
            let Some(s) = lbl.as_str() else {
                return fallback();
            };
            p_label_strings.push(s.to_string());
        }
        let first_label = p_label_strings.first().ok_or(Error::Fallback)?.clone();
        let mut want_set: HashSet<String> = have_labels.iter().cloned().collect();
        want_set.remove(MANAGED[0]);
        want_set.remove(&first_label);
        for lbl in p_label_strings {
            want_set.insert(lbl);
        }
        let mut want_labels: Vec<String> = want_set.into_iter().collect();
        want_labels.sort();

        let same = issue.get("title") == p.get("title")
            && body_matches(
                issue.get("body"),
                p.get("body")
                    .and_then(Value::as_str)
                    .ok_or(Error::Fallback)?,
            )
            && issue.get("state") == p.get("state")
            && want_labels == have_labels;
        if same {
            continue;
        }
        let issue_state = issue.get("state");
        let action = if issue_state != p.get("state") {
            if p_state == "closed" {
                "close"
            } else {
                "reopen"
            }
        } else {
            "update"
        };
        let number = issue.get("number").ok_or(Error::Fallback)?.clone();
        let mut item = Map::new();
        item.insert("action".into(), Value::String(action.into()));
        item.insert("id".into(), id_val.clone());
        item.insert("number".into(), number);
        item.insert("payload".into(), p_val.clone());
        item.insert(
            "labels".into(),
            Value::Array(want_labels.into_iter().map(Value::String).collect()),
        );
        out.push(Value::Object(item));
    }
    Ok(out)
}

/// Port of `apply_actions` (`src/evidex/github_issues.py:121`) with an injected HTTP caller.
pub fn apply_actions(
    actions: Vec<Value>,
    repo: &str,
    token: &str,
    call: &mut HttpCall<'_>,
    api: &str,
) -> Result<Vec<Value>> {
    let mut done = Vec::with_capacity(actions.len());
    for action_val in actions {
        let Some(mut a) = action_val.as_object().cloned() else {
            return fallback();
        };
        let payload = a.get("payload").cloned().ok_or(Error::Fallback)?;
        let Some(p) = payload.as_object() else {
            return fallback();
        };
        let action = a
            .get("action")
            .and_then(Value::as_str)
            .ok_or(Error::Fallback)?
            .to_string();
        if action == "create" {
            let mut body = Map::new();
            body.insert(
                "title".into(),
                p.get("title").cloned().ok_or(Error::Fallback)?,
            );
            body.insert(
                "body".into(),
                p.get("body").cloned().ok_or(Error::Fallback)?,
            );
            body.insert(
                "labels".into(),
                p.get("labels").cloned().ok_or(Error::Fallback)?,
            );
            let url = format!("{api}/repos/{repo}/issues");
            let made = call("POST", &url, token, Some(&Value::Object(body)))?;
            let number = match made {
                None | Some(Value::Null) => Value::Null,
                Some(Value::Object(obj)) => obj.get("number").cloned().unwrap_or(Value::Null),
                Some(v) if !is_truthy(&v) => Value::Null,
                Some(_) => return fallback(),
            };
            a.insert("number".into(), number);
        } else {
            let labels = match a.get("labels") {
                Some(v) => v.clone(),
                None => p.get("labels").cloned().ok_or(Error::Fallback)?,
            };
            let mut body = Map::new();
            body.insert(
                "title".into(),
                p.get("title").cloned().ok_or(Error::Fallback)?,
            );
            body.insert(
                "body".into(),
                p.get("body").cloned().ok_or(Error::Fallback)?,
            );
            body.insert("labels".into(), labels);
            body.insert(
                "state".into(),
                p.get("state").cloned().ok_or(Error::Fallback)?,
            );
            let number = a.get("number").ok_or(Error::Fallback)?;
            let number_text = crate::records::value_py_str(number);
            let url = format!("{api}/repos/{repo}/issues/{number_text}");
            call("PATCH", &url, token, Some(&Value::Object(body)))?;
        }
        done.push(Value::Object(a));
    }
    Ok(done)
}

fn parse_host_port(url: &str, default_port: u16) -> Option<(String, u16)> {
    let (rest, explicit_default) = match url.split_once("://") {
        Some((scheme, rest)) => (
            rest,
            if scheme.eq_ignore_ascii_case("https") {
                443
            } else {
                80
            },
        ),
        None => (url, default_port),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    let (host, port_text) = if let Some(after) = hostport.strip_prefix('[') {
        let end = after.find(']')?;
        let host = &after[..end];
        let rest = &after[end + 1..];
        let port = rest.strip_prefix(':');
        (host, port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        // A colon with a non-numeric tail is not a port in urllib; treat as invalid/part of host.
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            (h, Some(p))
        } else {
            (hostport, None)
        }
    } else {
        (hostport, None)
    };
    let port = match port_text {
        Some(p) if !p.is_empty() => p.parse::<u16>().ok()?,
        _ => {
            if url.contains("://") {
                explicit_default
            } else {
                default_port
            }
        }
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, if port == 0 { explicit_default } else { port }))
}

fn env_proxies() -> Vec<(String, String)> {
    let mut environment: Vec<(String, String, String)> = Vec::new();
    let mut proxies: Vec<(String, String)> = Vec::new();
    let set = |list: &mut Vec<(String, String)>, key: String, value: String| {
        if let Some(entry) = list.iter_mut().find(|(k, _)| *k == key) {
            entry.1 = value;
        } else {
            list.push((key, value));
        }
    };
    let remove = |list: &mut Vec<(String, String)>, key: &str| {
        list.retain(|(k, _)| k != key);
    };
    let mut has_request_method = false;
    for (name, value) in std::env::vars_os() {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        if name == "REQUEST_METHOD" {
            has_request_method = true;
        }
        let chars: Vec<char> = name.chars().collect();
        if chars.len() > 5 && chars[chars.len() - 6] == '_' {
            let tail: String = chars[chars.len() - 5..].iter().collect();
            if tail.eq_ignore_ascii_case("proxy") {
                let proxy_name: String = chars[..chars.len() - 6]
                    .iter()
                    .collect::<String>()
                    .to_lowercase();
                environment.push((name.to_string(), value.to_string(), proxy_name.clone()));
                if !value.is_empty() {
                    set(&mut proxies, proxy_name, value.to_string());
                }
            }
        }
    }
    if has_request_method {
        remove(&mut proxies, "http");
    }
    for (name, value, proxy_name) in environment {
        if name.ends_with("_proxy") {
            if !value.is_empty() {
                set(&mut proxies, proxy_name, value);
            } else {
                remove(&mut proxies, &proxy_name);
            }
        }
    }
    proxies
}

/// Python's `urllib.request.getproxies().get("https")`.
pub fn https_proxy_env() -> Option<String> {
    env_proxies()
        .into_iter()
        .find(|(k, _)| k == "https")
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

/// Python's `urllib.request.proxy_bypass_environment(host)` for the `api.github.com` host.
pub fn proxy_bypass(host: &str) -> bool {
    let proxies = env_proxies();
    let Some((_, no_proxy)) = proxies.iter().find(|(k, _)| k == "no") else {
        return false;
    };
    if no_proxy == "*" {
        return true;
    }
    let host = host.to_ascii_lowercase();
    let hostonly = if let Some(rest) = host.strip_prefix('[') {
        match rest.find(']') {
            Some(end) => &host[..end + 2],
            None => host.as_str(),
        }
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => host.as_str(),
        }
    };
    for raw in no_proxy.split(',') {
        let name = yaml_rs::py::py_strip(raw);
        if name.is_empty() {
            continue;
        }
        let name = name.trim_start_matches('.').to_ascii_lowercase();
        if hostonly == name || host == name {
            return true;
        }
        let suffix = format!(".{name}");
        if hostonly.ends_with(&suffix) || host.ends_with(&suffix) {
            return true;
        }
    }
    false
}

/// Port of `allowed_hosts` (`src/evidex/github_issues.py:139`).
pub fn allowed_hosts(api: &str) -> Vec<(String, u16)> {
    let mut hosts = Vec::new();
    if let Some((host, port)) = parse_host_port(api, 443) {
        hosts.push((host, port));
    }
    if let Some(proxy) = https_proxy_env() {
        let full = if proxy.contains("://") {
            proxy
        } else {
            format!("http://{proxy}")
        };
        let default_port = if full
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
        {
            443
        } else {
            80
        };
        if let Some((host, port)) = parse_host_port(&full, default_port) {
            hosts.push((host, port));
        }
    }
    hosts
}
