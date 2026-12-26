//! Ports of live-reader display and failure handling (`live/postgres.py`, `live/__init__.py`).
//! Making the actual PostgreSQL or website connection stays with the Python original when the
//! optional driver/network client is needed.

use serde_json::{Map, Value};

use crate::model::{Error, Result};
use yaml_rs::py::{is_truthy, py_repr_str, py_str, py_strip};

pub const FORMAT: &str = "evidex-live-record/1";
pub const LIVE_COLLECTORS: &[&str] = &["postgres", "site-live"];

pub fn now_utc() -> String {
    record_files_rs::date::now_utc_stamp()
}

pub fn live_record(system: &str, sources: Vec<Value>, version: &str) -> Value {
    let mut m = Map::new();
    m.insert("format".into(), Value::String(FORMAT.into()));
    m.insert("tool_version".into(), Value::String(version.into()));
    m.insert("system".into(), Value::String(system.into()));
    m.insert("made_at".into(), Value::String(now_utc()));
    m.insert("note".into(), Value::String(
        "What evidex saw on the live systems it read, read-only: structure, settings and headers. It holds no values from the database and no cookie values or passwords. Evidence for a person to review, not legal advice.".into(),
    ));
    m.insert("sources".into(), Value::Array(sources));
    Value::Object(m)
}

/// Split a psycopg-style connection string into key/value pairs.
fn parse_conninfo(conninfo: &str) -> Option<Vec<(String, String)>> {
    let trimmed = conninfo.trim();
    if trimmed.starts_with("postgresql://") || trimmed.starts_with("postgres://") {
        let rest = trimmed.split_once("://").map(|(_, r)| r)?;
        let (before_query, query) = match rest.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (before_query, None),
        };
        let mut params: Vec<(String, String)> = Vec::new();
        let mut hostpart = authority;
        if let Some((userinfo, host)) = authority.rsplit_once('@') {
            hostpart = host;
            let (user, password) = match userinfo.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (userinfo, None),
            };
            if !user.is_empty() {
                params.push(("user".into(), percent_decode(user)));
            }
            if let Some(p) = password {
                params.push(("password".into(), percent_decode(p)));
            }
        }
        if !hostpart.is_empty() {
            let (host, port) = if hostpart.starts_with('[') {
                match hostpart.find(']') {
                    Some(pos) => {
                        let h = &hostpart[1..pos];
                        let rest = &hostpart[pos + 1..];
                        let p = rest.strip_prefix(':');
                        (percent_decode(h), p.map(str::to_string))
                    }
                    None => (percent_decode(hostpart), None),
                }
            } else {
                match hostpart.rsplit_once(':') {
                    Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                        (percent_decode(h), Some(p.to_string()))
                    }
                    _ => (percent_decode(hostpart), None),
                }
            };
            if !host.is_empty() {
                params.push(("host".into(), host));
            }
            if let Some(p) = port {
                params.push(("port".into(), p));
            }
        }
        if let Some(db) = path
            && !db.is_empty()
        {
            params.push(("dbname".into(), percent_decode(db)));
        }
        if let Some(q) = query {
            for part in q.split('&') {
                if part.is_empty() {
                    continue;
                }
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                params.push((percent_decode(k), percent_decode(v)));
            }
        }
        return Some(params);
    }
    // key=value connection string with single-quoted values and backslash escapes
    let chars: Vec<char> = conninfo.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut params = Vec::new();
    while i < n {
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let ks = i;
        while i < n && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        if i >= n || chars[i] != '=' {
            return None;
        }
        let key: String = chars[ks..i].iter().collect();
        i += 1;
        let mut val = String::new();
        if i < n && chars[i] == '\'' {
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    val.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '\'' {
                    i += 1;
                    closed = true;
                    break;
                }
                val.push(chars[i]);
                i += 1;
            }
            if !closed {
                return None;
            }
        } else {
            while i < n && !chars[i].is_whitespace() {
                val.push(chars[i]);
                i += 1;
            }
        }
        params.push((key, val));
    }
    Some(params)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn check_conninfo(conninfo: &str, password_allowed: bool) -> Result<Vec<(String, String)>> {
    let params = parse_conninfo(conninfo)
        .ok_or_else(|| Error::Live("the PostgreSQL connection string could not be read".into()))?;
    if params
        .iter()
        .any(|(k, v)| k.contains('\0') || v.contains('\0'))
    {
        return Err(Error::Live(
            "the PostgreSQL connection string must not contain NUL bytes".into(),
        ));
    }
    let has_password = params
        .iter()
        .any(|(k, v)| matches!(k.as_str(), "password" | "sslpassword") && !v.is_empty());
    if has_password && !password_allowed {
        return Err(Error::Live(
            "the PostgreSQL connection string holds a password. Leave it out and set PGPASSWORD or use a password file (~/.pgpass), or pass the whole string with --postgres-env, so the password stays out of your shell history and the list of running programs".into(),
        ));
    }
    if params.iter().any(|(k, v)| k == "service" && !v.is_empty()) {
        return Err(Error::Live(
            "service names are not supported yet: give host, port, dbname and user in the connection string instead".into(),
        ));
    }
    Ok(params)
}

fn param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

pub fn network_targets_with_env(
    params: &[(String, String)],
    env: impl Fn(&str) -> Option<String>,
) -> Result<Vec<(String, u16)>> {
    let host_raw = param(params, "host")
        .map(str::to_string)
        .or_else(|| env("PGHOST"))
        .unwrap_or_default();
    let addr_raw = param(params, "hostaddr")
        .map(str::to_string)
        .or_else(|| env("PGHOSTADDR"))
        .unwrap_or_default();
    let port_raw = param(params, "port")
        .map(str::to_string)
        .or_else(|| env("PGPORT"))
        .unwrap_or_else(|| "5432".to_string());
    let hosts: Vec<&str> = host_raw.split(',').collect();
    let addrs: Vec<&str> = addr_raw.split(',').collect();
    let ports: Vec<&str> = port_raw.split(',').collect();
    let count = hosts.len().max(addrs.len());
    let mut out = Vec::new();
    for i in 0..count {
        let host = hosts.get(i).copied().unwrap_or("");
        let mut raw_port = if i < ports.len() {
            ports[i]
        } else {
            *ports.last().unwrap_or(&"5432")
        };
        if raw_port.is_empty() {
            raw_port = "5432";
        }
        let port: u16 = raw_port.trim().parse().map_err(|_| {
            Error::Live(format!("invalid PostgreSQL port {}", py_repr_str(raw_port)))
        })?;
        if !host.is_empty() && !host.starts_with('/') && !host.starts_with('@') {
            out.push((host.to_string(), port));
        }
        if i < addrs.len() && !addrs[i].is_empty() {
            out.push((addrs[i].to_string(), port));
        }
    }
    Ok(out)
}

pub fn network_targets(params: &[(String, String)]) -> Result<Vec<(String, u16)>> {
    network_targets_with_env(params, |k| std::env::var(k).ok())
}

pub fn display_target(host: Option<&str>, port: Option<&str>, dbname: Option<&str>) -> String {
    let h = match host {
        Some(h) if !h.is_empty() && !h.starts_with('/') && !h.starts_with('@') => h,
        _ => "localhost",
    };
    let h = if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    };
    let p = match port {
        Some("") | Some("0") | None => "5432".to_string(),
        Some(p) => p.to_string(),
    };
    let db = dbname.unwrap_or("");
    format!("postgresql://{h}:{p}/{db}")
}

pub fn textish(category: &str, typname: &str) -> bool {
    category == "S" || matches!(typname, "json" | "jsonb" | "xml")
}

pub fn sqlstate_reason(sqlstate: Option<&str>) -> String {
    let state = sqlstate.unwrap_or("");
    if state == "42501" {
        return "no permission to read it".into();
    }
    if state == "57014" || state == "55P03" {
        return "took too long or waited for a lock".into();
    }
    let prefix: String = state.chars().take(2).collect();
    format!(
        "could not be read (error class {})",
        if prefix.is_empty() {
            "unknown".into()
        } else {
            prefix
        }
    )
}

fn setting_str(settings: &Map<String, Value>, key: &str) -> Option<String> {
    let v = settings.get(key)?;
    if !is_truthy(v) {
        return None;
    }
    Some(match v {
        Value::String(s) => s.clone(),
        _ => py_str(v),
    })
}

pub fn statement_log_notes(settings: &Map<String, Value>, extensions: &[Value]) -> Vec<String> {
    let preload_raw = setting_str(settings, "shared_preload_libraries").unwrap_or_default();
    let preload: Vec<String> = preload_raw
        .split(',')
        .map(|s| py_strip(s).to_string())
        .collect();
    let audit = preload.iter().any(|p| p == "pgaudit")
        || extensions.iter().any(|e| {
            e.as_object()
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                == Some("pgaudit")
        });
    let audit_log = setting_str(settings, "pgaudit.log")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let stmt = setting_str(settings, "log_statement")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let dur = setting_str(settings, "log_min_duration_statement")
        .unwrap_or_default()
        .trim()
        .to_string();
    let classes: Vec<String> = audit_log
        .split(',')
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    let audit_reads = audit
        && (classes.iter().any(|c| c == "read")
            || (classes.iter().any(|c| c == "all") && !classes.iter().any(|c| c == "-read")));
    let reads_logged = stmt == "all" || dur == "0" || audit_reads;
    let head = if !settings.contains_key("log_statement") {
        "whether the server logs statements (its settings could not be seen with this role)"
            .to_string()
    } else if reads_logged {
        let how = if audit_reads {
            format!("pgaudit (pgaudit.log={audit_log})")
        } else if stmt == "all" {
            format!("log_statement={stmt}")
        } else {
            "log_min_duration_statement=0".to_string()
        };
        format!(
            "the statement log itself: the server is set to log statements ({how}), but Evidex reads settings, not logs, so it cannot show the log is kept, protected or reviewed"
        )
    } else {
        let shown = if stmt.is_empty() { "none" } else { &stmt };
        format!(
            "a record of who read personal data: the server logs only {shown} statements (log_statement) and pgaudit is not set to log reads, so reads of tables leave no trace in its log"
        )
    };
    vec![head]
}

/// A live database connection needs the psycopg driver: native callers fall back to Python.
pub fn read_postgres_fallback() -> Result<()> {
    Err(Error::Fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_percent_encoded_password_in_uri() {
        let err = check_conninfo("postgresql://alice@db.example/app?%70assword=secret", false)
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("password"),
            "expected password rejection, got {err:?}"
        );
    }

    #[test]
    fn rejects_unclosed_single_quote_in_conninfo() {
        assert!(parse_conninfo("host='db.example dbname=app").is_none());
    }

    #[test]
    fn rejects_nul_byte_in_uri_params() {
        let err = check_conninfo(
            "postgresql://alice@db.example/app%00options%00-c%20x%3Dy",
            false,
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("NUL"));
    }
}
