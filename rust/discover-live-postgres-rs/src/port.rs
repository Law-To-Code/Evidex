//! The Rust port of `src/evidex/discover/live/postgres.py`.
//!
//! `check_conninfo` stays in Python: it parses libpq connection strings through
//! `psycopg.conninfo.conninfo_to_dict` and raises the kept `LiveSourceError`; `network_targets`
//! reads the environment; `read_postgres` connects through `psycopg`, the offline network
//! block and `ValueDetector`. `display_target` and `statement_log_notes` are pure and are
//! ported here. `statement_log_notes` returns the same one note as the source.

#![forbid(unsafe_code)]

use pycompat::{attr_get, dict_get, iterate, py_eq, py_str, truthy};
use serde_json::Value;

/// Python's `str.strip()`: Unicode whitespace plus the four C0 separators.
fn py_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
}

/// `str(value or "")`: the empty string when `value` is missing or falsy.
fn text_or_empty(value: Option<Value>) -> String {
    match value {
        Some(value) if truthy(&value) => py_str(&value),
        _ => String::new(),
    }
}

/// Port of `display_target` (`src/evidex/discover/live/postgres.py:173`).
pub fn display_target(
    host: Option<String>,
    port: Value,
    dbname: Option<String>,
) -> Result<String, String> {
    let mut host = match host {
        Some(host) if !host.is_empty() && !host.starts_with('/') && !host.starts_with('@') => host,
        _ => "localhost".to_string(),
    };
    if host.contains(':') && !host.starts_with('[') {
        host = format!("[{host}]");
    }
    let port = if truthy(&port) {
        py_str(&port)
    } else {
        "5432".to_string()
    };
    let dbname = dbname.filter(|name| !name.is_empty()).unwrap_or_default();
    Ok(format!("postgresql://{host}:{port}/{dbname}"))
}

/// Port of `statement_log_notes` (`src/evidex/discover/live/postgres.py:403`).
pub fn statement_log_notes(settings: Value, extensions: Value) -> Result<Vec<String>, String> {
    let preload = text_or_empty(attr_get(&settings, "shared_preload_libraries")?)
        .split(',')
        .map(|part| py_strip(part).to_string())
        .collect::<Vec<_>>();
    let mut audit = preload.iter().any(|name| name == "pgaudit");
    if !audit {
        for extension in iterate(&extensions)? {
            if attr_get(&extension, "name")?
                .is_some_and(|name| py_eq(&name, &Value::String("pgaudit".to_string())))
            {
                audit = true;
                break;
            }
        }
    }
    let audit_log = py_strip(&text_or_empty(attr_get(&settings, "pgaudit.log")?)).to_lowercase();
    let stmt = py_strip(&text_or_empty(attr_get(&settings, "log_statement")?)).to_lowercase();
    let dur = py_strip(&text_or_empty(attr_get(
        &settings,
        "log_min_duration_statement",
    )?))
    .to_string();
    let classes = audit_log
        .split(',')
        .map(py_strip)
        .filter(|class| !class.is_empty())
        .collect::<Vec<_>>();
    let audit_reads = audit
        && (classes.contains(&"read") || (classes.contains(&"all") && !classes.contains(&"-read")));
    let reads_logged = stmt == "all" || dur == "0" || audit_reads;
    let head = if dict_get(&settings, "log_statement").is_none() {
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
            "the statement log itself: the server is set to log statements ({how}), but Evidex reads \
             settings, not logs, so it cannot show the log is kept, protected or reviewed"
        )
    } else {
        let shown = if stmt.is_empty() { "none" } else { &stmt };
        format!(
            "a record of who read personal data: the server logs only {shown} statements \
             (log_statement) and pgaudit is not set to log reads, so reads of tables leave no trace \
             in its log"
        )
    };
    Ok(vec![head])
}
