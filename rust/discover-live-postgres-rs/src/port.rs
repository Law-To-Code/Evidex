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
use unicode_general_category::{GeneralCategory, get_general_category};

/// Python's `str.strip()`: Unicode whitespace plus the four C0 separators.
fn py_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
}

/// Python's Cased property, near enough: lowercase/uppercase plus titlecase letters.
fn cased(c: char) -> bool {
    c.is_lowercase()
        || c.is_uppercase()
        || get_general_category(c) == GeneralCategory::TitlecaseLetter
}

/// Python's Case_Ignorable property: Mn, Me, Cf, Lm, Sk and Word_Break punctuation.
fn case_ignorable(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::NonspacingMark
            | GeneralCategory::EnclosingMark
            | GeneralCategory::Format
            | GeneralCategory::ModifierLetter
            | GeneralCategory::ModifierSymbol
    ) || matches!(
        c,
        '\u{0027}'
            | '\u{002E}'
            | '\u{003A}'
            | '\u{00B7}'
            | '\u{0387}'
            | '\u{05F4}'
            | '\u{2018}'
            | '\u{2019}'
            | '\u{2024}'
            | '\u{2027}'
            | '\u{FE13}'
            | '\u{FE52}'
            | '\u{FE55}'
            | '\u{FF07}'
            | '\u{FF0E}'
            | '\u{FF1A}'
    )
}

/// Unicode Final_Sigma test for U+03A3 at `index`.
fn final_sigma(chars: &[char], index: usize) -> bool {
    let mut before = false;
    let mut i = index;
    while i > 0 {
        i -= 1;
        let c = chars[i];
        if case_ignorable(c) {
            continue;
        }
        before = cased(c);
        break;
    }
    if !before {
        return false;
    }
    let mut j = index + 1;
    while j < chars.len() {
        let c = chars[j];
        if case_ignorable(c) {
            j += 1;
            continue;
        }
        return !cased(c);
    }
    true
}

/// Python's `str.lower()`: Final_Sigma context rule, and Rust's tables map 48 code points
/// Unicode 17 added; Python 16 leaves them.
fn py_lower(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (index, &c) in chars.iter().enumerate() {
        if c == '\u{03A3}' {
            out.push(if final_sigma(&chars, index) {
                '\u{03C2}'
            } else {
                '\u{03C3}'
            });
            continue;
        }
        let o = c as u32;
        if matches!(
            o,
            0xA7CE
                | 0xA7D2
                | 0xA7D4
                | 0xA7DD
                | 0xA7E2
                | 0xAB6C
                | 0xAB6D
                | (0x16EA0..=0x16EB8)
                | 0x1DF40
                | 0x1DF48
                | 0x1DF4A
                | 0x1DF4D
                | 0x1DF51
                | 0x1DF68
                | 0x1DF6A
                | 0x1DF6C
                | 0x1DF6E
                | 0x1DF72
                | 0x1DF74
                | 0x1DF76
                | 0x1DF78
                | 0x1DF7A
                | 0x1DF7C
                | 0x1DF7E
        ) {
            out.push(c);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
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
    let audit_log = py_lower(py_strip(&text_or_empty(attr_get(
        &settings,
        "pgaudit.log",
    )?)));
    let stmt = py_lower(py_strip(&text_or_empty(attr_get(
        &settings,
        "log_statement",
    )?)));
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
