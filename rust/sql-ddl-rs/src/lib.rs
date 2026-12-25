#![forbid(unsafe_code)]
//! Zero-dependency pure-Rust SQL DDL parser mirroring `src/evidex/discover/sql_ddl.py`.
//!
//! Reads `CREATE TABLE` and `ALTER TABLE ... ADD [COLUMN]` statements across PostgreSQL,
//! MySQL, SQLite, and SQL Server quoting styles, preserving exact 1-based line numbers.

use std::fs;
use std::io;
use std::path::Path;

const CONSTRAINT_WORDS: &[&str] = &[
    "constraint",
    "primary",
    "foreign",
    "unique",
    "check",
    "index",
    "key",
    "exclude",
    "fulltext",
    "spatial",
    "like",
    "period",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub table: String,
    pub name: String,
    pub col_type: String,
    pub locator: String,
    pub source: &'static str,
    pub collector: &'static str,
    pub store: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    pub store_id: String,
    pub store_type: &'static str,
    pub store_locator: String,
    pub source: &'static str,
    pub collector: &'static str,
    pub columns: Vec<Column>,
}

/// Mirror `evidex.discover._ids.slug`.
pub fn slug(text: &str) -> String {
    let lower = text.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut prev_underscore = false;
    for ch in lower.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches(['_', '.', '-']);
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unquote(ident: &str) -> &str {
    let s = ident.trim();
    if s.len() >= 2 && matches!(s.as_bytes()[0], b'"' | b'`' | b'[') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Blank out `--`, `/* */` comments and `'...'` string literal interiors while preserving
/// every byte offset and newline position (matching Python `_strip_comments`).
fn strip_comments(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = chars.clone();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '-' && i + 1 < n && chars[i + 1] == '-' {
            let mut j = i;
            while j < n && chars[j] != '\n' {
                out[j] = ' ';
                j += 1;
            }
            i = j;
        } else if chars[i] == '/' && i + 1 < n && chars[i + 1] == '*' {
            let mut j = i + 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '/') {
                j += 1;
            }
            let end = if j + 1 < n { j + 2 } else { n };
            for slot in out.iter_mut().take(end).skip(i) {
                if *slot != '\n' {
                    *slot = ' ';
                }
            }
            i = end;
        } else if chars[i] == '\'' {
            let mut j = i + 1;
            while j < n {
                if chars[j] == '\'' {
                    if j + 1 < n && chars[j + 1] == '\'' {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j += 1;
            }
            let end = (j + 1).min(n);
            if end > i + 1 {
                let inner_end = end.saturating_sub(1);
                for slot in out.iter_mut().take(inner_end).skip(i + 1) {
                    if *slot != '\n' {
                        *slot = ' ';
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

fn skip_ws(s: &str, mut pos: usize) -> usize {
    while pos < s.len() {
        let Some(ch) = s[pos..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    pos
}

fn skip_ws_required(s: &str, pos: usize) -> Option<usize> {
    let next = skip_ws(s, pos);
    (next > pos).then_some(next)
}

fn is_unicode_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn has_word_boundary_before(s: &str, start: usize) -> bool {
    s[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !is_unicode_word_char(ch))
}

fn match_kw(s: &str, pos: usize, kw: &str) -> Option<usize> {
    let end = pos + kw.len();
    if end <= s.len() && s.is_char_boundary(end) && s[pos..end].eq_ignore_ascii_case(kw) {
        Some(end)
    } else {
        None
    }
}

/// Match `_IDENT = (?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)`.
fn parse_ident(s: &str, pos: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    let first = bytes[pos];
    if first == b'"' || first == b'`' {
        let rest = &s[pos + 1..];
        let rel = rest.find(first as char)?;
        if rel == 0 {
            return None;
        }
        let end = pos + 1 + rel + 1;
        return Some((&s[pos..end], end));
    }
    if first == b'[' {
        let rest = &s[pos + 1..];
        let rel = rest.find(']')?;
        if rel == 0 {
            return None;
        }
        let end = pos + 1 + rel + 1;
        return Some((&s[pos..end], end));
    }
    if is_ident_start(first) {
        let mut end = pos + 1;
        while end < bytes.len() && is_ident_cont(bytes[end]) {
            end += 1;
        }
        return Some((&s[pos..end], end));
    }
    None
}

/// Match `_QUALIFIED = _IDENT(?:\s*\.\s*_IDENT)*`, returning `(last_unquoted_name, end_pos)`.
fn parse_qualified_table(s: &str, pos: usize) -> Option<(String, usize)> {
    let (mut last, mut end) = parse_ident(s, pos)?;
    loop {
        let ws1 = skip_ws(s, end);
        if ws1 < s.len() && s.as_bytes()[ws1] == b'.' {
            let ws2 = skip_ws(s, ws1 + 1);
            if let Some((next_ident, next_end)) = parse_ident(s, ws2) {
                last = next_ident;
                end = next_end;
                continue;
            }
        }
        break;
    }
    Some((unquote(last).to_string(), end))
}

fn match_create_table(s: &str, start: usize) -> Option<(String, usize)> {
    if !has_word_boundary_before(s, start) {
        return None;
    }
    let mut p = skip_ws_required(s, match_kw(s, start, "create")?)?;
    if let Some(after_or) = match_kw(s, p, "or")
        && let Some(p2) = skip_ws_required(s, after_or)
        && let Some(after_rep) = match_kw(s, p2, "replace")
        && let Some(p3) = skip_ws_required(s, after_rep)
    {
        p = p3;
    }
    if let Some(after_scope) = match_kw(s, p, "global").or_else(|| match_kw(s, p, "local"))
        && let Some(p2) = skip_ws_required(s, after_scope)
    {
        p = p2;
    }
    if let Some(after_mod) = match_kw(s, p, "temporary")
        .or_else(|| match_kw(s, p, "temp"))
        .or_else(|| match_kw(s, p, "unlogged"))
        && let Some(p2) = skip_ws_required(s, after_mod)
    {
        p = p2;
    }
    p = skip_ws_required(s, match_kw(s, p, "table")?)?;
    if let Some(after_if) = match_kw(s, p, "if")
        && let Some(p2) = skip_ws_required(s, after_if)
        && let Some(after_not) = match_kw(s, p2, "not")
        && let Some(p3) = skip_ws_required(s, after_not)
        && let Some(after_ex) = match_kw(s, p3, "exists")
        && let Some(p4) = skip_ws_required(s, after_ex)
    {
        p = p4;
    }
    let (table, after_name) = parse_qualified_table(s, p)?;
    let open = skip_ws(s, after_name);
    if open < s.len() && s.as_bytes()[open] == b'(' {
        Some((table, open + 1))
    } else {
        None
    }
}

fn try_alter_tail(s: &str, col_pos: usize, table: &str) -> Option<(String, String, String, usize)> {
    let (col_raw, after_col) = parse_ident(s, col_pos)?;
    let type_start = skip_ws_required(s, after_col)?;
    let bytes = s.as_bytes();
    if type_start >= bytes.len() || !bytes[type_start].is_ascii_alphabetic() {
        return None;
    }
    let mut type_end = type_start + 1;
    while type_end < bytes.len()
        && (bytes[type_end].is_ascii_alphanumeric()
            || bytes[type_end] == b'_'
            || bytes[type_end] == b' ')
    {
        type_end += 1;
    }
    if type_end < bytes.len()
        && bytes[type_end] == b'('
        && let Some(rel_close) = s[type_end + 1..].find(')')
    {
        type_end = type_end + 1 + rel_close + 1;
    }
    let first_type = s[type_start..type_end]
        .split_whitespace()
        .next()?
        .to_ascii_lowercase();
    Some((
        table.to_string(),
        unquote(col_raw).to_string(),
        first_type,
        type_end,
    ))
}

fn match_alter_add(s: &str, start: usize) -> Option<(String, String, String, usize)> {
    if !has_word_boundary_before(s, start) {
        return None;
    }
    let mut p = skip_ws_required(s, match_kw(s, start, "alter")?)?;
    p = skip_ws_required(s, match_kw(s, p, "table")?)?;
    if let Some(after_only) = match_kw(s, p, "only")
        && let Some(p2) = skip_ws_required(s, after_only)
    {
        p = p2;
    }
    if let Some(after_if) = match_kw(s, p, "if")
        && let Some(p2) = skip_ws_required(s, after_if)
        && let Some(after_ex) = match_kw(s, p2, "exists")
        && let Some(p3) = skip_ws_required(s, after_ex)
    {
        p = p3;
    }
    let (table, after_name) = parse_qualified_table(s, p)?;
    let q0 = skip_ws_required(s, after_name)?;
    let q = skip_ws_required(s, match_kw(s, q0, "add")?)?;

    // Try optional `COLUMN` and optional `IF NOT EXISTS` in regex greedy-then-backtrack order.
    let mut candidates = Vec::with_capacity(4);
    if let Some(after_col_kw) = match_kw(s, q, "column")
        && let Some(qc) = skip_ws_required(s, after_col_kw)
    {
        if let Some(after_if) = match_kw(s, qc, "if")
            && let Some(q2) = skip_ws_required(s, after_if)
            && let Some(after_not) = match_kw(s, q2, "not")
            && let Some(q3) = skip_ws_required(s, after_not)
            && let Some(after_ex) = match_kw(s, q3, "exists")
            && let Some(q4) = skip_ws_required(s, after_ex)
        {
            candidates.push(q4);
        }
        candidates.push(qc);
    }
    if let Some(after_if) = match_kw(s, q, "if")
        && let Some(q2) = skip_ws_required(s, after_if)
        && let Some(after_not) = match_kw(s, q2, "not")
        && let Some(q3) = skip_ws_required(s, after_not)
        && let Some(after_ex) = match_kw(s, q3, "exists")
        && let Some(q4) = skip_ws_required(s, after_ex)
    {
        candidates.push(q4);
    }
    candidates.push(q);

    for pos in candidates {
        if let Some(found) = try_alter_tail(s, pos, &table) {
            return Some(found);
        }
    }
    None
}

fn find_body(sql: &str, start: usize) -> Option<(&str, usize)> {
    let mut depth = 1usize;
    for (rel, ch) in sql[start..].char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Some((&sql[start..start + rel], start));
            }
        }
    }
    None
}

fn split_top_level(body: &str, offset: usize) -> Vec<(&str, usize)> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut begin = 0usize;
    for (j, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push((&body[begin..j], offset + begin));
                begin = j + 1;
            }
            _ => {}
        }
    }
    parts.push((&body[begin..], offset + begin));
    parts
}

fn line_of(sql: &str, offset: usize) -> usize {
    sql.as_bytes()[..offset]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// Normalize CRLF and bare CR to LF, matching Python's `Path.read_text()` universal newlines.
fn normalize_newlines(raw: &str) -> String {
    if !raw.contains('\r') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse SQL DDL text directly into `Collected` columns with `file:line` locators.
pub fn read_ddl_str(raw: &str, path_label: &str, store_id: Option<&str>) -> Collected {
    let normalized = normalize_newlines(raw);
    let sql = strip_comments(&normalized);
    let stem = Path::new(path_label)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed");
    let store = store_id
        .filter(|s| !s.is_empty())
        .map_or_else(|| slug(stem), str::to_string);
    let mut columns = Vec::new();

    // First pass: CREATE TABLE statements (matches Python order: all CREATE, then all ALTER).
    let mut i = 0;
    while i < sql.len() {
        let Some(b) = sql.as_bytes().get(i) else {
            break;
        };
        if !(*b == b'c' || *b == b'C') || !sql.is_char_boundary(i) {
            i += 1;
            continue;
        }
        if let Some((table, body_start)) = match_create_table(&sql, i) {
            if let Some((body, offset)) = find_body(&sql, body_start) {
                for (part, pos) in split_top_level(body, offset) {
                    let trimmed_start = part.trim_start();
                    if trimmed_start.is_empty() {
                        continue;
                    }
                    let lead = part.len() - trimmed_start.len();
                    let stripped = trimmed_start.trim_end();
                    let Some((first_raw, first_end)) = parse_ident(stripped, 0) else {
                        continue;
                    };
                    let quoted = matches!(first_raw.as_bytes()[0], b'"' | b'`' | b'[');
                    let lowered = first_raw.to_ascii_lowercase();
                    if !quoted && CONSTRAINT_WORDS.contains(&lowered.as_str()) {
                        continue;
                    }
                    let col_type = stripped[first_end..]
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    columns.push(Column {
                        table: table.clone(),
                        name: unquote(first_raw).to_string(),
                        col_type,
                        locator: format!("{path_label}:{}", line_of(&sql, pos + lead)),
                        source: "schema",
                        collector: "sql-ddl",
                        store: store.clone(),
                    });
                }
            }
            i = body_start;
            continue;
        }
        i += 1;
    }

    // Second pass: ALTER TABLE ... ADD [COLUMN] statements.
    let mut j = 0;
    while j < sql.len() {
        let Some(b) = sql.as_bytes().get(j) else {
            break;
        };
        if !(*b == b'a' || *b == b'A') || !sql.is_char_boundary(j) {
            j += 1;
            continue;
        }
        if let Some((table, col, col_type, end)) = match_alter_add(&sql, j) {
            columns.push(Column {
                table,
                name: col,
                col_type,
                locator: format!("{path_label}:{}", line_of(&sql, j)),
                source: "schema",
                collector: "sql-ddl",
                store: store.clone(),
            });
            j = end;
            continue;
        }
        j += 1;
    }

    Collected {
        store_id: store,
        store_type: "relational_database",
        store_locator: path_label.to_string(),
        source: "schema",
        collector: "sql-ddl",
        columns,
    }
}

/// Read and parse a SQL file from disk (UTF-8 lossy, matching Python `errors="replace"`).
pub fn read_ddl(path: &Path, store_id: Option<&str>) -> io::Result<Collected> {
    let bytes = fs::read(path)?;
    let raw = String::from_utf8_lossy(&bytes);
    let label = path.to_string_lossy();
    Ok(read_ddl_str(&raw, &label, store_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_create_and_alter_across_dialects() {
        let sql = r#"
-- CREATE TABLE ignored (id int);
CREATE TABLE IF NOT EXISTS "public"."users" (
    "id" UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    /* comment with comma, inside */
    "constraint" TEXT DEFAULT 'a, b''c',
    CONSTRAINT pk_users PRIMARY KEY (id),
    CHECK (length(email) > 3)
);
CREATE TEMP TABLE `events` (
    `payload` JSONB,
    amount NUMERIC(10, 2)
);
ALTER TABLE ONLY public.users ADD COLUMN IF NOT EXISTS [phone_number] NVARCHAR(40);
"#;
        let got = read_ddl_str(sql, "schema/My App.sql", None);
        assert_eq!(got.store_id, "my_app");
        assert_eq!(got.columns.len(), 6);
        assert_eq!(got.columns[0].table, "users");
        assert_eq!(got.columns[0].name, "id");
        assert_eq!(got.columns[0].col_type, "uuid");
        assert_eq!(got.columns[0].locator, "schema/My App.sql:4");
        assert_eq!(got.columns[1].name, "email");
        assert_eq!(got.columns[2].name, "constraint");
        assert_eq!(got.columns[3].table, "events");
        assert_eq!(got.columns[3].name, "payload");
        assert_eq!(got.columns[4].name, "amount");
        assert_eq!(got.columns[4].col_type, "numeric(10,");
        assert_eq!(got.columns[5].table, "users");
        assert_eq!(got.columns[5].name, "phone_number");
        assert_eq!(got.columns[5].col_type, "nvarchar(40)");
        assert_eq!(got.columns[5].locator, "schema/My App.sql:15");
    }

    #[test]
    fn matches_python_on_hr_schema_fixture() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/discover/hr_schema.sql");
        let raw = fs::read_to_string(&fixture).unwrap();
        let label = "tests/fixtures/discover/hr_schema.sql";
        let got = read_ddl_str(&raw, label, None);
        assert_eq!(got.store_id, "hr_schema");
        let actual: Vec<(&str, &str, &str, &str)> = got
            .columns
            .iter()
            .map(|c| {
                (
                    c.table.as_str(),
                    c.name.as_str(),
                    c.col_type.as_str(),
                    c.locator.as_str(),
                )
            })
            .collect();
        let expected = vec![
            (
                "candidates",
                "id",
                "bigserial",
                "tests/fixtures/discover/hr_schema.sql:3",
            ),
            (
                "candidates",
                "first_name",
                "varchar(100)",
                "tests/fixtures/discover/hr_schema.sql:4",
            ),
            (
                "candidates",
                "lastName",
                "varchar(100)",
                "tests/fixtures/discover/hr_schema.sql:5",
            ),
            (
                "candidates",
                "email",
                "varchar(255)",
                "tests/fixtures/discover/hr_schema.sql:6",
            ),
            (
                "candidates",
                "phone_number",
                "varchar(40)",
                "tests/fixtures/discover/hr_schema.sql:7",
            ),
            (
                "candidates",
                "date_of_birth",
                "date",
                "tests/fixtures/discover/hr_schema.sql:8",
            ),
            (
                "candidates",
                "national_id",
                "varchar(32)",
                "tests/fixtures/discover/hr_schema.sql:9",
            ),
            (
                "candidates",
                "nationality",
                "char(2)",
                "tests/fixtures/discover/hr_schema.sql:10",
            ),
            (
                "candidates",
                "cv_path",
                "text",
                "tests/fixtures/discover/hr_schema.sql:11",
            ),
            (
                "candidates",
                "created_at",
                "timestamptz",
                "tests/fixtures/discover/hr_schema.sql:12",
            ),
            (
                "applications",
                "id",
                "bigserial",
                "tests/fixtures/discover/hr_schema.sql:19",
            ),
            (
                "applications",
                "candidate_id",
                "bigint",
                "tests/fixtures/discover/hr_schema.sql:20",
            ),
            (
                "applications",
                "job_id",
                "bigint",
                "tests/fixtures/discover/hr_schema.sql:21",
            ),
            (
                "applications",
                "fit_score",
                "numeric(4,3)",
                "tests/fixtures/discover/hr_schema.sql:22",
            ),
            (
                "applications",
                "rejection_reason",
                "text",
                "tests/fixtures/discover/hr_schema.sql:23",
            ),
            (
                "applications",
                "interview_notes",
                "text",
                "tests/fixtures/discover/hr_schema.sql:24",
            ),
            (
                "applications",
                "status",
                "varchar(20)",
                "tests/fixtures/discover/hr_schema.sql:25",
            ),
            (
                "health_declarations",
                "id",
                "int",
                "tests/fixtures/discover/hr_schema.sql:30",
            ),
            (
                "health_declarations",
                "candidate_id",
                "int",
                "tests/fixtures/discover/hr_schema.sql:31",
            ),
            (
                "health_declarations",
                "disability",
                "tinyint(1)",
                "tests/fixtures/discover/hr_schema.sql:32",
            ),
            (
                "health_declarations",
                "medical_notes",
                "text",
                "tests/fixtures/discover/hr_schema.sql:33",
            ),
            (
                "candidates",
                "background_check_result",
                "text",
                "tests/fixtures/discover/hr_schema.sql:37",
            ),
            (
                "candidates",
                "tax_id",
                "varchar(20)",
                "tests/fixtures/discover/hr_schema.sql:38",
            ),
        ];
        assert_eq!(actual, expected);
    }

    #[test]
    fn handles_fixture_and_slug() {
        assert_eq!(slug("  HR-Schema! "), "hr-schema");
        assert_eq!(slug("..."), "unnamed");
    }

    #[test]
    fn handles_cr_endings_alter_backtracking_unicode_and_empty_store() {
        let cr_sql = "-- comment\rCREATE TABLE users (\rid int\r);";
        let got_cr = read_ddl_str(cr_sql, "app.sql", Some(""));
        assert_eq!(got_cr.store_id, "app");
        assert_eq!(got_cr.columns.len(), 1);
        assert_eq!(got_cr.columns[0].table, "users");
        assert_eq!(got_cr.columns[0].name, "id");
        assert_eq!(got_cr.columns[0].locator, "app.sql:3");

        let alt1 = read_ddl_str("ALTER TABLE users ADD COLUMN int;", "a.sql", None);
        assert_eq!(alt1.columns.len(), 1);
        assert_eq!(alt1.columns[0].name, "COLUMN");
        assert_eq!(alt1.columns[0].col_type, "int");

        let alt2 = read_ddl_str("ALTER TABLE users ADD IF NOT EXISTS TEXT;", "a.sql", None);
        assert_eq!(alt2.columns.len(), 1);
        assert_eq!(alt2.columns[0].name, "IF");
        assert_eq!(alt2.columns[0].col_type, "not");

        let non_boundary = read_ddl_str(
            "éCREATE TABLE users (id int); éALTER TABLE u ADD c text;",
            "a.sql",
            None,
        );
        assert!(non_boundary.columns.is_empty());

        let nbsp = read_ddl_str("CREATE\u{00a0}TABLE users (id int);", "a.sql", None);
        assert_eq!(nbsp.columns.len(), 1);
        assert_eq!(nbsp.columns[0].name, "id");
    }
}
