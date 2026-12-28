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
            let inner_end = if j < n { j } else { n };
            for slot in out.iter_mut().take(inner_end).skip(i + 1) {
                if *slot != '\n' {
                    *slot = ' ';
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

/// Explicit budgets for SQL lineage extraction to keep parsing bounded on untrusted input.
pub const MAX_SQL_EDGES: usize = 4_096;
pub const MAX_SQL_SOURCES_PER_STMT: usize = 64;
pub const MAX_SQL_SELECT_ITEMS: usize = 256;
pub const MAX_SQL_BLIND_SPOTS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlLineageEdge {
    /// `"view"`, `"materialized_view"`, `"ctas"`, or `"insert_select"`.
    pub kind: &'static str,
    pub store: String,
    pub target_table: String,
    pub target_column: Option<String>,
    pub source_table: String,
    pub source_column: Option<String>,
    /// Provenance tag describing how the data propagated (e.g. `view:candidate_summary`).
    pub propagated_from: String,
    pub locator: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlBlindSpot {
    /// Short machine-readable reason (e.g. `dynamic_sql`, `trigger`, `stored_procedure`, `budget_exceeded`).
    pub kind: &'static str,
    pub locator: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlLineageResult {
    pub store_id: String,
    pub edges: Vec<SqlLineageEdge>,
    pub blind_spots: Vec<SqlBlindSpot>,
}

fn push_blind_spot(
    out: &mut SqlLineageResult,
    kind: &'static str,
    locator: String,
    detail: String,
) {
    if out.blind_spots.len() < MAX_SQL_BLIND_SPOTS {
        out.blind_spots.push(SqlBlindSpot {
            kind,
            locator,
            detail,
        });
    } else if out.blind_spots.len() == MAX_SQL_BLIND_SPOTS {
        out.blind_spots.push(SqlBlindSpot {
            kind: "budget_exceeded",
            locator,
            detail: format!(
                "SQL blind-spot list reached cap ({MAX_SQL_BLIND_SPOTS}); more omitted"
            ),
        });
    }
}

/// Match a PostgreSQL dollar-quote tag like `$$` or `$body$` at byte offset `pos`.
fn match_dollar_tag(s: &str, pos: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.get(pos) != Some(&b'$') {
        return None;
    }
    let mut end = pos + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    if bytes.get(end) == Some(&b'$') {
        Some(&s[pos..=end])
    } else {
        None
    }
}

/// Find the end of the SQL statement starting at `start`, respecting quoted identifiers
/// (`"..."`, `` `...` ``, `[...]`), `BEGIN ... END`, and dollar-quoted bodies (`$$...$$`).
fn find_stmt_end(sql: &str, start: usize) -> usize {
    let bytes = sql.as_bytes();
    let mut i = start;
    let mut begin_depth = 0usize;
    while i < bytes.len() {
        if !sql.is_char_boundary(i) {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' | b'`' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'[' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'$' => {
                if let Some(tag) = match_dollar_tag(sql, i) {
                    i += tag.len();
                    if let Some(rel) = sql[i..].find(tag) {
                        i += rel + tag.len();
                    } else {
                        return bytes.len();
                    }
                } else {
                    i += 1;
                }
            }
            b'b' | b'B' => {
                if let Some(end) = is_keyword_at(sql, i, "begin") {
                    begin_depth += 1;
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'c' | b'C' if begin_depth > 0 => {
                if let Some(end) = is_keyword_at(sql, i, "case") {
                    begin_depth += 1;
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'e' | b'E' if begin_depth > 0 => {
                if let Some(end) = is_keyword_at(sql, i, "end") {
                    begin_depth -= 1;
                    i = end;
                } else {
                    i += 1;
                }
            }
            b';' if begin_depth == 0 => return i,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn is_keyword_at(s: &str, pos: usize, kw: &str) -> Option<usize> {
    if !has_word_boundary_before(s, pos) {
        return None;
    }
    let end = match_kw(s, pos, kw)?;
    let boundary_after = s[end..]
        .chars()
        .next()
        .is_none_or(|ch| !is_unicode_word_char(ch));
    boundary_after.then_some(end)
}

/// Bounded splitter returning at most `limit` top-level comma segments and whether more existed.
fn split_top_level_bounded(body: &str, limit: usize) -> (Vec<&str>, bool) {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut begin = 0usize;
    let mut truncated = false;
    for (j, ch) in body.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if parts.len() >= limit {
                    truncated = true;
                    break;
                }
                parts.push(&body[begin..j]);
                begin = j + 1;
            }
            _ => {}
        }
    }
    if !truncated {
        if parts.len() >= limit {
            truncated = true;
        } else {
            parts.push(&body[begin..]);
        }
    }
    (parts, truncated)
}

/// Parse an optional `(col1, col2, ...)` list strictly within `stmt` (never crossing `;`).
fn parse_optional_col_list(stmt: &str, pos: usize) -> (Vec<String>, usize, bool) {
    let ws = skip_ws(stmt, pos);
    if ws >= stmt.len() || stmt.as_bytes()[ws] != b'(' {
        return (Vec::new(), ws, false);
    }
    let Some((body, _)) = find_body(stmt, ws + 1) else {
        return (Vec::new(), ws, false);
    };
    let (parts, truncated) = split_top_level_bounded(body, MAX_SQL_SELECT_ITEMS);
    let mut cols = Vec::new();
    for part in parts {
        let trimmed = part.trim();
        if let Some((ident, _)) = parse_ident(trimmed, 0) {
            cols.push(unquote(ident).to_string());
        }
    }
    (cols, (ws + 1 + body.len() + 1).min(stmt.len()), truncated)
}

fn is_preceded_by_extract(stmt: &str, from_pos: usize) -> bool {
    let mut depth = 0i32;
    let bytes = stmt.as_bytes();
    let mut i = from_pos;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                if depth == 0 {
                    let prefix = stmt[..i].trim_end();
                    let len = prefix.len();
                    return len >= 7
                        && prefix.is_char_boundary(len - 7)
                        && prefix[len - 7..].eq_ignore_ascii_case("extract")
                        && has_word_boundary_before(prefix, len - 7);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    false
}

fn extract_from_tables(stmt: &str, from_start: usize) -> (Vec<String>, bool, bool) {
    let mut tables = Vec::new();
    let mut truncated = false;
    let mut has_subquery = false;
    let mut p = from_start;
    let bytes = stmt.as_bytes();
    let mut expect_table = false;
    let mut in_from_list = false;
    let mut list_paren_depth = 0usize;
    let mut cur_depth = 0usize;
    while p < bytes.len() {
        let ch = bytes[p];
        if !stmt.is_char_boundary(p) {
            p += 1;
            continue;
        }
        if expect_table {
            let ws = skip_ws(stmt, p);
            if ws >= bytes.len() {
                break;
            }
            if bytes[ws] == b'(' {
                has_subquery = true;
                cur_depth += 1;
                p = ws + 1;
                expect_table = false;
                continue;
            }
            if let Some(after_mod) =
                is_keyword_at(stmt, ws, "only").or_else(|| is_keyword_at(stmt, ws, "lateral"))
            {
                p = after_mod;
                continue;
            }
            if let Some((tbl, after)) = parse_qualified_table(stmt, ws)
                && !matches!(
                    tbl.to_ascii_lowercase().as_str(),
                    "select" | "where" | "values" | "set"
                )
            {
                if tables.len() >= MAX_SQL_SOURCES_PER_STMT {
                    truncated = true;
                    break;
                }
                if !tables.contains(&tbl) {
                    tables.push(tbl);
                }
                p = after;
                expect_table = false;
                continue;
            }
            expect_table = false;
            p = ws + 1;
            continue;
        }
        if ch == b'(' {
            cur_depth += 1;
            p += 1;
            continue;
        }
        if ch == b')' {
            cur_depth = cur_depth.saturating_sub(1);
            if in_from_list && cur_depth < list_paren_depth {
                in_from_list = false;
            }
            p += 1;
            continue;
        }
        if ch == b',' && in_from_list && cur_depth == list_paren_depth {
            expect_table = true;
            p += 1;
            continue;
        }
        if (ch == b'f' || ch == b'F')
            && let Some(end) = is_keyword_at(stmt, p, "from")
        {
            if is_preceded_by_extract(stmt, p) {
                p = end;
                continue;
            }
            p = end;
            expect_table = true;
            in_from_list = true;
            list_paren_depth = cur_depth;
            continue;
        } else if (ch == b'j' || ch == b'J')
            && let Some(end) = is_keyword_at(stmt, p, "join")
        {
            p = end;
            expect_table = true;
            continue;
        } else if in_from_list
            && cur_depth == list_paren_depth
            && ((ch == b'w' || ch == b'W') && is_keyword_at(stmt, p, "where").is_some()
                || (ch == b'g' || ch == b'G') && is_keyword_at(stmt, p, "group").is_some()
                || (ch == b'o' || ch == b'O') && is_keyword_at(stmt, p, "order").is_some()
                || (ch == b'h' || ch == b'H') && is_keyword_at(stmt, p, "having").is_some()
                || (ch == b'l' || ch == b'L') && is_keyword_at(stmt, p, "limit").is_some()
                || (ch == b'u' || ch == b'U') && is_keyword_at(stmt, p, "union").is_some()
                || (ch == b'i' || ch == b'I') && is_keyword_at(stmt, p, "intersect").is_some()
                || (ch == b'e' || ch == b'E') && is_keyword_at(stmt, p, "except").is_some())
        {
            in_from_list = false;
        }
        p += 1;
    }
    (tables, truncated, has_subquery)
}

fn find_top_level_kw(stmt: &str, start: usize, kw: &str) -> Option<usize> {
    let mut depth = 0usize;
    let first_lower = kw.as_bytes()[0].to_ascii_lowercase();
    let bytes = stmt.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if !stmt.is_char_boundary(i) {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b if depth == 0
                && b.to_ascii_lowercase() == first_lower
                && is_keyword_at(stmt, i, kw).is_some() =>
            {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

type SelectColPair = (Option<String>, Option<String>);

fn split_top_level_as(item: &str) -> (&str, Option<String>) {
    let mut depth = 0usize;
    let bytes = item.as_bytes();
    let mut last_as: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if !item.is_char_boundary(i) {
            i += 1;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'"' | b'`' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
            }
            b'a' | b'A' if depth == 0 => {
                if let Some(after_as) = is_keyword_at(item, i, "as") {
                    last_as = Some((i, after_as));
                    i = after_as;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some((as_pos, after_as)) = last_as {
        let tail = item[after_as..].trim();
        if let Some((ident, end)) = parse_ident(tail, 0)
            && skip_ws(tail, end) == tail.len()
        {
            return (item[..as_pos].trim(), Some(unquote(ident).to_string()));
        }
    }
    (item, None)
}

fn strip_select_modifiers(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(after) =
            is_keyword_at(trimmed, 0, "distinct").or_else(|| is_keyword_at(trimmed, 0, "all"))
        {
            s = &trimmed[after..];
            continue;
        }
        if let Some(after) = is_keyword_at(trimmed, 0, "top") {
            let rest = trimmed[after..].trim_start();
            let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digit_len > 0 {
                s = &rest[digit_len..];
                continue;
            }
        }
        return trimmed;
    }
}

fn extract_select_expr_names(select_clause: &str) -> (Vec<SelectColPair>, bool, bool) {
    let cleaned = strip_select_modifiers(select_clause);
    let (parts, truncated) = split_top_level_bounded(cleaned, MAX_SQL_SELECT_ITEMS);
    let mut out = Vec::new();
    let mut has_wildcard = false;
    for part in parts {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        if item == "*" || item.ends_with(".*") {
            has_wildcard = true;
            continue;
        }
        let (expr, alias_col) = split_top_level_as(item);
        let mut src_col: Option<String> = None;
        let last_seg = expr.rsplit('.').next().unwrap_or(expr).trim();
        if let Some((ident, end)) = parse_ident(last_seg, 0)
            && skip_ws(last_seg, end) == last_seg.len()
        {
            src_col = Some(unquote(ident).to_string());
        } else if alias_col.is_none()
            && let Some((ident, end)) = parse_ident(expr, 0)
            && skip_ws(expr, end) < expr.len()
        {
            let rest = expr[end..].trim_start();
            if let Some((alias_ident, aend)) = parse_ident(rest, 0)
                && skip_ws(rest, aend) == rest.len()
            {
                let a = unquote(alias_ident).to_string();
                out.push((Some(unquote(ident).to_string()), Some(a)));
                continue;
            }
        }
        let tgt_col = alias_col.or_else(|| src_col.clone());
        out.push((src_col, tgt_col));
    }
    (out, has_wildcard, truncated)
}

fn push_stmt_edges(
    out: &mut SqlLineageResult,
    kind: &'static str,
    target_table: &str,
    target_cols: &[String],
    select_clause: &str,
    source_tables: &[String],
    locator: &str,
) -> bool {
    let (expr_cols, has_wildcard, sel_trunc) = extract_select_expr_names(select_clause);
    let propagated_from = format!("{kind}:{target_table}");
    let mut hit_budget = false;

    if sel_trunc {
        push_blind_spot(
            out,
            "budget_exceeded",
            locator.to_string(),
            format!("SELECT list exceeded {MAX_SQL_SELECT_ITEMS} items in {propagated_from}"),
        );
    }
    if has_wildcard {
        push_blind_spot(
            out,
            "wildcard_select",
            locator.to_string(),
            format!(
                "{propagated_from} uses SELECT * so column-level flow depends on source schema"
            ),
        );
    }

    for src in source_tables {
        let mut emitted_for_src = 0usize;
        if (target_cols.is_empty() && expr_cols.is_empty()) || has_wildcard {
            if out.edges.len() >= MAX_SQL_EDGES {
                hit_budget = true;
                break;
            }
            out.edges.push(SqlLineageEdge {
                kind,
                store: out.store_id.clone(),
                target_table: target_table.to_string(),
                target_column: None,
                source_table: src.clone(),
                source_column: None,
                propagated_from: propagated_from.clone(),
                locator: locator.to_string(),
            });
            emitted_for_src += 1;
        }
        let pair_count = if !target_cols.is_empty() && !expr_cols.is_empty() {
            target_cols.len().min(expr_cols.len())
        } else {
            expr_cols.len().max(target_cols.len())
        };
        for idx in 0..pair_count {
            if out.edges.len() >= MAX_SQL_EDGES {
                hit_budget = true;
                break;
            }
            let (scol, ecol_tgt) = expr_cols.get(idx).cloned().unwrap_or((None, None));
            let tcol = target_cols.get(idx).cloned().or(ecol_tgt);
            if tcol.is_none() && scol.is_none() {
                continue;
            }
            out.edges.push(SqlLineageEdge {
                kind,
                store: out.store_id.clone(),
                target_table: target_table.to_string(),
                target_column: tcol,
                source_table: src.clone(),
                source_column: scol,
                propagated_from: propagated_from.clone(),
                locator: locator.to_string(),
            });
            emitted_for_src += 1;
        }
        if emitted_for_src == 0 {
            if out.edges.len() >= MAX_SQL_EDGES {
                hit_budget = true;
                break;
            }
            out.edges.push(SqlLineageEdge {
                kind,
                store: out.store_id.clone(),
                target_table: target_table.to_string(),
                target_column: None,
                source_table: src.clone(),
                source_column: None,
                propagated_from: propagated_from.clone(),
                locator: locator.to_string(),
            });
            push_blind_spot(
                out,
                "complex_select_expr",
                locator.to_string(),
                format!("{propagated_from} contains expressions not mapped to plain columns"),
            );
        }
    }
    hit_budget
}

fn process_select_body(
    out: &mut SqlLineageResult,
    kind: &'static str,
    target: &str,
    tcols: &[String],
    body: &str,
    loc: &str,
    budget_warned: &mut bool,
) {
    let has_cte = is_keyword_at(body, skip_ws(body, 0), "with").is_some();
    if has_cte {
        push_blind_spot(
            out,
            "cte_or_setop",
            loc.to_string(),
            format!("{kind}:{target} uses a CTE (WITH); source lineage is table-level only"),
        );
    }
    let Some(sel_pos) = find_top_level_kw(body, 0, "select") else {
        let (sources, src_trunc, _) = extract_from_tables(body, 0);
        if src_trunc {
            push_blind_spot(
                out,
                "budget_exceeded",
                loc.to_string(),
                format!("source table fan-out exceeded {MAX_SQL_SOURCES_PER_STMT} in {target}"),
            );
        }
        if push_stmt_edges(out, kind, target, tcols, "", &sources, loc) && !*budget_warned {
            *budget_warned = true;
            push_blind_spot(
                out,
                "budget_exceeded",
                loc.to_string(),
                format!("SQL lineage edge budget ({MAX_SQL_EDGES}) reached"),
            );
        }
        return;
    };
    let setop_pos = find_top_level_kw(body, sel_pos + 6, "union")
        .or_else(|| find_top_level_kw(body, sel_pos + 6, "intersect"))
        .or_else(|| find_top_level_kw(body, sel_pos + 6, "except"));
    let from_pos = find_top_level_kw(body, sel_pos + 6, "from");
    let first_end = setop_pos.unwrap_or(body.len());
    let select_clause = match from_pos {
        Some(fp) if fp < first_end => &body[sel_pos + 6..fp],
        _ => &body[sel_pos + 6..first_end],
    };
    if select_clause.to_ascii_lowercase().contains(" from ") {
        push_blind_spot(
            out,
            "scalar_subquery",
            loc.to_string(),
            format!(
                "{kind}:{target} contains a subquery inside SELECT; inner sources may be incomplete"
            ),
        );
    }
    let (sources, src_trunc, has_subq) = if let Some(fp) = from_pos {
        if setop_pos.is_some() {
            extract_from_tables(&body[..first_end], fp)
        } else {
            extract_from_tables(body, fp)
        }
    } else {
        (Vec::new(), false, false)
    };
    if has_subq {
        push_blind_spot(
            out,
            "subquery_source",
            loc.to_string(),
            format!("{kind}:{target} reads from a nested subquery"),
        );
    }
    if src_trunc {
        push_blind_spot(
            out,
            "budget_exceeded",
            loc.to_string(),
            format!("source table fan-out exceeded {MAX_SQL_SOURCES_PER_STMT} in {target}"),
        );
    }
    if push_stmt_edges(out, kind, target, tcols, select_clause, &sources, loc) && !*budget_warned {
        *budget_warned = true;
        push_blind_spot(
            out,
            "budget_exceeded",
            loc.to_string(),
            format!("SQL lineage edge budget ({MAX_SQL_EDGES}) reached"),
        );
    }
    if let Some(sp) = setop_pos {
        push_blind_spot(
            out,
            "cte_or_setop",
            loc.to_string(),
            format!(
                "{kind}:{target} uses UNION/INTERSECT/EXCEPT; secondary branch mapped at table level"
            ),
        );
        let (extra_sources, extra_trunc, _) = extract_from_tables(&body[sp..], 0);
        if extra_trunc {
            push_blind_spot(
                out,
                "budget_exceeded",
                loc.to_string(),
                format!("source table fan-out exceeded {MAX_SQL_SOURCES_PER_STMT} in {target}"),
            );
        }
        if push_stmt_edges(out, kind, target, &[], "", &extra_sources, loc) && !*budget_warned {
            *budget_warned = true;
            push_blind_spot(
                out,
                "budget_exceeded",
                loc.to_string(),
                format!("SQL lineage edge budget ({MAX_SQL_EDGES}) reached"),
            );
        }
    }
}

/// Extract bounded SQL lineage edges (`VIEW`, `MATERIALIZED VIEW`, CTAS, `INSERT ... SELECT`)
/// and broken-hop blind spots (dynamic SQL, triggers, stored procedures/functions, wildcard selects,
/// CTE/setops, subqueries, `DO`/`MERGE`/`COPY`, and budget truncations).
pub fn read_ddl_lineage_str(
    raw: &str,
    path_label: &str,
    store_id: Option<&str>,
) -> SqlLineageResult {
    let normalized = normalize_newlines(raw);
    let sql = strip_comments(&normalized);
    let stem = Path::new(path_label)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed");
    let store = store_id
        .filter(|s| !s.is_empty())
        .map_or_else(|| slug(stem), str::to_string);
    let mut out = SqlLineageResult {
        store_id: store,
        edges: Vec::new(),
        blind_spots: Vec::new(),
    };

    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut budget_warned = false;
    while i < bytes.len() {
        if !sql.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let b = bytes[i];
        if (b == b'c' || b == b'C')
            && let Some(after_create) = is_keyword_at(&sql, i, "create")
        {
            let stmt_end = find_stmt_end(&sql, i);
            let stmt = &sql[..stmt_end];
            let loc = format!("{path_label}:{}", line_of(&sql, i));
            let mut p = skip_ws(stmt, after_create);
            if let Some(a1) = is_keyword_at(stmt, p, "or")
                && let Some(a2) = is_keyword_at(stmt, skip_ws(stmt, a1), "replace")
            {
                p = skip_ws(stmt, a2);
            }
            if let Some(a) =
                is_keyword_at(stmt, p, "global").or_else(|| is_keyword_at(stmt, p, "local"))
            {
                p = skip_ws(stmt, a);
            }
            let mut is_mat = false;
            if let Some(a) = is_keyword_at(stmt, p, "materialized") {
                is_mat = true;
                p = skip_ws(stmt, a);
            } else if let Some(a) = is_keyword_at(stmt, p, "temporary")
                .or_else(|| is_keyword_at(stmt, p, "temp"))
                .or_else(|| is_keyword_at(stmt, p, "unlogged"))
            {
                p = skip_ws(stmt, a);
            }

            if is_keyword_at(stmt, p, "trigger").is_some() {
                push_blind_spot(
                    &mut out,
                    "trigger",
                    loc,
                    "SQL trigger body is not statically traced".to_string(),
                );
                i = stmt_end.saturating_add(1).min(bytes.len());
                continue;
            }
            if is_keyword_at(stmt, p, "procedure").is_some()
                || is_keyword_at(stmt, p, "function").is_some()
            {
                push_blind_spot(
                    &mut out,
                    "stored_procedure",
                    loc,
                    "SQL stored procedure/function body is not statically traced".to_string(),
                );
                i = stmt_end.saturating_add(1).min(bytes.len());
                continue;
            }

            let obj_info = if let Some(after_obj) = is_keyword_at(stmt, p, "view") {
                Some((if is_mat { "materialized_view" } else { "view" }, after_obj))
            } else {
                is_keyword_at(stmt, p, "table").map(|after_tbl| ("ctas", after_tbl))
            };
            if let Some((kind, after_obj)) = obj_info {
                let mut q = skip_ws(stmt, after_obj);
                if let Some(a1) = is_keyword_at(stmt, q, "if")
                    && let Some(a2) = is_keyword_at(stmt, skip_ws(stmt, a1), "not")
                    && let Some(a3) = is_keyword_at(stmt, skip_ws(stmt, a2), "exists")
                {
                    q = skip_ws(stmt, a3);
                }
                if let Some((target, after_name)) = parse_qualified_table(stmt, q) {
                    let (tcols, after_cols, cols_trunc) = parse_optional_col_list(stmt, after_name);
                    if cols_trunc {
                        push_blind_spot(
                            &mut out,
                            "budget_exceeded",
                            loc.clone(),
                            format!(
                                "column list exceeded {MAX_SQL_SELECT_ITEMS} items in {target}"
                            ),
                        );
                    }
                    if let Some(after_as) = is_keyword_at(stmt, skip_ws(stmt, after_cols), "as")
                        && after_as <= stmt.len()
                    {
                        process_select_body(
                            &mut out,
                            kind,
                            &target,
                            &tcols,
                            &stmt[after_as..],
                            &loc,
                            &mut budget_warned,
                        );
                    }
                }
                i = stmt_end.saturating_add(1).min(bytes.len());
                continue;
            }
        } else if (b == b'i' || b == b'I')
            && let Some(after_ins) = is_keyword_at(&sql, i, "insert")
        {
            let stmt_end = find_stmt_end(&sql, i);
            let stmt = &sql[..stmt_end];
            let loc = format!("{path_label}:{}", line_of(&sql, i));
            let mut p = skip_ws(stmt, after_ins);
            if let Some(a1) = is_keyword_at(stmt, p, "or") {
                let mut p2 = skip_ws(stmt, a1);
                if let Some(a2) = is_keyword_at(stmt, p2, "replace")
                    .or_else(|| is_keyword_at(stmt, p2, "ignore"))
                    .or_else(|| is_keyword_at(stmt, p2, "abort"))
                    .or_else(|| is_keyword_at(stmt, p2, "fail"))
                    .or_else(|| is_keyword_at(stmt, p2, "rollback"))
                {
                    p2 = skip_ws(stmt, a2);
                }
                p = p2;
            } else if let Some(a) = is_keyword_at(stmt, p, "ignore") {
                p = skip_ws(stmt, a);
            }
            if let Some(a) = is_keyword_at(stmt, p, "into") {
                p = skip_ws(stmt, a);
            }
            if let Some((target, after_name)) = parse_qualified_table(stmt, p) {
                let (tcols, after_cols, cols_trunc) = parse_optional_col_list(stmt, after_name);
                if cols_trunc {
                    push_blind_spot(
                        &mut out,
                        "budget_exceeded",
                        loc.clone(),
                        format!("column list exceeded {MAX_SQL_SELECT_ITEMS} items in {target}"),
                    );
                }
                if after_cols <= stmt.len() {
                    process_select_body(
                        &mut out,
                        "insert_select",
                        &target,
                        &tcols,
                        &stmt[after_cols..],
                        &loc,
                        &mut budget_warned,
                    );
                }
            }
            i = stmt_end.saturating_add(1).min(bytes.len());
            continue;
        } else if (b == b'e' || b == b'E') && is_keyword_at(&sql, i, "execute").is_some()
            || (b == b'p' || b == b'P') && is_keyword_at(&sql, i, "prepare").is_some()
        {
            let loc = format!("{path_label}:{}", line_of(&sql, i));
            let stmt_end = find_stmt_end(&sql, i);
            push_blind_spot(
                &mut out,
                "dynamic_sql",
                loc,
                "dynamic SQL statement (EXECUTE/PREPARE) is not statically traced".to_string(),
            );
            i = stmt_end.saturating_add(1).min(bytes.len());
            continue;
        } else if (b == b'd' || b == b'D') && is_keyword_at(&sql, i, "do").is_some() {
            let stmt_end = find_stmt_end(&sql, i);
            if sql[i..stmt_end].contains("$$") {
                let loc = format!("{path_label}:{}", line_of(&sql, i));
                push_blind_spot(
                    &mut out,
                    "untraced_sql_stmt",
                    loc,
                    "SQL statement (DO) is not statically traced".to_string(),
                );
                i = stmt_end.saturating_add(1).min(bytes.len());
                continue;
            }
        } else if (b == b'm' || b == b'M') && is_keyword_at(&sql, i, "merge").is_some()
            || (b == b'c' || b == b'C') && is_keyword_at(&sql, i, "copy").is_some()
        {
            let loc = format!("{path_label}:{}", line_of(&sql, i));
            let stmt_end = find_stmt_end(&sql, i);
            push_blind_spot(
                &mut out,
                "untraced_sql_stmt",
                loc,
                "SQL statement (MERGE/COPY) is not statically traced".to_string(),
            );
            i = stmt_end.saturating_add(1).min(bytes.len());
            continue;
        }
        i += 1;
    }

    out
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

    #[test]
    fn extracts_view_ctas_insert_select_and_blind_spots() {
        let sql = r#"
CREATE VIEW candidate_emails AS
  SELECT c.email, c.first_name AS name FROM candidates c;
CREATE TABLE rejected_archive AS
  SELECT email FROM candidate_emails;
INSERT INTO audit_log (email_copy)
  SELECT email FROM rejected_archive;
CREATE MATERIALIZED VIEW full_dump AS
  SELECT * FROM candidates;
CREATE TRIGGER trg_sync AFTER INSERT ON candidates BEGIN
  SELECT 1;
END;
CREATE FUNCTION sync_fn() RETURNS void AS $$ BEGIN END; $$ LANGUAGE plpgsql;
EXECUTE 'INSERT INTO shadow SELECT * FROM candidates';
"#;
        let res = read_ddl_lineage_str(sql, "schema.sql", Some("hr_db"));
        assert!(res.edges.iter().any(|e| e.kind == "view"
            && e.target_table == "candidate_emails"
            && e.source_table == "candidates"
            && e.target_column.as_deref() == Some("email")
            && e.propagated_from == "view:candidate_emails"
            && e.locator == "schema.sql:2"));
        assert!(res.edges.iter().any(|e| e.kind == "view"
            && e.target_column.as_deref() == Some("name")
            && e.source_column.as_deref() == Some("first_name")));
        assert!(res.edges.iter().any(|e| e.kind == "ctas"
            && e.target_table == "rejected_archive"
            && e.source_table == "candidate_emails"
            && e.propagated_from == "ctas:rejected_archive"
            && e.locator == "schema.sql:4"));
        assert!(res.edges.iter().any(|e| e.kind == "insert_select"
            && e.target_table == "audit_log"
            && e.target_column.as_deref() == Some("email_copy")
            && e.source_table == "rejected_archive"
            && e.locator == "schema.sql:6"));
        assert!(res.edges.iter().any(|e| e.kind == "materialized_view"
            && e.target_table == "full_dump"
            && e.source_table == "candidates"));
        let bs_kinds: Vec<&str> = res.blind_spots.iter().map(|b| b.kind).collect();
        assert!(bs_kinds.contains(&"wildcard_select"));
        assert!(bs_kinds.contains(&"trigger"));
        assert!(bs_kinds.contains(&"stored_procedure"));
        assert!(bs_kinds.contains(&"dynamic_sql"));
    }

    #[test]
    fn handles_untrusted_sql_edge_cases_without_panic_or_silent_drop() {
        // Must not panic when an unclosed `(` precedes `;`.
        let malformed = "INSERT INTO t (a;\nCREATE TABLE u (id int);";
        let _ = read_ddl_lineage_str(malformed, "bad.sql", Some("db"));

        let edge_sql = r#"
CREATE VIEW v_distinct AS SELECT DISTINCT email FROM candidates;
CREATE VIEW v_expr AS SELECT lower(email) FROM candidates;
CREATE VIEW v_only_comma AS SELECT email FROM ONLY candidates a, profiles b;
INSERT OR REPLACE INTO archive_t (email) SELECT email FROM candidates;
CREATE TRIGGER trg_multi AFTER INSERT ON candidates BEGIN
  INSERT INTO hidden_log (email) SELECT email FROM candidates;
  EXECUTE 'SELECT 1';
END;
CREATE FUNCTION fn_dollar() RETURNS void AS $$
  INSERT INTO hidden_fn (email) SELECT email FROM candidates;
$$ LANGUAGE plpgsql;
"#;
        let res = read_ddl_lineage_str(edge_sql, "edge.sql", Some("db"));
        assert!(res.edges.iter().any(|e| e.target_table == "v_distinct"
            && e.source_table == "candidates"
            && e.source_column.as_deref() == Some("email")));
        assert!(
            res.edges
                .iter()
                .any(|e| e.target_table == "v_expr" && e.source_table == "candidates")
        );
        assert!(
            res.blind_spots
                .iter()
                .any(|b| b.kind == "complex_select_expr")
        );
        assert!(
            res.edges
                .iter()
                .any(|e| e.target_table == "v_only_comma" && e.source_table == "candidates")
        );
        assert!(
            res.edges
                .iter()
                .any(|e| e.target_table == "v_only_comma" && e.source_table == "profiles")
        );
        assert!(
            res.edges
                .iter()
                .any(|e| e.target_table == "archive_t" && e.source_table == "candidates")
        );
        // Interior statements inside BEGIN...END and $$...$$ must NOT leak as top-level edges.
        assert!(!res.edges.iter().any(|e| e.target_table == "hidden_log"));
        assert!(!res.edges.iter().any(|e| e.target_table == "hidden_fn"));
        assert!(!res.blind_spots.iter().any(|b| b.kind == "dynamic_sql"));
    }
}
