//! PyYAML 1.1-compatible YAML loader over saphyr-parser events.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use saphyr_parser::{Event, Parser, ScalarStyle, Tag as SaphyrTag};
use serde_json::{Map, Number, Value};

pub const MAX_DOCUMENT_BYTES: u64 = 20_000_000;
pub const MAX_YAML_VALUES: usize = 2_000_000;

pub const YAML_TOO_LARGE_MESSAGE: &str = "This YAML file expands into more than 2,000,000 values through its aliases (*name), so Evidex did not read it. It may be built to slow the computer down.";

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    TooLarge(String),
    /// Syntax or a YAML feature outside the pure-Rust layer: the caller falls back to Python so
    /// the original error text is preserved byte-for-byte.
    Fallback(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "{e}"),
            LoadError::TooLarge(m) => write!(f, "{m}"),
            LoadError::Fallback(m) => write!(f, "{m}"),
        }
    }
}

#[derive(Clone, Debug)]
enum Scalar {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Merge,
    ValueTag,
    YamlTag,
}

#[derive(Clone, Debug)]
enum Node {
    Scalar(Scalar),
    Seq(Vec<usize>),
    Map(Vec<(usize, usize)>),
}

struct Frame {
    node: usize,
    kind: FrameKind,
}

enum FrameKind {
    Seq,
    Map { key: Option<usize> },
}

fn match_bool(v: &str) -> bool {
    matches!(
        v,
        "yes"
            | "Yes"
            | "YES"
            | "no"
            | "No"
            | "NO"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
    )
}

fn match_null(v: &str) -> bool {
    v.is_empty() || v == "~" || v == "null" || v == "Null" || v == "NULL"
}

fn sexagesimal_digits(part: &str) -> bool {
    if part.is_empty() || part.len() > 2 {
        return false;
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    part.parse::<u8>().is_ok_and(|n| n <= 59)
}

fn match_int(v: &str) -> bool {
    let rest = v.strip_prefix(['+', '-']).unwrap_or(v);
    if rest.is_empty() {
        return false;
    }
    if rest == "0" {
        return true;
    }
    if let Some(hex) = rest.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_');
    }
    if let Some(bin) = rest.strip_prefix("0b") {
        return !bin.is_empty() && bin.bytes().all(|b| b == b'0' || b == b'1' || b == b'_');
    }
    let bytes = rest.as_bytes();
    if bytes[0] == b'0' {
        return bytes.len() > 1 && bytes[1..].iter().all(|b| matches!(b, b'0'..=b'7' | b'_'));
    }
    if matches!(bytes[0], b'1'..=b'9') {
        let mut parts = rest.split(':');
        let first = parts.next().unwrap_or("");
        if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
            return false;
        }
        let rest_parts: Vec<&str> = parts.collect();
        if rest_parts.is_empty() {
            return true;
        }
        return rest_parts.iter().all(|p| sexagesimal_digits(p));
    }
    false
}

fn is_num_us(c: u8) -> bool {
    c.is_ascii_digit() || c == b'_'
}

fn match_exp_tail(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let Some(rest) = s.strip_prefix(['e', 'E']) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(['+', '-']) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn match_float(v: &str) -> bool {
    let body = v.strip_prefix(['+', '-']).unwrap_or(v);
    if matches!(body, ".inf" | ".Inf" | ".INF") {
        return true;
    }
    if matches!(body, ".nan" | ".NaN" | ".NAN") {
        return !v.starts_with(['+', '-']);
    }
    let bytes = body.as_bytes();
    if !bytes.is_empty() && bytes[0].is_ascii_digit() {
        let whole = bytes.iter().take_while(|&&b| is_num_us(b)).count();
        let rest = &body[whole..];
        if !rest.contains(':') {
            let Some(after_dot) = rest.strip_prefix('.') else {
                return false;
            };
            let frac = after_dot.bytes().take_while(|&b| is_num_us(b)).count();
            let tail = &after_dot[frac..];
            return match_exp_tail(tail);
        }
    }
    if let Some((before, after)) = body.split_once('.')
        && after.bytes().all(is_num_us)
        && before.contains(':')
    {
        let mut parts = before.split(':');
        let first = parts.next().unwrap_or("");
        if !first.is_empty() && first.bytes().all(is_num_us) && parts.all(sexagesimal_digits) {
            return true;
        }
    }
    if !v.starts_with(['+', '-'])
        && let Some(after_dot) = body.strip_prefix('.')
        && !after_dot.is_empty()
        && after_dot.as_bytes()[0].is_ascii_digit()
    {
        let frac = after_dot.bytes().take_while(|&b| is_num_us(b)).count();
        let tail = &after_dot[frac..];
        return match_exp_tail(tail);
    }
    false
}

type TimeParts = (u32, u32, u32, u32, Option<i64>);
type TimestampParts = (i32, u32, u32, Option<TimeParts>);

fn parse_timestamp_parts(value: &str) -> Option<TimestampParts> {
    let b = value.as_bytes();
    if b.len() < 8 || !b[..4].iter().all(u8::is_ascii_digit) || b[4] != b'-' {
        return None;
    }
    let year: i32 = std::str::from_utf8(&b[..4]).ok()?.parse().ok()?;
    let mut pos = 5usize;
    let month_len = b[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&month_len) {
        return None;
    }
    let month: u32 = std::str::from_utf8(&b[pos..pos + month_len])
        .ok()?
        .parse()
        .ok()?;
    pos += month_len;
    if b.get(pos) != Some(&b'-') {
        return None;
    }
    pos += 1;
    let day_len = b[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&day_len) {
        return None;
    }
    let day: u32 = std::str::from_utf8(&b[pos..pos + day_len])
        .ok()?
        .parse()
        .ok()?;
    pos += day_len;
    if pos == b.len() {
        return Some((year, month, day, None));
    }
    if matches!(b[pos], b'T' | b't') {
        pos += 1;
    } else {
        let ws = b[pos..]
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        if ws == 0 {
            return None;
        }
        pos += ws;
    }
    let hour_len = b[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=2).contains(&hour_len) {
        return None;
    }
    let hour: u32 = std::str::from_utf8(&b[pos..pos + hour_len])
        .ok()?
        .parse()
        .ok()?;
    pos += hour_len;
    if b.get(pos) != Some(&b':') {
        return None;
    }
    pos += 1;
    if b.len() < pos + 2 || !b[pos..pos + 2].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let minute: u32 = std::str::from_utf8(&b[pos..pos + 2]).ok()?.parse().ok()?;
    pos += 2;
    if b.get(pos) != Some(&b':') {
        return None;
    }
    pos += 1;
    if b.len() < pos + 2 || !b[pos..pos + 2].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let second: u32 = std::str::from_utf8(&b[pos..pos + 2]).ok()?.parse().ok()?;
    pos += 2;
    let mut microsecond = 0u32;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_len = b[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
        let frac = std::str::from_utf8(&b[pos..pos + frac_len]).ok()?;
        let mut digits: String = frac.chars().take(6).collect();
        while digits.len() < 6 {
            digits.push('0');
        }
        if !digits.is_empty() {
            microsecond = digits.parse().ok()?;
        }
        pos += frac_len;
    }
    let mut tz: Option<i64> = None;
    if pos < b.len() {
        let ws = b[pos..]
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        if ws > 0 {
            pos += ws;
        }
        if pos < b.len() {
            if b[pos] == b'Z' {
                if pos + 1 != b.len() {
                    return None;
                }
                tz = Some(0);
            } else if b[pos] == b'+' || b[pos] == b'-' {
                let neg = b[pos] == b'-';
                pos += 1;
                let tz_hour_len = b[pos..].iter().take_while(|c| c.is_ascii_digit()).count();
                if !(1..=2).contains(&tz_hour_len) {
                    return None;
                }
                let tz_hour: i64 = std::str::from_utf8(&b[pos..pos + tz_hour_len])
                    .ok()?
                    .parse()
                    .ok()?;
                pos += tz_hour_len;
                let mut tz_minute = 0i64;
                if b.get(pos) == Some(&b':') {
                    pos += 1;
                    if b.len() != pos + 2 || !b[pos..pos + 2].iter().all(u8::is_ascii_digit) {
                        return None;
                    }
                    tz_minute = std::str::from_utf8(&b[pos..pos + 2]).ok()?.parse().ok()?;
                    pos += 2;
                }
                if pos != b.len() {
                    return None;
                }
                let total_min = tz_hour * 60 + tz_minute;
                let seconds = total_min * 60 * if neg { -1 } else { 1 };
                tz = Some(seconds);
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
    Some((
        year,
        month,
        day,
        Some((hour, minute, second, microsecond, tz)),
    ))
}

fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn valid_date(year: i32, month: u32, day: u32) -> bool {
    (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
}

fn format_timestamp(
    year: i32,
    month: u32,
    day: u32,
    time: Option<(u32, u32, u32, u32, Option<i64>)>,
) -> Option<String> {
    if !valid_date(year, month, day) {
        return None;
    }
    let Some((hour, minute, second, microsecond, tz)) = time else {
        return Some(format!("{year:04}-{month:02}-{day:02}"));
    };
    if hour > 23 || minute > 59 || second > 59 || microsecond > 999_999 {
        return None;
    }
    let mut out = format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}");
    if microsecond != 0 {
        use std::fmt::Write as _;
        let _ = write!(out, ".{microsecond:06}");
    }
    if let Some(total_seconds) = tz {
        if total_seconds.abs() >= 24 * 3600 {
            return None;
        }
        let sign = if total_seconds < 0 { '-' } else { '+' };
        let abs = total_seconds.abs();
        let hours = abs / 3600;
        let minutes = (abs % 3600) / 60;
        let seconds = abs % 60;
        use std::fmt::Write as _;
        if seconds == 0 {
            let _ = write!(out, "{sign}{hours:02}:{minutes:02}");
        } else {
            let _ = write!(out, "{sign}{hours:02}:{minutes:02}:{seconds:02}");
        }
    }
    Some(out)
}

pub(crate) fn implicit_tag(value: &str) -> &'static str {
    if match_bool(value) {
        return "bool";
    }
    if match_float(value) {
        return "float";
    }
    if match_int(value) {
        return "int";
    }
    if value == "<<" {
        return "merge";
    }
    if match_null(value) {
        return "null";
    }
    if parse_timestamp_parts(value).is_some()
        && (value.len() == 10
            || value
                .as_bytes()
                .iter()
                .any(|b| matches!(b, b'T' | b't' | b' ' | b'\t')))
    {
        return "timestamp";
    }
    if value == "=" {
        return "value";
    }
    if matches!(value, "!" | "&" | "*") {
        return "yaml";
    }
    "str"
}

fn construct_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" => Some(true),
        "no" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn construct_int(value: &str) -> Option<i128> {
    let cleaned: String = value.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    let (sign, mut rest) = if let Some(r) = cleaned.strip_prefix('-') {
        (-1i128, r)
    } else if let Some(r) = cleaned.strip_prefix('+') {
        (1i128, r)
    } else {
        (1i128, cleaned.as_str())
    };
    if rest.is_empty() {
        return None;
    }
    if rest == "0" {
        return Some(0);
    }
    if let Some(hex) = rest.strip_prefix("0x") {
        if hex.is_empty() {
            return None;
        }
        let mut value = 0i128;
        for c in hex.chars() {
            let d = c.to_digit(16)? as i128;
            value = value.checked_mul(16)?.checked_add(d)?;
        }
        return value.checked_mul(sign);
    }
    if let Some(bin) = rest.strip_prefix("0b") {
        if bin.is_empty() {
            return None;
        }
        let mut value = 0i128;
        for c in bin.chars() {
            let d = match c {
                '0' => 0,
                '1' => 1,
                _ => return None,
            };
            value = value.checked_mul(2)?.checked_add(d)?;
        }
        return value.checked_mul(sign);
    }
    if let Some(oct) = rest.strip_prefix('0') {
        if oct.is_empty() {
            return Some(0);
        }
        let mut value = 0i128;
        for c in oct.chars() {
            let d = c.to_digit(8)? as i128;
            value = value.checked_mul(8)?.checked_add(d)?;
        }
        return value.checked_mul(sign);
    }
    if rest.contains(':') {
        let mut value = 0i128;
        let mut base = 1i128;
        for part in rest.split(':').rev() {
            let digit: i128 = part.parse().ok()?;
            value = value.checked_add(digit.checked_mul(base)?)?;
            base = base.checked_mul(60)?;
        }
        return value.checked_mul(sign);
    }
    rest = rest.trim_start_matches('+');
    let mut value = 0i128;
    for c in rest.chars() {
        let d = c.to_digit(10)? as i128;
        value = value.checked_mul(10)?.checked_add(d)?;
    }
    value.checked_mul(sign)
}

fn construct_float(value: &str) -> Option<f64> {
    let cleaned: String = value.chars().filter(|c| *c != '_').collect();
    let lowered = cleaned.to_ascii_lowercase();
    if lowered.is_empty() {
        return None;
    }
    let (sign, mut rest) = if let Some(r) = lowered.strip_prefix('-') {
        (-1.0f64, r)
    } else if let Some(r) = lowered.strip_prefix('+') {
        (1.0f64, r)
    } else {
        (1.0f64, lowered.as_str())
    };
    if rest.is_empty() {
        return None;
    }
    if rest == ".inf" {
        return Some(sign * f64::INFINITY);
    }
    if rest == ".nan" {
        return Some(f64::NAN);
    }
    if !rest.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.contains(':') {
        let mut value = 0.0f64;
        let mut base = 1.0f64;
        for part in rest.split(':').rev() {
            let digit: f64 = part.parse().ok()?;
            value += digit * base;
            base *= 60.0;
        }
        return Some(sign * value);
    }
    if rest.starts_with('.') {
        rest = &rest[0..];
    }
    let parsed: f64 = if rest.starts_with('.') {
        format!("0{rest}").parse().ok()?
    } else if rest.ends_with('.') {
        format!("{rest}0").parse().ok()?
    } else {
        rest.parse().ok()?
    };
    Some(sign * parsed)
}

fn tag_name(tag: &SaphyrTag) -> Option<String> {
    if tag.handle == "tag:yaml.org,2002:" {
        Some(tag.suffix.clone())
    } else {
        None
    }
}

fn construct_scalar(
    value: &str,
    style: ScalarStyle,
    explicit: Option<&SaphyrTag>,
) -> Option<Scalar> {
    if let Some(tag) = explicit {
        let name = tag_name(tag)?;
        return match name.as_str() {
            "str" => Some(Scalar::Str(value.to_string())),
            "null" => Some(Scalar::Null),
            "bool" => construct_bool(value).map(Scalar::Bool),
            "int" => construct_int(value).map(Scalar::Int),
            "float" => construct_float(value).map(Scalar::Float),
            "timestamp" => {
                let (y, m, d, time) = parse_timestamp_parts(value)?;
                format_timestamp(y, m, d, time).map(Scalar::Str)
            }
            _ => None,
        };
    }
    if style != ScalarStyle::Plain {
        return Some(Scalar::Str(value.to_string()));
    }
    match implicit_tag(value) {
        "null" => Some(Scalar::Null),
        "bool" => construct_bool(value).map(Scalar::Bool),
        "int" => construct_int(value).map(Scalar::Int),
        "float" => construct_float(value).map(Scalar::Float),
        "timestamp" => {
            let (y, m, d, time) = parse_timestamp_parts(value)?;
            format_timestamp(y, m, d, time).map(Scalar::Str)
        }
        "merge" => Some(Scalar::Merge),
        "value" => Some(Scalar::ValueTag),
        "yaml" => Some(Scalar::YamlTag),
        _ => Some(Scalar::Str(value.to_string())),
    }
}

fn explicit_collection_tag_ok(
    tag: &Option<std::borrow::Cow<'_, SaphyrTag>>,
    expected: &str,
) -> Result<(), LoadError> {
    if let Some(tag) = tag {
        let name = tag_name(tag).ok_or_else(|| LoadError::Fallback("local tag".into()))?;
        if name != expected {
            return Err(LoadError::Fallback(format!("unexpected tag {name}")));
        }
    }
    Ok(())
}

fn attach(
    arena: &mut [Node],
    stack: &mut [Frame],
    root: &mut Option<usize>,
    id: usize,
) -> Result<(), LoadError> {
    if let Some(frame) = stack.last_mut() {
        match &mut frame.kind {
            FrameKind::Seq => {
                if let Node::Seq(items) = &mut arena[frame.node] {
                    items.push(id);
                }
            }
            FrameKind::Map { key } => {
                if let Some(k) = key.take() {
                    if let Node::Map(pairs) = &mut arena[frame.node] {
                        pairs.push((k, id));
                    }
                } else {
                    *key = Some(id);
                }
            }
        }
    } else {
        if root.is_some() {
            return Err(LoadError::Fallback("more than one root".into()));
        }
        *root = Some(id);
    }
    Ok(())
}

struct Parsed {
    arena: Vec<Node>,
    root: Option<usize>,
}

fn parse_events(text: &str) -> Result<Parsed, LoadError> {
    let mut arena: Vec<Node> = Vec::new();
    let mut anchors: HashMap<usize, usize> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<usize> = None;
    let mut doc_starts = 0usize;
    let mut doc_open = false;

    for item in Parser::new_from_str(text) {
        let (event, _span) = item.map_err(|e| LoadError::Fallback(format!("yaml parse: {e}")))?;
        match event {
            Event::StreamStart | Event::StreamEnd => {}
            Event::DocumentStart(_) => {
                doc_starts += 1;
                if doc_starts > 1 {
                    return Err(LoadError::Fallback("more than one document".into()));
                }
                doc_open = true;
                root = None;
            }
            Event::DocumentEnd => {
                doc_open = false;
            }
            Event::Alias(anchor_id) => {
                let id = *anchors
                    .get(&anchor_id)
                    .ok_or_else(|| LoadError::Fallback("unknown alias".into()))?;
                attach(&mut arena, &mut stack, &mut root, id)?;
            }
            Event::Scalar(value, style, anchor_id, tag) => {
                let scalar = construct_scalar(&value, style, tag.as_deref())
                    .ok_or_else(|| LoadError::Fallback("unsupported scalar".into()))?;
                let id = arena.len();
                arena.push(Node::Scalar(scalar));
                if anchor_id != 0 {
                    anchors.insert(anchor_id, id);
                }
                attach(&mut arena, &mut stack, &mut root, id)?;
            }
            Event::SequenceStart(anchor_id, tag) => {
                explicit_collection_tag_ok(&tag, "seq")?;
                let id = arena.len();
                arena.push(Node::Seq(Vec::new()));
                if anchor_id != 0 {
                    anchors.insert(anchor_id, id);
                }
                attach(&mut arena, &mut stack, &mut root, id)?;
                stack.push(Frame {
                    node: id,
                    kind: FrameKind::Seq,
                });
            }
            Event::SequenceEnd => {
                let frame = stack
                    .pop()
                    .ok_or_else(|| LoadError::Fallback("sequence end without start".into()))?;
                if !matches!(frame.kind, FrameKind::Seq) {
                    return Err(LoadError::Fallback("mismatched sequence end".into()));
                }
            }
            Event::MappingStart(anchor_id, tag) => {
                explicit_collection_tag_ok(&tag, "map")?;
                let id = arena.len();
                arena.push(Node::Map(Vec::new()));
                if anchor_id != 0 {
                    anchors.insert(anchor_id, id);
                }
                attach(&mut arena, &mut stack, &mut root, id)?;
                stack.push(Frame {
                    node: id,
                    kind: FrameKind::Map { key: None },
                });
            }
            Event::MappingEnd => {
                let frame = stack
                    .pop()
                    .ok_or_else(|| LoadError::Fallback("mapping end without start".into()))?;
                if let FrameKind::Map { key } = frame.kind {
                    if key.is_some() {
                        return Err(LoadError::Fallback("odd mapping".into()));
                    }
                } else {
                    return Err(LoadError::Fallback("mismatched mapping end".into()));
                }
            }
            Event::Nothing => {}
        }
    }
    let _ = doc_open;
    if doc_starts > 1 {
        return Err(LoadError::Fallback("more than one document".into()));
    }
    Ok(Parsed { arena, root })
}

fn flatten_mappings(parsed: &mut Parsed) -> Result<(), LoadError> {
    let Some(root) = parsed.root else {
        return Ok(());
    };
    let mut visited = HashSet::new();
    flatten_node(root, &mut parsed.arena, &mut visited)
}

fn flatten_node(
    id: usize,
    arena: &mut Vec<Node>,
    visited: &mut HashSet<usize>,
) -> Result<(), LoadError> {
    if !visited.insert(id) {
        return Ok(());
    }
    match arena[id].clone() {
        Node::Scalar(_) => Ok(()),
        Node::Seq(items) => {
            for item in items {
                flatten_node(item, arena, visited)?;
            }
            Ok(())
        }
        Node::Map(pairs) => {
            let mut merge: Vec<(usize, usize)> = Vec::new();
            let mut kept: Vec<(usize, usize)> = Vec::new();
            for (k, v) in pairs {
                let key_is_merge = matches!(arena[k], Node::Scalar(Scalar::Merge));
                if key_is_merge {
                    match arena[v].clone() {
                        Node::Map(_) => {
                            flatten_node(v, arena, visited)?;
                            if let Node::Map(now) = &arena[v] {
                                merge.extend(now.iter().copied());
                            }
                        }
                        Node::Seq(items) => {
                            let mut submerge: Vec<Vec<(usize, usize)>> = Vec::new();
                            for sub_id in items {
                                if !matches!(arena[sub_id], Node::Map(_)) {
                                    return Err(LoadError::Fallback("merge sequence item".into()));
                                }
                                flatten_node(sub_id, arena, visited)?;
                                if let Node::Map(now) = &arena[sub_id] {
                                    submerge.push(now.clone());
                                }
                            }
                            submerge.reverse();
                            for value in submerge {
                                merge.extend(value);
                            }
                        }
                        _ => return Err(LoadError::Fallback("merge value".into())),
                    }
                } else {
                    if matches!(arena[k], Node::Scalar(Scalar::ValueTag)) {
                        arena[k] = Node::Scalar(Scalar::Str("=".into()));
                    }
                    kept.push((k, v));
                }
            }
            let mut combined = merge;
            combined.extend(kept);
            arena[id] = Node::Map(combined.clone());
            for (k, v) in combined {
                flatten_node(k, arena, visited)?;
                flatten_node(v, arena, visited)?;
            }
            Ok(())
        }
    }
}

fn expanded_size(arena: &[Node], root: usize) -> usize {
    if !matches!(arena[root], Node::Seq(_) | Node::Map(_)) {
        return 1;
    }
    let mut sizes: Vec<Option<usize>> = vec![None; arena.len()];
    let mut in_progress: HashSet<usize> = HashSet::new();
    let mut stack: Vec<(usize, bool)> = vec![(root, false)];
    while let Some((id, done)) = stack.pop() {
        if !matches!(arena[id], Node::Seq(_) | Node::Map(_)) {
            continue;
        }
        if sizes[id].is_some() {
            continue;
        }
        if done {
            in_progress.remove(&id);
            let mut total = 1usize;
            match &arena[id] {
                Node::Seq(items) => {
                    for &child in items {
                        total = total
                            .saturating_add(1)
                            .saturating_add(sizes.get(child).and_then(|s| *s).unwrap_or(1));
                        if total > MAX_YAML_VALUES {
                            sizes[id] = Some(total);
                            return total;
                        }
                    }
                }
                Node::Map(pairs) => {
                    for &(k, v) in pairs {
                        let ks = if matches!(arena[k], Node::Seq(_) | Node::Map(_)) {
                            sizes[k].unwrap_or(1)
                        } else {
                            1
                        };
                        total = total.saturating_add(ks);
                        if total > MAX_YAML_VALUES {
                            sizes[id] = Some(total);
                            return total;
                        }
                        let vs = if matches!(arena[v], Node::Seq(_) | Node::Map(_)) {
                            sizes[v].unwrap_or(1)
                        } else {
                            1
                        };
                        total = total.saturating_add(vs);
                        if total > MAX_YAML_VALUES {
                            sizes[id] = Some(total);
                            return total;
                        }
                    }
                }
                Node::Scalar(_) => {}
            }
            sizes[id] = Some(total);
        } else if !in_progress.contains(&id) {
            in_progress.insert(id);
            stack.push((id, true));
            match &arena[id] {
                Node::Seq(items) => {
                    for &child in items.iter().rev() {
                        if matches!(arena[child], Node::Seq(_) | Node::Map(_))
                            && sizes[child].is_none()
                            && !in_progress.contains(&child)
                        {
                            stack.push((child, false));
                        }
                    }
                }
                Node::Map(pairs) => {
                    for &(k, v) in pairs.iter().rev() {
                        for child in [k, v] {
                            if matches!(arena[child], Node::Seq(_) | Node::Map(_))
                                && sizes[child].is_none()
                                && !in_progress.contains(&child)
                            {
                                stack.push((child, false));
                            }
                        }
                    }
                }
                Node::Scalar(_) => {}
            }
        }
    }
    sizes[root].unwrap_or(1)
}

fn convert_node(
    id: usize,
    arena: &[Node],
    visiting: &mut HashSet<usize>,
) -> Result<Value, LoadError> {
    if visiting.contains(&id) {
        return Err(LoadError::Fallback("circular reference".into()));
    }
    visiting.insert(id);
    let out = match &arena[id] {
        Node::Scalar(Scalar::Null) => Ok(Value::Null),
        Node::Scalar(Scalar::Bool(b)) => Ok(Value::Bool(*b)),
        Node::Scalar(Scalar::Int(n)) => {
            if let Ok(v) = i64::try_from(*n) {
                Ok(Value::Number(Number::from(v)))
            } else if let Ok(v) = u64::try_from(*n) {
                Ok(Value::Number(Number::from(v)))
            } else {
                Err(LoadError::Fallback("big integer".into()))
            }
        }
        Node::Scalar(Scalar::Float(f)) => Number::from_f64(*f)
            .map(Value::Number)
            .ok_or_else(|| LoadError::Fallback("non-finite float".into())),
        Node::Scalar(Scalar::Str(s)) => Ok(Value::String(s.clone())),
        Node::Scalar(Scalar::Merge | Scalar::ValueTag | Scalar::YamlTag) => {
            Err(LoadError::Fallback("special scalar".into()))
        }
        Node::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for &item in items {
                out.push(convert_node(item, arena, visiting)?);
            }
            Ok(Value::Array(out))
        }
        Node::Map(pairs) => {
            let mut out = Map::new();
            for &(k, v) in pairs {
                let key = match &arena[k] {
                    Node::Scalar(Scalar::Str(s)) => s.clone(),
                    _ => return Err(LoadError::Fallback("non-string mapping key".into())),
                };
                let value = convert_node(v, arena, visiting)?;
                out.insert(key, value);
            }
            Ok(Value::Object(out))
        }
    };
    visiting.remove(&id);
    out
}

fn pyyaml_precheck(text: &str) -> Result<(), LoadError> {
    let mut anchor_names: HashSet<String> = HashSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'&' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                )
            {
                end += 1;
            }
            if end > start {
                let name = text[start..end].to_string();
                if !anchor_names.insert(name) {
                    return Err(LoadError::Fallback("duplicate anchor".into()));
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    let mut printable = true;
    for c in text.chars() {
        let cp = c as u32;
        let allowed = matches!(c, '\t' | '\n' | '\r')
            || ('\x20'..='\x7e').contains(&c)
            || c == '\u{85}'
            || ('\u{a0}'..='\u{d7ff}').contains(&c)
            || ('\u{e000}'..='\u{fffd}').contains(&c)
            || (0x10000..=0x10ffff).contains(&cp);
        if !allowed {
            printable = false;
            break;
        }
    }
    if !printable {
        return Err(LoadError::Fallback("non-printable character".into()));
    }
    if text.contains('\t')
        || text.contains('\u{85}')
        || text.contains('\u{2028}')
        || text.contains('\u{2029}')
    {
        return Err(LoadError::Fallback("special line break or tab".into()));
    }
    for line in text.lines() {
        let trimmed = line.trim_start_matches(' ');
        if trimmed.starts_with('%') || trimmed.starts_with("...") {
            return Err(LoadError::Fallback("directive or document end".into()));
        }
    }
    Ok(())
}

/// Parse YAML text with PyYAML SafeLoader semantics, then do the JSON round-trip done by
/// evidex._files.load_document.
pub fn load_yaml(text: &str) -> Result<Value, LoadError> {
    pyyaml_precheck(text)?;
    let mut parsed = parse_events(text)?;
    flatten_mappings(&mut parsed)?;
    let Some(root) = parsed.root else {
        return Ok(Value::Null);
    };
    if expanded_size(&parsed.arena, root) > MAX_YAML_VALUES {
        return Err(LoadError::TooLarge(YAML_TOO_LARGE_MESSAGE.to_string()));
    }
    let mut visiting = HashSet::new();
    convert_node(root, &parsed.arena, &mut visiting)
}

fn max_bracket_nesting(text: &str) -> usize {
    let mut depth = 0isize;
    let mut max_depth = 0usize;
    for c in text.chars() {
        match c {
            '[' | '{' => {
                depth += 1;
                max_depth = max_depth.max(depth as usize);
            }
            ']' | '}' => depth = (depth - 1).max(0),
            _ => {}
        }
    }
    max_depth
}

fn yaml_diagnostic(text: &str) -> String {
    if text.len() > 32_768 || max_bracket_nesting(text) > 32 {
        return String::new();
    }
    serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
}

/// Read a YAML or JSON document, mirroring evidex._files.load_document.
pub fn load_document(path: &Path) -> Result<Value, LoadError> {
    let path_buf = crate::py::py_path(path);
    let path = path_buf.as_path();
    let meta = fs::metadata(path).map_err(LoadError::Io)?;
    if meta.len() > MAX_DOCUMENT_BYTES {
        return Err(LoadError::TooLarge(format!(
            "{}: file is larger than 20,000,000 bytes",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(LoadError::Io)?;
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(LoadError::TooLarge(format!(
            "{}: file is larger than 20,000,000 bytes",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|e| LoadError::Fallback(format!("utf8: {e}")))?;
    let display = path.to_string_lossy();
    if display.ends_with(".json") {
        serde_json::from_str::<Value>(&text).map_err(|e| LoadError::Fallback(format!("json: {e}")))
    } else {
        load_yaml(&text).map_err(|e| match e {
            LoadError::Fallback(reason) => {
                let diag = yaml_diagnostic(&text);
                if diag.is_empty() {
                    LoadError::Fallback(reason)
                } else {
                    LoadError::Fallback(format!("{reason}: {diag}"))
                }
            }
            other => other,
        })
    }
}
