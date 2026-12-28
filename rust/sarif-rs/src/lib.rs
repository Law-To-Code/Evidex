#![forbid(unsafe_code)]
//! Pure-Rust SARIF 2.1.0 view of an Evidex report, mirroring `src/evidex/report/sarif.py`.
//!
//! Uses `core-data-rs` for obligation topic names, `serde_json` (`preserve_order`) for JSON key
//! order parity with Python, and `sha2` for stable fingerprints and fallback `finding_id` values.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const INFO_URI: &str = "https://github.com/Law-To-Code/Evidex";
pub const DISCLAIMER: &str = "Evidence for a person to review, not legal advice. A lawyer or privacy officer decides what it means for compliance.";

fn law_name(pack_id: &str) -> &str {
    match pack_id {
        "eu-gdpr" => "GDPR",
        other => other,
    }
}

fn topic(obligation: &str) -> String {
    if let Some(t) = core_data_rs::obligation_type(obligation)
        && !t.name.is_empty()
    {
        return t.name.to_string();
    }
    obligation.replace('_', " ")
}

fn is_py_ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn is_url(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    // Python re.IGNORECASE folds U+212A (KELVIN SIGN) -> 'k' and U+017F (LONG S) -> 's'.
    let is_ascii_alpha_ci =
        |c: char| c.is_ascii_alphabetic() || matches!(c, '\u{212a}' | '\u{017f}');
    if !is_ascii_alpha_ci(first) {
        return false;
    }
    let mut rest = chars.as_str();
    for ch in chars {
        if ch == ':' {
            return rest.starts_with("://");
        }
        if !(is_ascii_alpha_ci(ch) || ch.is_ascii_digit() || matches!(ch, '+' | '.' | '-')) {
            return false;
        }
        rest = &rest[ch.len_utf8()..];
    }
    false
}

/// Match Python regex:
/// `^(?P<path>[^\s#?]+?):(?P<line>\d+)(?:\s+\((?P<note>[^)]*)\))?\s*$`
fn parse_file_line(locator: &str) -> Option<(&str, u64, Option<&str>)> {
    for (idx, ch) in locator.char_indices() {
        if ch == '#' || ch == '?' || is_py_ws(ch) {
            return None;
        }
        if ch == ':' && idx > 0 {
            let after_colon = &locator[idx + 1..];
            let digit_len = after_colon
                .bytes()
                .take_while(|d| d.is_ascii_digit())
                .count();
            if digit_len == 0 {
                continue;
            }
            let line_str = &after_colon[..digit_len];
            let tail = &after_colon[digit_len..];
            let note = match match_optional_note(tail) {
                Some(n) => n,
                None => continue,
            };
            let line = line_str.parse::<u64>().ok()?;
            return Some((&locator[..idx], line, note));
        }
    }
    None
}

/// Match `(?:\s+\((?P<note>[^)]*)\))?\s*$`.
fn match_optional_note(tail: &str) -> Option<Option<&str>> {
    if tail.chars().all(is_py_ws) {
        return Some(None);
    }
    let trimmed_start = tail.trim_start_matches(is_py_ws);
    if trimmed_start.len() == tail.len() {
        // Note requires at least one whitespace character before '('.
        return None;
    }
    let inner = trimmed_start.strip_prefix('(')?;
    let close_idx = inner.find(')')?;
    let note = &inner[..close_idx];
    let rest = &inner[close_idx + 1..];
    if rest.chars().all(is_py_ws) {
        Some(Some(note))
    } else {
        None
    }
}

/// Python `urllib.parse.quote(s, safe="/")` UTF-8 percent-encoding.
fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Mirror Python `Path.resolve(strict=False)` component-by-component, resolving symlinks
/// (including broken symlinks, symlinks after `missing/..`, and trailing `.`/`..`).
fn resolve_path(path: &Path) -> PathBuf {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut pending: Vec<std::ffi::OsString> = base
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    pending.reverse();
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 40;

    while let Some(part) = pending.pop() {
        if part == "/" {
            resolved.push("/");
            continue;
        }
        if part == "." || part.is_empty() {
            continue;
        }
        if part == ".." {
            if resolved.as_os_str() != "/" {
                resolved.pop();
            }
            if resolved.as_os_str().is_empty() {
                resolved.push("/");
            }
            continue;
        }
        let candidate = resolved.join(&part);
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
            && hops < MAX_SYMLINK_HOPS
            && let Ok(target) = std::fs::read_link(&candidate)
        {
            hops += 1;
            let mut target_parts: Vec<std::ffi::OsString> = target
                .components()
                .map(|c| c.as_os_str().to_os_string())
                .collect();
            if target.is_absolute() {
                resolved.clear();
            }
            target_parts.reverse();
            pending.extend(target_parts);
            continue;
        }
        resolved = candidate;
    }
    if resolved.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        resolved
    }
}

fn path_to_posix(path: &Path) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => parts.push("/"),
            Component::CurDir => {}
            Component::ParentDir => parts.push(".."),
            Component::Normal(s) => {
                if let Some(st) = s.to_str() {
                    parts.push(st);
                }
            }
            Component::Prefix(p) => {
                if let Some(st) = p.as_os_str().to_str() {
                    parts.push(st);
                }
            }
        }
    }
    if parts.is_empty() {
        return ".".to_string();
    }
    if parts[0] == "/" {
        let rest = parts[1..].join("/");
        format!("/{rest}")
    } else {
        parts.join("/")
    }
}

fn path_as_uri(path: &Path) -> String {
    let posix = path_to_posix(path);
    format!("file://{}", percent_encode_path(&posix))
}

fn location_for(locator: &str, root: Option<&Path>) -> Option<Value> {
    if is_url(locator) {
        return None;
    }
    let (path_str, line, note) = parse_file_line(locator)?;
    if line < 1 {
        return None;
    }
    let p = Path::new(path_str);
    let mut artifact = Map::new();
    if p.is_absolute() {
        let resolved = resolve_path(p);
        if let Some(r) = root
            && let Ok(rel) = resolved.strip_prefix(r)
        {
            artifact.insert(
                "uri".to_string(),
                Value::String(percent_encode_path(&path_to_posix(rel))),
            );
            artifact.insert(
                "uriBaseId".to_string(),
                Value::String("SRCROOT".to_string()),
            );
        } else {
            artifact.insert("uri".to_string(), Value::String(path_as_uri(&resolved)));
        }
    } else {
        artifact.insert(
            "uri".to_string(),
            Value::String(percent_encode_path(&path_to_posix(p))),
        );
        artifact.insert(
            "uriBaseId".to_string(),
            Value::String("SRCROOT".to_string()),
        );
    }

    let mut region = Map::new();
    region.insert("startLine".to_string(), Value::Number(line.into()));

    let mut physical = Map::new();
    physical.insert("artifactLocation".to_string(), Value::Object(artifact));
    physical.insert("region".to_string(), Value::Object(region));

    let mut loc = Map::new();
    loc.insert("physicalLocation".to_string(), Value::Object(physical));
    if let Some(note_text) = note
        && !note_text.is_empty()
    {
        let mut msg = Map::new();
        msg.insert("text".to_string(), Value::String(note_text.to_string()));
        loc.insert("message".to_string(), Value::Object(msg));
    }
    Some(Value::Object(loc))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn json_escape_py(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Mirror `evidex.report.ids.finding_id` (`"f-" + sha256(canonical({"law":..,"rule_id":..}))[:16]`).
pub fn finding_id(law: &str, rule_id: &str) -> String {
    let canon = format!(
        "{{\"law\":{},\"rule_id\":{}}}",
        json_escape_py(law),
        json_escape_py(rule_id)
    );
    let hex = sha256_hex(canon.as_bytes());
    format!("f-{}", &hex[..16])
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{ctx}: missing or non-string field '{key}'"))
}

fn opt_str(obj: &Map<String, Value>, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn build_rule(f: &Map<String, Value>) -> Result<Value, String> {
    let rule_id = req_str(f, "rule_id", "finding")?;
    let law_id = req_str(f, "law", "finding")?;
    let article = req_str(f, "article", "finding")?;
    let core_obligation = req_str(f, "core_obligation", "finding")?;
    let citation_status = req_str(f, "citation_status", "finding")?;
    let pack_signed_off = f
        .get("pack_signed_off")
        .and_then(Value::as_bool)
        .ok_or_else(|| "finding: missing or non-bool field 'pack_signed_off'".to_string())?;

    let law = law_name(law_id);
    let name = format!("{law} Art {article}: {}", topic(core_obligation));
    let status = citation_status.replace('_', " ");
    let signed = if pack_signed_off {
        "signed off by a lawyer"
    } else {
        "not yet signed off by a lawyer"
    };

    let mut short_desc = Map::new();
    short_desc.insert("text".to_string(), Value::String(name.clone()));

    let mut full_desc = Map::new();
    full_desc.insert(
        "text".to_string(),
        Value::String(format!(
            "{name}. Citation checked: {status}. Rule pack {signed}. {DISCLAIMER}"
        )),
    );

    let mut default_cfg = Map::new();
    default_cfg.insert("level".to_string(), Value::String("error".to_string()));

    let mut props = Map::new();
    props.insert("law".to_string(), Value::String(law_id.to_string()));
    props.insert("article".to_string(), Value::String(article.to_string()));
    props.insert(
        "core_obligation".to_string(),
        Value::String(core_obligation.to_string()),
    );
    props.insert(
        "citation_status".to_string(),
        Value::String(citation_status.to_string()),
    );
    props.insert("pack_signed_off".to_string(), Value::Bool(pack_signed_off));
    props.insert(
        "tags".to_string(),
        Value::Array(vec![
            Value::String("privacy".to_string()),
            Value::String("data-protection".to_string()),
            Value::String(law_id.to_string()),
        ]),
    );

    let mut rule = Map::new();
    rule.insert("id".to_string(), Value::String(rule_id.to_string()));
    rule.insert("name".to_string(), Value::String(rule_id.replace('/', "-")));
    rule.insert("shortDescription".to_string(), Value::Object(short_desc));
    rule.insert("fullDescription".to_string(), Value::Object(full_desc));
    rule.insert(
        "defaultConfiguration".to_string(),
        Value::Object(default_cfg),
    );
    rule.insert("properties".to_string(), Value::Object(props));
    Ok(Value::Object(rule))
}

fn build_message(
    f: &Map<String, Value>,
    evidence: &[Value],
    other: &[String],
) -> Result<String, String> {
    let law_id = req_str(f, "law", "finding")?;
    let article = req_str(f, "article", "finding")?;
    let core_obligation = req_str(f, "core_obligation", "finding")?;
    let result = req_str(f, "result", "finding")?;
    let law = law_name(law_id);
    let head = format!("{law} Art {article} ({})", topic(core_obligation));
    let mut text = if result == "failed" {
        let gap = opt_str(f, "gap");
        format!("{head}: failed. {gap}").trim().to_string()
    } else {
        let q = opt_str(f, "review_question");
        let mut s = format!("{head}: needs review by a lawyer or privacy officer. {q}");
        let gap = opt_str(f, "gap");
        if !gap.is_empty() {
            s.push_str(" Gap the tool saw: ");
            s.push_str(&gap);
        }
        s
    };
    if !other.is_empty() {
        text.push_str(" Also based on: ");
        text.push_str(&other.join("; "));
        text.push('.');
    }
    let has_unconfirmed = evidence.iter().any(|e| {
        e.as_object()
            .and_then(|o| o.get("confirmed_by"))
            .is_none_or(|v| match v {
                Value::Null => true,
                Value::String(s) => s.is_empty(),
                Value::Bool(b) => !b,
                Value::Number(n) => n.as_f64().is_some_and(|f| f == 0.0),
                Value::Array(a) => a.is_empty(),
                Value::Object(m) => m.is_empty(),
            })
    });
    if has_unconfirmed && result == "needs_review" {
        text.push_str(" Some of the facts are not confirmed by a person yet.");
    }
    Ok(text.trim().to_string())
}

fn fingerprint(rule_id: &str, evidence: &[Value]) -> Result<String, String> {
    let mut locs: BTreeSet<&str> = BTreeSet::new();
    for e in evidence {
        let loc = e
            .as_object()
            .and_then(|o| o.get("locator"))
            .and_then(Value::as_str)
            .ok_or_else(|| "evidence: missing or non-string field 'locator'".to_string())?;
        locs.insert(loc);
    }
    let mut parts: Vec<&str> = Vec::with_capacity(1 + locs.len());
    parts.push(rule_id);
    parts.extend(locs);
    Ok(sha256_hex(parts.join("\n").as_bytes()))
}

pub const MAX_CODE_FLOWS_PER_RESULT: usize = 32;
pub const MAX_CODE_FLOW_HOPS: usize = 64;

fn build_code_flows(raw_flows: &[Value], root: Option<&Path>) -> Vec<Value> {
    let flows_truncated = raw_flows.len() > MAX_CODE_FLOWS_PER_RESULT;
    let mut out = Vec::new();
    let slice = &raw_flows[..raw_flows.len().min(MAX_CODE_FLOWS_PER_RESULT)];
    for flow in slice {
        let Some(fobj) = flow.as_object() else {
            continue;
        };
        let Some(hops) = fobj.get("hops").and_then(Value::as_array) else {
            continue;
        };
        let mut tfl_locs = Vec::new();
        let mut skipped_hop = hops.len() > MAX_CODE_FLOW_HOPS;
        for hop in hops.iter().take(MAX_CODE_FLOW_HOPS) {
            let Some(hobj) = hop.as_object() else {
                skipped_hop = true;
                continue;
            };
            let loc_str = hobj.get("locator").and_then(Value::as_str).unwrap_or("");
            let Some(mut loc_obj) = location_for(loc_str, root) else {
                skipped_hop = true;
                continue;
            };
            if let Some(label) = hobj
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                && let Some(lm) = loc_obj.as_object_mut()
            {
                let combined = match lm
                    .get("message")
                    .and_then(|m| m.get("text"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    Some(existing) => format!("{existing}: {label}"),
                    None => label.to_string(),
                };
                let mut msg = Map::new();
                msg.insert("text".to_string(), Value::String(combined));
                lm.insert("message".to_string(), Value::Object(msg));
            }
            let exec_order = (tfl_locs.len() + 1) as u64;
            let mut tfl = Map::new();
            tfl.insert("location".to_string(), loc_obj);
            tfl.insert("nestingLevel".to_string(), Value::Number(0.into()));
            tfl.insert(
                "executionOrder".to_string(),
                Value::Number(exec_order.into()),
            );
            tfl_locs.push(Value::Object(tfl));
        }
        if tfl_locs.is_empty() {
            continue;
        }
        let mut tf = Map::new();
        tf.insert("locations".to_string(), Value::Array(tfl_locs));

        let mut cf = Map::new();
        let base_msg = fobj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Data lineage flow");
        let incomplete = fobj
            .get("incomplete")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || skipped_hop;
        let full_msg = if incomplete {
            format!(
                "{base_msg} (incomplete: broken hop or budget limit; unlisted stores may still receive data)"
            )
        } else {
            base_msg.to_string()
        };
        let mut msg = Map::new();
        msg.insert("text".to_string(), Value::String(full_msg));
        cf.insert("message".to_string(), Value::Object(msg));
        cf.insert(
            "threadFlows".to_string(),
            Value::Array(vec![Value::Object(tf)]),
        );
        if incomplete {
            let mut props = Map::new();
            props.insert("evidex_incomplete_flow".to_string(), Value::Bool(true));
            cf.insert("properties".to_string(), Value::Object(props));
        }
        out.push(Value::Object(cf));
    }
    if flows_truncated && let Some(last) = out.last_mut().and_then(Value::as_object_mut) {
        if let Some(text) = last
            .get("message")
            .and_then(Value::as_object)
            .and_then(|m| m.get("text"))
            .and_then(Value::as_str)
            .map(str::to_string)
            && !text.contains("flow list truncated")
        {
            last["message"]["text"] = Value::String(format!(
                "{text} (incomplete: flow list truncated; unlisted stores may still receive data)"
            ));
        }
        let props = last
            .entry("properties".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(pm) = props.as_object_mut() {
            pm.insert("evidex_incomplete_flow".to_string(), Value::Bool(true));
        }
    }
    out
}

/// Convert a validated Evidex JSON report into a SARIF 2.1.0 JSON log.
pub fn to_sarif(
    report: &Value,
    source_root: Option<&Path>,
    tool_version_fallback: &str,
) -> Result<Value, String> {
    let rep = report
        .as_object()
        .ok_or_else(|| "report must be a JSON object".to_string())?;
    let run_obj = rep
        .get("run")
        .and_then(Value::as_object)
        .ok_or_else(|| "report: missing 'run' object".to_string())?;
    let coverage = rep
        .get("coverage")
        .and_then(Value::as_object)
        .ok_or_else(|| "report: missing 'coverage' object".to_string())?;
    let findings = rep
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| "report: missing 'findings' array".to_string())?;

    let root = source_root
        .filter(|p| !p.as_os_str().is_empty())
        .map(resolve_path);

    let mut rules_order: Vec<String> = Vec::new();
    let mut rules_map: Map<String, Value> = Map::new();
    let mut results: Vec<Value> = Vec::new();
    let mut without_location: u64 = 0;

    for finding_val in findings {
        let f = finding_val
            .as_object()
            .ok_or_else(|| "finding must be a JSON object".to_string())?;
        let res_kind = req_str(f, "result", "finding")?;
        if res_kind != "failed" && res_kind != "needs_review" {
            continue;
        }
        let rule_id = req_str(f, "rule_id", "finding")?;
        let law_id = req_str(f, "law", "finding")?;
        let rule_index = if let Some(pos) = rules_order.iter().position(|r| r == rule_id) {
            pos
        } else {
            let built = build_rule(f)?;
            rules_map.insert(rule_id.to_string(), built);
            rules_order.push(rule_id.to_string());
            rules_order.len() - 1
        };

        let evidence = f
            .get("evidence")
            .and_then(Value::as_array)
            .ok_or_else(|| "finding: missing 'evidence' array".to_string())?;
        let mut locations: Vec<Value> = Vec::new();
        let mut other: Vec<String> = Vec::new();
        for e in evidence {
            let loc_str = e
                .as_object()
                .and_then(|o| o.get("locator"))
                .and_then(Value::as_str)
                .ok_or_else(|| "evidence: missing 'locator' string".to_string())?;
            match location_for(loc_str, root.as_deref()) {
                None => other.push(loc_str.to_string()),
                Some(loc) => {
                    if !locations.contains(&loc) {
                        locations.push(loc);
                    }
                }
            }
        }

        let msg_text = build_message(f, evidence, &other)?;
        let fp = fingerprint(rule_id, evidence)?;

        let mut msg = Map::new();
        msg.insert("text".to_string(), Value::String(msg_text));

        let mut pfp = Map::new();
        pfp.insert("evidexEvidence/v1".to_string(), Value::String(fp));

        let mut props = Map::new();
        props.insert(
            "evidex_result".to_string(),
            Value::String(res_kind.to_string()),
        );

        let mut item = Map::new();
        item.insert("ruleId".to_string(), Value::String(rule_id.to_string()));
        item.insert(
            "ruleIndex".to_string(),
            Value::Number((rule_index as u64).into()),
        );
        item.insert("message".to_string(), Value::Object(msg));
        item.insert("partialFingerprints".to_string(), Value::Object(pfp));

        let fid = f
            .get("finding_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| finding_id(law_id, rule_id), str::to_string);
        props.insert("evidex_finding_id".to_string(), Value::String(fid));

        let accepted = f.get("accepted_risk").and_then(Value::as_object);
        let mut suppression: Option<Value> = None;
        if let Some(acc) = accepted
            && !acc.is_empty()
        {
            let status = req_str(acc, "status", "accepted_risk")?;
            props.insert(
                "evidex_accepted_risk".to_string(),
                Value::String(status.to_string()),
            );
            if status == "accepted" {
                let by = req_str(acc, "accepted_by", "accepted_risk")?;
                let role = req_str(acc, "role", "accepted_risk")?;
                let review_by = req_str(acc, "review_by", "accepted_risk")?;
                let reason = req_str(acc, "reason", "accepted_risk")?;
                let mut sup = Map::new();
                sup.insert("kind".to_string(), Value::String("external".to_string()));
                sup.insert("status".to_string(), Value::String("accepted".to_string()));
                sup.insert(
                    "justification".to_string(),
                    Value::String(format!(
                        "Accepted risk by {by} ({role}) until {review_by}: {reason}"
                    )),
                );
                suppression = Some(Value::Object(sup));
            }
        }

        item.insert("properties".to_string(), Value::Object(props));
        if res_kind == "failed" {
            item.insert("kind".to_string(), Value::String("fail".to_string()));
            item.insert("level".to_string(), Value::String("error".to_string()));
        } else {
            item.insert("kind".to_string(), Value::String("review".to_string()));
            item.insert("level".to_string(), Value::String("none".to_string()));
        }
        if let Some(sup) = suppression {
            item.insert("suppressions".to_string(), Value::Array(vec![sup]));
        }
        if locations.is_empty() {
            without_location += 1;
        } else {
            item.insert("locations".to_string(), Value::Array(locations));
        }
        if let Some(raw_flows) = f.get("code_flows").and_then(Value::as_array) {
            let built_flows = build_code_flows(raw_flows, root.as_deref());
            if !built_flows.is_empty() {
                item.insert("codeFlows".to_string(), Value::Array(built_flows));
            }
        }
        results.push(Value::Object(item));
    }

    let tool_version = run_obj
        .get("tool_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(tool_version_fallback);
    let report_date = req_str(run_obj, "date", "run")?;
    let inventory_hash = req_str(run_obj, "inventory_hash", "run")?;
    let packs = run_obj
        .get("packs")
        .cloned()
        .ok_or_else(|| "run: missing 'packs'".to_string())?;
    let not_seen = coverage
        .get("not_seen")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));

    let mut driver = Map::new();
    driver.insert("name".to_string(), Value::String("evidex".to_string()));
    driver.insert(
        "version".to_string(),
        Value::String(tool_version.to_string()),
    );
    driver.insert(
        "informationUri".to_string(),
        Value::String(INFO_URI.to_string()),
    );
    driver.insert(
        "rules".to_string(),
        Value::Array(rules_map.into_values().collect()),
    );

    let mut tool = Map::new();
    tool.insert("driver".to_string(), Value::Object(driver));

    let mut run_props = Map::new();
    run_props.insert(
        "disclaimer".to_string(),
        Value::String(DISCLAIMER.to_string()),
    );
    run_props.insert(
        "report_date".to_string(),
        Value::String(report_date.to_string()),
    );
    run_props.insert(
        "inventory_hash".to_string(),
        Value::String(inventory_hash.to_string()),
    );
    run_props.insert("packs".to_string(), packs);
    run_props.insert("not_seen".to_string(), not_seen);
    run_props.insert(
        "results_without_location".to_string(),
        Value::Number(without_location.into()),
    );

    let mut run = Map::new();
    run.insert("tool".to_string(), Value::Object(tool));
    run.insert("results".to_string(), Value::Array(results));
    run.insert("properties".to_string(), Value::Object(run_props));
    if let Some(r) = root {
        let mut srcroot = Map::new();
        srcroot.insert(
            "uri".to_string(),
            Value::String(format!("{}/", path_as_uri(&r))),
        );
        let mut bases = Map::new();
        bases.insert("SRCROOT".to_string(), Value::Object(srcroot));
        run.insert("originalUriBaseIds".to_string(), Value::Object(bases));
    }

    let mut top = Map::new();
    top.insert(
        "$schema".to_string(),
        Value::String(SARIF_SCHEMA.to_string()),
    );
    top.insert("version".to_string(), Value::String("2.1.0".to_string()));
    top.insert("runs".to_string(), Value::Array(vec![Value::Object(run)]));
    Ok(Value::Object(top))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_file_line_locators_and_ignores_urls() {
        assert_eq!(location_for("https://example.com/a:1", None), None);
        assert_eq!(location_for("HTTP://example.com/a:12", None), None);
        assert_eq!(location_for("src/app.py:0", None), None);
        assert_eq!(location_for("answer: user_input", None), None);

        // Matches Python _FILE_LINE ([^\s#?]+?): spaces in a path return None.
        assert_eq!(
            location_for("dir with spaces/a%b.py:42 (users.email)", None),
            None
        );

        let loc = location_for("dir/a%bé.py:42 (users.email)", None).unwrap();
        assert_eq!(
            loc["physicalLocation"]["artifactLocation"]["uri"],
            "dir/a%25b%C3%A9.py"
        );
        assert_eq!(
            loc["physicalLocation"]["artifactLocation"]["uriBaseId"],
            "SRCROOT"
        );
        assert_eq!(loc["physicalLocation"]["region"]["startLine"], 42);
        assert_eq!(loc["message"]["text"], "users.email");
    }

    #[test]
    fn computes_python_matching_finding_id() {
        // Matches evidex.report.ids.finding_id({"law": "eu-gdpr", "rule_id": "eu-gdpr/A32"}).
        assert_eq!(finding_id("eu-gdpr", "eu-gdpr/A32"), "f-8a664715aa7c8a86");
    }

    #[test]
    fn converts_failed_review_and_suppressions() {
        let report = json!({
            "run": {
                "date": "2026-12-25",
                "tool_version": "",
                "inventory_hash": "sha256:abc",
                "packs": [{"id": "eu-gdpr", "version_of_text": "2016", "sign_off_status": "not_signed_off"}]
            },
            "coverage": {"not_seen": ["runtime logs"]},
            "findings": [
                {
                    "rule_id": "eu-gdpr/A32",
                    "law": "eu-gdpr",
                    "article": "32",
                    "core_obligation": "security",
                    "citation_status": "official_text",
                    "pack_signed_off": false,
                    "result": "failed",
                    "gap": "Missing encryption",
                    "evidence": [
                        {"locator": "app/db.py:10 (users.email)", "confirmed_by": "DPO"},
                        {"locator": "app/db.py:10 (users.email)", "confirmed_by": "DPO"},
                        {"locator": "https://example.com/privacy", "confirmed_by": "DPO"}
                    ],
                    "accepted_risk": {
                        "status": "accepted",
                        "accepted_by": "Alice",
                        "role": "DPO",
                        "review_by": "2027-06-01",
                        "reason": "Migration planned"
                    }
                },
                {
                    "rule_id": "eu-gdpr/A13",
                    "law": "eu-gdpr",
                    "article": "13",
                    "core_obligation": "transparency",
                    "citation_status": "unverified",
                    "pack_signed_off": false,
                    "result": "needs_review",
                    "review_question": "Is the notice clear?",
                    "gap": "partial",
                    "evidence": [{"locator": "answers:notice", "confirmed_by": []}]
                },
                {
                    "rule_id": "eu-gdpr/A5",
                    "law": "eu-gdpr",
                    "article": "5",
                    "core_obligation": "retention",
                    "citation_status": "official_text",
                    "pack_signed_off": true,
                    "result": "passed",
                    "evidence": []
                }
            ]
        });

        let sarif = to_sarif(&report, Some(Path::new("/tmp")), "0.1.0.dev0").unwrap();
        let run = &sarif["runs"][0];
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(run["tool"]["driver"]["version"], "0.1.0.dev0");
        assert_eq!(run["results"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][0]["kind"], "fail");
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][0]["locations"].as_array().unwrap().len(), 1);
        assert_eq!(
            run["results"][0]["properties"]["evidex_finding_id"],
            "f-8a664715aa7c8a86"
        );
        assert_eq!(run["results"][0]["suppressions"][0]["status"], "accepted");
        assert_eq!(run["results"][1]["kind"], "review");
        assert_eq!(run["results"][1]["level"], "none");
        let msg = run["results"][1]["message"]["text"].as_str().unwrap();
        assert!(msg.contains("Gap the tool saw: partial"));
        assert!(msg.contains("Also based on: answers:notice."));
        assert!(msg.contains("not confirmed by a person yet."));
        assert_eq!(run["properties"]["results_without_location"], 1);
    }

    #[test]
    fn handles_non_greedy_path_with_colon_and_trailing_paren_without_space() {
        assert_eq!(parse_file_line("a:1:22"), Some(("a:1", 22, None)));
        assert_eq!(parse_file_line("foo(1).py:9"), Some(("foo(1).py", 9, None)));
        assert_eq!(
            parse_file_line("foo(1).py:9 (note here)"),
            Some(("foo(1).py", 9, Some("note here")))
        );
        assert_eq!(
            parse_file_line("foo.py:12\u{1c}(note)"),
            Some(("foo.py", 12, Some("note")))
        );
        assert!(is_url("\u{212a}://example.com"));
        assert!(is_url("\u{017f}://example.com"));
        assert_eq!(parse_file_line("foo bar.py:9"), None);
        assert_eq!(parse_file_line("foo#bar:9"), None);
        assert_eq!(parse_file_line("foo?bar:9"), None);
    }

    #[cfg(unix)]
    #[test]
    fn resolves_broken_and_nested_symlinks_like_python() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("evidex-sarif-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let real = base.join("real");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&real).unwrap();

        let broken_link = root.join("broken");
        let outside_missing = base.join("outside_missing");
        symlink(&outside_missing, &broken_link).unwrap();

        let dir_link = root.join("sym");
        symlink(&real, &dir_link).unwrap();

        let resolved_broken = resolve_path(&broken_link.join("x.py"));
        assert_eq!(resolved_broken, resolve_path(&outside_missing).join("x.py"));

        let resolved_dotdot = resolve_path(&root.join("missing/../sym/x.py"));
        assert_eq!(resolved_dotdot, resolve_path(&real).join("x.py"));

        let resolved_trailing = resolve_path(&root.join("sym/missing/.."));
        assert_eq!(resolved_trailing, resolve_path(&real));

        let loc = location_for(
            &format!("{}:5", broken_link.join("x.py").display()),
            Some(&resolve_path(&root)),
        )
        .unwrap();
        assert!(
            loc["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .starts_with("file://")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn emits_code_flows_and_preserves_default_sarif() {
        let base_report = json!({
            "run": {
                "tool_version": "0.1.0",
                "date": "2026-12-27",
                "inventory_hash": "abc",
                "packs": []
            },
            "coverage": { "not_seen": [] },
            "findings": [{
                "rule_id": "eu-gdpr/A44-46",
                "law": "eu-gdpr",
                "article": "44-46",
                "core_obligation": "cross_border_transfer",
                "citation_status": "official_text",
                "pack_signed_off": false,
                "result": "needs_review",
                "review_question": "Is a transfer mechanism recorded?",
                "evidence": [{ "locator": "app/integrations/cv_parser.py:12" }]
            }]
        });
        let plain = to_sarif(&base_report, None, "0.1.0").unwrap();
        assert!(plain["runs"][0]["results"][0].get("codeFlows").is_none());

        let mut with_flow = base_report.clone();
        with_flow["findings"][0]["code_flows"] = json!([{
            "message": "Data flow from apply.html to cv_parser.py",
            "incomplete": true,
            "hops": [
                { "locator": "app/templates/apply.html:5", "message": "source: apply_form" },
                { "locator": "app/db/schema.sql:4", "message": "propagates_to via ctas:rejected_archive" },
                { "locator": "app/integrations/cv_parser.py:12", "message": "transfers_to -> parser.example.us" }
            ]
        }]);
        let sarif = to_sarif(&with_flow, None, "0.1.0").unwrap();
        let cf = &sarif["runs"][0]["results"][0]["codeFlows"][0];
        assert_eq!(cf["properties"]["evidex_incomplete_flow"], true);
        assert!(
            cf["message"]["text"]
                .as_str()
                .unwrap()
                .contains("incomplete:")
        );
        let locs = cf["threadFlows"][0]["locations"].as_array().unwrap();
        assert_eq!(locs.len(), 3);
        assert_eq!(locs[0]["executionOrder"], 1);
        assert_eq!(
            locs[0]["location"]["physicalLocation"]["region"]["startLine"],
            5
        );
        assert_eq!(locs[2]["executionOrder"], 3);
        assert_eq!(
            locs[2]["location"]["physicalLocation"]["region"]["startLine"],
            12
        );

        // Skipped hop must mark incomplete=true, keep executionOrder contiguous, and preserve note.
        let mut skipped = base_report.clone();
        skipped["findings"][0]["code_flows"] = json!([{
            "message": "Partial flow",
            "hops": [
                { "locator": "app/a.py:1 (note_a)", "message": "source" },
                { "locator": "https://example.com/untracked", "message": "dropped" },
                { "locator": "app/b.py:9", "message": "sink" }
            ]
        }]);
        let sk_sarif = to_sarif(&skipped, None, "0.1.0").unwrap();
        let sk_cf = &sk_sarif["runs"][0]["results"][0]["codeFlows"][0];
        assert_eq!(sk_cf["properties"]["evidex_incomplete_flow"], true);
        let sk_locs = sk_cf["threadFlows"][0]["locations"].as_array().unwrap();
        assert_eq!(sk_locs.len(), 2);
        assert_eq!(sk_locs[0]["executionOrder"], 1);
        assert_eq!(sk_locs[1]["executionOrder"], 2);
        assert_eq!(sk_locs[0]["location"]["message"]["text"], "note_a: source");

        // Truncating > MAX_CODE_FLOWS_PER_RESULT marks last emitted flow incomplete.
        let mut many = base_report;
        many["findings"][0]["code_flows"] = Value::Array(
            (0..(MAX_CODE_FLOWS_PER_RESULT + 2))
                .map(|i| {
                    json!({
                        "message": format!("flow {i}"),
                        "hops": [{ "locator": "app/a.py:1", "message": "hop" }]
                    })
                })
                .collect(),
        );
        let m_sarif = to_sarif(&many, None, "0.1.0").unwrap();
        let m_cfs = m_sarif["runs"][0]["results"][0]["codeFlows"]
            .as_array()
            .unwrap();
        assert_eq!(m_cfs.len(), MAX_CODE_FLOWS_PER_RESULT);
        assert_eq!(
            m_cfs.last().unwrap()["properties"]["evidex_incomplete_flow"],
            true
        );
        assert!(
            m_cfs.last().unwrap()["message"]["text"]
                .as_str()
                .unwrap()
                .contains("flow list truncated")
        );
    }
}
