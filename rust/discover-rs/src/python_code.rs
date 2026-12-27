//! Port of `src/evidex/discover/readers/python_code.py`.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ids::{slug, tokens};
use crate::model::{DecisionFinding, DeletionFinding, Findings, FlowFinding, Result};
use crate::py_ast::{Arena, Const, NodeId, NodeKind};
use crate::python_index::{Frame, FuncInfo, Project, TextRes, const_str, dotted};
use crate::walk::{display_path, finish_files, normalize_newlines, problem_name, problem_os, walk};

const HTTP_METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen", "stream",
];
const HTTP_MODULES: &[&str] = &["requests", "httpx", "urllib", "aiohttp"];
const CLIENT_WORDS: &[&str] = &["session", "client", "http", "api", "requests", "httpx"];
const PAYLOAD_KWARGS: &[&str] = &["json", "data", "files", "params", "content"];
const INTERNAL_SUFFIXES: &[&str] = &[
    ".local",
    ".internal",
    ".localhost",
    ".svc",
    ".cluster.local",
    ".lan",
    ".corp",
];
const SCORE_WORDS: &[&str] = &[
    "score",
    "rating",
    "rank",
    "ranking",
    "probability",
    "prediction",
    "risk",
    "fit",
    "match",
    "confidence",
];
const STATUS_WORDS: &[&str] = &["status", "state", "decision", "outcome", "result", "stage"];
const REJECT_CALL_WORDS: &[&str] = &["reject", "decline", "disqualify", "deny"];
const HUMAN_WORDS: &[&str] = &[
    "review",
    "reviewer",
    "human",
    "manual",
    "approve",
    "approval",
    "escalate",
    "queue",
    "recruiter",
    "assign",
];
const DELETE_CALLS: &[&str] = &[
    "delete",
    "delete_many",
    "bulk_delete",
    "purge",
    "destroy",
    "truncate",
    "delete_where",
];
const HTTP_FACTORIES: &[&str] = &[
    "Session",
    "Client",
    "AsyncClient",
    "ClientSession",
    "PoolManager",
    "session",
];

fn py_stem(path: &Path) -> String {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    match name.rfind('.') {
        Some(pos) if pos > 0 => name[..pos].to_string(),
        _ => name.to_string(),
    }
}

fn py_display(path: &Path) -> String {
    display_path(path)
}

fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.starts_with("test_") || name.ends_with("_test.py") || name == "conftest.py" {
        return true;
    }
    path.components()
        .any(|c| matches!(c, std::path::Component::Normal(s) if s == "tests"))
}

fn reject_pattern(text: &str) -> bool {
    let low = text.to_lowercase();
    if low.contains("reject")
        || low.contains("declin")
        || low.contains("disqualif")
        || low.contains("deny")
        || low.contains("denied")
        || low.contains("unsuccessful")
        || low.contains("not_selected")
    {
        return true;
    }
    let mut from = 0;
    while let Some(pos) = low[from..].find("screen") {
        let after = from + pos + "screen".len();
        let rest = &low[after..];
        let mut idx = 0;
        if rest[idx..].starts_with("ed") {
            idx += 2;
        }
        if rest[idx..].starts_with('_') {
            idx += 1;
        }
        if rest[idx..].starts_with("out") {
            return true;
        }
        from = after;
    }
    false
}

fn tokens_intersect(name: &str, words: &[&str]) -> bool {
    tokens(name).iter().any(|t| words.contains(&t.as_str()))
}

fn url_host_and_scheme(url: &str) -> Option<(String, Option<String>)> {
    let idx = url.find("://")?;
    let scheme = url[..idx].to_lowercase();
    let rest = &url[idx + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let netloc = &rest[..end];
    if netloc.is_empty() {
        return Some((scheme, None));
    }
    let hostport = netloc.rsplit('@').next().unwrap_or(netloc);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        match rest.find(']') {
            Some(pos) => rest[..pos].to_string(),
            None => return Some((scheme, None)),
        }
    } else {
        let colon = hostport.rfind(':');
        match colon {
            Some(pos) if hostport[pos + 1..].chars().all(|c| c.is_ascii_digit()) => {
                hostport[..pos].to_string()
            }
            _ => hostport.to_string(),
        }
    };
    if host.is_empty() {
        Some((scheme, None))
    } else {
        Some((scheme, Some(host.to_lowercase())))
    }
}

fn parse_ipv4(host: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let v: u16 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out[i] = v as u8;
    }
    Some(out)
}

fn ipv4_is_private(ip: [u8; 4]) -> bool {
    let (a, b) = (ip[0], ip[1]);
    a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
}

fn outside_host(url: &str) -> Option<String> {
    if url.is_empty() {
        return None;
    }
    let (scheme, host_opt) = url_host_and_scheme(url)?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = host_opt?;
    if host == "localhost" || host == "0.0.0.0" || !host.contains('.') {
        return None;
    }
    if INTERNAL_SUFFIXES.iter().any(|s| host.ends_with(s)) {
        return None;
    }
    if let Some(ip) = parse_ipv4(&host) {
        return if ipv4_is_private(ip) {
            None
        } else {
            Some(host)
        };
    }
    if host.contains(':') {
        // Basic IPv6: loopback/link-local/unique-local are internal.
        let low = host.as_str();
        if low == "::1"
            || low == "::"
            || low.starts_with("fe8")
            || low.starts_with("fe9")
            || low.starts_with("fea")
            || low.starts_with("feb")
            || low.starts_with("fc")
            || low.starts_with("fd")
        {
            return None;
        }
        return Some(host);
    }
    Some(host)
}

fn flow_id(host: &str) -> String {
    let mut h = host.to_string();
    for prefix in ["api.", "www."] {
        if h.starts_with(prefix) && h.matches('.').count() > 1 {
            h = h[prefix.len()..].to_string();
        }
    }
    slug(&h)
}

fn http_call(arena: &Arena, call: NodeId) -> bool {
    let NodeKind::Call { func, .. } = arena.kind(call) else {
        return false;
    };
    let chain = dotted(arena, *func);
    if chain.is_empty() {
        return false;
    }
    if !HTTP_METHODS.contains(&chain.last().unwrap().to_lowercase().as_str()) {
        return false;
    }
    if chain.len() == 1 {
        return chain[0] == "urlopen";
    }
    let mut owners: BTreeSet<String> = BTreeSet::new();
    for part in &chain[..chain.len() - 1] {
        owners.extend(tokens(part));
    }
    HTTP_MODULES.contains(&chain[0].as_str())
        || owners.iter().any(|t| CLIENT_WORDS.contains(&t.as_str()))
}

fn url_arg(arena: &Arena, call: NodeId) -> Option<NodeId> {
    let NodeKind::Call {
        func,
        args,
        keywords,
    } = arena.kind(call)
    else {
        return None;
    };
    for (kw, value) in keywords {
        if kw.as_deref() == Some("url") {
            return Some(*value);
        }
    }
    let chain = dotted(arena, *func);
    let method = chain.last().map(|s| s.to_lowercase()).unwrap_or_default();
    if method == "request" && args.len() >= 2 {
        return Some(args[1]);
    }
    if !args.is_empty() {
        Some(args[0])
    } else {
        None
    }
}

fn names_in(arena: &Arena, nodes: &[NodeId]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for stmt in nodes {
        for node in arena.walk(*stmt) {
            if let NodeKind::Call { func, .. } = arena.kind(node) {
                for part in dotted(arena, *func) {
                    out.insert(part);
                }
            }
        }
    }
    out
}

fn score_side(
    arena: &Arena,
    test: NodeId,
    project: Option<&Project>,
    frame: Option<&Frame>,
) -> Option<String> {
    if let (Some(project), Some(frame)) = (project, frame) {
        let call = if let NodeKind::UnaryOp {
            op: crate::py_ast::UnOp::Not,
            operand,
        } = arena.kind(test)
        {
            *operand
        } else {
            test
        };
        if matches!(arena.kind(call), NodeKind::Call { .. })
            && let Some(helper) = project.callee(call, frame)
        {
            let helper_info = &project.funcs[helper];
            let helper_arena = project.arena(helper_info.module);
            for node in helper_arena.walk(helper_info.node) {
                if let NodeKind::Return { value: Some(value) } = helper_arena.kind(node) {
                    if let Some(score) = score_side(helper_arena, *value, None, None) {
                        return Some(format!("{}(): {score}", helper_info.name));
                    }
                }
            }
        }
    }
    let NodeKind::Compare {
        left,
        ops,
        comparators,
    } = arena.kind(test)
    else {
        return None;
    };
    if ops.len() != 1
        || !matches!(
            ops[0],
            crate::py_ast::CmpOp::Lt
                | crate::py_ast::CmpOp::LtE
                | crate::py_ast::CmpOp::Gt
                | crate::py_ast::CmpOp::GtE
        )
    {
        return None;
    }
    for side in [*left, comparators[0]] {
        let chain = dotted(arena, side);
        if !chain.is_empty() && tokens_intersect(chain.last().unwrap(), SCORE_WORDS) {
            return Some(chain.join("."));
        }
    }
    None
}

fn rejection(arena: &Arena, branch: &[NodeId]) -> Option<String> {
    for stmt in branch {
        for node in arena.walk(*stmt) {
            if let NodeKind::Assign { targets, value } = arena.kind(node)
                && let NodeKind::Constant(Const::Str(s)) = arena.kind(*value)
            {
                for target in targets {
                    let chain = dotted(arena, *target);
                    if !chain.is_empty()
                        && tokens_intersect(chain.last().unwrap(), STATUS_WORDS)
                        && reject_pattern(s)
                    {
                        return Some(format!("{} = {s}", chain.last().unwrap()));
                    }
                }
            }
            if let NodeKind::Call { func, .. } = arena.kind(node) {
                let chain = dotted(arena, *func);
                if !chain.is_empty() && tokens_intersect(chain.last().unwrap(), REJECT_CALL_WORDS) {
                    return Some(format!("{}()", chain.join(".")));
                }
            }
        }
    }
    None
}

fn decisions(
    arena: &Arena,
    path: &Path,
    fn_node: NodeId,
    project: &Project,
    frame: &Frame,
    fn_name: &str,
) -> Vec<DecisionFinding> {
    let mut out = Vec::new();
    let path_s = py_display(path);
    let stem = py_stem(path);
    for node in arena.walk(fn_node) {
        let NodeKind::If { test, body, orelse } = arena.kind(node) else {
            continue;
        };
        let Some(score) = score_side(arena, *test, Some(project), Some(frame)) else {
            continue;
        };
        if score.is_empty() {
            continue;
        }
        for branch in [body, orelse] {
            let Some(output) = rejection(arena, branch) else {
                continue;
            };
            let names = names_in(arena, branch);
            let human = names
                .iter()
                .flat_map(|n| tokens(n))
                .any(|t| HUMAN_WORDS.contains(&t.as_str()));
            out.push(DecisionFinding {
                id: slug(&format!("{stem}.{fn_name}")),
                locator: format!("{path_s}:{}", arena.line(node)),
                component: format!("{path_s}:{fn_name}"),
                score: score.clone(),
                output,
                human_review_step: if human { None } else { Some(false) },
                confidence: "low".into(),
            });
        }
    }
    out
}

fn days(arena: &Arena, node: NodeId, consts: &[(String, NodeId)], depth: usize) -> Option<i64> {
    if depth > 64 {
        return None;
    }
    match arena.kind(node) {
        NodeKind::Name { id } => {
            let v = consts.iter().find(|(k, _)| k == id).map(|(_, n)| *n)?;
            days(arena, v, consts, depth + 1)
        }
        NodeKind::Call {
            func,
            args,
            keywords,
        } => {
            let chain = dotted(arena, *func);
            if chain.last().map(String::as_str) == Some("timedelta") {
                for (kw, value) in keywords {
                    if kw.as_deref() == Some("days")
                        && let NodeKind::Constant(Const::Int(n)) = arena.kind(*value)
                    {
                        return i64::try_from(*n).ok();
                    }
                    if kw.as_deref() == Some("weeks")
                        && let NodeKind::Constant(Const::Int(n)) = arena.kind(*value)
                    {
                        return i64::try_from(*n * 7).ok();
                    }
                }
                if !args.is_empty()
                    && let NodeKind::Constant(Const::Int(n)) = arena.kind(args[0])
                {
                    return i64::try_from(*n).ok();
                }
            }
            None
        }
        _ => None,
    }
}

fn camel_snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if i > 0 && c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c);
    }
    out
}

fn table_of(name: &str, tables: &HashSet<String>) -> Option<String> {
    let low = name.to_lowercase();
    for cand in [
        low.clone(),
        format!("{low}s"),
        format!("{}s", camel_snake(name).to_lowercase()),
    ] {
        if tables.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_word(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn sql_delete_matches(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let lower: Vec<char> = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if i > 0 && is_word(chars[i - 1]) {
            i += 1;
            continue;
        }
        let mut p = i;
        let mut matched = false;
        let starts_with = |arr: &[char], pos: usize, pat: &[char]| -> bool {
            pos + pat.len() <= arr.len() && arr[pos..pos + pat.len()] == *pat
        };
        if starts_with(&lower, p, &['d', 'e', 'l', 'e', 't', 'e']) {
            let mut q = p + 6;
            let before = q;
            while q < n && chars[q].is_whitespace() {
                q += 1;
            }
            if q > before && starts_with(&lower, q, &['f', 'r', 'o', 'm']) {
                p = q + 4;
                matched = true;
            }
        } else if starts_with(&lower, p, &['t', 'r', 'u', 'n', 'c', 'a', 't', 'e']) {
            let mut q = p + 8;
            let after_word = q;
            let before = q;
            while q < n && chars[q].is_whitespace() {
                q += 1;
            }
            if q > before && starts_with(&lower, q, &['t', 'a', 'b', 'l', 'e']) {
                let after_table = q + 5;
                let mut r = after_table;
                while r < n && chars[r].is_whitespace() {
                    r += 1;
                }
                if r > after_table {
                    p = r;
                    matched = true;
                }
            } else {
                q = after_word;
                while q < n && chars[q].is_whitespace() {
                    q += 1;
                }
                if q > after_word {
                    p = q;
                    matched = true;
                }
            }
        }
        if matched {
            let before_ws = p;
            while p < n && chars[p].is_whitespace() {
                p += 1;
            }
            if p > before_ws {
                if p < n && matches!(chars[p], '"' | '`') {
                    p += 1;
                }
                if p < n && (chars[p].is_ascii_alphabetic() || chars[p] == '_') {
                    let start = p;
                    p += 1;
                    while p < n
                        && (chars[p].is_ascii_alphanumeric() || matches!(chars[p], '_' | '.'))
                    {
                        p += 1;
                    }
                    out.push(chars[start..p].iter().collect());
                    i = p;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn deletion(
    arena: &Arena,
    path: &Path,
    fn_info: &FuncInfo,
    tables: &HashSet<String>,
    consts: &[(String, NodeId)],
) -> Option<DeletionFinding> {
    let mut hit: Vec<String> = Vec::new();
    for node in arena.walk(fn_info.node) {
        if let NodeKind::Call { func, args, .. } = arena.kind(node) {
            let chain = dotted(arena, *func);
            if !chain.is_empty()
                && DELETE_CALLS.contains(&chain.last().unwrap().to_lowercase().as_str())
            {
                let mut parts: Vec<String> = chain[..chain.len() - 1].to_vec();
                for a in args {
                    parts.extend(dotted(arena, *a));
                }
                for part in parts {
                    if let Some(t) = table_of(&part, tables)
                        && !hit.contains(&t)
                    {
                        hit.push(t);
                    }
                }
            }
        }
        if let NodeKind::Constant(Const::Str(s)) = arena.kind(node) {
            for m in sql_delete_matches(s) {
                let last = m.rsplit('.').next().unwrap_or(&m);
                if let Some(t) = table_of(last, tables)
                    && !hit.contains(&t)
                {
                    hit.push(t);
                }
            }
        }
    }
    if hit.is_empty() {
        return None;
    }
    let mut after = None;
    for node in arena.walk(fn_info.node) {
        if matches!(
            arena.kind(node),
            NodeKind::Name { .. } | NodeKind::Call { .. }
        ) {
            if let Some(d) = days(arena, node, consts, 0) {
                after = Some(d);
                break;
            }
        }
    }
    Some(DeletionFinding {
        id: slug(&format!("{}.{}", py_stem(path), fn_info.name)),
        locator: format!("{}:{}", py_display(path), arena.line(fn_info.node)),
        tables: hit,
        after_days: after,
        confidence: "medium".into(),
    })
}

fn payload(arena: &Arena, call: NodeId) -> Vec<NodeId> {
    let NodeKind::Call {
        func,
        args,
        keywords,
    } = arena.kind(call)
    else {
        return Vec::new();
    };
    let mut nodes: Vec<NodeId> = keywords
        .iter()
        .filter(|(k, _)| k.as_deref().is_some_and(|k| PAYLOAD_KWARGS.contains(&k)))
        .map(|(_, v)| *v)
        .collect();
    let method = dotted(arena, *func)
        .last()
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if nodes.is_empty() && matches!(method.as_str(), "post" | "put" | "patch") && args.len() >= 2 {
        nodes.push(args[1]);
    }
    nodes
}

fn value_name(arena: &Arena, node: NodeId) -> Option<String> {
    match arena.kind(node) {
        NodeKind::Name { id } => Some(id.clone()),
        NodeKind::Attribute { attr, .. } => Some(attr.clone()),
        NodeKind::Subscript { slice, .. } => match arena.kind(*slice) {
            NodeKind::Constant(c) => Some(const_str(c)),
            _ => None,
        },
        _ => None,
    }
}

fn fields(
    project: &Project,
    arena: &Arena,
    node: NodeId,
    frame: &Frame,
    depth: usize,
) -> Vec<String> {
    if depth > 6 {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    match arena.kind(node) {
        NodeKind::Dict { keys, values } => {
            for k in keys {
                if let Some(k) = k
                    && let NodeKind::Constant(Const::Str(s)) = arena.kind(*k)
                {
                    out.push(s.clone());
                }
            }
            for v in values {
                if matches!(
                    arena.kind(*v),
                    NodeKind::Dict { .. } | NodeKind::Call { .. }
                ) {
                    out.extend(fields(project, arena, *v, frame, depth + 1));
                } else if let Some(name) = value_name(arena, *v) {
                    out.push(name);
                }
            }
            out
        }
        NodeKind::Name { .. } | NodeKind::Attribute { .. } => {
            if let Some((target, where_)) = project.node_of(node, frame, 0) {
                if !(target == node && where_.module() == frame.module()) {
                    let target_arena = project.arena(where_.module());
                    return fields(project, target_arena, target, &where_, depth + 1);
                }
            }
            if let Some(name) = value_name(arena, node) {
                out.push(name);
            }
            out
        }
        NodeKind::Call {
            func,
            args,
            keywords,
        } => {
            let chain = dotted(arena, *func);
            let last = chain.last().map(String::as_str);
            if last == Some("dict") {
                for (k, _) in keywords {
                    if let Some(k) = k {
                        out.push(k.clone());
                    }
                }
                for a in args {
                    out.extend(fields(project, arena, *a, frame, depth + 1));
                }
                out
            } else if matches!(last, Some("open") | Some("read")) {
                Vec::new()
            } else {
                for a in args {
                    out.extend(fields(project, arena, *a, frame, depth + 1));
                }
                out
            }
        }
        NodeKind::List { elts } | NodeKind::Tuple { elts } => {
            for e in elts {
                out.extend(fields(project, arena, *e, frame, depth + 1));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn in_chain(target: &Frame, frame: &Frame) -> bool {
    let mut f = Some(frame.clone());
    while let Some(cur) = f {
        if cur.ptr_eq(target) {
            return true;
        }
        f = cur.parent();
    }
    false
}

fn client(project: &mut Project, recv: Option<NodeId>, frame: &Frame) -> (bool, Option<TextRes>) {
    let Some(recv) = recv else {
        return (false, None);
    };
    let Some((node, where_)) = project.node_of(recv, frame, 0) else {
        return (false, None);
    };
    let node_arena = project.arena(where_.module());
    let NodeKind::Call { func, keywords, .. } = node_arena.kind(node) else {
        return (false, None);
    };
    let chain = dotted(node_arena, *func);
    let http = !chain.is_empty()
        && (HTTP_MODULES.contains(&chain[0].as_str())
            || chain
                .last()
                .is_some_and(|l| HTTP_FACTORIES.contains(&l.as_str())));
    for (kw, value) in keywords {
        if kw.as_deref() == Some("base_url") {
            let text = if in_chain(&where_, frame) {
                project.text(Some(*value), &where_, 0)
            } else {
                project.settle(*value, &where_, 0)
            };
            return (http, text);
        }
    }
    (http, None)
}

fn locator(project: &Project, frame: &Frame, call: NodeId, call_module: usize) -> String {
    if frame.parent().is_none() {
        let path = py_display(&project.modules[frame.module()].path);
        let line = project.arena(call_module).line(call);
        return format!("{path}:{line}");
    }
    let mut f = frame.clone();
    while let Some(p) = f.parent() {
        if p.parent().is_none() {
            break;
        }
        f = p;
    }
    let Some(parent) = f.parent() else {
        let path = py_display(&project.modules[frame.module()].path);
        let line = project.arena(call_module).line(call);
        return format!("{path}:{line}");
    };
    let Some(f_call) = f.call() else {
        let path = py_display(&project.modules[frame.module()].path);
        let line = project.arena(call_module).line(call);
        return format!("{path}:{line}");
    };
    let path = py_display(&project.modules[parent.module()].path);
    let line = project.arena(parent.module()).line(f_call);
    format!("{path}:{line}")
}

fn trace(
    project: &mut Project,
    fn_id: usize,
    call: NodeId,
    found: &mut Findings,
    flows: &mut Vec<(String, FlowFinding)>,
) {
    let fn_info = project.funcs[fn_id].clone();
    let call_module = fn_info.module;
    let call_arena = project.arena(call_module).clone();
    let url_node = url_arg(&call_arena, call);
    let recv = match call_arena.kind(call) {
        NodeKind::Call { func, .. } => match call_arena.kind(*func) {
            NodeKind::Attribute { value, .. } => Some(*value),
            _ => None,
        },
        _ => None,
    };
    let strong = match call_arena.kind(call) {
        NodeKind::Call { func, .. } => {
            let chain = dotted(&call_arena, *func);
            !chain.is_empty() && HTTP_MODULES.contains(&chain[0].as_str())
        }
        _ => false,
    };
    let mut resolve = |proj: &mut Project, frame: &Frame| -> Option<TextRes> {
        proj.reason.clear();
        let url = url_node.and_then(|n| proj.text(Some(n), frame, 0));
        if url == Some(TextRes::Need) {
            return Some(TextRes::Need);
        }
        let is_url_str = matches!(&url, Some(TextRes::Str(s)) if s.contains("://"));
        if !is_url_str {
            let (http, base) = client(proj, recv, frame);
            if base == Some(TextRes::Need) {
                return Some(TextRes::Need);
            }
            if let Some(TextRes::Str(b)) = &base
                && b.contains("://")
            {
                if let Some(TextRes::Str(u)) = &url {
                    return Some(TextRes::Str(format!(
                        "{}/{}",
                        b.trim_end_matches('/'),
                        u.trim_start_matches('/')
                    )));
                }
                return Some(TextRes::Str(b.clone()));
            }
            if url.is_none() && proj.reason.is_empty() {
                proj.reason = "built in a way the reader does not follow".into();
            }
            if http
                && let Some(TextRes::Str(u)) = &url
                && u.starts_with('/')
            {
                proj.reason = "a path on a client whose base address is not in the code".into();
                return None;
            }
        }
        url
    };
    let frames = project.chains(Frame::new(fn_info.module, Some(fn_id)), &mut resolve, 0);
    for (frame, url) in frames {
        let where_ = locator(project, &frame, call, call_module);
        if let Some(TextRes::Str(u)) = &url
            && u.contains("://")
        {
            let Some(host) = outside_host(u) else {
                continue;
            };
            let payload_nodes = payload(&call_arena, call);
            let mut flds: Vec<String> = Vec::new();
            for node in payload_nodes {
                flds.extend(fields(project, &call_arena, node, &frame, 0));
            }
            let top = frame.top().func();
            if flds.is_empty()
                && let Some(top_fn) = top
            {
                flds = project.funcs[top_fn].params.clone();
            }
            let fid = flow_id(&host);
            let idx = flows.iter().position(|(k, _)| *k == fid);
            let flow = if let Some(idx) = idx {
                &mut flows[idx].1
            } else {
                flows.push((
                    fid.clone(),
                    FlowFinding {
                        id: fid,
                        host: host.clone(),
                        locator: where_.clone(),
                        fields: Vec::new(),
                        confidence: "medium".into(),
                        source: "code".into(),
                        collector: "code-python".into(),
                    },
                ));
                &mut flows.last_mut().unwrap().1
            };
            for f in flds {
                if !flow.fields.contains(&f) {
                    flow.fields.push(f);
                }
            }
            continue;
        }
        if let Some(TextRes::Str(s)) = &url
            && !s.starts_with('/')
        {
            continue;
        }
        let (http, _) = client(project, recv, &frame);
        if strong || http {
            let reason = if project.reason.is_empty() {
                "built in a way the reader does not follow"
            } else {
                &project.reason
            };
            let note = format!("{where_}: address {reason}");
            if !found.unresolved.contains(&note) {
                found.unresolved.push(note);
            }
        }
    }
}

pub fn read_python(root: &str, tables: &HashSet<String>) -> Result<Findings> {
    let mut found = Findings {
        readers_run: vec!["code-python".into()],
        ..Default::default()
    };
    let root_path = yaml_rs::py::py_path(Path::new(root));
    let tables_lower: HashSet<String> = tables.iter().map(|t| t.to_lowercase()).collect();
    let mut errors: Vec<String> = Vec::new();
    let paths: Vec<PathBuf> = walk(root, &[".py"], Some(&mut errors))
        .into_iter()
        .filter(|p| !is_test_file(p))
        .collect();
    let mut parsed: Vec<(PathBuf, Arena, NodeId)> = Vec::new();
    let mut bad: Vec<(PathBuf, String)> = Vec::new();
    for path in &paths {
        found.files_read += 1;
        let display = py_display(path);
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                found
                    .unreadable
                    .push(format!("{display}: {}", problem_os(&e)));
                bad.push((path.clone(), problem_os(&e)));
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
        match crate::py_ast::parse_python(&text) {
            Ok((arena, tree)) => parsed.push((path.clone(), arena, tree)),
            Err(e) => {
                let msg = format!("invalid syntax ({display}, line {})", e.line);
                found.unreadable.push(format!("{display}: {msg}"));
                bad.push((path.clone(), problem_name("SyntaxError")));
            }
        }
    }
    let project = Project::new(&root_path, parsed);
    let mut flows: Vec<(String, FlowFinding)> = Vec::new();
    let mut project = project;
    let mod_count = project.modules.len();
    for m in 0..mod_count {
        let fns = project.functions(m);
        for fn_id in fns {
            let fn_info = project.funcs[fn_id].clone();
            let arena = project.arena(m).clone();
            let frame = Frame::new(m, Some(fn_id));
            for node in arena.walk(fn_info.node) {
                if matches!(arena.kind(node), NodeKind::Call { .. })
                    && http_call(&arena, node)
                    && project.callee(node, &frame).is_none()
                {
                    trace(&mut project, fn_id, node, &mut found, &mut flows);
                }
            }
            let path = project.modules[m].path.clone();
            found.decisions.extend(decisions(
                &arena,
                &path,
                fn_info.node,
                &project,
                &frame,
                &fn_info.name,
            ));
            if !tables_lower.is_empty() {
                let consts = project.modules[m].consts.clone();
                if let Some(job) = deletion(&arena, &path, &fn_info, &tables_lower, &consts) {
                    found.deletions.push(job);
                }
            }
        }
    }
    found.flows = flows.into_iter().map(|(_, f)| f).collect();
    Ok(finish_files(
        &mut found,
        "code-python",
        &paths,
        &bad,
        &errors,
    ))
}
