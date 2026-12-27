//! Port of `src/evidex/discover/models.py`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::ids::slug;
use crate::model::{Collected, Column};
use crate::py_ast::{Arena, Const, NodeId, NodeKind, parse_python};
use crate::walk::{
    collect_walk_errors, display_path, normalize_newlines, path_cmp_key, problem_name, problem_os,
};

const COLUMN_CALLS: &[&str] = &["Column", "mapped_column"];
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "site-packages",
    "migrations",
];

fn call_name(arena: &Arena, node: NodeId) -> String {
    let node = match arena.kind(node) {
        NodeKind::Call { .. } => match arena.kind(node) {
            NodeKind::Call { func, .. } => *func,
            _ => node,
        },
        _ => node,
    };
    match arena.kind(node) {
        NodeKind::Attribute { attr, .. } => attr.clone(),
        NodeKind::Name { id } => id.clone(),
        _ => String::new(),
    }
}

fn is_call(node: &NodeKind) -> bool {
    matches!(node, NodeKind::Call { .. })
}

fn call_func(arena: &Arena, node: NodeId) -> NodeId {
    match arena.kind(node) {
        NodeKind::Call { func, .. } => *func,
        _ => node,
    }
}

fn call_args(arena: &Arena, node: NodeId) -> Vec<NodeId> {
    match arena.kind(node) {
        NodeKind::Call { args, .. } => args.clone(),
        _ => Vec::new(),
    }
}

fn field_type(arena: &Arena, value: NodeId, name: &str) -> String {
    if COLUMN_CALLS.contains(&name) {
        let args = call_args(arena, value);
        if let Some(first) = args.first() {
            let cn = call_name(arena, *first).to_lowercase();
            if !cn.is_empty() {
                return cn;
            }
            return "unknown".to_string();
        }
    }
    name.to_lowercase()
}

fn is_field(arena: &Arena, value: NodeId) -> Option<String> {
    if !is_call(arena.kind(value)) {
        return None;
    }
    let name = call_name(arena, value);
    if COLUMN_CALLS.contains(&name.as_str()) {
        return Some(name);
    }
    let func_is_attr = matches!(
        arena.kind(call_func(arena, value)),
        NodeKind::Attribute { .. }
    );
    if name.ends_with("Field") && func_is_attr {
        return Some(name);
    }
    if (name == "ForeignKey" || name == "OneToOneField") && func_is_attr {
        return Some(name);
    }
    None
}

fn table_for(arena: &Arena, cls: NodeId) -> String {
    let body = match arena.kind(cls) {
        NodeKind::ClassDef { body, .. } => body.clone(),
        _ => return String::new(),
    };
    let cls_name = match arena.kind(cls) {
        NodeKind::ClassDef { name, .. } => name.clone(),
        _ => String::new(),
    };
    for stmt in body {
        match arena.kind(stmt) {
            NodeKind::Assign { targets, value } => {
                let is_tablename = targets.iter().any(
                    |t| matches!(arena.kind(*t), NodeKind::Name { id } if id == "__tablename__"),
                );
                if is_tablename && let NodeKind::Constant(Const::Str(s)) = arena.kind(*value) {
                    return s.clone();
                }
            }
            NodeKind::ClassDef {
                name, body: inner, ..
            } if name == "Meta" => {
                for inner_stmt in inner {
                    if let NodeKind::Assign { targets, value } = arena.kind(*inner_stmt) {
                        let is_db_table = targets.iter().any(
                            |t| matches!(arena.kind(*t), NodeKind::Name { id } if id == "db_table"),
                        );
                        if is_db_table && matches!(arena.kind(*value), NodeKind::Constant(_)) {
                            return match arena.kind(*value) {
                                NodeKind::Constant(Const::Str(s)) => s.clone(),
                                NodeKind::Constant(Const::Int(n)) => n.to_string(),
                                NodeKind::Constant(Const::Float(f)) => yaml_rs::py::py_float(*f),
                                NodeKind::Constant(Const::Bool(true)) => "True".to_string(),
                                NodeKind::Constant(Const::Bool(false)) => "False".to_string(),
                                NodeKind::Constant(Const::None) => "None".to_string(),
                                NodeKind::Constant(Const::Bytes(b)) => {
                                    format!("b'{}'", String::from_utf8_lossy(b))
                                }
                                _ => "None".to_string(),
                            };
                        }
                    }
                }
            }
            _ => {}
        }
    }
    cls_name
}

fn collect_py_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            let is_symlink = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            if !is_symlink {
                collect_py_files(&path, out);
            }
        } else {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".py") {
                out.push(path);
            }
        }
    }
}

fn files(root: &Path, errors: &mut Vec<String>) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    if !root.is_dir() {
        errors.push(format!(
            "{}: the folder does not exist or cannot be opened",
            display_path(root)
        ));
    }
    collect_walk_errors(root, errors);
    let mut all = Vec::new();
    if root.is_dir() {
        collect_py_files(root, &mut all);
    }
    let Ok(root_resolved) = fs::canonicalize(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for p in all {
        let Ok(rel) = p.strip_prefix(root) else {
            continue;
        };
        if rel.components().any(|c| match c {
            Component::Normal(s) => s.to_str().is_some_and(|n| SKIP_DIRS.contains(&n)),
            _ => false,
        }) {
            continue;
        }
        match fs::canonicalize(&p) {
            Ok(resolved) if resolved.starts_with(&root_resolved) => out.push(p),
            _ => continue,
        }
    }
    out.sort_by_key(|p| path_cmp_key(p));
    out
}

pub fn read_models(root: &str, store_id: Option<&str>) -> Collected {
    let root_path = yaml_rs::py::py_path(Path::new(root));
    let root_display = display_path(&root_path);
    let default_store = if root_path.is_file() {
        root_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed")
    } else {
        root_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unnamed")
    };
    let store = store_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}_models", slug(default_store)));
    let mut found = Collected::new(
        store.clone(),
        "relational_database",
        root_display,
        "code",
        "model-reader",
    );
    let mut errors = Vec::new();
    for path in files(&root_path, &mut errors) {
        let display = display_path(&path);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                found.failures.push(crate::model::Failure::new(
                    "model-reader",
                    display.clone(),
                    problem_os(&e),
                ));
                continue;
            }
        };
        let text = normalize_newlines(&String::from_utf8_lossy(&bytes));
        let (arena, tree) = match parse_python(&text) {
            Ok(v) => v,
            Err(_) => {
                found.failures.push(crate::model::Failure::new(
                    "model-reader",
                    display,
                    problem_name("SyntaxError"),
                ));
                continue;
            }
        };
        for node in arena.walk(tree) {
            let NodeKind::ClassDef { .. } = arena.kind(node) else {
                continue;
            };
            let mut table: Option<String> = None;
            let body = match arena.kind(node) {
                NodeKind::ClassDef { body, .. } => body.clone(),
                _ => continue,
            };
            for stmt in body {
                let (target, value, stmt_line) = match arena.kind(stmt) {
                    NodeKind::Assign { targets, value } => {
                        if targets.len() == 1 {
                            if let NodeKind::Name { id } = arena.kind(targets[0]) {
                                (id.clone(), *value, arena.line(stmt))
                            } else {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                    NodeKind::AnnAssign {
                        target,
                        value: Some(value),
                        ..
                    } => {
                        if let NodeKind::Name { id } = arena.kind(*target) {
                            (id.clone(), *value, arena.line(stmt))
                        } else {
                            continue;
                        }
                    }
                    _ => continue,
                };
                let Some(kind) = is_field(&arena, value) else {
                    continue;
                };
                if target.starts_with("__") {
                    continue;
                }
                let table_name = match &table {
                    Some(t) => t.clone(),
                    None => {
                        let t = table_for(&arena, node);
                        table = Some(t.clone());
                        t
                    }
                };
                found.columns.push(Column::new(
                    table_name,
                    target,
                    field_type(&arena, value, &kind),
                    format!("{display}:{stmt_line}"),
                    "code",
                    "model-reader",
                    store.clone(),
                ));
            }
        }
    }
    for e in errors {
        let (target, why) = e.split_once(": ").unwrap_or((e.as_str(), ""));
        found
            .failures
            .push(crate::model::Failure::new("model-reader", target, why));
    }
    found
}
