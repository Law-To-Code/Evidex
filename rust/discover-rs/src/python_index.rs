//! Port of `src/evidex/discover/readers/python_index.py`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::py_ast::{Arena, NodeId, NodeKind};

pub const MAX_DEPTH: usize = 8;
pub const MAX_CALLERS: usize = 25;

#[derive(Clone, Debug, PartialEq)]
pub enum TextRes {
    Str(String),
    Need,
}

#[derive(Clone, Debug)]
pub struct Frame(Rc<FrameInner>);

#[derive(Debug)]
struct FrameInner {
    module: usize,
    func: Option<usize>,
    parent: Option<Frame>,
    call: Option<NodeId>,
}

impl Frame {
    pub fn new(module: usize, func: Option<usize>) -> Self {
        Frame(Rc::new(FrameInner {
            module,
            func,
            parent: None,
            call: None,
        }))
    }

    pub fn module(&self) -> usize {
        self.0.module
    }

    pub fn func(&self) -> Option<usize> {
        self.0.func
    }

    pub fn parent(&self) -> Option<Frame> {
        self.0.parent.clone()
    }

    pub fn call(&self) -> Option<NodeId> {
        self.0.call
    }

    pub fn with_caller(&self, caller: Frame, call: NodeId) -> Frame {
        if self.0.parent.is_none() {
            Frame(Rc::new(FrameInner {
                module: self.0.module,
                func: self.0.func,
                parent: Some(caller),
                call: Some(call),
            }))
        } else {
            Frame(Rc::new(FrameInner {
                module: self.0.module,
                func: self.0.func,
                parent: Some(self.0.parent.as_ref().unwrap().with_caller(caller, call)),
                call: self.0.call,
            }))
        }
    }

    pub fn top(&self) -> Frame {
        let mut f = self.clone();
        while let Some(p) = f.parent() {
            f = p;
        }
        f
    }

    pub fn depth(&self) -> usize {
        match &self.0.parent {
            None => 0,
            Some(p) => 1 + p.depth(),
        }
    }

    pub fn ptr_eq(&self, other: &Frame) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

#[derive(Clone, Debug)]
pub struct FuncInfo {
    pub id: usize,
    pub name: String,
    pub node: NodeId,
    pub module: usize,
    pub cls: Option<usize>,
    pub params: Vec<String>,
    pub defaults: Vec<(String, NodeId)>,
    pub local: Vec<(String, NodeId)>,
}

#[derive(Clone, Debug)]
pub struct ClassInfo {
    pub id: usize,
    pub name: String,
    pub module: usize,
    pub attrs: Vec<(String, NodeId)>,
    pub self_attrs: Vec<(String, (NodeId, usize))>,
    pub methods: Vec<(String, usize)>,
}

pub struct ModuleInfo {
    pub key: String,
    pub path: PathBuf,
    pub arena: Arena,
    pub tree: NodeId,
    pub consts: Vec<(String, NodeId)>,
    pub imports: Vec<(String, (String, Option<String>))>,
    pub functions: Vec<(String, usize)>,
    pub classes: Vec<(String, usize)>,
}

#[derive(Clone, Copy, Debug)]
enum Obj {
    Module(usize),
    Class(usize),
    Instance(usize),
}

#[derive(Clone, Debug)]
enum Found {
    Node(NodeId, Frame),
    Param(String),
    Func(usize),
    Class(usize),
    Module(usize),
}

enum Member {
    Node(NodeId, Frame),
    Func(usize),
    Class(usize),
    Module(usize),
}

pub fn dotted(arena: &Arena, node: NodeId) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = node;
    loop {
        match arena.kind(cur) {
            NodeKind::Attribute { value, attr } => {
                out.push(attr.clone());
                cur = *value;
            }
            NodeKind::Name { id } => {
                out.push(id.clone());
                out.reverse();
                return out;
            }
            NodeKind::Call { func, .. } => cur = *func,
            _ => {
                out.reverse();
                return out;
            }
        }
    }
}

fn set_kv<T: Clone>(pairs: &mut Vec<(String, T)>, key: String, value: T) {
    if let Some(existing) = pairs.iter_mut().find(|(k, _)| *k == key) {
        existing.1 = value;
    } else {
        pairs.push((key, value));
    }
}

fn get_kv<'a, T>(pairs: &'a [(String, T)], key: &str) -> Option<&'a T> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn module_key(path: &Path, root: &Path) -> String {
    let rel = if root.is_dir() {
        path.strip_prefix(root)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| PathBuf::from(path))
    } else {
        PathBuf::from(path.file_name().unwrap_or_default())
    };
    // with_suffix(""): drop the last suffix of the final component
    let mut parts: Vec<String> = Vec::new();
    let mut comps: Vec<_> = rel.components().collect();
    if let Some(last) = comps.pop() {
        let name = last.as_os_str().to_string_lossy().into_owned();
        let stem = match name.rfind('.') {
            Some(pos) if pos > 0 => name[..pos].to_string(),
            _ => name,
        };
        for c in comps {
            parts.push(c.as_os_str().to_string_lossy().into_owned());
        }
        parts.push(stem);
    }
    if parts.last().map(String::as_str) == Some("__init__") {
        parts.pop();
    }
    let mut all = Vec::new();
    if root.is_dir() {
        let root_name = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !root_name.is_empty() {
            all.push(root_name);
        }
    }
    all.extend(parts);
    let joined = all.join(".");
    if !joined.is_empty() {
        joined
    } else {
        path.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

fn assigned(arena: &Arena, body: &[NodeId]) -> Vec<(String, NodeId)> {
    let mut out: Vec<(String, NodeId)> = Vec::new();
    for stmt in body {
        for node in arena.walk(*stmt) {
            match arena.kind(node) {
                NodeKind::Assign { targets, value } if targets.len() == 1 => {
                    if let NodeKind::Name { id } = arena.kind(targets[0]) {
                        set_kv(&mut out, id.clone(), *value);
                    }
                }
                NodeKind::AnnAssign {
                    target,
                    value: Some(value),
                    ..
                } => {
                    if let NodeKind::Name { id } = arena.kind(*target) {
                        set_kv(&mut out, id.clone(), *value);
                    }
                }
                NodeKind::With { items, .. } => {
                    for item in items {
                        if let NodeKind::WithItem {
                            context_expr,
                            optional_vars: Some(vars),
                        } = arena.kind(*item)
                        {
                            if let NodeKind::Name { id } = arena.kind(*vars) {
                                set_kv(&mut out, id.clone(), *context_expr);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn make_func(
    arena: &Arena,
    node: NodeId,
    module: usize,
    cls: Option<usize>,
    funcs: &mut Vec<FuncInfo>,
) -> usize {
    let (name, args, body) = match arena.kind(node) {
        NodeKind::FunctionDef {
            name, args, body, ..
        } => (name.clone(), args.clone(), body.clone()),
        _ => (String::new(), Default::default(), Vec::new()),
    };
    let positional: Vec<&crate::py_ast::ArgData> =
        args.posonlyargs.iter().chain(args.args.iter()).collect();
    let mut params = Vec::new();
    for a in positional.iter().copied().chain(args.kwonlyargs.iter()) {
        if a.name != "self" && a.name != "cls" {
            params.push(a.name.clone());
        }
    }
    let mut defaults: Vec<(String, NodeId)> = Vec::new();
    let start = positional.len().saturating_sub(args.defaults.len());
    for (arg, default) in positional[start.min(positional.len())..]
        .iter()
        .zip(args.defaults.iter())
    {
        set_kv(&mut defaults, arg.name.clone(), *default);
    }
    for (arg, default) in args.kwonlyargs.iter().zip(args.kw_defaults.iter()) {
        if let Some(d) = default {
            set_kv(&mut defaults, arg.name.clone(), *d);
        }
    }
    let local = assigned(arena, &body);
    let id = funcs.len();
    funcs.push(FuncInfo {
        id,
        name,
        node,
        module,
        cls,
        params,
        defaults,
        local,
    });
    id
}

fn index_module(
    module: &mut ModuleInfo,
    arena: &Arena,
    module_idx: usize,
    funcs: &mut Vec<FuncInfo>,
    classes: &mut Vec<ClassInfo>,
) {
    let pkg: Vec<String> = module.key.split('.').map(str::to_string).collect();
    let is_pkg = module.path.file_name().and_then(|s| s.to_str()) == Some("__init__.py");
    let body = match arena.kind(module.tree) {
        NodeKind::Module { body } => body.clone(),
        _ => Vec::new(),
    };
    for stmt in body {
        match arena.kind(stmt) {
            NodeKind::Assign { targets, value } if targets.len() == 1 => {
                if let NodeKind::Name { id } = arena.kind(targets[0]) {
                    set_kv(&mut module.consts, id.clone(), *value);
                }
            }
            NodeKind::AnnAssign {
                target,
                value: Some(value),
                ..
            } => {
                if let NodeKind::Name { id } = arena.kind(*target) {
                    set_kv(&mut module.consts, id.clone(), *value);
                }
            }
            NodeKind::Import { names } => {
                for (name, alias) in names {
                    if let Some(a) = alias {
                        set_kv(&mut module.imports, a.clone(), (name.clone(), None));
                    } else {
                        let first = name.split('.').next().unwrap_or(name).to_string();
                        set_kv(&mut module.imports, first.clone(), (first, None));
                    }
                }
            }
            NodeKind::ImportFrom {
                module: mmod,
                names,
                level,
            } => {
                let source = if *level > 0 {
                    let mut base: Vec<String> = if is_pkg {
                        pkg.clone()
                    } else if pkg.len() > 1 {
                        pkg[..pkg.len() - 1].to_vec()
                    } else {
                        Vec::new()
                    };
                    if *level > 1 {
                        let keep = base.len().saturating_sub((*level - 1) as usize);
                        base.truncate(keep);
                    }
                    if let Some(m) = mmod {
                        base.push(m.clone());
                    }
                    base.join(".")
                } else {
                    mmod.clone().unwrap_or_default()
                };
                for (name, alias) in names {
                    let local = alias.clone().unwrap_or_else(|| name.clone());
                    set_kv(
                        &mut module.imports,
                        local,
                        (source.clone(), Some(name.clone())),
                    );
                }
            }
            NodeKind::FunctionDef { name, .. } => {
                let id = make_func(arena, stmt, module_idx, None, funcs);
                set_kv(&mut module.functions, name.clone(), id);
            }
            NodeKind::ClassDef {
                name: cls_name,
                body: cls_body,
                ..
            } => {
                let cls_id = classes.len();
                classes.push(ClassInfo {
                    id: cls_id,
                    name: cls_name.clone(),
                    module: module_idx,
                    attrs: Vec::new(),
                    self_attrs: Vec::new(),
                    methods: Vec::new(),
                });
                let mut cls = ClassInfo {
                    id: cls_id,
                    name: cls_name.clone(),
                    module: module_idx,
                    attrs: Vec::new(),
                    self_attrs: Vec::new(),
                    methods: Vec::new(),
                };
                for item in cls_body {
                    match arena.kind(*item) {
                        NodeKind::Assign { targets, value } if targets.len() == 1 => {
                            if let NodeKind::Name { id } = arena.kind(targets[0]) {
                                set_kv(&mut cls.attrs, id.clone(), *value);
                            }
                        }
                        NodeKind::AnnAssign {
                            target,
                            value: Some(value),
                            ..
                        } => {
                            if let NodeKind::Name { id } = arena.kind(*target) {
                                set_kv(&mut cls.attrs, id.clone(), *value);
                            }
                        }
                        NodeKind::FunctionDef { name: mname, .. } => {
                            let mid = make_func(arena, *item, module_idx, Some(cls_id), funcs);
                            set_kv(&mut cls.methods, mname.clone(), mid);
                        }
                        _ => {}
                    }
                }
                let method_ids: Vec<usize> = cls.methods.iter().map(|(_, id)| *id).collect();
                for mid in method_ids {
                    let method = funcs[mid].clone();
                    for node in arena.walk(method.node) {
                        if let NodeKind::Assign { targets, value } = arena.kind(node) {
                            for target in targets {
                                let chain = dotted(arena, *target);
                                if chain.len() == 2
                                    && chain[0] == "self"
                                    && matches!(arena.kind(*target), NodeKind::Attribute { .. })
                                {
                                    let key = chain[1].clone();
                                    let exists = get_kv(&cls.self_attrs, &key).is_some();
                                    if !exists || method.name == "__init__" {
                                        set_kv(&mut cls.self_attrs, key, (*value, mid));
                                    }
                                }
                            }
                        }
                    }
                }
                classes[cls_id] = cls;
                set_kv(&mut module.classes, cls_name.clone(), cls_id);
            }
            _ => {}
        }
    }
}

pub struct Project {
    pub modules: Vec<ModuleInfo>,
    module_keys: HashMap<String, usize>,
    pub funcs: Vec<FuncInfo>,
    pub classes: Vec<ClassInfo>,
    pub reason: String,
    pub use_defaults: bool,
    pub callers: HashMap<usize, Vec<(Frame, NodeId)>>,
}

impl Project {
    pub fn new(root: &Path, files: Vec<(PathBuf, Arena, NodeId)>) -> Self {
        let mut modules = Vec::new();
        let mut funcs = Vec::new();
        let mut classes = Vec::new();
        for (path, arena, tree) in files {
            let key = module_key(&path, root);
            let mod_idx = modules.len();
            let mut module = ModuleInfo {
                key: key.clone(),
                path,
                arena: Arena::default(),
                tree,
                consts: Vec::new(),
                imports: Vec::new(),
                functions: Vec::new(),
                classes: Vec::new(),
            };
            index_module(&mut module, &arena, mod_idx, &mut funcs, &mut classes);
            module.arena = arena;
            modules.push(module);
        }
        let mut module_keys = HashMap::new();
        for (i, m) in modules.iter().enumerate() {
            module_keys.insert(m.key.clone(), i);
        }
        let mut project = Project {
            modules,
            module_keys,
            funcs,
            classes,
            reason: String::new(),
            use_defaults: false,
            callers: HashMap::new(),
        };
        // Build callers map
        let mod_count = project.modules.len();
        let mut additions: Vec<(usize, (Frame, NodeId))> = Vec::new();
        for m in 0..mod_count {
            let fns = project.functions(m);
            for fn_id in fns {
                let fn_node = project.funcs[fn_id].node;
                let nodes = project.modules[m].arena.walk(fn_node);
                for node in nodes {
                    let is_call =
                        matches!(project.modules[m].arena.kind(node), NodeKind::Call { .. });
                    if !is_call {
                        continue;
                    }
                    let frame = Frame::new(m, Some(fn_id));
                    if let Some(target) = project.callee(node, &frame)
                        && target != fn_id
                    {
                        additions.push((target, (frame.clone(), node)));
                    }
                }
            }
        }
        for (target, entry) in additions {
            project.callers.entry(target).or_default().push(entry);
        }
        project
    }

    pub fn arena(&self, module: usize) -> &Arena {
        &self.modules[module].arena
    }

    pub fn functions(&self, m: usize) -> Vec<usize> {
        let mut out: Vec<usize> = self.modules[m]
            .functions
            .iter()
            .map(|(_, id)| *id)
            .collect();
        let class_ids: Vec<usize> = self.modules[m].classes.iter().map(|(_, id)| *id).collect();
        for cid in class_ids {
            for (_, mid) in &self.classes[cid].methods {
                out.push(*mid);
            }
        }
        out
    }

    pub fn module(&self, name: &str) -> Option<usize> {
        if let Some(&i) = self.module_keys.get(name) {
            return Some(i);
        }
        let parts: Vec<&str> = name.split('.').collect();
        for i in 1..parts.len() {
            let tail = parts[i..].join(".");
            if let Some(&idx) = self.module_keys.get(&tail) {
                return Some(idx);
            }
        }
        let suffix = format!(".{name}");
        let hits: Vec<usize> = self
            .modules
            .iter()
            .enumerate()
            .filter(|(_, m)| m.key.ends_with(&suffix))
            .map(|(i, _)| i)
            .collect();
        if hits.len() == 1 { Some(hits[0]) } else { None }
    }

    fn member(&self, m: usize, name: &str, depth: usize) -> Option<Member> {
        if depth > MAX_DEPTH {
            return None;
        }
        let module = &self.modules[m];
        if let Some(&fid) = get_kv(&module.functions, name) {
            return Some(Member::Func(fid));
        }
        if let Some(&cid) = get_kv(&module.classes, name) {
            return Some(Member::Class(cid));
        }
        if let Some(&nid) = get_kv(&module.consts, name) {
            return Some(Member::Node(nid, Frame::new(m, None)));
        }
        if let Some((source, attr)) = get_kv(&module.imports, name) {
            match attr {
                None => return self.module(source).map(Member::Module),
                Some(attr_name) => {
                    if let Some(target) = self.module(source)
                        && let Some(found) = self.member(target, attr_name, depth + 1)
                    {
                        return Some(found);
                    }
                    let full = format!("{source}.{attr_name}");
                    return self.module(&full).map(Member::Module);
                }
            }
        }
        None
    }

    fn found_to_obj(&self, found: Option<Found>) -> Option<Obj> {
        match found {
            Some(Found::Class(c)) => Some(Obj::Class(c)),
            Some(Found::Module(m)) => Some(Obj::Module(m)),
            _ => None,
        }
    }

    fn lookup(&self, name: &str, frame: &Frame) -> Option<Found> {
        if let Some(fn_id) = frame.func() {
            let f = &self.funcs[fn_id];
            if let Some(&node) = get_kv(&f.local, name) {
                return Some(Found::Node(node, frame.clone()));
            }
            if f.params.iter().any(|p| p == name) || get_kv(&f.defaults, name).is_some() {
                return Some(Found::Param(name.to_string()));
            }
        }
        self.member(frame.module(), name, 0).map(|m| match m {
            Member::Node(n, f) => Found::Node(n, f),
            Member::Func(id) => Found::Func(id),
            Member::Class(id) => Found::Class(id),
            Member::Module(id) => Found::Module(id),
        })
    }

    fn member_to_found(m: Option<Member>) -> Option<Found> {
        m.map(|m| match m {
            Member::Node(n, f) => Found::Node(n, f),
            Member::Func(id) => Found::Func(id),
            Member::Class(id) => Found::Class(id),
            Member::Module(id) => Found::Module(id),
        })
    }

    fn obj(&self, node: NodeId, frame: &Frame, depth: usize) -> Option<Obj> {
        if depth > MAX_DEPTH {
            return None;
        }
        let arena = self.arena(frame.module());
        match arena.kind(node) {
            NodeKind::Name { id } => {
                if id == "self"
                    && let Some(fn_id) = frame.func()
                    && let Some(cid) = self.funcs[fn_id].cls
                {
                    return Some(Obj::Instance(cid));
                }
                let found = self.lookup(id, frame);
                if let Some(Found::Node(n, f)) = &found {
                    return self.obj(*n, f, depth + 1);
                }
                self.found_to_obj(found)
            }
            NodeKind::Attribute { value, attr } => {
                let owner = self.obj(*value, frame, depth + 1);
                let found = self.attr(owner, attr, frame, depth + 1);
                if let Some(Found::Node(n, f)) = &found {
                    return self.obj(*n, f, depth + 1);
                }
                self.found_to_obj(found)
            }
            NodeKind::Call { func, .. } => {
                let target = self.obj(*func, frame, depth + 1);
                match target {
                    Some(Obj::Class(c)) => Some(Obj::Instance(c)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn attr(&self, owner: Option<Obj>, name: &str, _frame: &Frame, depth: usize) -> Option<Found> {
        if depth > MAX_DEPTH {
            return None;
        }
        match owner {
            None => None,
            Some(Obj::Module(m)) => Self::member_to_found(self.member(m, name, depth)),
            Some(Obj::Class(c)) | Some(Obj::Instance(c)) => {
                let cls = &self.classes[c];
                if let Some(&mid) = get_kv(&cls.methods, name) {
                    return Some(Found::Func(mid));
                }
                if matches!(owner, Some(Obj::Instance(_)))
                    && let Some((value, method)) = get_kv(&cls.self_attrs, name)
                {
                    return Some(Found::Node(*value, Frame::new(cls.module, Some(*method))));
                }
                if let Some(&value) = get_kv(&cls.attrs, name) {
                    return Some(Found::Node(value, Frame::new(cls.module, None)));
                }
                None
            }
        }
    }

    pub fn callee(&self, call: NodeId, frame: &Frame) -> Option<usize> {
        let arena = self.arena(frame.module());
        let NodeKind::Call { func, .. } = arena.kind(call) else {
            return None;
        };
        let found = match arena.kind(*func) {
            NodeKind::Name { id } => self.lookup(id, frame),
            NodeKind::Attribute { value, attr } => {
                let owner = self.obj(*value, frame, 0);
                self.attr(owner, attr, frame, 0)
            }
            _ => None,
        };
        match found {
            Some(Found::Class(c)) => get_kv(&self.classes[c].methods, "__init__").copied(),
            Some(Found::Func(id)) => Some(id),
            _ => None,
        }
    }

    fn argument(
        &self,
        call: NodeId,
        call_module: usize,
        fn_id: usize,
        name: &str,
    ) -> Option<NodeId> {
        let call_arena = self.arena(call_module);
        let NodeKind::Call { args, keywords, .. } = call_arena.kind(call) else {
            return None;
        };
        for (kw, value) in keywords {
            if kw.as_deref() == Some(name) {
                return Some(*value);
            }
        }
        let fn_info = &self.funcs[fn_id];
        let fn_arena = self.arena(fn_info.module);
        let kwonly_names: Vec<String> = match fn_arena.kind(fn_info.node) {
            NodeKind::FunctionDef { args, .. } => {
                args.kwonlyargs.iter().map(|a| a.name.clone()).collect()
            }
            _ => Vec::new(),
        };
        let positional: Vec<&String> = fn_info
            .params
            .iter()
            .filter(|p| !kwonly_names.contains(p))
            .collect();
        if let Some(i) = positional.iter().position(|p| *p == name) {
            let plain_args: Vec<NodeId> = args
                .iter()
                .filter(|a| !matches!(call_arena.kind(**a), NodeKind::Starred { .. }))
                .copied()
                .collect();
            if i < plain_args.len() {
                return Some(plain_args[i]);
            }
        }
        None
    }

    pub fn text(&mut self, node: Option<NodeId>, frame: &Frame, depth: usize) -> Option<TextRes> {
        if node.is_none() || depth > MAX_DEPTH {
            return None;
        }
        let node = node.unwrap();
        let kind = self.arena(frame.module()).kind(node).clone();
        match kind {
            NodeKind::Constant(crate::py_ast::Const::Str(s)) => Some(TextRes::Str(s)),
            NodeKind::Constant(_) => None,
            NodeKind::Name { id } => self.name_text(&id, frame, depth),
            NodeKind::Attribute { value, attr } => {
                let chain = dotted(self.arena(frame.module()), node);
                if chain.len() >= 2 && chain[0] == "os" && chain[1] == "environ" {
                    self.reason = "read from an environment variable".into();
                    return None;
                }
                let owner = self.obj(value, frame, 0);
                let found = self.attr(owner, &attr, frame, depth + 1);
                if let Some(Found::Node(n, f)) = found {
                    if f.ptr_eq(frame) {
                        return self.text(Some(n), &f, depth + 1);
                    }
                    return self.settle(n, &f, depth + 1);
                }
                let chain = dotted(self.arena(frame.module()), node);
                self.reason = format!(
                    "read from {}, which the reader cannot trace",
                    if chain.is_empty() {
                        "an object".to_string()
                    } else {
                        chain.join(".")
                    }
                );
                None
            }
            NodeKind::Subscript { value, .. } => {
                let chain = dotted(self.arena(frame.module()), value);
                let is_os_environ = chain.len() >= 2
                    && chain[chain.len() - 2] == "os"
                    && chain[chain.len() - 1] == "environ";
                let is_environ = chain.last().map(String::as_str) == Some("environ");
                if is_os_environ || is_environ {
                    self.reason = "read from an environment variable".into();
                }
                None
            }
            NodeKind::JoinedStr { values } => {
                let values = values.clone();
                let mut out = String::new();
                for v in values {
                    let vkind = self.arena(frame.module()).kind(v).clone();
                    if let NodeKind::Constant(c) = vkind {
                        out.push_str(&const_str(&c));
                        continue;
                    }
                    let inner = if let NodeKind::FormattedValue { value, .. } = vkind {
                        self.text(Some(value), frame, depth + 1)
                    } else {
                        None
                    };
                    match inner {
                        None => {
                            if out.contains("://") {
                                return if out.is_empty() {
                                    None
                                } else {
                                    Some(TextRes::Str(out))
                                };
                            }
                            return None;
                        }
                        Some(TextRes::Need) => {
                            if out.contains("://") {
                                return Some(TextRes::Str(out));
                            }
                            return Some(TextRes::Need);
                        }
                        Some(TextRes::Str(s)) => out.push_str(&s),
                    }
                }
                if out.is_empty() {
                    None
                } else {
                    Some(TextRes::Str(out))
                }
            }
            NodeKind::BinOp { left, op, right } => {
                if op == crate::py_ast::BinOp::Add {
                    let left_val = self.text(Some(left), frame, depth + 1);
                    match left_val {
                        None => return None,
                        Some(TextRes::Need) => return Some(TextRes::Need),
                        Some(TextRes::Str(l)) => {
                            let right_val = self.text(Some(right), frame, depth + 1);
                            let r = match right_val {
                                Some(TextRes::Str(s)) => s,
                                _ => String::new(),
                            };
                            return Some(TextRes::Str(l + &r));
                        }
                    }
                }
                self.reason = "built in a way the reader does not follow".into();
                None
            }
            NodeKind::Call {
                func,
                args,
                keywords,
            } => {
                let chain = dotted(self.arena(frame.module()), func);
                if chain.last().map(String::as_str) == Some("urljoin") && !args.is_empty() {
                    let base = self.text(Some(args[0]), frame, depth + 1);
                    match base {
                        Some(TextRes::Str(b)) => {
                            if args.len() > 1
                                && let Some(TextRes::Str(t)) =
                                    self.text(Some(args[1]), frame, depth + 1)
                            {
                                let b = b.trim_end_matches('/');
                                let t = t.trim_start_matches('/');
                                return Some(TextRes::Str(format!("{b}/{t}")));
                            }
                            return Some(TextRes::Str(b));
                        }
                        other => return other,
                    }
                }
                let is_get = chain.last().is_some_and(|l| l == "getenv" || l == "get");
                let get_env = chain.last().map(String::as_str) == Some("getenv")
                    || (chain.len() >= 2 && chain[chain.len() - 2] == "environ");
                if is_get && get_env {
                    let default = if args.len() > 1 {
                        Some(args[1])
                    } else {
                        keywords
                            .iter()
                            .find(|(k, _)| k.as_deref() == Some("default"))
                            .map(|(_, v)| *v)
                    };
                    match default {
                        None => {
                            self.reason = "read from an environment variable".into();
                            return None;
                        }
                        Some(d) => return self.text(Some(d), frame, depth + 1),
                    }
                }
                if chain.len() == 1 && chain[0] == "str" && !args.is_empty() {
                    return self.text(Some(args[0]), frame, depth + 1);
                }
                let funckind = self.arena(frame.module()).kind(func).clone();
                if let NodeKind::Attribute { value, attr } = funckind {
                    if matches!(attr.as_str(), "rstrip" | "strip" | "lstrip") {
                        return self.text(Some(value), frame, depth + 1);
                    }
                    if attr == "format" {
                        let base = self.text(Some(value), frame, depth + 1);
                        return match base {
                            Some(TextRes::Str(b)) => {
                                let head = b.split('{').next().unwrap_or("").to_string();
                                if head.is_empty() {
                                    None
                                } else {
                                    Some(TextRes::Str(head))
                                }
                            }
                            other => other,
                        };
                    }
                }
                self.reason = "built in a way the reader does not follow".into();
                None
            }
            _ => {
                self.reason = "built in a way the reader does not follow".into();
                None
            }
        }
    }

    fn name_text(&mut self, name: &str, frame: &Frame, depth: usize) -> Option<TextRes> {
        let found = self.lookup(name, frame);
        match found {
            Some(Found::Node(n, f)) => self.text(Some(n), &f, depth + 1),
            Some(Found::Param(pname)) => {
                let fn_id = frame.func();
                if frame.parent().is_some() && frame.call().is_some() && fn_id.is_some() {
                    let arg = self.argument(
                        frame.call().unwrap(),
                        frame.parent().unwrap().module(),
                        fn_id.unwrap(),
                        &pname,
                    );
                    if let Some(arg) = arg {
                        return self.text(Some(arg), &frame.parent().unwrap(), depth + 1);
                    }
                } else if !self.use_defaults {
                    return Some(TextRes::Need);
                }
                if let Some(fid) = fn_id
                    && let Some(&default) = get_kv(&self.funcs[fid].defaults, &pname)
                {
                    let module = self.funcs[fid].module;
                    return self.text(Some(default), &Frame::new(module, None), depth + 1);
                }
                self.reason = "passed in by a caller outside the scanned code".into();
                None
            }
            _ => {
                self.reason = format!("{name} is defined outside the scanned code");
                None
            }
        }
    }

    pub fn settle(&mut self, node: NodeId, frame: &Frame, depth: usize) -> Option<TextRes> {
        let value = self.text(Some(node), frame, depth);
        if value != Some(TextRes::Need) {
            return value;
        }
        let top = frame.top();
        if let Some(top_fn) = top.func() {
            let callers = self.callers.get(&top_fn).cloned().unwrap_or_default();
            for (caller, call) in callers.into_iter().take(MAX_CALLERS) {
                let new_frame = frame.with_caller(caller, call);
                let v = self.text(Some(node), &new_frame, depth);
                if matches!(v, Some(TextRes::Str(_))) {
                    return v;
                }
            }
        }
        let saved = self.use_defaults;
        self.use_defaults = true;
        let value = self.text(Some(node), frame, depth);
        self.use_defaults = saved;
        match value {
            Some(TextRes::Need) => None,
            other => other,
        }
    }

    pub fn node_of(&self, node: NodeId, frame: &Frame, depth: usize) -> Option<(NodeId, Frame)> {
        if depth > MAX_DEPTH {
            return None;
        }
        let arena = self.arena(frame.module());
        match arena.kind(node) {
            NodeKind::Name { id } => {
                let found = self.lookup(id, frame);
                if let Some(Found::Node(n, f)) = found {
                    return self.node_of(n, &f, depth + 1);
                }
                if let Some(Found::Param(_)) = found
                    && let Some(parent) = frame.parent()
                    && let Some(fn_id) = frame.func()
                    && let Some(call) = frame.call()
                {
                    let arg = self.argument(call, parent.module(), fn_id, id);
                    if let Some(arg) = arg {
                        return self.node_of(arg, &parent, depth + 1);
                    }
                }
                Some((node, frame.clone()))
            }
            NodeKind::Attribute { value, attr } => {
                let owner = self.obj(*value, frame, 0);
                let found = self.attr(owner, attr, frame, depth + 1);
                if let Some(Found::Node(n, f)) = found {
                    return self.node_of(n, &f, depth + 1);
                }
                Some((node, frame.clone()))
            }
            _ => Some((node, frame.clone())),
        }
    }

    pub fn chains<F>(
        &mut self,
        frame: Frame,
        resolve: &mut F,
        depth: usize,
    ) -> Vec<(Frame, Option<TextRes>)>
    where
        F: FnMut(&mut Project, &Frame) -> Option<TextRes>,
    {
        let value = resolve(self, &frame);
        if value != Some(TextRes::Need) {
            return vec![(frame, value)];
        }
        let top = frame.top();
        let callers = top
            .func()
            .and_then(|f| self.callers.get(&f).cloned())
            .unwrap_or_default();
        if !callers.is_empty() && depth < 4 {
            let mut out = Vec::new();
            for (caller, call) in callers.into_iter().take(MAX_CALLERS) {
                let next = frame.with_caller(caller, call);
                out.extend(self.chains(next, resolve, depth + 1));
            }
            return out;
        }
        let saved = self.use_defaults;
        self.use_defaults = true;
        let value = resolve(self, &frame);
        self.use_defaults = saved;
        let value = match value {
            Some(TextRes::Need) => None,
            other => other,
        };
        vec![(frame, value)]
    }
}

pub fn const_str(c: &crate::py_ast::Const) -> String {
    match c {
        crate::py_ast::Const::Str(s) => s.clone(),
        crate::py_ast::Const::Int(n) => n.to_string(),
        crate::py_ast::Const::Float(f) => yaml_rs::py::py_float(*f),
        crate::py_ast::Const::Bool(true) => "True".to_string(),
        crate::py_ast::Const::Bool(false) => "False".to_string(),
        crate::py_ast::Const::None => "None".to_string(),
        crate::py_ast::Const::Bytes(b) => format!("b'{}'", String::from_utf8_lossy(b)),
        crate::py_ast::Const::Ellipsis => "Ellipsis".to_string(),
    }
}
