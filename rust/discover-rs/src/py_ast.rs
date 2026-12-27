//! A compact Python 3 parser producing the AST subset used by the discovery readers.

use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeId(pub usize);

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: NodeKind,
    pub line: u32,
}

#[derive(Clone, Debug)]
pub enum Const {
    Str(String),
    Int(i128),
    Float(f64),
    Bool(bool),
    None,
    Bytes(Vec<u8>),
    Ellipsis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Not,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Lt,
    LtE,
    Gt,
    GtE,
    Eq,
    NotEq,
    In,
    NotIn,
    Is,
    IsNot,
    Other,
}

#[derive(Clone, Debug, Default)]
pub struct ArgData {
    pub name: String,
    pub annotation: Option<NodeId>,
    pub arg_node: Option<NodeId>,
}

#[derive(Clone, Debug, Default)]
pub struct ArgsData {
    pub posonlyargs: Vec<ArgData>,
    pub args: Vec<ArgData>,
    pub vararg: Option<ArgData>,
    pub kwonlyargs: Vec<ArgData>,
    pub kw_defaults: Vec<Option<NodeId>>,
    pub kwarg: Option<ArgData>,
    pub defaults: Vec<NodeId>,
}

#[derive(Clone, Debug)]
pub enum NodeKind {
    Module {
        body: Vec<NodeId>,
    },
    Arg {
        annotation: Option<NodeId>,
    },
    Arguments {
        data: ArgsData,
        order: Vec<NodeId>,
    },
    FunctionDef {
        name: String,
        args: ArgsData,
        args_node: NodeId,
        body: Vec<NodeId>,
        decorators: Vec<NodeId>,
        returns: Option<NodeId>,
    },
    ClassDef {
        name: String,
        bases: Vec<NodeId>,
        keywords: Vec<NodeId>,
        body: Vec<NodeId>,
        decorators: Vec<NodeId>,
    },
    Return {
        value: Option<NodeId>,
    },
    ExprStmt {
        value: NodeId,
    },
    Assign {
        targets: Vec<NodeId>,
        value: NodeId,
    },
    AnnAssign {
        target: NodeId,
        annotation: Option<NodeId>,
        value: Option<NodeId>,
    },
    AugAssign {
        target: NodeId,
        value: NodeId,
    },
    Import {
        names: Vec<(String, Option<String>)>,
    },
    ImportFrom {
        module: Option<String>,
        names: Vec<(String, Option<String>)>,
        level: u32,
    },
    If {
        test: NodeId,
        body: Vec<NodeId>,
        orelse: Vec<NodeId>,
    },
    For {
        target: NodeId,
        iter: NodeId,
        body: Vec<NodeId>,
        orelse: Vec<NodeId>,
    },
    While {
        test: NodeId,
        body: Vec<NodeId>,
        orelse: Vec<NodeId>,
    },
    With {
        items: Vec<NodeId>,
        body: Vec<NodeId>,
    },
    WithItem {
        context_expr: NodeId,
        optional_vars: Option<NodeId>,
    },
    Try {
        body: Vec<NodeId>,
        handlers: Vec<NodeId>,
        orelse: Vec<NodeId>,
        finalbody: Vec<NodeId>,
    },
    ExceptHandler {
        type_: Option<NodeId>,
        body: Vec<NodeId>,
    },
    Raise {
        exc: Option<NodeId>,
        cause: Option<NodeId>,
    },
    Assert {
        test: NodeId,
        msg: Option<NodeId>,
    },
    Delete {
        targets: Vec<NodeId>,
    },
    Pass,
    Break,
    Continue,
    Global,
    Nonlocal,
    Name {
        id: String,
    },
    Attribute {
        value: NodeId,
        attr: String,
    },
    Call {
        func: NodeId,
        args: Vec<NodeId>,
        keywords: Vec<(Option<String>, NodeId)>,
    },
    Constant(Const),
    Subscript {
        value: NodeId,
        slice: NodeId,
    },
    Slice {
        lower: Option<NodeId>,
        upper: Option<NodeId>,
        step: Option<NodeId>,
    },
    Dict {
        keys: Vec<Option<NodeId>>,
        values: Vec<NodeId>,
    },
    List {
        elts: Vec<NodeId>,
    },
    Tuple {
        elts: Vec<NodeId>,
    },
    Set {
        elts: Vec<NodeId>,
    },
    JoinedStr {
        values: Vec<NodeId>,
    },
    FormattedValue {
        value: NodeId,
        format_spec: Option<NodeId>,
    },
    BinOp {
        left: NodeId,
        op: BinOp,
        right: NodeId,
    },
    UnaryOp {
        op: UnOp,
        operand: NodeId,
    },
    BoolOp {
        values: Vec<NodeId>,
    },
    Compare {
        left: NodeId,
        ops: Vec<CmpOp>,
        comparators: Vec<NodeId>,
    },
    IfExp {
        test: NodeId,
        body: NodeId,
        orelse: NodeId,
    },
    Lambda {
        args: ArgsData,
        args_node: NodeId,
        body: NodeId,
    },
    ListComp {
        elt: NodeId,
        generators: Vec<NodeId>,
    },
    SetComp {
        elt: NodeId,
        generators: Vec<NodeId>,
    },
    GeneratorExp {
        elt: NodeId,
        generators: Vec<NodeId>,
    },
    DictComp {
        key: NodeId,
        value: NodeId,
        generators: Vec<NodeId>,
    },
    Comprehension {
        target: NodeId,
        iter: NodeId,
        ifs: Vec<NodeId>,
    },
    Starred {
        value: NodeId,
    },
    Await {
        value: NodeId,
    },
    Yield {
        value: Option<NodeId>,
    },
    YieldFrom {
        value: NodeId,
    },
    NamedExpr {
        target: NodeId,
        value: NodeId,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Module {
    pub body: Vec<NodeId>,
}

#[derive(Clone, Debug, Default)]
pub struct Arena {
    pub nodes: Vec<Node>,
}

impl Arena {
    pub fn add(&mut self, kind: NodeKind, line: u32) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node { kind, line });
        id
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0]
    }

    pub fn line(&self, id: NodeId) -> u32 {
        self.nodes[id.0].line
    }

    pub fn kind(&self, id: NodeId) -> &NodeKind {
        &self.nodes[id.0].kind
    }

    pub fn children(&self, id: NodeId) -> Vec<NodeId> {
        match &self.nodes[id.0].kind {
            NodeKind::Module { body } => body.clone(),
            NodeKind::Arg { annotation } => annotation.iter().copied().collect(),
            NodeKind::Arguments { order, .. } => order.clone(),
            NodeKind::FunctionDef {
                args_node,
                body,
                decorators,
                returns,
                ..
            } => {
                let mut v = vec![*args_node];
                v.extend(body.iter().copied());
                v.extend(decorators.iter().copied());
                v.extend(returns.iter().copied());
                v
            }
            NodeKind::ClassDef {
                bases,
                keywords,
                body,
                decorators,
                ..
            } => {
                let mut v = bases.clone();
                v.extend(keywords.iter().copied());
                v.extend(body.iter().copied());
                v.extend(decorators.iter().copied());
                v
            }
            NodeKind::Return { value } => value.iter().copied().collect(),
            NodeKind::ExprStmt { value } => vec![*value],
            NodeKind::Assign { targets, value } => {
                let mut v = targets.clone();
                v.push(*value);
                v
            }
            NodeKind::AnnAssign {
                target,
                annotation,
                value,
            } => {
                let mut v = vec![*target];
                v.extend(annotation.iter().copied());
                v.extend(value.iter().copied());
                v
            }
            NodeKind::AugAssign { target, value } => vec![*target, *value],
            NodeKind::Import { .. } | NodeKind::ImportFrom { .. } => Vec::new(),
            NodeKind::If { test, body, orelse } => {
                let mut v = vec![*test];
                v.extend(body.iter().copied());
                v.extend(orelse.iter().copied());
                v
            }
            NodeKind::For {
                target,
                iter,
                body,
                orelse,
            } => {
                let mut v = vec![*target, *iter];
                v.extend(body.iter().copied());
                v.extend(orelse.iter().copied());
                v
            }
            NodeKind::While { test, body, orelse } => {
                let mut v = vec![*test];
                v.extend(body.iter().copied());
                v.extend(orelse.iter().copied());
                v
            }
            NodeKind::With { items, body } => {
                let mut v = items.clone();
                v.extend(body.iter().copied());
                v
            }
            NodeKind::WithItem {
                context_expr,
                optional_vars,
            } => {
                let mut v = vec![*context_expr];
                v.extend(optional_vars.iter().copied());
                v
            }
            NodeKind::Try {
                body,
                handlers,
                orelse,
                finalbody,
            } => {
                let mut v = body.clone();
                v.extend(handlers.iter().copied());
                v.extend(orelse.iter().copied());
                v.extend(finalbody.iter().copied());
                v
            }
            NodeKind::ExceptHandler { type_, body } => {
                let mut v = Vec::new();
                v.extend(type_.iter().copied());
                v.extend(body.iter().copied());
                v
            }
            NodeKind::Raise { exc, cause } => {
                let mut v = Vec::new();
                v.extend(exc.iter().copied());
                v.extend(cause.iter().copied());
                v
            }
            NodeKind::Assert { test, msg } => {
                let mut v = vec![*test];
                v.extend(msg.iter().copied());
                v
            }
            NodeKind::Delete { targets } => targets.clone(),
            NodeKind::Name { .. }
            | NodeKind::Constant(_)
            | NodeKind::Pass
            | NodeKind::Break
            | NodeKind::Continue
            | NodeKind::Global
            | NodeKind::Nonlocal => Vec::new(),
            NodeKind::Attribute { value, .. } => vec![*value],
            NodeKind::Call {
                func,
                args,
                keywords,
            } => {
                let mut v = vec![*func];
                v.extend(args.iter().copied());
                v.extend(keywords.iter().map(|(_, v)| *v));
                v
            }
            NodeKind::Subscript { value, slice } => vec![*value, *slice],
            NodeKind::Slice { lower, upper, step } => {
                let mut v = Vec::new();
                v.extend(lower.iter().copied());
                v.extend(upper.iter().copied());
                v.extend(step.iter().copied());
                v
            }
            NodeKind::Dict { keys, values } => {
                let mut v: Vec<NodeId> = keys.iter().filter_map(|k| *k).collect();
                v.extend(values.iter().copied());
                v
            }
            NodeKind::List { elts } | NodeKind::Tuple { elts } | NodeKind::Set { elts } => {
                elts.clone()
            }
            NodeKind::JoinedStr { values } => values.clone(),
            NodeKind::FormattedValue { value, format_spec } => {
                let mut v = vec![*value];
                v.extend(format_spec.iter().copied());
                v
            }
            NodeKind::BinOp { left, right, .. } => vec![*left, *right],
            NodeKind::UnaryOp { operand, .. } => vec![*operand],
            NodeKind::BoolOp { values } => values.clone(),
            NodeKind::Compare {
                left, comparators, ..
            } => {
                let mut v = vec![*left];
                v.extend(comparators.iter().copied());
                v
            }
            NodeKind::IfExp { test, body, orelse } => vec![*test, *body, *orelse],
            NodeKind::Lambda {
                args_node, body, ..
            } => vec![*args_node, *body],
            NodeKind::ListComp { elt, generators }
            | NodeKind::SetComp { elt, generators }
            | NodeKind::GeneratorExp { elt, generators } => {
                let mut v = vec![*elt];
                v.extend(generators.iter().copied());
                v
            }
            NodeKind::DictComp {
                key,
                value,
                generators,
            } => {
                let mut v = vec![*key, *value];
                v.extend(generators.iter().copied());
                v
            }
            NodeKind::Comprehension { target, iter, ifs } => {
                let mut v = vec![*target, *iter];
                v.extend(ifs.iter().copied());
                v
            }
            NodeKind::Starred { value }
            | NodeKind::Await { value }
            | NodeKind::YieldFrom { value } => vec![*value],
            NodeKind::Yield { value } => value.iter().copied().collect(),
            NodeKind::NamedExpr { target, value } => vec![*target, *value],
        }
    }

    pub fn walk(&self, root: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(root);
        while let Some(id) = queue.pop_front() {
            out.push(id);
            for c in self.children(id) {
                queue.push_back(c);
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokKind {
    Indent,
    Dedent,
    Newline,
    Eof,
    Ident,
    Number,
    String,
    Op,
}

#[derive(Clone, Debug)]
pub struct StrTok {
    pub content: String,
    pub raw: bool,
    pub fstring: bool,
    pub bytes: bool,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokKind,
    pub text: String,
    pub line: u32,
    pub str_tok: Option<StrTok>,
}

#[derive(Debug, Clone)]
pub struct ParseError {
    pub line: u32,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ParseError {}

type PResult<T> = std::result::Result<T, ParseError>;

fn err<T>(line: u32, message: impl Into<String>) -> PResult<T> {
    Err(ParseError {
        line,
        message: message.into(),
    })
}

fn decode_escapes(raw: &str, bytes: bool) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let c = chars[i + 1];
        i += 2;
        match c {
            '\n' => {}
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'v' => out.push('\u{b}'),
            'a' => out.push('\u{7}'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            'x' if i + 1 < chars.len() => {
                let hex: String = chars[i..i + 2].iter().collect();
                if let Ok(v) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(v) {
                        out.push(ch);
                        i += 2;
                        continue;
                    }
                }
                out.push_str("\\x");
                out.push_str(&hex);
            }
            'u' if !bytes && i + 3 < chars.len() => {
                let hex: String = chars[i..i + 4].iter().collect();
                if let Ok(v) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    out.push(ch);
                    i += 4;
                    continue;
                }
                out.push_str("\\u");
                out.push_str(&hex);
            }
            'U' if !bytes && i + 7 < chars.len() => {
                let hex: String = chars[i..i + 8].iter().collect();
                if let Ok(v) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    out.push(ch);
                    i += 8;
                    continue;
                }
                out.push_str("\\U");
                out.push_str(&hex);
            }
            '0'..='7' => {
                let mut val = c.to_digit(8).unwrap_or(0);
                let mut count = 1;
                while count < 3 && i < chars.len() && ('0'..='7').contains(&chars[i]) {
                    val = val * 8 + chars[i].to_digit(8).unwrap_or(0);
                    i += 1;
                    count += 1;
                }
                if let Some(ch) = char::from_u32(val) {
                    out.push(ch);
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

fn tokenize(source: &str) -> PResult<Vec<Token>> {
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut out: Vec<Token> = Vec::new();
    let mut indent_stack: Vec<usize> = vec![0];
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut paren_depth: i32 = 0;
    let mut at_line_start = true;
    let mut line_has_token = false;
    let mut last_was_newline = true;

    while i < n {
        if at_line_start && paren_depth == 0 {
            loop {
                let mut col = 0usize;
                let mut j = i;
                while j < n {
                    match chars[j] {
                        ' ' => {
                            col += 1;
                            j += 1;
                        }
                        '\t' => {
                            col = (col / 8 + 1) * 8;
                            j += 1;
                        }
                        '\u{c}' => {
                            col = 0;
                            j += 1;
                        }
                        _ => break,
                    }
                }
                if j < n && chars[j] == '#' {
                    while j < n && chars[j] != '\n' {
                        j += 1;
                    }
                }
                if j < n && chars[j] == '\n' {
                    line += 1;
                    j += 1;
                    i = j;
                    continue;
                }
                i = j;
                break;
            }
            if i >= n {
                break;
            }
            let mut col = 0usize;
            let j = i;
            // recompute indent column from last line start: i is after skipped indent; easier measure backwards not needed; capture before loop
            // We consumed indentation in the loop above; recompute by scanning back to previous newline.
            let mut back = i;
            while back > 0 && chars[back - 1] != '\n' {
                back -= 1;
            }
            while back < i {
                match chars[back] {
                    ' ' => col += 1,
                    '\t' => col = (col / 8 + 1) * 8,
                    '\u{c}' => col = 0,
                    _ => {}
                }
                back += 1;
            }
            let top = *indent_stack.last().unwrap();
            if col > top {
                indent_stack.push(col);
                out.push(Token {
                    kind: TokKind::Indent,
                    text: String::new(),
                    line,
                    str_tok: None,
                });
            } else if col < top {
                while indent_stack.len() > 1 && *indent_stack.last().unwrap() > col {
                    indent_stack.pop();
                    out.push(Token {
                        kind: TokKind::Dedent,
                        text: String::new(),
                        line,
                        str_tok: None,
                    });
                }
                if *indent_stack.last().unwrap() != col {
                    return err(line, "unindent does not match any outer indentation level");
                }
            }
            at_line_start = false;
            last_was_newline = false;
            let _ = j;
            continue;
        }
        if i >= n {
            break;
        }
        let ch = chars[i];
        match ch {
            ' ' | '\t' | '\u{c}' | '\r' => {
                i += 1;
                continue;
            }
            '#' => {
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '\n' => {
                let nl_line = line;
                line += 1;
                i += 1;
                if paren_depth > 0 {
                    continue;
                }
                if line_has_token {
                    out.push(Token {
                        kind: TokKind::Newline,
                        text: "\n".into(),
                        line: nl_line,
                        str_tok: None,
                    });
                    line_has_token = false;
                }
                at_line_start = true;
                last_was_newline = true;
                continue;
            }
            '\\' if i + 1 < n && chars[i + 1] == '\n' => {
                line += 1;
                i += 2;
                continue;
            }
            _ => {}
        }
        // String with optional prefix
        let mut prefix_len = 0usize;
        while prefix_len < 3
            && i + prefix_len < n
            && matches!(
                chars[i + prefix_len],
                'r' | 'R' | 'b' | 'B' | 'u' | 'U' | 'f' | 'F'
            )
        {
            prefix_len += 1;
        }
        let mut string_prefix = None;
        for plen in (1..=prefix_len).rev() {
            if i + plen < n && matches!(chars[i + plen], '"' | '\'') {
                let p: String = chars[i..i + plen].iter().collect();
                if p.chars()
                    .all(|c| matches!(c, 'r' | 'R' | 'b' | 'B' | 'u' | 'U' | 'f' | 'F'))
                {
                    string_prefix = Some((plen, p.to_lowercase()));
                    break;
                }
            }
        }
        if string_prefix.is_none() && matches!(ch, '"' | '\'') {
            string_prefix = Some((0, String::new()));
        }
        if let Some((plen, prefix)) = string_prefix {
            let tok_line = line;
            let mut q = i + plen;
            let quote = chars[q];
            let triple = q + 2 < n && chars[q + 1] == quote && chars[q + 2] == quote;
            q += if triple { 3 } else { 1 };
            let mut content = String::new();
            loop {
                if q >= n {
                    return err(tok_line, "unterminated string literal");
                }
                let c = chars[q];
                if triple {
                    if c == quote && q + 2 < n && chars[q + 1] == quote && chars[q + 2] == quote {
                        q += 3;
                        break;
                    }
                } else if c == quote {
                    q += 1;
                    break;
                } else if c == '\n' {
                    return err(tok_line, "EOL while scanning string literal");
                }
                if c == '\\' && q + 1 < n {
                    content.push(c);
                    content.push(chars[q + 1]);
                    if chars[q + 1] == '\n' {
                        line += 1;
                    }
                    q += 2;
                    continue;
                }
                if c == '\n' {
                    line += 1;
                }
                content.push(c);
                q += 1;
            }
            let raw = prefix.contains('r');
            let fstring = prefix.contains('f');
            let bytes = prefix.contains('b');
            out.push(Token {
                kind: TokKind::String,
                text: content.clone(),
                line: tok_line,
                str_tok: Some(StrTok {
                    content,
                    raw,
                    fstring,
                    bytes,
                }),
            });
            i = q;
            line_has_token = true;
            continue;
        }
        // Number
        if ch.is_ascii_digit() || (ch == '.' && i + 1 < n && chars[i + 1].is_ascii_digit()) {
            let start = i;
            if ch == '0' && i + 1 < n && matches!(chars[i + 1], 'x' | 'X' | 'o' | 'O' | 'b' | 'B') {
                i += 2;
                while i < n && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
                    i += 1;
                }
            } else {
                while i < n && (chars[i].is_ascii_digit() || chars[i] == '_') {
                    i += 1;
                }
                if i < n && chars[i] == '.' {
                    i += 1;
                    while i < n && (chars[i].is_ascii_digit() || chars[i] == '_') {
                        i += 1;
                    }
                }
                if i < n && matches!(chars[i], 'e' | 'E') {
                    let mut j = i + 1;
                    if j < n && matches!(chars[j], '+' | '-') {
                        j += 1;
                    }
                    if j < n && chars[j].is_ascii_digit() {
                        i = j;
                        while i < n && (chars[i].is_ascii_digit() || chars[i] == '_') {
                            i += 1;
                        }
                    }
                }
            }
            if i < n && matches!(chars[i], 'j' | 'J') {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            out.push(Token {
                kind: TokKind::Number,
                text,
                line,
                str_tok: None,
            });
            line_has_token = true;
            continue;
        }
        // Identifier
        if ch.is_alphabetic() || ch == '_' {
            let start = i;
            i += 1;
            while i < n && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            out.push(Token {
                kind: TokKind::Ident,
                text,
                line,
                str_tok: None,
            });
            line_has_token = true;
            continue;
        }
        // Operator / punctuation
        let ops3 = ["**=", "//=", "<<=", ">>=", "..."];
        let ops2 = [
            "**", "//", "<<", ">>", "<=", ">=", "==", "!=", "->", ":=", "+=", "-=", "*=", "/=",
            "%=", "&=", "|=", "^=", "@=",
        ];
        let ops1 = [
            "+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(", ")", "[", "]", "{",
            "}", ",", ":", ".", "=", ";",
        ];
        let mut matched: Option<&str> = None;
        for op in ops3 {
            let oc: Vec<char> = op.chars().collect();
            if i + oc.len() <= n && chars[i..i + oc.len()] == oc[..] {
                matched = Some(op);
                break;
            }
        }
        if matched.is_none() {
            for op in ops2 {
                let oc: Vec<char> = op.chars().collect();
                if i + oc.len() <= n && chars[i..i + oc.len()] == oc[..] {
                    matched = Some(op);
                    break;
                }
            }
        }
        if matched.is_none() {
            for op in ops1 {
                if ch == op.chars().next().unwrap() {
                    matched = Some(op);
                    break;
                }
            }
        }
        let Some(op) = matched else {
            return err(line, format!("invalid character {ch:?}"));
        };
        match op {
            "(" | "[" | "{" => paren_depth += 1,
            ")" | "]" | "}" => paren_depth -= 1,
            _ => {}
        }
        out.push(Token {
            kind: TokKind::Op,
            text: op.to_string(),
            line,
            str_tok: None,
        });
        i += op.chars().count();
        line_has_token = true;
        last_was_newline = false;
    }
    if line_has_token && !last_was_newline {
        out.push(Token {
            kind: TokKind::Newline,
            text: "\n".into(),
            line,
            str_tok: None,
        });
    }
    while indent_stack.len() > 1 {
        indent_stack.pop();
        out.push(Token {
            kind: TokKind::Dedent,
            text: String::new(),
            line,
            str_tok: None,
        });
    }
    out.push(Token {
        kind: TokKind::Eof,
        text: String::new(),
        line,
        str_tok: None,
    });
    Ok(out)
}

struct Parser {
    toks: Vec<Token>,
    i: usize,
    arena: Arena,
}

impl Parser {
    fn tok(&self) -> &Token {
        &self.toks[self.i]
    }
    fn line(&self) -> u32 {
        self.toks[self.i].line
    }
    fn at(&self, kind: TokKind) -> bool {
        self.toks[self.i].kind == kind
    }
    fn is_op(&self, op: &str) -> bool {
        let t = self.tok();
        t.kind == TokKind::Op && t.text == op
    }
    fn is_kw(&self, kw: &str) -> bool {
        let t = self.tok();
        t.kind == TokKind::Ident && t.text == kw
    }
    fn eat_op(&mut self, op: &str) -> bool {
        if self.is_op(op) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect_op(&mut self, op: &str) -> PResult<()> {
        if self.eat_op(op) {
            Ok(())
        } else {
            err(self.line(), format!("expected {op}"))
        }
    }
    fn expect_name(&mut self) -> PResult<(String, u32)> {
        if self.at(TokKind::Ident) {
            let name = self.tok().text.clone();
            let line = self.tok().line;
            self.i += 1;
            Ok((name, line))
        } else {
            err(self.line(), "expected name")
        }
    }
    fn skip_newlines(&mut self) {
        while self.at(TokKind::Newline) {
            self.i += 1;
        }
    }
    fn add(&mut self, kind: NodeKind, line: u32) -> NodeId {
        self.arena.add(kind, line)
    }

    fn parse_module(&mut self) -> PResult<NodeId> {
        let mut body = Vec::new();
        self.skip_newlines();
        while !self.at(TokKind::Eof) {
            if self.at(TokKind::Dedent) || self.at(TokKind::Indent) {
                return err(self.line(), "unexpected indent");
            }
            body.extend(self.parse_stmt()?);
            self.skip_newlines();
        }
        Ok(self.add(NodeKind::Module { body }, 1))
    }

    fn parse_stmt(&mut self) -> PResult<Vec<NodeId>> {
        let mut decorators = Vec::new();
        while self.is_op("@") {
            self.i += 1;
            let d = self.parse_expr()?;
            decorators.push(d);
            if self.at(TokKind::Newline) {
                self.i += 1;
            }
            self.skip_newlines();
        }
        if self.is_kw("async") && self.i + 1 < self.toks.len() {
            let next = &self.toks[self.i + 1].text;
            if next == "def" || next == "with" || next == "for" {
                let line = self.line();
                self.i += 1;
                if self.eat_kw("def") {
                    return Ok(vec![self.parse_func(line, true, decorators)?]);
                }
                if self.eat_kw("with") {
                    return Ok(vec![self.parse_with(line)?]);
                }
                if self.eat_kw("for") {
                    return Ok(vec![self.parse_for(line)?]);
                }
            }
        }
        if self.eat_kw("def") {
            let line = self.line().saturating_sub(0);
            let line = if decorators.is_empty() { line } else { line };
            let f = self.parse_func_after_kw(line, false, decorators)?;
            return Ok(vec![f]);
        }
        if self.eat_kw("class") {
            let line = self.line();
            let c = self.parse_class_after_kw(line, decorators)?;
            return Ok(vec![c]);
        }
        if !decorators.is_empty() {
            return err(self.line(), "expected def or class after decorator");
        }
        if self.is_kw("if") {
            return Ok(vec![self.parse_if()?]);
        }
        if self.is_kw("for") {
            let line = self.line();
            self.i += 1;
            return Ok(vec![self.parse_for(line)?]);
        }
        if self.is_kw("while") {
            let line = self.line();
            self.i += 1;
            return Ok(vec![self.parse_while(line)?]);
        }
        if self.is_kw("with") {
            let line = self.line();
            self.i += 1;
            return Ok(vec![self.parse_with(line)?]);
        }
        if self.is_kw("try") {
            let line = self.line();
            self.i += 1;
            return Ok(vec![self.parse_try(line)?]);
        }
        if self.eat_kw("return") {
            let line = self.line();
            let value =
                if self.at(TokKind::Newline) || self.at(TokKind::Eof) || self.at(TokKind::Dedent) {
                    None
                } else {
                    Some(self.parse_expr_list()?)
                };
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Return { value }, line)]);
        }
        if self.eat_kw("raise") {
            let line = self.line();
            let mut exc = None;
            let mut cause = None;
            if !self.at(TokKind::Newline) && !self.at(TokKind::Eof) {
                exc = Some(self.parse_expr()?);
                if self.eat_kw("from") {
                    cause = Some(self.parse_expr()?);
                }
            }
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Raise { exc, cause }, line)]);
        }
        if self.eat_kw("assert") {
            let line = self.line();
            let test = self.parse_expr()?;
            let msg = if self.eat_op(",") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Assert { test, msg }, line)]);
        }
        if self.eat_kw("del") {
            let line = self.line();
            let mut targets = vec![self.parse_expr()?];
            while self.eat_op(",") {
                targets.push(self.parse_expr()?);
            }
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Delete { targets }, line)]);
        }
        if self.eat_kw("pass") {
            let line = self.line();
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Pass, line)]);
        }
        if self.eat_kw("break") {
            let line = self.line();
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Break, line)]);
        }
        if self.eat_kw("continue") {
            let line = self.line();
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Continue, line)]);
        }
        if self.eat_kw("global") {
            let line = self.line();
            self.skip_to_newline();
            return Ok(vec![self.add(NodeKind::Global, line)]);
        }
        if self.eat_kw("nonlocal") {
            let line = self.line();
            self.skip_to_newline();
            return Ok(vec![self.add(NodeKind::Nonlocal, line)]);
        }
        if self.is_kw("import") {
            let line = self.line();
            self.i += 1;
            let mut names = Vec::new();
            loop {
                let mut module = self.expect_name()?.0;
                while self.is_op(".") {
                    self.i += 1;
                    module.push('.');
                    module.push_str(&self.expect_name()?.0);
                }
                let alias = if self.eat_kw("as") {
                    Some(self.expect_name()?.0)
                } else {
                    None
                };
                names.push((module, alias));
                if !self.eat_op(",") {
                    break;
                }
            }
            self.consume_newline();
            return Ok(vec![self.add(NodeKind::Import { names }, line)]);
        }
        if self.is_kw("from") {
            let line = self.line();
            self.i += 1;
            let mut level = 0u32;
            while self.is_op(".") || self.is_op("...") {
                if self.toks[self.i].text == "..." {
                    level += 3;
                } else {
                    level += 1;
                }
                self.i += 1;
            }
            let mut module_parts = Vec::new();
            if self.at(TokKind::Ident) && !self.is_kw("import") {
                module_parts.push(self.expect_name()?.0);
                while self.eat_op(".") {
                    module_parts.push(self.expect_name()?.0);
                }
            }
            let module = if module_parts.is_empty() {
                None
            } else {
                Some(module_parts.join("."))
            };
            if !self.eat_kw("import") {
                return err(self.line(), "expected import");
            }
            let paren = self.eat_op("(");
            let mut names = Vec::new();
            loop {
                if self.eat_op("*") {
                    names.push(("*".to_string(), None));
                } else {
                    let name = self.expect_name()?.0;
                    let alias = if self.eat_kw("as") {
                        Some(self.expect_name()?.0)
                    } else {
                        None
                    };
                    names.push((name, alias));
                }
                if !self.eat_op(",") {
                    break;
                }
                if paren && self.is_op(")") {
                    break;
                }
            }
            if paren {
                self.expect_op(")")?;
            }
            self.consume_newline();
            return Ok(vec![self.add(
                NodeKind::ImportFrom {
                    module,
                    names,
                    level,
                },
                line,
            )]);
        }
        // Simple statement(s) separated by ';'
        let mut out = Vec::new();
        loop {
            if self.at(TokKind::Newline) || self.at(TokKind::Eof) || self.at(TokKind::Dedent) {
                break;
            }
            let stmt = self.parse_simple_stmt()?;
            out.push(stmt);
            if self.eat_op(";") {
                continue;
            }
            break;
        }
        self.consume_newline();
        Ok(out)
    }

    fn consume_newline(&mut self) {
        if self.at(TokKind::Newline) {
            self.i += 1;
        }
    }

    fn skip_to_newline(&mut self) {
        while !self.at(TokKind::Newline) && !self.at(TokKind::Eof) {
            self.i += 1;
        }
        self.consume_newline();
    }

    fn parse_simple_stmt(&mut self) -> PResult<NodeId> {
        let line = self.line();
        if self.is_kw("yield") {
            self.i += 1;
            let value = if self.at(TokKind::Newline) || self.is_op(";") || self.is_op(")") {
                None
            } else {
                let expr = self.parse_expr_list()?;
                if self.is_kw("from") {
                    self.i += 1;
                    let inner = self.parse_expr()?;
                    let y = self.add(NodeKind::YieldFrom { value: inner }, line);
                    return Ok(self.add(NodeKind::ExprStmt { value: y }, line));
                }
                Some(expr)
            };
            let y = self.add(NodeKind::Yield { value }, line);
            return Ok(self.add(NodeKind::ExprStmt { value: y }, line));
        }
        let first = self.parse_expr_list()?;
        if self.is_op(":") {
            self.i += 1;
            let annotation_start = self.i;
            let annotation = if self.at(TokKind::Newline) || self.is_op("=") || self.is_op(";") {
                None
            } else {
                Some(self.parse_expr()?)
            };
            let _ = annotation_start;
            let value = if self.eat_op("=") {
                Some(self.parse_expr_list()?)
            } else {
                None
            };
            return Ok(self.add(
                NodeKind::AnnAssign {
                    target: first,
                    annotation,
                    value,
                },
                line,
            ));
        }
        // Accelerated/augmented assignment operators
        let aug_ops = [
            "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", "<<=", ">>=", "@=",
        ];
        if self.tok().kind == TokKind::Op && aug_ops.contains(&self.tok().text.as_str()) {
            self.i += 1;
            let value = if self.is_kw("yield") {
                self.i += 1;
                let v = if self.at(TokKind::Newline) || self.is_op(";") {
                    None
                } else {
                    Some(self.parse_expr_list()?)
                };
                self.add(NodeKind::Yield { value: v }, line)
            } else {
                self.parse_expr_list()?
            };
            return Ok(self.add(
                NodeKind::AugAssign {
                    target: first,
                    value,
                },
                line,
            ));
        }
        if self.is_op("=") {
            let mut targets = vec![first];
            let mut value = first;
            while self.eat_op("=") {
                let next = if self.is_kw("yield") {
                    self.i += 1;
                    let v = if self.at(TokKind::Newline) || self.is_op(";") {
                        None
                    } else {
                        Some(self.parse_expr_list()?)
                    };
                    self.add(NodeKind::Yield { value: v }, line)
                } else {
                    self.parse_expr_list()?
                };
                value = next;
                if self.is_op("=") {
                    targets.push(value);
                } else {
                    break;
                }
            }
            return Ok(self.add(NodeKind::Assign { targets, value }, line));
        }
        Ok(self.add(NodeKind::ExprStmt { value: first }, line))
    }

    fn parse_suite(&mut self) -> PResult<Vec<NodeId>> {
        if self.at(TokKind::Newline) {
            self.i += 1;
            self.skip_newlines();
            if !self.at(TokKind::Indent) {
                return err(self.line(), "expected an indented block");
            }
            self.i += 1;
            let mut body = Vec::new();
            self.skip_newlines();
            while !self.at(TokKind::Dedent) && !self.at(TokKind::Eof) {
                body.extend(self.parse_stmt()?);
                self.skip_newlines();
            }
            if self.at(TokKind::Dedent) {
                self.i += 1;
            }
            Ok(body)
        } else {
            let mut out = Vec::new();
            loop {
                if self.at(TokKind::Newline) || self.at(TokKind::Eof) {
                    break;
                }
                out.push(self.parse_simple_stmt()?);
                if !self.eat_op(";") {
                    break;
                }
            }
            self.consume_newline();
            Ok(out)
        }
    }

    fn parse_params(&mut self) -> PResult<(ArgsData, NodeId)> {
        self.expect_op("(")?;
        let mut data = ArgsData::default();
        let pos_mode = 0; // 0 positional, 1 after *, 2 after /
        let mut positional: Vec<ArgData> = Vec::new();
        let mut kwonly: Vec<ArgData> = Vec::new();
        let mut kw_defaults: Vec<Option<NodeId>> = Vec::new();
        let mut defaults: Vec<NodeId> = Vec::new();
        let mut kw_mode = false;
        let mut slash_idx: Option<usize> = None;
        loop {
            if self.eat_op(")") {
                break;
            }
            if self.eat_op("/") {
                slash_idx = Some(positional.len());
                self.eat_op(",");
                continue;
            }
            if self.eat_op("*") {
                if self.at(TokKind::Ident) {
                    let (name, nline) = self.expect_name()?;
                    let ann = if self.eat_op(":") {
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    let arg_node = self.add(NodeKind::Arg { annotation: ann }, nline);
                    data.vararg = Some(ArgData {
                        name,
                        annotation: ann,
                        arg_node: Some(arg_node),
                    });
                }
                kw_mode = true;
                self.eat_op(",");
                continue;
            }
            if self.eat_op("**") {
                let (name, nline) = self.expect_name()?;
                let ann = if self.eat_op(":") {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let arg_node = self.add(NodeKind::Arg { annotation: ann }, nline);
                data.kwarg = Some(ArgData {
                    name,
                    annotation: ann,
                    arg_node: Some(arg_node),
                });
                self.eat_op(",");
                continue;
            }
            let (name, nline) = self.expect_name()?;
            let ann = if self.eat_op(":") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            let arg_node = self.add(NodeKind::Arg { annotation: ann }, nline);
            let arg = ArgData {
                name,
                annotation: ann,
                arg_node: Some(arg_node),
            };
            let default = if self.eat_op("=") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            if kw_mode || pos_mode == 1 {
                if let Some(d) = default {
                    kw_defaults.push(Some(d));
                } else {
                    kw_defaults.push(None);
                }
                kwonly.push(arg);
            } else {
                if let Some(d) = default {
                    defaults.push(d);
                }
                positional.push(arg);
            }
            if !self.eat_op(",") {
                self.expect_op(")")?;
                break;
            }
        }
        let posonly_count = slash_idx.unwrap_or(0);
        data.posonlyargs = positional[..posonly_count.min(positional.len())].to_vec();
        data.args = positional[posonly_count.min(positional.len())..].to_vec();
        data.kwonlyargs = kwonly;
        data.kw_defaults = kw_defaults;
        data.defaults = defaults;
        let mut order = Vec::new();
        for a in data.posonlyargs.iter().chain(data.args.iter()) {
            if let Some(id) = a.arg_node {
                order.push(id);
            }
        }
        if let Some(a) = &data.vararg
            && let Some(id) = a.arg_node
        {
            order.push(id);
        }
        for a in &data.kwonlyargs {
            if let Some(id) = a.arg_node {
                order.push(id);
            }
        }
        for d in &data.kw_defaults {
            if let Some(d) = d {
                order.push(*d);
            }
        }
        if let Some(a) = &data.kwarg
            && let Some(id) = a.arg_node
        {
            order.push(id);
        }
        for d in &data.defaults {
            order.push(*d);
        }
        let args_node = self.add(
            NodeKind::Arguments {
                data: data.clone(),
                order,
            },
            0,
        );
        Ok((data, args_node))
    }

    fn parse_func_after_kw(
        &mut self,
        line: u32,
        _async: bool,
        decorators: Vec<NodeId>,
    ) -> PResult<NodeId> {
        let (name, name_line) = self.expect_name()?;
        // optional PEP 695 type parameters [T]
        if self.is_op("[") {
            let mut depth = 0;
            loop {
                if self.is_op("[") {
                    depth += 1;
                } else if self.is_op("]") {
                    depth -= 1;
                    if depth == 0 {
                        self.i += 1;
                        break;
                    }
                }
                if self.at(TokKind::Eof) {
                    return err(self.line(), "unterminated type parameters");
                }
                self.i += 1;
            }
        }
        let (args, args_node) = self.parse_params()?;
        let mut returns = None;
        if self.eat_op("->") {
            returns = Some(self.parse_expr()?);
        }
        self.expect_op(":")?;
        let body = self.parse_suite()?;
        let fd_line = if line == 0 { name_line } else { line };
        Ok(self.add(
            NodeKind::FunctionDef {
                name,
                args,
                args_node,
                body,
                decorators,
                returns,
            },
            fd_line,
        ))
    }

    fn parse_func(
        &mut self,
        line: u32,
        is_async: bool,
        decorators: Vec<NodeId>,
    ) -> PResult<NodeId> {
        self.parse_func_after_kw(line, is_async, decorators)
    }

    fn parse_class_after_kw(&mut self, line: u32, decorators: Vec<NodeId>) -> PResult<NodeId> {
        let (name, _) = self.expect_name()?;
        if self.is_op("[") {
            let mut depth = 0;
            loop {
                if self.is_op("[") {
                    depth += 1;
                } else if self.is_op("]") {
                    depth -= 1;
                    if depth == 0 {
                        self.i += 1;
                        break;
                    }
                }
                if self.at(TokKind::Eof) {
                    return err(self.line(), "unterminated type parameters");
                }
                self.i += 1;
            }
        }
        let mut bases = Vec::new();
        let mut keywords = Vec::new();
        if self.eat_op("(") {
            loop {
                if self.eat_op(")") {
                    break;
                }
                if self.at(TokKind::Ident)
                    && self.i + 1 < self.toks.len()
                    && self.toks[self.i + 1].text == "="
                {
                    self.i += 2;
                    let v = self.parse_expr()?;
                    keywords.push(v);
                } else {
                    bases.push(self.parse_expr()?);
                }
                if !self.eat_op(",") {
                    self.expect_op(")")?;
                    break;
                }
            }
        }
        self.expect_op(":")?;
        let body = self.parse_suite()?;
        Ok(self.add(
            NodeKind::ClassDef {
                name,
                bases,
                keywords,
                body,
                decorators,
            },
            line,
        ))
    }

    fn parse_block_after_colon(&mut self) -> PResult<Vec<NodeId>> {
        self.expect_op(":")?;
        self.parse_suite()
    }

    fn parse_if(&mut self) -> PResult<NodeId> {
        let line = self.line();
        self.i += 1;
        let test = self.parse_expr()?;
        let body = self.parse_block_after_colon()?;
        let orelse = if self.is_kw("elif") {
            vec![self.parse_elif()?]
        } else if self.eat_kw("else") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        Ok(self.add(NodeKind::If { test, body, orelse }, line))
    }

    fn parse_elif(&mut self) -> PResult<NodeId> {
        let line = self.line();
        self.i += 1;
        let test = self.parse_expr()?;
        let body = self.parse_block_after_colon()?;
        let orelse = if self.is_kw("elif") {
            vec![self.parse_elif()?]
        } else if self.eat_kw("else") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        Ok(self.add(NodeKind::If { test, body, orelse }, line))
    }

    fn parse_target(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut items = Vec::new();
        loop {
            if self.eat_op("*") {
                let v = self.parse_target_primary()?;
                let s = self.add(NodeKind::Starred { value: v }, line);
                items.push(s);
            } else {
                items.push(self.parse_target_primary()?);
            }
            if !self.eat_op(",") {
                break;
            }
            if self.is_kw("in") || self.is_op(":") || self.is_op("=") {
                break;
            }
        }
        if items.len() == 1 {
            Ok(items[0])
        } else {
            Ok(self.add(NodeKind::Tuple { elts: items }, line))
        }
    }

    fn parse_target_primary(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut expr = if self.at(TokKind::Ident) {
            let (name, nline) = self.expect_name()?;
            self.add(NodeKind::Name { id: name }, nline)
        } else if self.is_op("(") || self.is_op("[") {
            let open = if self.eat_op("(") {
                ")"
            } else {
                self.i += 1;
                "]"
            };
            let mut elts = Vec::new();
            loop {
                if self.eat_op(open) {
                    break;
                }
                elts.push(self.parse_target()?);
                if !self.eat_op(",") {
                    self.expect_op(open)?;
                    break;
                }
            }
            if open == ")" {
                self.add(NodeKind::Tuple { elts }, line)
            } else {
                self.add(NodeKind::List { elts }, line)
            }
        } else {
            return err(line, "expected assignment target");
        };
        loop {
            if self.eat_op(".") {
                let (attr, _) = self.expect_name()?;
                expr = self.add(NodeKind::Attribute { value: expr, attr }, line);
            } else if self.eat_op("[") {
                let slice = self.parse_subscript_expr()?;
                self.expect_op("]")?;
                expr = self.add(NodeKind::Subscript { value: expr, slice }, line);
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_for(&mut self, line: u32) -> PResult<NodeId> {
        let target = self.parse_target()?;
        if !self.eat_kw("in") {
            return err(self.line(), "expected in");
        }
        let iter = self.parse_or()?;
        let body = self.parse_block_after_colon()?;
        let orelse = if self.eat_kw("else") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        Ok(self.add(
            NodeKind::For {
                target,
                iter,
                body,
                orelse,
            },
            line,
        ))
    }

    fn parse_while(&mut self, line: u32) -> PResult<NodeId> {
        let test = self.parse_expr()?;
        let body = self.parse_block_after_colon()?;
        let orelse = if self.eat_kw("else") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        Ok(self.add(NodeKind::While { test, body, orelse }, line))
    }

    fn parse_with(&mut self, line: u32) -> PResult<NodeId> {
        let mut items = Vec::new();
        loop {
            let item_line = self.line();
            let ctx = self.parse_expr()?;
            let optional_vars = if self.eat_kw("as") {
                Some(self.parse_target_primary()?)
            } else {
                None
            };
            let item = self.add(
                NodeKind::WithItem {
                    context_expr: ctx,
                    optional_vars,
                },
                item_line,
            );
            items.push(item);
            if !self.eat_op(",") {
                break;
            }
        }
        let body = self.parse_block_after_colon()?;
        Ok(self.add(NodeKind::With { items, body }, line))
    }

    fn parse_try(&mut self, line: u32) -> PResult<NodeId> {
        self.expect_op(":")?;
        let body = self.parse_suite()?;
        let mut handlers = Vec::new();
        while self.eat_kw("except") {
            let hline = self.line();
            let type_ = if !self.at(TokKind::Op) || self.is_op("(") {
                if self.is_op(":") {
                    None
                } else {
                    Some(self.parse_expr()?)
                }
            } else {
                None
            };
            if self.eat_kw("as") {
                let _ = self.expect_name()?;
            }
            self.expect_op(":")?;
            let hbody = self.parse_suite()?;
            handlers.push(self.add(NodeKind::ExceptHandler { type_, body: hbody }, hline));
        }
        let orelse = if self.eat_kw("else") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        let finalbody = if self.eat_kw("finally") {
            self.parse_block_after_colon()?
        } else {
            Vec::new()
        };
        Ok(self.add(
            NodeKind::Try {
                body,
                handlers,
                orelse,
                finalbody,
            },
            line,
        ))
    }

    fn parse_expr_list(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let first = self.parse_test()?;
        if !self.is_op(",") {
            return Ok(first);
        }
        let mut elts = vec![first];
        while self.eat_op(",") {
            if self.at(TokKind::Newline)
                || self.at(TokKind::Eof)
                || self.is_op("=")
                || self.is_op(")")
                || self.is_op("]")
                || self.is_op("}")
                || self.is_op(";")
                || self.is_op(":")
            {
                break;
            }
            elts.push(self.parse_test()?);
        }
        if elts.len() == 1 {
            Ok(self.add(NodeKind::Tuple { elts }, line))
        } else {
            Ok(self.add(NodeKind::Tuple { elts }, line))
        }
    }

    fn parse_expr(&mut self) -> PResult<NodeId> {
        self.parse_test()
    }

    fn parse_test(&mut self) -> PResult<NodeId> {
        let line = self.line();
        if self.is_kw("lambda") {
            self.i += 1;
            let args_data;
            let args_node;
            if self.is_op(":") {
                args_data = ArgsData::default();
                args_node = self.add(
                    NodeKind::Arguments {
                        data: args_data.clone(),
                        order: Vec::new(),
                    },
                    line,
                );
            } else {
                // lambda parameters without parentheses: build a fake parse
                let mut params = Vec::new();
                loop {
                    if self.is_op(":") {
                        break;
                    }
                    let (name, nline) = self.expect_name()?;
                    let arg_node = self.add(NodeKind::Arg { annotation: None }, nline);
                    let default = if self.eat_op("=") {
                        Some(self.parse_test()?)
                    } else {
                        None
                    };
                    params.push((
                        ArgData {
                            name,
                            annotation: None,
                            arg_node: Some(arg_node),
                        },
                        default,
                    ));
                    if !self.eat_op(",") {
                        break;
                    }
                }
                let mut data = ArgsData::default();
                for (a, d) in &params {
                    data.args.push(a.clone());
                    if let Some(d) = d {
                        data.defaults.push(*d);
                    }
                }
                let order: Vec<NodeId> = params.iter().filter_map(|(a, _)| a.arg_node).collect();
                let mut order2 = order;
                for (_, d) in &params {
                    if let Some(d) = d {
                        order2.push(*d);
                    }
                }
                args_data = data.clone();
                args_node = self.add(
                    NodeKind::Arguments {
                        data,
                        order: order2,
                    },
                    line,
                );
            }
            let _ = args_data;
            self.expect_op(":")?;
            let body = self.parse_test()?;
            return Ok(self.add(
                NodeKind::Lambda {
                    args: ArgsData::default(),
                    args_node,
                    body,
                },
                line,
            ));
        }
        let body = self.parse_or()?;
        if self.is_kw("if") {
            self.i += 1;
            let test = self.parse_or()?;
            if !self.eat_kw("else") {
                return err(self.line(), "expected else");
            }
            let orelse = self.parse_test()?;
            return Ok(self.add(NodeKind::IfExp { test, body, orelse }, line));
        }
        Ok(body)
    }

    fn parse_or(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let first = self.parse_and()?;
        if !self.is_kw("or") {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat_kw("or") {
            values.push(self.parse_and()?);
        }
        Ok(self.add(NodeKind::BoolOp { values }, line))
    }

    fn parse_and(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let first = self.parse_not()?;
        if !self.is_kw("and") {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat_kw("and") {
            values.push(self.parse_not()?);
        }
        Ok(self.add(NodeKind::BoolOp { values }, line))
    }

    fn parse_not(&mut self) -> PResult<NodeId> {
        let line = self.line();
        if self.eat_kw("not") {
            let operand = self.parse_not()?;
            return Ok(self.add(
                NodeKind::UnaryOp {
                    op: UnOp::Not,
                    operand,
                },
                line,
            ));
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let left = self.parse_bitor()?;
        let mut ops = Vec::new();
        let mut comparators = Vec::new();
        loop {
            let op = if self.is_op("<") {
                self.i += 1;
                Some(CmpOp::Lt)
            } else if self.is_op("<=") {
                self.i += 1;
                Some(CmpOp::LtE)
            } else if self.is_op(">") {
                self.i += 1;
                Some(CmpOp::Gt)
            } else if self.is_op(">=") {
                self.i += 1;
                Some(CmpOp::GtE)
            } else if self.is_op("==") {
                self.i += 1;
                Some(CmpOp::Eq)
            } else if self.is_op("!=") {
                self.i += 1;
                Some(CmpOp::NotEq)
            } else if self.is_kw("in") {
                self.i += 1;
                Some(CmpOp::In)
            } else if self.is_kw("not")
                && self.i + 1 < self.toks.len()
                && self.toks[self.i + 1].text == "in"
            {
                self.i += 2;
                Some(CmpOp::NotIn)
            } else if self.is_kw("is") {
                self.i += 1;
                if self.eat_kw("not") {
                    Some(CmpOp::IsNot)
                } else {
                    Some(CmpOp::Is)
                }
            } else {
                None
            };
            let Some(op) = op else { break };
            let rhs = self.parse_bitor()?;
            ops.push(op);
            comparators.push(rhs);
        }
        if ops.is_empty() {
            Ok(left)
        } else {
            Ok(self.add(
                NodeKind::Compare {
                    left,
                    ops,
                    comparators,
                },
                line,
            ))
        }
    }

    fn parse_bitor(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_bitxor()?;
        while self.is_op("|") {
            self.i += 1;
            let right = self.parse_bitxor()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_bitxor(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_bitand()?;
        while self.is_op("^") {
            self.i += 1;
            let right = self.parse_bitand()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_bitand(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_shift()?;
        while self.is_op("&") {
            self.i += 1;
            let right = self.parse_shift()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_shift(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_arith()?;
        while self.is_op("<<") || self.is_op(">>") {
            self.i += 1;
            let right = self.parse_arith()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_arith(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_term()?;
        while self.is_op("+") || self.is_op("-") {
            let add = self.is_op("+");
            self.i += 1;
            let right = self.parse_term()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: if add { BinOp::Add } else { BinOp::Other },
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_term(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut left = self.parse_factor()?;
        while self.is_op("*")
            || self.is_op("/")
            || self.is_op("//")
            || self.is_op("%")
            || self.is_op("@")
        {
            self.i += 1;
            let right = self.parse_factor()?;
            left = self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            );
        }
        Ok(left)
    }
    fn parse_factor(&mut self) -> PResult<NodeId> {
        let line = self.line();
        if self.is_op("+") || self.is_op("-") || self.is_op("~") {
            self.i += 1;
            let operand = self.parse_factor()?;
            return Ok(self.add(
                NodeKind::UnaryOp {
                    op: UnOp::Other,
                    operand,
                },
                line,
            ));
        }
        if self.is_kw("await") {
            self.i += 1;
            let value = self.parse_factor()?;
            return Ok(self.add(NodeKind::Await { value }, line));
        }
        self.parse_power()
    }
    fn parse_power(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let left = self.parse_postfix()?;
        if self.eat_op("**") {
            let right = self.parse_factor()?;
            return Ok(self.add(
                NodeKind::BinOp {
                    left,
                    op: BinOp::Other,
                    right,
                },
                line,
            ));
        }
        Ok(left)
    }

    fn parse_postfix(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut expr = self.parse_atom()?;
        loop {
            if self.eat_op(".") {
                let (attr, _) = self.expect_name()?;
                expr = self.add(NodeKind::Attribute { value: expr, attr }, line);
            } else if self.eat_op("(") {
                let mut args = Vec::new();
                let mut keywords = Vec::new();
                loop {
                    if self.eat_op(")") {
                        break;
                    }
                    if self.eat_op("**") {
                        let v = self.parse_test()?;
                        keywords.push((None, v));
                    } else if self.eat_op("*") {
                        let v = self.parse_test()?;
                        args.push(self.add(NodeKind::Starred { value: v }, line));
                    } else if self.at(TokKind::Ident)
                        && self.i + 1 < self.toks.len()
                        && self.toks[self.i + 1].kind == TokKind::Op
                        && self.toks[self.i + 1].text == "="
                    {
                        let name = self.tok().text.clone();
                        self.i += 2;
                        let v = self.parse_test()?;
                        keywords.push((Some(name), v));
                    } else {
                        // generator expression inside call?
                        args.push(self.parse_test()?);
                    }
                    if !self.eat_op(",") {
                        self.expect_op(")")?;
                        break;
                    }
                }
                expr = self.add(
                    NodeKind::Call {
                        func: expr,
                        args,
                        keywords,
                    },
                    line,
                );
            } else if self.eat_op("[") {
                let slice = self.parse_subscript_expr()?;
                self.expect_op("]")?;
                expr = self.add(NodeKind::Subscript { value: expr, slice }, line);
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_subscript_expr(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let mut parts = Vec::new();
        loop {
            if self.is_op("]") {
                break;
            }
            let item = self.parse_slice_item()?;
            parts.push(item);
            if !self.eat_op(",") {
                break;
            }
        }
        if parts.len() == 1 {
            Ok(parts[0])
        } else {
            Ok(self.add(NodeKind::Tuple { elts: parts }, line))
        }
    }

    fn parse_slice_item(&mut self) -> PResult<NodeId> {
        let line = self.line();
        let lower = if self.is_op(":") {
            None
        } else {
            Some(self.parse_test()?)
        };
        if self.eat_op(":") {
            let upper = if self.is_op(":") || self.is_op(",") || self.is_op("]") {
                None
            } else {
                Some(self.parse_test()?)
            };
            let step = if self.eat_op(":") {
                if self.is_op(",") || self.is_op("]") {
                    None
                } else {
                    Some(self.parse_test()?)
                }
            } else {
                None
            };
            return Ok(self.add(NodeKind::Slice { lower, upper, step }, line));
        }
        lower.ok_or_else(|| ParseError {
            line,
            message: "empty slice".into(),
        })
    }

    fn parse_atom(&mut self) -> PResult<NodeId> {
        let line = self.line();
        if self.at(TokKind::Ident) {
            let text = self.tok().text.clone();
            if text == "True" {
                self.i += 1;
                return Ok(self.add(NodeKind::Constant(Const::Bool(true)), line));
            }
            if text == "False" {
                self.i += 1;
                return Ok(self.add(NodeKind::Constant(Const::Bool(false)), line));
            }
            if text == "None" {
                self.i += 1;
                return Ok(self.add(NodeKind::Constant(Const::None), line));
            }
            let text2 = text.clone();
            self.i += 1;
            return Ok(self.add(NodeKind::Name { id: text2 }, line));
        }
        if self.at(TokKind::Number) {
            let text = self.tok().text.clone();
            self.i += 1;
            let cleaned: String = text.chars().filter(|c| *c != '_').collect();
            if cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E') {
                let v = cleaned
                    .trim_end_matches(['j', 'J'])
                    .parse::<f64>()
                    .unwrap_or(0.0);
                return Ok(self.add(NodeKind::Constant(Const::Float(v)), line));
            }
            if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
                let v = i128::from_str_radix(&cleaned[2..], 16).unwrap_or(0);
                return Ok(self.add(NodeKind::Constant(Const::Int(v)), line));
            }
            if cleaned.starts_with("0o") || cleaned.starts_with("0O") {
                let v = i128::from_str_radix(&cleaned[2..], 8).unwrap_or(0);
                return Ok(self.add(NodeKind::Constant(Const::Int(v)), line));
            }
            if cleaned.starts_with("0b") || cleaned.starts_with("0B") {
                let v = i128::from_str_radix(&cleaned[2..], 2).unwrap_or(0);
                return Ok(self.add(NodeKind::Constant(Const::Int(v)), line));
            }
            if let Ok(v) = cleaned.parse::<i128>() {
                return Ok(self.add(NodeKind::Constant(Const::Int(v)), line));
            }
            return Ok(self.add(NodeKind::Constant(Const::None), line));
        }
        if self.at(TokKind::String) {
            let mut tokens = Vec::new();
            while self.at(TokKind::String) {
                tokens.push(self.tok().clone());
                self.i += 1;
            }
            return self.build_string(tokens, line);
        }
        if self.eat_op("...") {
            return Ok(self.add(NodeKind::Constant(Const::Ellipsis), line));
        }
        if self.eat_op("(") {
            if self.eat_op(")") {
                return Ok(self.add(NodeKind::Tuple { elts: Vec::new() }, line));
            }
            let first = if self.is_kw("yield") {
                self.i += 1;
                let value = if self.is_op(")") {
                    None
                } else {
                    Some(self.parse_expr_list()?)
                };
                self.add(NodeKind::Yield { value }, line)
            } else {
                self.parse_test()?
            };
            if self.eat_op(",") {
                let mut elts = vec![first];
                loop {
                    if self.eat_op(")") {
                        break;
                    }
                    elts.push(self.parse_test()?);
                    if !self.eat_op(",") {
                        self.expect_op(")")?;
                        break;
                    }
                }
                return Ok(self.add(NodeKind::Tuple { elts }, line));
            }
            self.expect_op(")")?;
            return Ok(first);
        }
        if self.eat_op("[") {
            let mut elts = Vec::new();
            if !self.eat_op("]") {
                let first = self.parse_test()?;
                if self.is_kw("for") {
                    let generators = self.parse_comprehensions()?;
                    self.expect_op("]")?;
                    return Ok(self.add(
                        NodeKind::ListComp {
                            elt: first,
                            generators,
                        },
                        line,
                    ));
                }
                elts.push(first);
                while self.eat_op(",") {
                    if self.eat_op("]") {
                        return Ok(self.add(NodeKind::List { elts }, line));
                    }
                    let elt = self.parse_test()?;
                    if self.is_kw("for") {
                        let generators = self.parse_comprehensions()?;
                        self.expect_op("]")?;
                        return Ok(self.add(NodeKind::ListComp { elt, generators }, line));
                    }
                    elts.push(elt);
                }
                self.expect_op("]")?;
            }
            return Ok(self.add(NodeKind::List { elts }, line));
        }
        if self.eat_op("{") {
            if self.eat_op("}") {
                return Ok(self.add(
                    NodeKind::Dict {
                        keys: Vec::new(),
                        values: Vec::new(),
                    },
                    line,
                ));
            }
            if self.eat_op("**") {
                let v = self.parse_test()?;
                let mut keys = vec![None];
                let mut values = vec![v];
                while self.eat_op(",") {
                    if self.eat_op("}") {
                        return Ok(self.add(NodeKind::Dict { keys, values }, line));
                    }
                    if self.eat_op("**") {
                        keys.push(None);
                        values.push(self.parse_test()?);
                    } else {
                        keys.push(Some(self.parse_test()?));
                        self.expect_op(":")?;
                        values.push(self.parse_test()?);
                    }
                }
                self.expect_op("}")?;
                return Ok(self.add(NodeKind::Dict { keys, values }, line));
            }
            let first = self.parse_test()?;
            if self.eat_op(":") {
                let first_val = self.parse_test()?;
                if self.is_kw("for") {
                    let generators = self.parse_comprehensions()?;
                    self.expect_op("}")?;
                    return Ok(self.add(
                        NodeKind::DictComp {
                            key: first,
                            value: first_val,
                            generators,
                        },
                        line,
                    ));
                }
                let mut keys = vec![Some(first)];
                let mut values = vec![first_val];
                while self.eat_op(",") {
                    if self.eat_op("}") {
                        return Ok(self.add(NodeKind::Dict { keys, values }, line));
                    }
                    if self.eat_op("**") {
                        keys.push(None);
                        values.push(self.parse_test()?);
                    } else {
                        keys.push(Some(self.parse_test()?));
                        self.expect_op(":")?;
                        values.push(self.parse_test()?);
                    }
                }
                self.expect_op("}")?;
                return Ok(self.add(NodeKind::Dict { keys, values }, line));
            }
            if self.is_kw("for") {
                let generators = self.parse_comprehensions()?;
                self.expect_op("}")?;
                return Ok(self.add(
                    NodeKind::SetComp {
                        elt: first,
                        generators,
                    },
                    line,
                ));
            }
            let mut elts = vec![first];
            while self.eat_op(",") {
                if self.eat_op("}") {
                    return Ok(self.add(NodeKind::Set { elts }, line));
                }
                elts.push(self.parse_test()?);
            }
            self.expect_op("}")?;
            return Ok(self.add(NodeKind::Set { elts }, line));
        }
        err(line, "invalid syntax")
    }

    fn parse_comprehensions(&mut self) -> PResult<Vec<NodeId>> {
        let mut gens = Vec::new();
        while self.eat_kw("for") {
            let line = self.line();
            let target = self.parse_target()?;
            if !self.eat_kw("in") {
                return err(self.line(), "expected in");
            }
            let iter = self.parse_or()?;
            let mut ifs = Vec::new();
            while self.eat_kw("if") {
                ifs.push(self.parse_or()?);
            }
            gens.push(self.add(NodeKind::Comprehension { target, iter, ifs }, line));
        }
        Ok(gens)
    }

    fn build_string(&mut self, tokens: Vec<Token>, line: u32) -> PResult<NodeId> {
        let any_f = tokens
            .iter()
            .any(|t| t.str_tok.as_ref().is_some_and(|s| s.fstring));
        if !any_f {
            let mut text = String::new();
            let mut bytes: Option<Vec<u8>> = None;
            for t in &tokens {
                if let Some(st) = &t.str_tok {
                    if st.bytes {
                        let decoded = if st.raw {
                            st.content.clone()
                        } else {
                            decode_escapes(&st.content, true)
                        };
                        bytes
                            .get_or_insert_with(Vec::new)
                            .extend_from_slice(decoded.as_bytes());
                    } else if st.raw {
                        text.push_str(&st.content);
                    } else {
                        text.push_str(&decode_escapes(&st.content, false));
                    }
                }
            }
            if let Some(b) = bytes {
                return Ok(self.add(NodeKind::Constant(Const::Bytes(b)), line));
            }
            return Ok(self.add(NodeKind::Constant(Const::Str(text)), line));
        }
        let mut values = Vec::new();
        for t in tokens {
            let Some(st) = &t.str_tok else { continue };
            if !st.fstring {
                let text = if st.raw {
                    st.content.clone()
                } else {
                    decode_escapes(&st.content, false)
                };
                if !text.is_empty() {
                    values.push(self.add(NodeKind::Constant(Const::Str(text)), t.line));
                }
                continue;
            }
            self.parse_fstring_values(&st.content, st.raw, t.line, &mut values)?;
        }
        Ok(self.add(NodeKind::JoinedStr { values }, line))
    }

    fn parse_fstring_values(
        &mut self,
        content: &str,
        raw: bool,
        line: u32,
        out: &mut Vec<NodeId>,
    ) -> PResult<()> {
        let chars: Vec<char> = content.chars().collect();
        let n = chars.len();
        let mut i = 0usize;
        let mut lit = String::new();
        let flush_lit = |arena: &mut Arena, lit: &mut String, out: &mut Vec<NodeId>| {
            if !lit.is_empty() {
                let text = if raw {
                    std::mem::take(lit)
                } else {
                    decode_escapes(&std::mem::take(lit), false)
                };
                let id = arena.add(NodeKind::Constant(Const::Str(text)), line);
                out.push(id);
            }
        };
        while i < n {
            let c = chars[i];
            if c == '{' {
                if i + 1 < n && chars[i + 1] == '{' {
                    lit.push('{');
                    i += 2;
                    continue;
                }
                flush_lit(&mut self.arena, &mut lit, out);
                let mut j = i + 1;
                let mut depth = 0i32;
                let mut in_str: Option<char> = None;
                let mut expr_end = None;
                let mut fmt_start: Option<usize> = None;
                let mut conversion: Option<char> = None;
                while j < n {
                    let ch = chars[j];
                    if let Some(q) = in_str {
                        if ch == '\\' {
                            j += 2;
                            continue;
                        }
                        if ch == q {
                            in_str = None;
                        }
                        j += 1;
                        continue;
                    }
                    match ch {
                        '\'' | '"' => {
                            in_str = Some(ch);
                            j += 1;
                        }
                        '(' | '[' | '{' => {
                            depth += 1;
                            j += 1;
                        }
                        ')' | ']' => {
                            depth -= 1;
                            j += 1;
                        }
                        '}' => {
                            if depth == 0 {
                                expr_end = Some(j);
                                break;
                            }
                            depth -= 1;
                            j += 1;
                        }
                        '!' if depth == 0
                            && j + 1 < n
                            && matches!(chars[j + 1], 'r' | 's' | 'a')
                            && j + 2 < n
                            && chars[j + 2] == '}' =>
                        {
                            conversion = Some(chars[j + 1]);
                            j += 2;
                        }
                        ':' if depth == 0 && fmt_start.is_none() => {
                            fmt_start = Some(j);
                            j += 1;
                            // scan format spec until closing }
                            let mut fdepth = 0i32;
                            while j < n {
                                if chars[j] == '{' {
                                    fdepth += 1;
                                } else if chars[j] == '}' {
                                    if fdepth == 0 {
                                        break;
                                    }
                                    fdepth -= 1;
                                }
                                j += 1;
                            }
                            if j < n && chars[j] == '}' {
                                j += 1;
                            }
                            expr_end = Some(j);
                            break;
                        }
                        _ => {
                            j += 1;
                        }
                    }
                }
                let Some(end) = expr_end else {
                    return err(line, "f-string: expecting '}'");
                };
                let (expr_text, fmt_text) = if let Some(fs) = fmt_start {
                    let fmt_part_end = end.saturating_sub(1);
                    (
                        chars[i + 1..fs].iter().collect::<String>(),
                        Some(chars[fs + 1..fmt_part_end].iter().collect::<String>()),
                    )
                } else {
                    let mut ee = end;
                    if conversion.is_some() {
                        ee = ee.saturating_sub(2);
                    }
                    (chars[i + 1..ee].iter().collect::<String>(), None)
                };
                let mut sub_toks = tokenize(&expr_text)?;
                if sub_toks.last().map(|t| t.kind.clone()) == Some(TokKind::Eof) {
                    sub_toks.pop();
                }
                if sub_toks.last().map(|t| t.kind.clone()) == Some(TokKind::Newline) {
                    sub_toks.pop();
                }
                sub_toks.push(Token {
                    kind: TokKind::Eof,
                    text: String::new(),
                    line,
                    str_tok: None,
                });
                let mut sub_parser = Parser {
                    toks: sub_toks,
                    i: 0,
                    arena: std::mem::take(&mut self.arena),
                };
                let expr = match sub_parser.parse_expr() {
                    Ok(e) => e,
                    Err(e) => {
                        self.arena = sub_parser.arena;
                        return Err(e);
                    }
                };
                self.arena = sub_parser.arena;
                let format_spec = if let Some(fmt) = fmt_text {
                    let mut parts = Vec::new();
                    self.parse_fstring_values(&fmt, raw, line, &mut parts)?;
                    let fs_node = self.add(NodeKind::JoinedStr { values: parts }, line);
                    Some(fs_node)
                } else {
                    None
                };
                let fv = self.add(
                    NodeKind::FormattedValue {
                        value: expr,
                        format_spec,
                    },
                    line,
                );
                out.push(fv);
                i = end;
                continue;
            }
            if c == '}' && i + 1 < n && chars[i + 1] == '}' {
                lit.push('}');
                i += 2;
                continue;
            }
            lit.push(c);
            i += 1;
        }
        flush_lit(&mut self.arena, &mut lit, out);
        Ok(())
    }
}

/// Parse Python source into an arena and module root node.
pub fn parse_python(source: &str) -> PResult<(Arena, NodeId)> {
    let toks = tokenize(source)?;
    let mut parser = Parser {
        toks,
        i: 0,
        arena: Arena::default(),
    };
    let root = parser.parse_module()?;
    Ok((parser.arena, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_models_fixture_subset() {
        let src = "from django.db import models\nclass Reference(models.Model):\n    ref = models.EmailField()\n    class Meta:\n        db_table = \"candidate_references\"\n";
        let (arena, root) = parse_python(src).unwrap();
        assert!(!arena.walk(root).is_empty());
    }

    #[test]
    fn parses_repository_python_fixtures() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let files = [
            "tests/fixtures/discover/models.py",
            "benchmark/hireflow/app/config.py",
            "benchmark/hireflow/app/integrations/cv_parser.py",
            "benchmark/hireflow/app/integrations/http_client.py",
            "benchmark/hireflow/app/integrations/mailer.py",
            "benchmark/hireflow/app/integrations/webhook.py",
            "benchmark/hireflow/app/jobs/cleanup.py",
            "benchmark/hireflow/app/review_queue.py",
            "benchmark/hireflow/app/screening.py",
        ];
        for f in files {
            let src = std::fs::read_to_string(root.join(f)).unwrap();
            if let Err(e) = parse_python(&src) {
                panic!("{f}: {e:?}");
            }
        }
    }

    #[test]
    fn parses_fstring_and_calls() {
        let src = "def f(x):\n    return requests.post(f\"https://{x}/a\", json={\"a\": x})\n";
        let (arena, root) = parse_python(src).unwrap();
        let has_call = arena
            .walk(root)
            .iter()
            .any(|id| matches!(arena.kind(*id), NodeKind::Call { .. }));
        assert!(has_call);
    }
}
