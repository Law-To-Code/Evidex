//! Port of `src/evidex/discover/readers/hcl.py`.

use std::fmt;

use serde_json::Value;
use yaml_rs::py::{py_float, py_repr_str};

#[derive(Debug, Clone)]
pub struct HclError(pub String);

impl fmt::Display for HclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HclError {}

#[derive(Clone, Debug, PartialEq)]
pub enum HValue {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    List(Vec<HValue>),
    Object(Vec<(String, HValue)>),
    Expr(String),
    Blocks(Vec<Block>),
}

impl HValue {
    pub fn get(&self, key: &str) -> Option<&HValue> {
        match self {
            HValue::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn is_some_nonnull(&self) -> bool {
        !matches!(self, HValue::Null)
    }

    pub fn py_str(&self) -> String {
        match self {
            HValue::Null => "None".to_string(),
            HValue::Bool(true) => "True".to_string(),
            HValue::Bool(false) => "False".to_string(),
            HValue::Int(n) => n.to_string(),
            HValue::Float(f) => py_float(*f),
            HValue::Str(s) => s.clone(),
            HValue::Expr(s) => s.clone(),
            HValue::List(_) | HValue::Object(_) | HValue::Blocks(_) => self.py_repr(),
        }
    }

    pub fn py_repr(&self) -> String {
        match self {
            HValue::Null => "None".to_string(),
            HValue::Bool(true) => "True".to_string(),
            HValue::Bool(false) => "False".to_string(),
            HValue::Int(n) => n.to_string(),
            HValue::Float(f) => py_float(*f),
            HValue::Str(s) => py_repr_str(s),
            HValue::Expr(s) => format!("Expr(text={})", py_repr_str(s)),
            HValue::List(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(HValue::py_repr)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            HValue::Object(pairs) => format!(
                "{{{}}}",
                pairs
                    .iter()
                    .map(|(k, v)| format!("{}: {}", py_repr_str(k), v.py_repr()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            HValue::Blocks(blocks) => format!(
                "[{}]",
                blocks
                    .iter()
                    .map(Block::py_repr)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            HValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            HValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            HValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub type_: String,
    pub labels: Vec<String>,
    pub line: u32,
    pub attrs: Vec<(String, HValue)>,
    pub blocks: Vec<Block>,
}

impl Block {
    pub fn get(&self, key: &str) -> Option<&HValue> {
        self.attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn children(&self, type_: &str) -> Vec<&Block> {
        self.blocks.iter().filter(|b| b.type_ == type_).collect()
    }

    fn py_repr(&self) -> String {
        let attrs = self
            .attrs
            .iter()
            .map(|(k, v)| format!("{}: {}", py_repr_str(k), v.py_repr()))
            .collect::<Vec<_>>()
            .join(", ");
        let labels = self
            .labels
            .iter()
            .map(|s| py_repr_str(s))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "Block(type={}, labels=[{}], line={}, attrs={{{}}}, blocks=[{}])",
            py_repr_str(&self.type_),
            labels,
            self.line,
            attrs,
            self.blocks
                .iter()
                .map(Block::py_repr)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Nl,
    Eof,
    String,
    Number,
    Ident,
    Punct,
}

#[derive(Clone, Debug)]
struct Token {
    kind: Kind,
    val: Option<String>,
    line: u32,
}

fn merge_attrs(attrs: &mut Vec<(String, HValue)>, key: String, value: HValue) {
    if let Some(existing) = attrs.iter_mut().find(|(k, _)| *k == key) {
        existing.1 = value;
    } else {
        attrs.push((key, value));
    }
}

fn unescape(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let mapped = match chars[i + 1] {
                '\\' => Some('\\'),
                '"' => Some('"'),
                'n' => Some('\n'),
                't' => Some('\t'),
                'r' => Some('\r'),
                _ => None,
            };
            if let Some(c) = mapped {
                out.push(c);
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn tokenize(text: &str) -> Result<Vec<Token>, HclError> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let starts = |i: usize, pat: &str| -> bool {
        let p: Vec<char> = pat.chars().collect();
        i + p.len() <= n && chars[i..i + p.len()] == p[..]
    };
    while i < n {
        let ch = chars[i];
        if ch == '"' {
            let mut j = i + 1;
            let mut depth = 0i32;
            let mut buf = String::new();
            while j < n {
                let c = chars[j];
                if c == '\\' && j + 1 < n {
                    buf.push(c);
                    buf.push(chars[j + 1]);
                    j += 2;
                    continue;
                }
                if c == '$' && j + 1 < n && chars[j + 1] == '{' {
                    depth += 1;
                    buf.push_str("${");
                    j += 2;
                    continue;
                }
                if c == '}' && depth > 0 {
                    depth -= 1;
                } else if c == '"' && depth == 0 {
                    break;
                } else if c == '\n' && depth == 0 {
                    return Err(HclError(format!("line {line}: unterminated string")));
                }
                buf.push(c);
                j += 1;
            }
            let raw = buf;
            out.push(Token {
                kind: Kind::String,
                val: Some(unescape(&raw)),
                line,
            });
            line += raw.chars().filter(|c| *c == '\n').count() as u32;
            i = j + 1;
            continue;
        }
        // ws
        if matches!(ch, ' ' | '\t' | '\r') {
            while i < n && matches!(chars[i], ' ' | '\t' | '\r') {
                i += 1;
            }
            continue;
        }
        // comments
        if ch == '#' || (ch == '/' && i + 1 < n && chars[i + 1] == '/') {
            let mut j = i;
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            i = j;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            let mut j = i + 2;
            let mut found = None;
            while j + 1 < n {
                if chars[j] == '*' && chars[j + 1] == '/' {
                    found = Some(j + 2);
                    break;
                }
                j += 1;
            }
            if let Some(end) = found {
                line += chars[i..end].iter().filter(|c| **c == '\n').count() as u32;
                i = end;
                continue;
            }
        }
        if ch == '\n' {
            out.push(Token {
                kind: Kind::Nl,
                val: None,
                line,
            });
            line += 1;
            i += 1;
            continue;
        }
        // heredoc: <<-?tag[ \t]*\n
        if ch == '<' && i + 1 < n && chars[i + 1] == '<' {
            let mut p = i + 2;
            if p < n && chars[p] == '-' {
                p += 1;
            }
            let tag_start = p;
            if p < n && (chars[p].is_ascii_alphabetic() || chars[p] == '_') {
                p += 1;
                while p < n && (chars[p].is_ascii_alphanumeric() || chars[p] == '_') {
                    p += 1;
                }
                let tag: String = chars[tag_start..p].iter().collect();
                while p < n && matches!(chars[p], ' ' | '\t') {
                    p += 1;
                }
                if p < n && chars[p] == '\n' {
                    let body_start = p + 1;
                    // search ^[ \t]*tag[ \t]*$ (MULTILINE)
                    let mut em_start = None;
                    let mut em_end = None;
                    let mut pos = body_start;
                    while pos <= n {
                        let line_start = pos;
                        let mut q = pos;
                        while q < n && matches!(chars[q], ' ' | '\t') {
                            q += 1;
                        }
                        let tag_ok = q + tag.len() <= n
                            && chars[q..q + tag.len()] == tag.chars().collect::<Vec<_>>()[..];
                        if tag_ok {
                            let mut r = q + tag.len();
                            while r < n && matches!(chars[r], ' ' | '\t') {
                                r += 1;
                            }
                            if r == n || chars[r] == '\n' {
                                em_start = Some(line_start);
                                em_end = Some(r);
                                break;
                            }
                        }
                        // next line
                        match chars[pos..].iter().position(|c| *c == '\n') {
                            Some(rel) => pos = pos + rel + 1,
                            None => break,
                        }
                    }
                    let (Some(es), Some(ee)) = (em_start, em_end) else {
                        return Err(HclError(format!("line {line}: heredoc {tag} never ends")));
                    };
                    let body: String = chars[body_start..es].iter().collect();
                    out.push(Token {
                        kind: Kind::String,
                        val: Some(body.clone()),
                        line,
                    });
                    line += 1 + body.chars().filter(|c| *c == '\n').count() as u32;
                    i = ee;
                    continue;
                }
            }
        }
        // number
        {
            let mut p = i;
            if p < n && chars[p] == '-' {
                p += 1;
            }
            let ds = p;
            while p < n && chars[p].is_ascii_digit() {
                p += 1;
            }
            if p > ds {
                let mut q = p;
                if q + 1 < n && chars[q] == '.' && chars[q + 1].is_ascii_digit() {
                    q += 1;
                    while q < n && chars[q].is_ascii_digit() {
                        q += 1;
                    }
                }
                if q < n && matches!(chars[q], 'e' | 'E') {
                    let mut r = q + 1;
                    if r < n && matches!(chars[r], '+' | '-') {
                        r += 1;
                    }
                    let es = r;
                    while r < n && chars[r].is_ascii_digit() {
                        r += 1;
                    }
                    if r > es {
                        q = r;
                    }
                }
                let val: String = chars[i..q].iter().collect();
                out.push(Token {
                    kind: Kind::Number,
                    val: Some(val),
                    line,
                });
                i = q;
                continue;
            }
        }
        // ident
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut p = i + 1;
            while p < n && (chars[p].is_ascii_alphanumeric() || chars[p] == '_' || chars[p] == '-')
            {
                p += 1;
            }
            let val: String = chars[i..p].iter().collect();
            out.push(Token {
                kind: Kind::Ident,
                val: Some(val),
                line,
            });
            i = p;
            continue;
        }
        // punct
        let puncts = [
            "==", "!=", "<=", ">=", "&&", "||", "=>", "...", "{", "}", "[", "]", "(", ")", "=",
            ",", ":", ".", "?", "!", "<", ">", "+", "-", "*", "/", "%",
        ];
        if let Some(p) = puncts.iter().find(|p| starts(i, p)) {
            out.push(Token {
                kind: Kind::Punct,
                val: Some((*p).to_string()),
                line,
            });
            i += p.chars().count();
            continue;
        }
        return Err(HclError(format!(
            "line {line}: unexpected character {}",
            py_repr_str(&ch.to_string())
        )));
    }
    out.push(Token {
        kind: Kind::Eof,
        val: None,
        line,
    });
    Ok(out)
}

const MAX_DEPTH: u32 = 64;

struct Parser {
    toks: Vec<Token>,
    i: usize,
    depth: u32,
}

impl Parser {
    fn peek(&self, skip_nl: bool) -> &Token {
        let mut j = self.i;
        while skip_nl && self.toks[j].kind == Kind::Nl {
            j += 1;
        }
        &self.toks[j]
    }

    fn take(&mut self) -> Token {
        let t = self.toks[self.i].clone();
        self.i += 1;
        t
    }

    fn skip_nl(&mut self) {
        while self.toks[self.i].kind == Kind::Nl {
            self.i += 1;
        }
    }

    fn body(
        &mut self,
        closing: Option<&str>,
    ) -> Result<(Vec<(String, HValue)>, Vec<Block>), HclError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.depth -= 1;
            return Err(HclError("nesting is too deep".into()));
        }
        let result = self._body(closing);
        self.depth -= 1;
        result
    }

    fn _body(
        &mut self,
        closing: Option<&str>,
    ) -> Result<(Vec<(String, HValue)>, Vec<Block>), HclError> {
        let mut attrs: Vec<(String, HValue)> = Vec::new();
        let mut blocks: Vec<Block> = Vec::new();
        loop {
            self.skip_nl();
            let tok = self.peek(false).clone();
            if tok.kind == Kind::Eof {
                if let Some(c) = closing {
                    return Err(HclError(format!("line {}: missing {c}", tok.line)));
                }
                return Ok((attrs, blocks));
            }
            if tok.kind == Kind::Punct && tok.val.as_deref() == closing {
                self.take();
                return Ok((attrs, blocks));
            }
            if tok.kind == Kind::Punct && tok.val.as_deref() == Some(",") {
                self.take();
                continue;
            }
            if !matches!(tok.kind, Kind::Ident | Kind::String) {
                let val = tok.val.clone().unwrap_or_else(|| "None".into());
                return Err(HclError(format!(
                    "line {}: expected a name, got {}",
                    tok.line,
                    py_repr_str(&val)
                )));
            }
            self.take();
            let name = tok.val.clone().unwrap_or_default();
            let line = tok.line;
            let nk = self.peek(false).clone();
            if nk.kind == Kind::Punct && matches!(nk.val.as_deref(), Some("=") | Some(":")) {
                self.take();
                let value = self.expr()?;
                merge_attrs(&mut attrs, name, value);
                continue;
            }
            let mut labels: Vec<String> = Vec::new();
            while matches!(self.peek(false).kind, Kind::String | Kind::Ident) {
                labels.push(self.take().val.unwrap_or_default());
            }
            let open = self.take();
            if !(open.kind == Kind::Punct && open.val.as_deref() == Some("{")) {
                return Err(HclError(format!(
                    "line {}: expected {{ after block {name}",
                    open.line
                )));
            }
            let (b_attrs, b_blocks) = self.body(Some("}"))?;
            blocks.push(Block {
                type_: name,
                labels,
                line,
                attrs: b_attrs,
                blocks: b_blocks,
            });
        }
    }

    fn expr(&mut self) -> Result<HValue, HclError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.depth -= 1;
            return Err(HclError("nesting is too deep".into()));
        }
        let result = self._expr();
        self.depth -= 1;
        result
    }

    fn _expr(&mut self) -> Result<HValue, HclError> {
        self.skip_nl();
        let tok = self.peek(false).clone();
        if tok.kind == Kind::Punct && tok.val.as_deref() == Some("[") {
            self.take();
            let mut items = Vec::new();
            loop {
                self.skip_nl();
                if self.peek(false).val.as_deref() == Some("]") {
                    self.take();
                    break;
                }
                items.push(self.expr()?);
                self.skip_nl();
                if self.peek(false).val.as_deref() == Some(",") {
                    self.take();
                }
            }
            return self.rest(HValue::List(items));
        }
        if tok.kind == Kind::Punct && tok.val.as_deref() == Some("{") {
            self.take();
            let (attrs, blocks) = self.body(Some("}"))?;
            if blocks.is_empty() {
                return self.rest(HValue::Object(attrs));
            }
            let mut merged = attrs;
            merged.push(("_blocks".into(), HValue::Blocks(blocks)));
            return self.rest(HValue::Object(merged));
        }
        if tok.kind == Kind::String {
            self.take();
            return self.rest(HValue::Str(tok.val.unwrap_or_default()));
        }
        if tok.kind == Kind::Number {
            self.take();
            let raw = tok.val.unwrap_or_default();
            let value = if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                HValue::Float(
                    raw.parse::<f64>()
                        .map_err(|_| HclError(format!("line {}: bad number {raw}", tok.line)))?,
                )
            } else {
                HValue::Int(
                    raw.parse::<i128>()
                        .map_err(|_| HclError(format!("line {}: bad number {raw}", tok.line)))?,
                )
            };
            return self.rest(value);
        }
        if tok.kind == Kind::Ident {
            match tok.val.as_deref() {
                Some("true") => {
                    self.take();
                    return self.rest(HValue::Bool(true));
                }
                Some("false") => {
                    self.take();
                    return self.rest(HValue::Bool(false));
                }
                Some("null") => {
                    self.take();
                    return self.rest(HValue::Null);
                }
                _ => {}
            }
        }
        let raw = self.raw();
        Ok(HValue::Expr(raw))
    }

    fn rest(&mut self, value: HValue) -> Result<HValue, HclError> {
        let tok = self.peek(false).clone();
        if tok.kind == Kind::Nl
            || tok.kind == Kind::Eof
            || (tok.kind == Kind::Punct
                && matches!(
                    tok.val.as_deref(),
                    Some(",") | Some("]") | Some("}") | Some(")")
                ))
        {
            return Ok(value);
        }
        let raw = self.raw();
        Ok(HValue::Expr(format!("{} {}", value.py_repr(), raw)))
    }

    fn raw(&mut self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut depth = 0i32;
        loop {
            let tok = self.peek(false).clone();
            if tok.kind == Kind::Eof {
                break;
            }
            if depth == 0
                && (tok.kind == Kind::Nl
                    || (tok.kind == Kind::Punct
                        && matches!(
                            tok.val.as_deref(),
                            Some(",") | Some("]") | Some("}") | Some(")")
                        )))
            {
                break;
            }
            let taken = self.take();
            if taken.kind == Kind::Nl {
                continue;
            }
            if taken.kind == Kind::Punct {
                match taken.val.as_deref() {
                    Some("(") | Some("[") | Some("{") => depth += 1,
                    Some(")") | Some("]") | Some("}") => depth -= 1,
                    _ => {}
                }
            }
            if taken.kind == Kind::String {
                parts.push(format!("\"{}\"", taken.val.unwrap_or_default()));
            } else {
                parts.push(taken.val.unwrap_or_default());
            }
        }
        let joined = parts.join(" ");
        joined
            .replace(" . ", ".")
            .replace(" (", "(")
            .replace("( ", "(")
            .replace(" )", ")")
    }
}

pub fn parse_hcl(text: &str) -> Result<Vec<Block>, HclError> {
    let toks = tokenize(text)?;
    let mut parser = Parser {
        toks,
        i: 0,
        depth: 0,
    };
    let (_, blocks) = parser.body(None)?;
    Ok(blocks)
}

/// Convenience for callers that want the Python-ish str(value).
pub fn hvalue_py_str(value: Option<&HValue>) -> String {
    match value {
        Some(v) => v.py_str(),
        None => "None".to_string(),
    }
}

pub fn value_to_json(v: &HValue) -> Value {
    match v {
        HValue::Null => Value::Null,
        HValue::Bool(b) => Value::Bool(*b),
        HValue::Int(n) => Value::String(n.to_string()),
        HValue::Float(f) => Value::Number(serde_json::Number::from_f64(*f).unwrap_or(0.into())),
        HValue::Str(s) | HValue::Expr(s) => Value::String(s.clone()),
        HValue::List(items) => Value::Array(items.iter().map(value_to_json).collect()),
        HValue::Object(pairs) => {
            let mut m = serde_json::Map::new();
            for (k, v) in pairs {
                m.insert(k.clone(), value_to_json(v));
            }
            Value::Object(m)
        }
        HValue::Blocks(_) => Value::Null,
    }
}
