//! PyYAML SafeDumper-compatible YAML emitter for JSON-like values.

use serde_json::Value;

use crate::loader::implicit_tag;
use crate::py::py_float;

#[derive(Clone, Copy, Debug)]
pub struct DumpOptions {
    pub sort_keys: bool,
    pub allow_unicode: bool,
    pub width: usize,
    /// Mirrors PyYAML default_flow_style: None (auto), Some(false), Some(true).
    pub default_flow_style: Option<bool>,
}

impl Default for DumpOptions {
    fn default() -> Self {
        Self {
            sort_keys: true,
            allow_unicode: false,
            width: 80,
            default_flow_style: Some(false),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

struct AliasMatcher {
    entries: Vec<(Vec<PathSegment>, usize)>,
    group_count: usize,
}

impl AliasMatcher {
    fn new(groups: &[Vec<Vec<PathSegment>>]) -> Self {
        let mut entries = Vec::new();
        let mut kept = 0usize;
        for group in groups {
            if group.len() < 2 {
                continue;
            }
            for path in group {
                entries.push((path.clone(), kept));
            }
            kept += 1;
        }
        Self {
            entries,
            group_count: kept,
        }
    }

    fn group_at(&self, path: &[PathSegment]) -> Option<usize> {
        self.entries
            .iter()
            .find(|(p, _)| p.as_slice() == path)
            .map(|(_, g)| *g)
    }
}

#[derive(Clone, Debug)]
enum RNode {
    Scalar {
        value: String,
        implicit0: bool,
    },
    Seq {
        items: Vec<RNode>,
        flow: Option<bool>,
        anchor_group: Option<usize>,
    },
    Map {
        pairs: Vec<(RNode, RNode)>,
        flow: Option<bool>,
        anchor_group: Option<usize>,
    },
    Alias {
        group: usize,
    },
}

impl RNode {
    fn is_scalar(&self) -> bool {
        matches!(self, RNode::Scalar { .. } | RNode::Alias { .. })
    }
}

fn scalar_str(value: String) -> RNode {
    let implicit0 = implicit_tag(&value) == "str";
    RNode::Scalar { value, implicit0 }
}

fn scalar_typed(value: String, tag: &str) -> RNode {
    let implicit0 = implicit_tag(&value) == tag;
    RNode::Scalar { value, implicit0 }
}

fn represent(
    value: &Value,
    opts: DumpOptions,
    path: &mut Vec<PathSegment>,
    matcher: &AliasMatcher,
    first_seen: &mut [bool],
) -> RNode {
    match value {
        Value::Null => scalar_typed("null".to_string(), "null"),
        Value::Bool(true) => scalar_typed("true".to_string(), "bool"),
        Value::Bool(false) => scalar_typed("false".to_string(), "bool"),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                scalar_typed(n.to_string(), "int")
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                let text = if f.is_nan() {
                    ".nan".to_string()
                } else if f == f64::INFINITY {
                    ".inf".to_string()
                } else if f == f64::NEG_INFINITY {
                    "-.inf".to_string()
                } else {
                    let mut value = py_float(f).to_lowercase();
                    if !value.contains('.') && value.contains('e') {
                        value = value.replacen('e', ".0e", 1);
                    }
                    value
                };
                scalar_typed(text, "float")
            }
        }
        Value::String(s) => scalar_str(s.clone()),
        Value::Array(items) => {
            let mut anchor_group = None;
            if let Some(group) = matcher.group_at(path) {
                if first_seen[group] {
                    return RNode::Alias { group };
                }
                first_seen[group] = true;
                anchor_group = Some(group);
            }
            let mut nodes = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                path.push(PathSegment::Index(idx));
                nodes.push(represent(item, opts, path, matcher, first_seen));
                path.pop();
            }
            let best_style = nodes.iter().all(RNode::is_scalar);
            let flow = match opts.default_flow_style {
                Some(b) => Some(b),
                None => Some(best_style),
            };
            RNode::Seq {
                items: nodes,
                flow,
                anchor_group,
            }
        }
        Value::Object(map) => {
            let mut anchor_group = None;
            if let Some(group) = matcher.group_at(path) {
                if first_seen[group] {
                    return RNode::Alias { group };
                }
                first_seen[group] = true;
                anchor_group = Some(group);
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if opts.sort_keys {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let mut pairs = Vec::with_capacity(entries.len());
            let mut best_style = true;
            for (k, v) in entries {
                let kn = scalar_str(k.clone());
                path.push(PathSegment::Key(k.clone()));
                let vn = represent(v, opts, path, matcher, first_seen);
                path.pop();
                if !kn.is_scalar() || !vn.is_scalar() {
                    best_style = false;
                }
                pairs.push((kn, vn));
            }
            let flow = match opts.default_flow_style {
                Some(b) => Some(b),
                None => Some(best_style),
            };
            RNode::Map {
                pairs,
                flow,
                anchor_group,
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Event {
    StreamStart,
    DocumentStart,
    Scalar {
        value: String,
        implicit0: bool,
        anchor: Option<String>,
    },
    SeqStart {
        flow: bool,
        anchor: Option<String>,
    },
    SeqEnd,
    MapStart {
        flow: bool,
        anchor: Option<String>,
    },
    MapEnd,
    Alias {
        anchor: String,
    },
    DocumentEnd,
    StreamEnd,
}

fn collect_anchor_names(node: &RNode, names: &mut [Option<String>], counter: &mut usize) {
    match node {
        RNode::Scalar { .. } => {}
        RNode::Alias { group } => {
            if names[*group].is_none() {
                names[*group] = Some(format!("id{:03}", *counter));
                *counter += 1;
            }
        }
        RNode::Seq { items, .. } => {
            for item in items {
                collect_anchor_names(item, names, counter);
            }
        }
        RNode::Map { pairs, .. } => {
            for (k, v) in pairs {
                collect_anchor_names(k, names, counter);
                collect_anchor_names(v, names, counter);
            }
        }
    }
}

fn build_events(node: &RNode, names: &[Option<String>], out: &mut Vec<Event>) {
    match node {
        RNode::Scalar { value, implicit0 } => out.push(Event::Scalar {
            value: value.clone(),
            implicit0: *implicit0,
            anchor: None,
        }),
        RNode::Alias { group } => out.push(Event::Alias {
            anchor: names[*group].clone().unwrap_or_default(),
        }),
        RNode::Seq {
            items,
            flow,
            anchor_group,
        } => {
            let anchor = anchor_group.and_then(|g| names[g].clone());
            out.push(Event::SeqStart {
                flow: flow.unwrap_or(false),
                anchor,
            });
            for item in items {
                build_events(item, names, out);
            }
            out.push(Event::SeqEnd);
        }
        RNode::Map {
            pairs,
            flow,
            anchor_group,
        } => {
            let anchor = anchor_group.and_then(|g| names[g].clone());
            out.push(Event::MapStart {
                flow: flow.unwrap_or(false),
                anchor,
            });
            for (k, v) in pairs {
                build_events(k, names, out);
                build_events(v, names, out);
            }
            out.push(Event::MapEnd);
        }
    }
}

pub fn dump_yaml_with_aliases(
    value: &Value,
    opts: DumpOptions,
    alias_groups: &[Vec<Vec<PathSegment>>],
) -> String {
    let matcher = AliasMatcher::new(alias_groups);
    let mut first_seen = vec![false; matcher.group_count];
    let mut path = Vec::new();
    let root = represent(value, opts, &mut path, &matcher, &mut first_seen);
    let mut names = vec![None; matcher.group_count];
    let mut counter = 1usize;
    collect_anchor_names(&root, &mut names, &mut counter);
    let mut events = vec![Event::StreamStart, Event::DocumentStart];
    build_events(&root, &names, &mut events);
    events.push(Event::DocumentEnd);
    events.push(Event::StreamEnd);
    let mut emitter = Emitter::new(opts);
    emitter.run(&events);
    emitter.out
}

pub fn dump_yaml(value: &Value, opts: DumpOptions) -> String {
    dump_yaml_with_aliases(value, opts, &[])
}

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ExpectStreamStart,
    ExpectFirstDocumentStart,
    ExpectDocumentStart,
    ExpectDocumentEnd,
    ExpectDocumentRoot,
    ExpectNothing,
    ExpectFirstFlowSequenceItem,
    ExpectFlowSequenceItem,
    ExpectFirstFlowMappingKey,
    ExpectFlowMappingKey,
    ExpectFlowMappingSimpleValue,
    ExpectFlowMappingValue,
    ExpectFirstBlockSequenceItem,
    ExpectBlockSequenceItem,
    ExpectFirstBlockMappingKey,
    ExpectBlockMappingKey,
    ExpectBlockMappingSimpleValue,
    ExpectBlockMappingValue,
}

struct Analysis {
    scalar: Vec<char>,
    empty: bool,
    multiline: bool,
    allow_flow_plain: bool,
    allow_block_plain: bool,
    allow_single_quoted: bool,
}

struct Emitter {
    out: String,
    states: Vec<State>,
    state: State,
    event: Option<Event>,
    next_event: Option<Event>,
    indents: Vec<Option<i64>>,
    indent: Option<i64>,
    flow_level: usize,
    root_context: bool,
    sequence_context: bool,
    mapping_context: bool,
    simple_key_context: bool,
    line: i64,
    column: i64,
    whitespace: bool,
    indention: bool,
    open_ended: bool,
    best_indent: i64,
    best_width: i64,
    allow_unicode: bool,
    analysis: Option<Analysis>,
    style: Option<char>,
}

fn is_break(c: char) -> bool {
    matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn is_ws_or_null(c: char) -> bool {
    matches!(
        c,
        '\0' | ' ' | '\t' | '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

fn is_ws_or_break_for_single(c: char) -> bool {
    matches!(c, ' ' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

impl Emitter {
    fn new(opts: DumpOptions) -> Self {
        let best_width = if opts.width > 4 {
            opts.width as i64
        } else {
            80
        };
        Self {
            out: String::new(),
            states: Vec::new(),
            state: State::ExpectStreamStart,
            event: None,
            next_event: None,
            indents: Vec::new(),
            indent: None,
            flow_level: 0,
            root_context: false,
            sequence_context: false,
            mapping_context: false,
            simple_key_context: false,
            line: 0,
            column: 0,
            whitespace: true,
            indention: true,
            open_ended: false,
            best_indent: 2,
            best_width,
            allow_unicode: opts.allow_unicode,
            analysis: None,
            style: None,
        }
    }

    fn run(&mut self, events: &[Event]) {
        for (i, ev) in events.iter().enumerate() {
            self.event = Some(ev.clone());
            self.next_event = events.get(i + 1).cloned();
            self.dispatch_state();
        }
    }

    fn dispatch_state(&mut self) {
        let state = self.state;
        match state {
            State::ExpectStreamStart => self.expect_stream_start(),
            State::ExpectFirstDocumentStart => self.expect_document_start(),
            State::ExpectDocumentStart => self.expect_document_start(),
            State::ExpectDocumentEnd => self.expect_document_end(),
            State::ExpectDocumentRoot => self.expect_document_root(),
            State::ExpectNothing => {}
            State::ExpectFirstFlowSequenceItem => self.expect_flow_sequence_item(true),
            State::ExpectFlowSequenceItem => self.expect_flow_sequence_item(false),
            State::ExpectFirstFlowMappingKey => self.expect_flow_mapping_key(true),
            State::ExpectFlowMappingKey => self.expect_flow_mapping_key(false),
            State::ExpectFlowMappingSimpleValue => self.expect_flow_mapping_simple_value(),
            State::ExpectFlowMappingValue => self.expect_flow_mapping_value(),
            State::ExpectFirstBlockSequenceItem => self.expect_block_sequence_item(true),
            State::ExpectBlockSequenceItem => self.expect_block_sequence_item(false),
            State::ExpectFirstBlockMappingKey => self.expect_block_mapping_key(true),
            State::ExpectBlockMappingKey => self.expect_block_mapping_key(false),
            State::ExpectBlockMappingSimpleValue => self.expect_block_mapping_simple_value(),
            State::ExpectBlockMappingValue => self.expect_block_mapping_value(),
        }
    }

    fn increase_indent(&mut self, flow: bool, indentless: bool) {
        self.indents.push(self.indent);
        if self.indent.is_none() {
            self.indent = Some(if flow { self.best_indent } else { 0 });
        } else if !indentless {
            self.indent = Some(self.indent.unwrap() + self.best_indent);
        }
    }

    fn expect_stream_start(&mut self) {
        if matches!(self.event, Some(Event::StreamStart)) {
            self.state = State::ExpectFirstDocumentStart;
        }
    }

    fn expect_document_start(&mut self) {
        match self.event {
            Some(Event::DocumentStart) => {
                self.state = State::ExpectDocumentRoot;
            }
            Some(Event::StreamEnd) => {
                if self.open_ended {
                    self.write_indicator("...", true, false, false);
                    self.write_indent();
                }
                self.state = State::ExpectNothing;
            }
            _ => {}
        }
    }

    fn expect_document_end(&mut self) {
        if matches!(self.event, Some(Event::DocumentEnd)) {
            self.write_indent();
            self.state = State::ExpectDocumentStart;
        }
    }

    fn expect_document_root(&mut self) {
        self.states.push(State::ExpectDocumentEnd);
        self.expect_node(true, false, false, false);
    }

    fn check_empty_sequence(&self) -> bool {
        matches!(self.event, Some(Event::SeqStart { .. }))
            && matches!(self.next_event, Some(Event::SeqEnd))
    }

    fn check_empty_mapping(&self) -> bool {
        matches!(self.event, Some(Event::MapStart { .. }))
            && matches!(self.next_event, Some(Event::MapEnd))
    }

    fn check_simple_key(&mut self) -> bool {
        let length = match &self.event {
            Some(Event::Scalar { value, .. }) => {
                if self.analysis.is_none() {
                    self.analysis = Some(analyze_scalar(value, self.allow_unicode));
                }
                self.analysis.as_ref().map_or(0, |a| a.scalar.len())
            }
            _ => 0,
        };
        let ok_event = match &self.event {
            Some(Event::Scalar { .. }) => {
                let a = self.analysis.as_ref().unwrap();
                !a.empty && !a.multiline
            }
            _ => self.check_empty_sequence() || self.check_empty_mapping(),
        };
        length < 128 && ok_event
    }

    fn process_anchor(&mut self, indicator: char, anchor: Option<&str>) {
        if let Some(anchor) = anchor {
            let text = format!("{indicator}{anchor}");
            self.write_indicator(&text, true, false, false);
        }
    }

    fn expect_node(&mut self, root: bool, sequence: bool, mapping: bool, simple_key: bool) {
        self.root_context = root;
        self.sequence_context = sequence;
        self.mapping_context = mapping;
        self.simple_key_context = simple_key;
        match self.event.clone() {
            Some(Event::Alias { anchor }) => {
                self.process_anchor('*', Some(&anchor));
                self.state = self.states.pop().unwrap_or(State::ExpectNothing);
            }
            Some(Event::Scalar {
                value,
                implicit0,
                anchor,
            }) => {
                self.process_anchor('&', anchor.as_deref());
                self.expect_scalar(value, implicit0);
            }
            Some(Event::SeqStart { flow, anchor }) => {
                self.process_anchor('&', anchor.as_deref());
                if self.flow_level > 0 || flow || self.check_empty_sequence() {
                    self.expect_flow_sequence();
                } else {
                    self.expect_block_sequence();
                }
            }
            Some(Event::MapStart { flow, anchor }) => {
                self.process_anchor('&', anchor.as_deref());
                if self.flow_level > 0 || flow || self.check_empty_mapping() {
                    self.expect_flow_mapping();
                } else {
                    self.expect_block_mapping();
                }
            }
            _ => {}
        }
    }

    fn expect_scalar(&mut self, value: String, implicit0: bool) {
        self.increase_indent(true, false);
        if self.analysis.is_none() {
            self.analysis = Some(analyze_scalar(&value, self.allow_unicode));
        }
        if self.style.is_none() {
            self.style = Some(self.choose_scalar_style(implicit0));
        }
        let split = !self.simple_key_context;
        let scalar = self.analysis.as_ref().unwrap().scalar.clone();
        match self.style.unwrap_or('\'') {
            '"' => self.write_double_quoted(&scalar, split),
            '\'' => self.write_single_quoted(&scalar, split),
            _ => self.write_plain(&scalar, split),
        }
        self.analysis = None;
        self.style = None;
        self.indent = self.indents.pop().flatten();
        self.state = self.states.pop().unwrap_or(State::ExpectNothing);
    }

    fn choose_scalar_style(&self, implicit0: bool) -> char {
        let analysis = self.analysis.as_ref().unwrap();
        if implicit0
            && !(self.simple_key_context && (analysis.empty || analysis.multiline))
            && ((self.flow_level > 0 && analysis.allow_flow_plain)
                || (self.flow_level == 0 && analysis.allow_block_plain))
        {
            return ' ';
        }
        if analysis.allow_single_quoted && !(self.simple_key_context && analysis.multiline) {
            return '\'';
        }
        '"'
    }

    fn expect_flow_sequence(&mut self) {
        self.write_indicator("[", true, true, false);
        self.flow_level += 1;
        self.increase_indent(true, false);
        self.state = State::ExpectFirstFlowSequenceItem;
    }

    fn expect_flow_sequence_item(&mut self, first: bool) {
        match self.event {
            Some(Event::SeqEnd) => {
                self.indent = self.indents.pop().flatten();
                self.flow_level -= 1;
                self.write_indicator("]", false, false, false);
                self.state = self.states.pop().unwrap_or(State::ExpectNothing);
            }
            _ => {
                if !first {
                    self.write_indicator(",", false, false, false);
                }
                if self.column > self.best_width {
                    self.write_indent();
                }
                self.states.push(State::ExpectFlowSequenceItem);
                self.expect_node(false, true, false, false);
            }
        }
    }

    fn expect_flow_mapping(&mut self) {
        self.write_indicator("{", true, true, false);
        self.flow_level += 1;
        self.increase_indent(true, false);
        self.state = State::ExpectFirstFlowMappingKey;
    }

    fn expect_flow_mapping_key(&mut self, first: bool) {
        match self.event {
            Some(Event::MapEnd) => {
                self.indent = self.indents.pop().flatten();
                self.flow_level -= 1;
                self.write_indicator("}", false, false, false);
                self.state = self.states.pop().unwrap_or(State::ExpectNothing);
            }
            _ => {
                if !first {
                    self.write_indicator(",", false, false, false);
                }
                if self.column > self.best_width {
                    self.write_indent();
                }
                if self.check_simple_key() {
                    self.states.push(State::ExpectFlowMappingSimpleValue);
                    self.expect_node(false, false, true, true);
                } else {
                    self.write_indicator("?", true, false, false);
                    self.states.push(State::ExpectFlowMappingValue);
                    self.expect_node(false, false, true, false);
                }
            }
        }
    }

    fn expect_flow_mapping_simple_value(&mut self) {
        self.write_indicator(":", false, false, false);
        self.states.push(State::ExpectFlowMappingKey);
        self.expect_node(false, false, true, false);
    }

    fn expect_flow_mapping_value(&mut self) {
        if self.column > self.best_width {
            self.write_indent();
        }
        self.write_indicator(":", true, false, false);
        self.states.push(State::ExpectFlowMappingKey);
        self.expect_node(false, false, true, false);
    }

    fn expect_block_sequence(&mut self) {
        let indentless = self.mapping_context && !self.indention;
        self.increase_indent(false, indentless);
        self.state = State::ExpectFirstBlockSequenceItem;
    }

    fn expect_block_sequence_item(&mut self, first: bool) {
        if !first && matches!(self.event, Some(Event::SeqEnd)) {
            self.indent = self.indents.pop().flatten();
            self.state = self.states.pop().unwrap_or(State::ExpectNothing);
        } else {
            self.write_indent();
            self.write_indicator("-", true, false, true);
            self.states.push(State::ExpectBlockSequenceItem);
            self.expect_node(false, true, false, false);
        }
    }

    fn expect_block_mapping(&mut self) {
        self.increase_indent(false, false);
        self.state = State::ExpectFirstBlockMappingKey;
    }

    fn expect_block_mapping_key(&mut self, first: bool) {
        if !first && matches!(self.event, Some(Event::MapEnd)) {
            self.indent = self.indents.pop().flatten();
            self.state = self.states.pop().unwrap_or(State::ExpectNothing);
        } else {
            self.write_indent();
            if self.check_simple_key() {
                self.states.push(State::ExpectBlockMappingSimpleValue);
                self.expect_node(false, false, true, true);
            } else {
                self.write_indicator("?", true, false, true);
                self.states.push(State::ExpectBlockMappingValue);
                self.expect_node(false, false, true, false);
            }
        }
    }

    fn expect_block_mapping_simple_value(&mut self) {
        self.write_indicator(":", false, false, false);
        self.states.push(State::ExpectBlockMappingKey);
        self.expect_node(false, false, true, false);
    }

    fn expect_block_mapping_value(&mut self) {
        self.write_indent();
        self.write_indicator(":", true, false, true);
        self.states.push(State::ExpectBlockMappingKey);
        self.expect_node(false, false, true, false);
    }

    fn write_chars(&mut self, chars: &[char]) {
        for &c in chars {
            self.out.push(c);
        }
        self.column += chars.len() as i64;
    }

    fn write_indicator(
        &mut self,
        indicator: &str,
        need_whitespace: bool,
        whitespace: bool,
        indention: bool,
    ) {
        let data = if self.whitespace || !need_whitespace {
            indicator.to_string()
        } else {
            format!(" {indicator}")
        };
        self.whitespace = whitespace;
        self.indention = self.indention && indention;
        self.column += data.chars().count() as i64;
        self.open_ended = false;
        self.out.push_str(&data);
    }

    fn write_indent(&mut self) {
        let indent = self.indent.unwrap_or(0);
        if !self.indention || self.column > indent || (self.column == indent && !self.whitespace) {
            self.write_line_break_char('\n');
        }
        if self.column < indent {
            self.whitespace = true;
            let spaces = (indent - self.column) as usize;
            for _ in 0..spaces {
                self.out.push(' ');
            }
            self.column = indent;
        }
    }

    fn write_line_break_char(&mut self, c: char) {
        self.whitespace = true;
        self.indention = true;
        self.line += 1;
        self.column = 0;
        self.out.push(c);
    }

    fn write_single_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("'", true, false, false);
        let len = text.len();
        let mut spaces = false;
        let mut breaks = false;
        let mut start = 0usize;
        let mut end = 0usize;
        while end <= len {
            let ch = if end < len { Some(text[end]) } else { None };
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end
                        && self.column > self.best_width
                        && split
                        && start != 0
                        && end != len
                    {
                        self.write_indent();
                    } else {
                        self.write_chars(&text[start..end]);
                    }
                    start = end;
                }
            } else if breaks {
                if ch.is_none_or(|c| !is_break(c)) {
                    if text[start] == '\n' {
                        self.write_line_break_char('\n');
                    }
                    for &br in &text[start..end] {
                        if br == '\n' {
                            self.write_line_break_char('\n');
                        } else {
                            self.write_line_break_char(br);
                        }
                    }
                    self.write_indent();
                    start = end;
                }
            } else if start < end && (ch.is_none_or(is_ws_or_break_for_single) || ch == Some('\''))
            {
                self.write_chars(&text[start..end]);
                start = end;
            }
            if ch == Some('\'') {
                self.write_chars(&['\'', '\'']);
                start = end + 1;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
        self.write_indicator("'", false, false, false);
    }

    fn write_double_quoted(&mut self, text: &[char], split: bool) {
        self.write_indicator("\"", true, false, false);
        let len = text.len();
        let mut start = 0usize;
        let mut end = 0usize;
        while end <= len {
            let ch = if end < len { Some(text[end]) } else { None };
            let needs_escape = match ch {
                None => true,
                Some(c) => {
                    matches!(
                        c,
                        '"' | '\\' | '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}'
                    ) || !(('\x20'..='\x7e').contains(&c)
                        || (self.allow_unicode
                            && (('\u{a0}'..='\u{d7ff}').contains(&c)
                                || ('\u{e000}'..='\u{fffd}').contains(&c))))
                }
            };
            if needs_escape {
                if start < end {
                    self.write_chars(&text[start..end]);
                    start = end;
                }
                if let Some(c) = ch {
                    let escaped: String = match c {
                        '\0' => "\\0".to_string(),
                        '\x07' => "\\a".to_string(),
                        '\x08' => "\\b".to_string(),
                        '\t' => "\\t".to_string(),
                        '\n' => "\\n".to_string(),
                        '\x0b' => "\\v".to_string(),
                        '\x0c' => "\\f".to_string(),
                        '\r' => "\\r".to_string(),
                        '\x1b' => "\\e".to_string(),
                        '"' => "\\\"".to_string(),
                        '\\' => "\\\\".to_string(),
                        '\u{85}' => "\\N".to_string(),
                        '\u{a0}' => "\\_".to_string(),
                        '\u{2028}' => "\\L".to_string(),
                        '\u{2029}' => "\\P".to_string(),
                        other => {
                            let cp = other as u32;
                            if cp <= 0xFF {
                                format!("\\x{cp:02X}")
                            } else if cp <= 0xFFFF {
                                format!("\\u{cp:04X}")
                            } else {
                                format!("\\U{cp:08X}")
                            }
                        }
                    };
                    self.out.push_str(&escaped);
                    self.column += escaped.chars().count() as i64;
                    start = end + 1;
                }
            }
            if end > 0
                && end < len.saturating_sub(1)
                && (ch == Some(' ') || start >= end)
                && self.column + (end as i64 - start as i64) > self.best_width
                && split
            {
                let mut data: Vec<char> = if start < end {
                    text[start..end].to_vec()
                } else {
                    Vec::new()
                };
                data.push('\\');
                if start < end {
                    start = end;
                }
                self.write_chars(&data);
                self.write_indent();
                self.whitespace = false;
                self.indention = false;
                if start < len && text[start] == ' ' {
                    self.out.push('\\');
                    self.column += 1;
                }
            }
            end += 1;
        }
        self.write_indicator("\"", false, false, false);
    }

    fn write_plain(&mut self, text: &[char], split: bool) {
        if self.root_context {
            self.open_ended = true;
        }
        if text.is_empty() {
            return;
        }
        if !self.whitespace {
            self.out.push(' ');
            self.column += 1;
        }
        self.whitespace = false;
        self.indention = false;
        let len = text.len();
        let mut spaces = false;
        let mut breaks = false;
        let mut start = 0usize;
        let mut end = 0usize;
        while end <= len {
            let ch = if end < len { Some(text[end]) } else { None };
            if spaces {
                if ch != Some(' ') {
                    if start + 1 == end && self.column > self.best_width && split {
                        self.write_indent();
                        self.whitespace = false;
                        self.indention = false;
                    } else {
                        self.write_chars(&text[start..end]);
                    }
                    start = end;
                }
            } else if breaks {
                if ch.is_none_or(|c| !is_break(c)) {
                    if text[start] == '\n' {
                        self.write_line_break_char('\n');
                    }
                    for &br in &text[start..end] {
                        if br == '\n' {
                            self.write_line_break_char('\n');
                        } else {
                            self.write_line_break_char(br);
                        }
                    }
                    self.write_indent();
                    self.whitespace = false;
                    self.indention = false;
                    start = end;
                }
            } else if ch.is_none_or(is_ws_or_break_for_single) {
                self.write_chars(&text[start..end]);
                start = end;
            }
            if let Some(c) = ch {
                spaces = c == ' ';
                breaks = is_break(c);
            }
            end += 1;
        }
    }
}

fn analyze_scalar(scalar: &str, allow_unicode: bool) -> Analysis {
    let chars: Vec<char> = scalar.chars().collect();
    if chars.is_empty() {
        return Analysis {
            scalar: chars,
            empty: true,
            multiline: false,
            allow_flow_plain: false,
            allow_block_plain: true,
            allow_single_quoted: true,
        };
    }
    let len = chars.len();
    let mut block_indicators = false;
    let mut flow_indicators = false;
    let mut line_breaks = false;
    let mut special_characters = false;
    let mut leading_space = false;
    let mut leading_break = false;
    let mut trailing_space = false;
    let mut trailing_break = false;
    let mut break_space = false;
    let mut space_break = false;
    if scalar.starts_with("---") || scalar.starts_with("...") {
        block_indicators = true;
        flow_indicators = true;
    }
    let mut preceded_by_whitespace = true;
    let mut followed_by_whitespace = len == 1 || is_ws_or_null(chars[1]);
    let mut previous_space = false;
    let mut previous_break = false;
    let mut index = 0usize;
    while index < len {
        let ch = chars[index];
        if index == 0 {
            if "#,[]{}&*!|>'\"%@\x60".contains(ch) {
                flow_indicators = true;
                block_indicators = true;
            }
            if ch == '?' || ch == ':' {
                flow_indicators = true;
                if followed_by_whitespace {
                    block_indicators = true;
                }
            }
            if ch == '-' && followed_by_whitespace {
                flow_indicators = true;
                block_indicators = true;
            }
        } else {
            if ",?[]{}".contains(ch) {
                flow_indicators = true;
            }
            if ch == ':' {
                flow_indicators = true;
                if followed_by_whitespace {
                    block_indicators = true;
                }
            }
            if ch == '#' && preceded_by_whitespace {
                flow_indicators = true;
                block_indicators = true;
            }
        }
        if is_break(ch) {
            line_breaks = true;
        }
        if !(ch == '\n' || ('\x20'..='\x7e').contains(&ch)) {
            let cp = ch as u32;
            if (ch == '\u{85}'
                || ('\u{a0}'..='\u{d7ff}').contains(&ch)
                || ('\u{e000}'..='\u{fffd}').contains(&ch)
                || (0x10000..0x10ffff).contains(&cp))
                && ch != '\u{feff}'
            {
                if !allow_unicode {
                    special_characters = true;
                }
            } else {
                special_characters = true;
            }
        }
        if ch == ' ' {
            if index == 0 {
                leading_space = true;
            }
            if index == len - 1 {
                trailing_space = true;
            }
            if previous_break {
                break_space = true;
            }
            previous_space = true;
            previous_break = false;
        } else if is_break(ch) {
            if index == 0 {
                leading_break = true;
            }
            if index == len - 1 {
                trailing_break = true;
            }
            if previous_space {
                space_break = true;
            }
            previous_space = false;
            previous_break = true;
        } else {
            previous_space = false;
            previous_break = false;
        }
        index += 1;
        preceded_by_whitespace = is_ws_or_null(ch);
        followed_by_whitespace = index + 1 >= len || is_ws_or_null(chars[index + 1]);
    }
    let mut allow_flow_plain = true;
    let mut allow_block_plain = true;
    let mut allow_single_quoted = true;
    if leading_space || leading_break || trailing_space || trailing_break {
        allow_flow_plain = false;
        allow_block_plain = false;
    }
    if break_space {
        allow_flow_plain = false;
        allow_block_plain = false;
        allow_single_quoted = false;
    }
    if space_break || special_characters {
        allow_flow_plain = false;
        allow_block_plain = false;
        allow_single_quoted = false;
    }
    if line_breaks {
        allow_flow_plain = false;
        allow_block_plain = false;
    }
    if flow_indicators {
        allow_flow_plain = false;
    }
    if block_indicators {
        allow_block_plain = false;
    }
    Analysis {
        scalar: chars,
        empty: false,
        multiline: line_breaks,
        allow_flow_plain,
        allow_block_plain,
        allow_single_quoted,
    }
}
