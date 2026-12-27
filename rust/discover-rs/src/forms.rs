//! Port of `src/evidex/discover/readers/forms.py`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::html::{Handler, parse_html};
use crate::ids::slug;
use crate::model::{Findings, FormFinding};
use crate::walk::{
    display_path, finish_files, normalize_newlines, os_strerror, problem_name, problem_os, walk,
};

pub const MAX_INCLUDE_DEPTH: usize = 16;
pub const MAX_INCLUDE_FILES: usize = 64;
pub const MAX_TEMPLATE_BYTES: u64 = 2_000_000;
pub const TEMPLATE_SUFFIXES: &[&str] = &[
    ".html",
    ".htm",
    ".jinja",
    ".jinja2",
    ".j2",
    ".njk",
    ".twig",
    ".hbs",
    ".mustache",
    ".liquid",
];

const SKIP_INPUT_TYPES: &[&str] = &["hidden", "submit", "button", "reset", "image"];

fn py_ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn contains_privacy(text: &str) -> bool {
    let low: String = text.chars().flat_map(char::to_lowercase).collect();
    if low.contains("privacy")
        || low.contains("datenschutz")
        || low.contains("confidentialit")
        || low.contains("privacidad")
        || low.contains("privacit")
        || low.contains("ឯកជន")
    {
        return true;
    }
    for base in ["data", "personal"] {
        let suffix = if base == "data" { "protection" } else { "data" };
        let mut from = 0;
        while let Some(pos) = low[from..].find(base) {
            let after = from + pos + base.len();
            let mut rest = after;
            if let Some(c) = low[rest..].chars().next()
                && matches!(c, '-' | '_' | ' ')
            {
                rest += c.len_utf8();
            }
            if low[rest..].starts_with(suffix) {
                return true;
            }
            from = after;
        }
    }
    false
}

fn skip_field_name(name: &str) -> bool {
    let low = name.to_lowercase();
    if low.starts_with('_') {
        return true;
    }
    ["csrf", "token", "honeypot", "captcha"]
        .iter()
        .any(|w| low.contains(w))
}

#[derive(Clone, Debug)]
pub struct FormRaw {
    pub line: u32,
    pub name: String,
    pub action: String,
    pub fields: Vec<(String, u32)>,
}

#[derive(Default)]
pub struct Page {
    pub forms: Vec<FormRaw>,
    open_form: Option<usize>,
    pub links: Vec<(String, String)>,
    link_href: Option<String>,
    link_text: Vec<String>,
}

fn attr_map(attrs: &[(String, Option<String>)]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in attrs {
        map.insert(k.clone(), v.clone().unwrap_or_default());
    }
    map
}

impl Handler for Page {
    fn handle_starttag(&mut self, tag: &str, attrs: &[(String, Option<String>)], line: u32) {
        let a = attr_map(attrs);
        if tag == "form" {
            let name = {
                let id = a.get("id").map(String::as_str).unwrap_or("");
                if !id.is_empty() {
                    id.to_string()
                } else {
                    a.get("name").cloned().unwrap_or_default()
                }
            };
            let action = a.get("action").cloned().unwrap_or_default();
            self.forms.push(FormRaw {
                line,
                name,
                action,
                fields: Vec::new(),
            });
            self.open_form = Some(self.forms.len() - 1);
        } else if matches!(tag, "input" | "select" | "textarea")
            && let Some(idx) = self.open_form
        {
            let name = a.get("name").cloned().unwrap_or_default();
            let typ = a.get("type").cloned().unwrap_or_else(|| "text".into());
            if !name.is_empty()
                && !SKIP_INPUT_TYPES.contains(&typ.to_lowercase().as_str())
                && !skip_field_name(&name)
            {
                self.forms[idx].fields.push((name, line));
            }
        } else if tag == "a" {
            self.link_href = Some(a.get("href").cloned().unwrap_or_default());
            self.link_text.clear();
        }
    }

    fn handle_data(&mut self, data: &str, _line: u32) {
        if self.link_href.is_some() {
            self.link_text.push(data.to_string());
        }
    }

    fn handle_endtag(&mut self, tag: &str, _line: u32) {
        if tag == "form" {
            self.open_form = None;
        } else if tag == "a" && self.link_href.is_some() {
            let href = self.link_href.take().unwrap();
            let text = yaml_rs::py::py_strip(&self.link_text.join(" ")).to_string();
            self.links.push((href, text));
            self.link_text.clear();
        }
    }
}

pub fn parse_page(text: &str) -> Page {
    let mut page = Page::default();
    parse_html(text, &mut page);
    page
}

pub fn privacy_link(page: &Page) -> Option<String> {
    for (href, text) in &page.links {
        if contains_privacy(href) || contains_privacy(text) {
            if !href.is_empty() {
                return Some(href.clone());
            }
            return Some(text.clone());
        }
    }
    None
}

/// Findall for `{%-?\s*(?:extends|include|import|embed)\s+["']([^"']+)["']`.
pub fn include_refs(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < n {
        if chars[i] != '{' || chars[i + 1] != '%' {
            i += 1;
            continue;
        }
        let mut p = i + 2;
        if p < n && chars[p] == '-' {
            p += 1;
        }
        while p < n && py_ws(chars[p]) {
            p += 1;
        }
        let mut matched_kw = None;
        for kw in ["extends", "include", "import", "embed"] {
            let kw_chars: Vec<char> = kw.chars().collect();
            if p + kw_chars.len() <= n && chars[p..p + kw_chars.len()] == kw_chars[..] {
                let after = p + kw_chars.len();
                if after < n && py_ws(chars[after]) {
                    matched_kw = Some(after);
                    break;
                }
            }
        }
        let Some(mut q) = matched_kw else {
            i += 1;
            continue;
        };
        while q < n && py_ws(chars[q]) {
            q += 1;
        }
        if q >= n || !matches!(chars[q], '"' | '\'') {
            i += 1;
            continue;
        }
        let quote = chars[q];
        q += 1;
        let start = q;
        while q < n && chars[q] != '"' && chars[q] != '\'' {
            q += 1;
        }
        if q == start || q >= n {
            i += 1;
            continue;
        }
        let captured: String = chars[start..q].iter().collect();
        if matches!(chars[q], '"' | '\'') {
            out.push(captured);
            i = q + 1;
        } else {
            i += 1;
        }
        let _ = quote;
    }
    out
}

fn read_template(path: &Path) -> Option<String> {
    match fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_TEMPLATE_BYTES => return None,
        Err(_) => return None,
        _ => {}
    }
    let bytes = fs::read(path).ok()?;
    Some(normalize_newlines(&String::from_utf8_lossy(&bytes)))
}

fn has_symlink_component(root: &Path, candidate: &Path) -> bool {
    let Ok(rel) = candidate.strip_prefix(root) else {
        return true;
    };
    let mut cur = root.to_path_buf();
    for part in rel.components() {
        cur.push(part);
        if fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn find_ref(ref_: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    if Path::new(ref_).is_absolute() {
        return None;
    }
    for root in roots {
        let candidate = root.join(ref_);
        let Ok(resolved) = fs::canonicalize(&candidate) else {
            continue;
        };
        let Ok(root_resolved) = fs::canonicalize(root) else {
            continue;
        };
        if resolved.starts_with(&root_resolved)
            && resolved.is_file()
            && !has_symlink_component(root, &candidate)
        {
            return Some(resolved);
        }
    }
    None
}

type ParsedEntry = Option<(Option<String>, Vec<String>)>;

fn related(
    refs: &[String],
    roots: &[PathBuf],
    seen: &mut HashSet<PathBuf>,
    parsed: &mut HashMap<PathBuf, ParsedEntry>,
    reported_bad: &mut HashSet<PathBuf>,
    not_seen: &mut Vec<String>,
    depth: usize,
) -> (Vec<String>, bool) {
    if refs.is_empty() {
        return (Vec::new(), true);
    }
    if depth >= MAX_INCLUDE_DEPTH {
        return (Vec::new(), false);
    }
    let mut links = Vec::new();
    let mut complete = true;
    for ref_ in refs {
        let Some(other) = find_ref(ref_, roots) else {
            complete = false;
            continue;
        };
        if seen.contains(&other) {
            continue;
        }
        if seen.len() >= MAX_INCLUDE_FILES {
            return (links, false);
        }
        seen.insert(other.clone());
        if !parsed.contains_key(&other) {
            let entry = match read_template(&other) {
                None => None,
                Some(other_text) => {
                    let other_page = parse_page(&other_text);
                    Some((privacy_link(&other_page), include_refs(&other_text)))
                }
            };
            parsed.insert(other.clone(), entry);
        }
        let entry = parsed.get(&other).cloned().unwrap_or(None);
        let Some((other_link, other_refs)) = entry else {
            if reported_bad.insert(other.clone()) {
                not_seen.push(format!(
                    "included template {}: too large or could not be parsed",
                    display_path(&other)
                ));
            }
            complete = false;
            continue;
        };
        if let Some(link) = &other_link
            && !link.is_empty()
        {
            links.push(link.clone());
        }
        let (more, ok) = related(
            &other_refs,
            roots,
            seen,
            parsed,
            reported_bad,
            not_seen,
            depth + 1,
        );
        links.extend(more);
        complete = complete && ok;
    }
    (links, complete)
}

pub fn read_forms(root: &str) -> Findings {
    let mut found = Findings {
        readers_run: vec!["ui-templates".into()],
        ..Default::default()
    };
    let root_path = yaml_rs::py::py_path(Path::new(root));
    let base_src = if root_path.is_dir() {
        root_path.clone()
    } else {
        root_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let base = fs::canonicalize(&base_src).unwrap_or(base_src);
    let roots = vec![base];
    let mut errors: Vec<String> = Vec::new();
    let paths = walk(root, TEMPLATE_SUFFIXES, Some(&mut errors));
    let mut bad: Vec<(PathBuf, String)> = Vec::new();
    let mut parsed: HashMap<PathBuf, ParsedEntry> = HashMap::new();
    let mut reported_bad: HashSet<PathBuf> = HashSet::new();
    for path in &paths {
        found.files_read += 1;
        let display = display_path(path);
        let meta = fs::metadata(path);
        let mut bad_problem: Option<String> = None;
        let mut unreadable_note: Option<String> = None;
        let text = match meta {
            Ok(m) if m.len() > MAX_TEMPLATE_BYTES => {
                let prob = "could not be read (OSError)".to_string();
                unreadable_note = Some(prob.clone());
                bad_problem = Some(prob);
                None
            }
            Err(e) => {
                let prob = problem_os(&e);
                let _ = os_strerror(&e);
                unreadable_note = Some(prob.clone());
                bad_problem = Some(prob);
                None
            }
            Ok(_) => match fs::read(path) {
                Err(e) => {
                    let prob = problem_os(&e);
                    unreadable_note = Some(prob.clone());
                    bad_problem = Some(prob);
                    None
                }
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => Some(normalize_newlines(&s)),
                    Err(_) => {
                        let prob = problem_name("UnicodeDecodeError");
                        unreadable_note = Some(prob.clone());
                        bad_problem = Some(prob);
                        None
                    }
                },
            },
        };
        let Some(text) = text else {
            found.unreadable.push(format!(
                "{display}: {}",
                unreadable_note.unwrap_or_default()
            ));
            bad.push((
                path.clone(),
                bad_problem.unwrap_or_else(|| problem_name("UnicodeDecodeError")),
            ));
            continue;
        };
        let page = parse_page(&text);
        let forms: Vec<&FormRaw> = page.forms.iter().filter(|f| !f.fields.is_empty()).collect();
        if forms.is_empty() {
            continue;
        }
        let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let page_link = privacy_link(&page);
        let refs = include_refs(&text);
        parsed.insert(resolved.clone(), Some((page_link.clone(), refs.clone())));
        let mut seen: HashSet<PathBuf> = HashSet::new();
        seen.insert(resolved);
        let (related_links, complete) = related(
            &refs,
            &roots,
            &mut seen,
            &mut parsed,
            &mut reported_bad,
            &mut found.not_seen,
            0,
        );
        let link = page_link
            .filter(|s| !s.is_empty())
            .or_else(|| related_links.into_iter().find(|x| !x.is_empty()));
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        for (i, form) in forms.iter().enumerate() {
            let name = if !form.name.is_empty() {
                form.name.clone()
            } else if forms.len() == 1 {
                stem.clone()
            } else {
                format!("{stem}_{}", i + 1)
            };
            found.forms.push(FormFinding {
                id: slug(&name),
                locator: format!("{display}:{}", form.line),
                fields: form.fields.clone(),
                notice_link: link.clone(),
                page_complete: complete || link.is_some(),
                confidence: "medium".into(),
                collector: "ui-templates".into(),
            });
        }
    }
    finish_files(&mut found, "ui-templates", &paths, &bad, &errors)
}
