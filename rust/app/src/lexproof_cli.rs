//! Native handler for `evidex lexproof export`, mirroring `src/evidex/lexproof.py`
//! while using `lexproof-core` for `lp-norm-v1` matching, RFC 8785 JCS digests, and validation.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use eval_core_rs::packs::load_pack;
use eval_core_rs::setup::default_pack;
use lexproof_core::norm::find_quote;
use lexproof_core::{
    Checked, CitationRecord, Compatibility, Digests, Extraction, Instrument, Law, LawStatus,
    Licences, MatchInfo, Provision, Quote, ReleaseRecord, SPEC_VERSION, Source, citations_digest,
    release_id, sha256_hex,
};
use serde_json::{Value, json};
use validation_rs::bundle::utc_now_rfc3339;

use crate::EVIDEX_VERSION;

pub const EXPORT_TOOL: &str = "evidex lexproof export";
pub const MAX_SOURCE_BYTES: usize = 20 * 1024 * 1024;
const DEFAULT_SOURCE_URL: &str = "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng";
const INSTRUMENT_JURISDICTION: &str = "EU";
const INSTRUMENT_TITLE: &str = "Regulation (EU) 2016/679 (General Data Protection Regulation)";
const INSTRUMENT_OFFICIAL_ID: &str = "CELEX:32016R0679";
const INSTRUMENT_LANGUAGE: &str = "en";
const LAW_TITLE: &str = "Regulation (EU) 2016/679 (GDPR)";

const HTML_SKIP_TAGS: &[&str] = &["script", "style", "template", "noscript"];
const HTML_BLOCK_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "td",
    "th",
    "tr",
    "ul",
];

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Result<Vec<String>, String> {
    args.iter()
        .map(|a| {
            a.clone()
                .into_string()
                .map_err(|_| "arguments must be valid UTF-8".to_string())
        })
        .collect()
}

fn take_opt(tokens: &[String], i: &mut usize, flag: &str) -> Result<Option<String>, String> {
    let tok = &tokens[*i];
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(Some(rest.to_string()));
    }
    if tok == flag {
        let Some(next) = tokens.get(*i + 1) else {
            return Err(format!("argument {flag}: expected one argument"));
        };
        if next.starts_with('-') && next.len() > 1 {
            return Err(format!("argument {flag}: expected one argument"));
        }
        *i += 1;
        return Ok(Some(next.clone()));
    }
    Ok(None)
}

#[derive(Debug, Default)]
struct ExportArgs {
    pack: Option<PathBuf>,
    source_file: Option<PathBuf>,
    online: bool,
    extract: String,
    version: String,
    out: PathBuf,
}

fn parse_export_args(args: &[OsString]) -> Result<ExportArgs, String> {
    let tokens = text_args(args)?;
    let mut parsed = ExportArgs {
        extract: "auto".into(),
        version: "0.1.0".into(),
        out: PathBuf::from("lexproof-eu-gdpr"),
        ..Default::default()
    };
    let mut seen_extract = false;
    let mut seen_version = false;
    let mut seen_out = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--online" {
            if parsed.online {
                return Err("duplicate --online".into());
            }
            parsed.online = true;
        } else if let Some(v) = take_opt(&tokens, &mut i, "--pack")? {
            if parsed.pack.is_some() {
                return Err("duplicate --pack".into());
            }
            parsed.pack = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(&tokens, &mut i, "--source-file")? {
            if parsed.source_file.is_some() {
                return Err("duplicate --source-file".into());
            }
            parsed.source_file = Some(PathBuf::from(v));
        } else if let Some(v) = take_opt(&tokens, &mut i, "--extract")? {
            if seen_extract {
                return Err("duplicate --extract".into());
            }
            if !matches!(v.as_str(), "auto" | "html" | "text") {
                return Err(format!(
                    "argument --extract: invalid choice: '{v}' (choose from 'auto', 'html', 'text')"
                ));
            }
            seen_extract = true;
            parsed.extract = v;
        } else if let Some(v) = take_opt(&tokens, &mut i, "--version")? {
            if seen_version {
                return Err("duplicate --version".into());
            }
            seen_version = true;
            parsed.version = v;
        } else if let Some(v) = take_opt(&tokens, &mut i, "--out")? {
            if seen_out {
                return Err("duplicate --out".into());
            }
            seen_out = true;
            parsed.out = PathBuf::from(v);
        } else {
            return Err(format!("unrecognized arguments: {tok}"));
        }
        i += 1;
    }
    Ok(parsed)
}

pub fn run_lexproof(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let Some(sub) = args.first() else {
        let _ = write_line(
            err,
            "evidex lexproof: error: the following arguments are required: COMMAND",
        );
        return ExitCode::from(2);
    };
    let sub_str = sub.to_string_lossy();
    if sub_str != "export" {
        let _ = write_line(
            err,
            &format!(
                "evidex lexproof: error: argument COMMAND: invalid choice: '{sub_str}' (choose from 'export')"
            ),
        );
        return ExitCode::from(2);
    }
    let export_args = match parse_export_args(&args[1..]) {
        Ok(a) => a,
        Err(e) => {
            let _ = write_line(err, &format!("evidex lexproof export: error: {e}"));
            return ExitCode::from(2);
        }
    };
    match export_command(&export_args, out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = write_line(err, &format!("lexproof: {e}"));
            ExitCode::from(1)
        }
    }
}

fn export_command(args: &ExportArgs, out: &mut impl Write) -> Result<(), String> {
    let pack_path = match &args.pack {
        Some(p) => p.clone(),
        None => default_pack().ok_or_else(|| {
            "no rule pack given, and none came with this install. \
             Pass --pack FILE, for example --pack packs/eu-gdpr.yaml."
                .to_string()
        })?,
    };
    let pack = load_pack(&pack_path)?;
    if args.source_file.is_some() && args.online {
        return Err("give --source-file or --online, not both".into());
    }
    if args.source_file.is_none() && !args.online {
        return Err("a source is needed: give --source-file FILE (offline) or --online".into());
    }
    let source_url = pack_source_url(&pack);
    let (status, content_type, raw) = if let Some(ref source_path) = args.source_file {
        let raw = read_bounded_bytes(source_path, MAX_SOURCE_BYTES)?;
        (None, content_type_from_path(source_path), raw)
    } else {
        let fetched = fetch_source(&source_url)?;
        (fetched.status, fetched.content_type, fetched.body)
    };
    let (source_text, method) = extract_text(&raw, &args.extract, content_type.as_deref())?;
    let now = utc_now_rfc3339();
    let content_sha256 = sha256_hex(&raw);
    let (citations, warnings) = export_citations(
        &pack,
        &source_text,
        &source_url,
        status,
        &content_sha256,
        method,
        &now,
    );
    for w in &warnings {
        let _ = write_line(out, &format!("warning: {w}"));
    }
    if citations.is_empty() {
        return Err("no quote in the pack was found in the source text; nothing written".into());
    }
    let release = build_release(&pack, &citations, &args.version, &now)?;
    for w in write_release(&args.out, &citations, &release)? {
        let _ = write_line(out, &format!("warning: {w}"));
    }
    let rid = release_id(&release).map_err(|e| e.to_string())?;
    let _ = write_line(
        out,
        &format!(
            "{}: {} citation(s) written, {} skipped; release id {rid}; unsigned",
            args.out.display(),
            citations.len(),
            warnings.len()
        ),
    );
    let _ = write_line(
        out,
        &format!(
            "next: lexproof review sign / lexproof pack verify {}",
            args.out.display()
        ),
    );
    Ok(())
}

fn read_bounded_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > limit as u64 {
        return Err(format!(
            "{}: source is larger than {limit} bytes",
            path.display()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() > limit {
        return Err(format!(
            "{}: source is larger than {limit} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

fn content_type_from_path(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => Some("text/html".into()),
        "txt" | "md" => Some("text/plain".into()),
        _ => None,
    }
}

fn extract_text(
    raw: &[u8],
    extract: &str,
    content_type: Option<&str>,
) -> Result<(String, &'static str), String> {
    let looks_html = content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("html"));
    let how = if extract == "auto" {
        if looks_html { "html" } else { "text" }
    } else {
        extract
    };
    match how {
        "html" => {
            let text = String::from_utf8_lossy(raw);
            Ok((html_to_text(&text), "html_text"))
        }
        "text" => Ok((String::from_utf8_lossy(raw).into_owned(), "plain_text")),
        _ => Err(format!(
            "unknown extract mode '{extract}' (use auto, html or text)"
        )),
    }
}

fn decode_html_entity(ent: &str) -> Option<String> {
    if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    if let Some(dec) = ent.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    let ch = match ent {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00a0}",
        "ndash" => "\u{2013}",
        "mdash" => "\u{2014}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "hellip" => "\u{2026}",
        "copy" => "\u{00a9}",
        "reg" => "\u{00ae}",
        "sect" => "\u{00a7}",
        _ => return None,
    };
    Some(ch.to_string())
}

fn unescape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let ent = &after[..semi];
            if let Some(decoded) = decode_html_entity(ent) {
                out.push_str(&decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn find_tag_end(s: &str) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AttrState {
        Normal,
        AfterEq,
        Quoted(u8),
        Unquoted,
    }
    let mut state = AttrState::Normal;
    for (idx, b) in s.bytes().enumerate() {
        match state {
            AttrState::Quoted(q) => {
                if b == q {
                    state = AttrState::Normal;
                }
            }
            AttrState::AfterEq => {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    state = AttrState::Quoted(b);
                } else if b == b'>' {
                    return Some(idx);
                } else {
                    state = AttrState::Unquoted;
                }
            }
            AttrState::Unquoted => {
                if b == b'>' {
                    return Some(idx);
                }
                if b.is_ascii_whitespace() {
                    state = AttrState::Normal;
                }
            }
            AttrState::Normal => {
                if b == b'>' {
                    return Some(idx);
                }
                if b == b'=' {
                    state = AttrState::AfterEq;
                }
            }
        }
    }
    None
}

fn find_raw_closing_tag<'a>(mut s: &'a str, tag_name: &str) -> &'a str {
    while let Some(pos) = s.find("</") {
        let after = &s[pos + 2..];
        let trimmed = after.trim_start();
        let name: String = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':')
            .map(|b| (b as char).to_ascii_lowercase())
            .collect();
        if name == tag_name {
            let tail = &trimmed[name.len()..];
            if tail
                .bytes()
                .next()
                .is_some_and(|b| b == b'>' || b.is_ascii_whitespace() || b == b'/')
                && let Some(gt) = find_tag_end(tail)
            {
                return &tail[gt + 1..];
            }
        }
        s = after;
    }
    ""
}

/// Extract text from HTML, breaking lines on block elements and skipping script/style/noscript/template.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::new();
    let mut template_depth = 0usize;
    let mut rest = html;
    while let Some(lt) = rest.find('<') {
        if template_depth == 0 {
            out.push_str(&unescape_html(&rest[..lt]));
        }
        let after_lt = &rest[lt + 1..];
        if let Some(comment) = after_lt.strip_prefix("!--") {
            match comment.find("-->") {
                Some(end) => {
                    rest = &comment[end + 3..];
                    continue;
                }
                None => return out,
            }
        }
        let Some(gt) = find_tag_end(after_lt) else {
            if template_depth == 0 {
                out.push_str(&unescape_html(&rest[lt..]));
            }
            return out;
        };
        let raw_tag = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];
        if raw_tag.is_empty() || raw_tag.starts_with('!') || raw_tag.starts_with('?') {
            continue;
        }
        let (is_end, body) = match raw_tag.strip_prefix('/') {
            Some(b) => (true, b.trim()),
            None => (false, raw_tag),
        };
        let name: String = body
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b':')
            .map(|b| (b as char).to_ascii_lowercase())
            .collect();
        let is_self_closing =
            !is_end && !HTML_SKIP_TAGS.contains(&name.as_str()) && body.ends_with('/');
        if name.is_empty() {
            continue;
        }
        if name == "template" {
            if is_end {
                template_depth = template_depth.saturating_sub(1);
            } else if !is_self_closing {
                template_depth += 1;
            }
        } else if HTML_SKIP_TAGS.contains(&name.as_str()) {
            if !is_end && !is_self_closing {
                rest = find_raw_closing_tag(rest, &name);
            }
        } else if template_depth == 0 && HTML_BLOCK_TAGS.contains(&name.as_str()) {
            out.push('\n');
        }
    }
    if template_depth == 0 {
        out.push_str(&unescape_html(rest));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlOrigin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_url_origin(url: &str) -> Result<UrlOrigin, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("not an http(s) URL: {url}"))?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "http" && scheme_lc != "https" {
        return Err(format!("not an http(s) URL: {url}"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("not an http(s) URL: {url}"));
    }
    let default_port = if scheme_lc == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("not an http(s) URL: {url}"))?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("not an http(s) URL: {url}"))?
        } else {
            return Err(format!("not an http(s) URL: {url}"));
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("not an http(s) URL: {url}"))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return Err(format!("not an http(s) URL: {url}"));
    }
    Ok(UrlOrigin {
        scheme: scheme_lc,
        host,
        port,
    })
}

#[allow(deprecated)]
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

struct FetchedSource {
    status: Option<u16>,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn has_non_http_scheme(loc: &str) -> bool {
    let prefix = loc.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((scheme, _)) = prefix.split_once(':') {
        !scheme.is_empty()
            && scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    } else {
        false
    }
}

fn resolve_redirect_url(current: &str, origin: &UrlOrigin, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return Err(format!(
            "{current}: empty redirect Location header; nothing written"
        ));
    }
    if loc.starts_with("//") || loc.starts_with('\\') || loc.starts_with("/\\") {
        return Err(format!(
            "{current}: protocol-relative or ambiguous redirect ({loc}) is not allowed; nothing written"
        ));
    }
    if loc.contains("://") {
        let next_origin = parse_url_origin(loc)?;
        if next_origin != *origin {
            return Err(format!(
                "{current}: redirect left the allowed host ({}); nothing written",
                origin.host
            ));
        }
        return Ok(loc.to_string());
    }
    if has_non_http_scheme(loc) {
        return Err(format!(
            "{current}: redirect scheme is not allowed ({loc}); nothing written"
        ));
    }
    let default_port = if origin.scheme == "https" { 443 } else { 80 };
    let base_origin = if origin.port == default_port {
        format!("{}://{}", origin.scheme, origin.host)
    } else {
        format!("{}://{}:{}", origin.scheme, origin.host, origin.port)
    };
    if loc.starts_with('/') {
        return Ok(format!("{base_origin}{loc}"));
    }
    let path_part = current
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.find('/').map(|idx| &r[idx..]))
        .unwrap_or("/");
    if loc.starts_with('#') {
        let before_hash = path_part.split('#').next().unwrap_or("/");
        return Ok(format!("{base_origin}{before_hash}{loc}"));
    }
    let path_no_q = path_part.split(['?', '#']).next().unwrap_or("/");
    if loc.starts_with('?') {
        return Ok(format!("{base_origin}{path_no_q}{loc}"));
    }
    let dir = match path_no_q.rfind('/') {
        Some(idx) => &path_no_q[..=idx],
        None => "/",
    };
    Ok(format!("{base_origin}{dir}{loc}"))
}

/// Fetch one URL: 30s timeout, 20 MiB cap, redirects limited to the same origin (scheme, host, port).
fn fetch_source(url: &str) -> Result<FetchedSource, String> {
    let origin = parse_url_origin(url)?;
    install_ring_provider();
    let config = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let ua = format!("evidex/{EVIDEX_VERSION} ({EXPORT_TOOL})");
    let mut current = url.to_string();
    let mut redirects = 0usize;
    loop {
        let cur_origin = parse_url_origin(&current)?;
        if cur_origin != origin {
            return Err(format!(
                "{url}: redirect left the allowed host ({}); nothing written",
                origin.host
            ));
        }
        let resp = agent
            .get(&current)
            .header("User-Agent", &ua)
            .config()
            .max_redirects(0)
            .build()
            .call()
            .map_err(|e| format!("{url}: could not fetch: {e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects >= 5 {
                return Err(format!("{url}: too many redirects; nothing written"));
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("{url}: redirect without Location header"))?;
            current = resolve_redirect_url(&current, &origin, loc)?;
            redirects += 1;
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("{url}: HTTP {status}; nothing written"));
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_SOURCE_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("{url}: could not fetch: {e}"))?;
        if body.len() > MAX_SOURCE_BYTES {
            return Err(format!(
                "{url}: source is larger than {MAX_SOURCE_BYTES} bytes"
            ));
        }
        return Ok(FetchedSource {
            status: Some(status),
            content_type,
            body,
        });
    }
}

fn pack_source_url(pack: &Value) -> String {
    let urls: Vec<&str> = pack
        .get("pack")
        .and_then(|p| p.get("sources"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("url").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    for url in &urls {
        if url.contains("eur-lex.europa.eu") {
            return (*url).to_string();
        }
    }
    urls.first()
        .copied()
        .unwrap_or(DEFAULT_SOURCE_URL)
        .to_string()
}

fn slug(value: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in value.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn is_valid_citation_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'/' | b'-')
    })
}

fn parse_ref(s: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut chars = trimmed.chars().peekable();
    let mut article = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            article.push(c);
            chars.next();
        } else {
            break;
        }
    }
    if article.is_empty() {
        return None;
    }
    if let Some(&c) = chars.peek()
        && c.is_ascii_alphabetic()
    {
        article.push(c);
        chars.next();
    }
    let rest: String = chars.collect();
    if rest.is_empty() {
        return Some((article, None, None));
    }
    let inner = rest.strip_prefix('(')?;
    let (p1, after_p1) = inner.split_once(')')?;
    if p1.is_empty() || p1.contains('(') {
        return None;
    }
    if after_p1.is_empty() {
        return Some((article, Some(p1.to_string()), None));
    }
    let inner2 = after_p1.strip_prefix('(')?;
    let (p2, after_p2) = inner2.split_once(')')?;
    if p2.is_empty() || p2.contains('(') || !after_p2.is_empty() {
        return None;
    }
    Some((article, Some(p1.to_string()), Some(p2.to_string())))
}

fn parse_clause(s: &str) -> Option<(String, String)> {
    let trimmed = s.trim();
    let (before, rest) = trimmed.split_once('(')?;
    let (inside, after) = rest.split_once(')')?;
    if before.is_empty() || inside.is_empty() || inside.contains('(') || !after.is_empty() {
        return None;
    }
    Some((before.trim().to_string(), inside.trim().to_string()))
}

fn provision_for(citation: &Value, ref_str: Option<&str>) -> Option<Provision> {
    if let Some(r) = ref_str
        && let Some((article, paragraph, point)) = parse_ref(r)
    {
        return Some(Provision {
            article,
            paragraph,
            point,
            annex: None,
            language: None,
        });
    }
    let article = citation
        .get("article")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim();
    if article.is_empty() {
        return None;
    }
    let clause = citation.get("clause").and_then(Value::as_str).unwrap_or("");
    let (paragraph, point) = match parse_clause(clause) {
        Some((p, pt)) => (Some(p), Some(pt)),
        None => (None, None),
    };
    Some(Provision {
        article: article.to_string(),
        paragraph,
        point,
        annex: None,
        language: None,
    })
}

fn non_empty_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn instrument_and_law(pack: &Value) -> (Instrument, String) {
    let pack_meta = pack.get("pack").unwrap_or(&Value::Null);
    let regime = pack.get("regime").unwrap_or(&Value::Null);
    let pack_id = non_empty_str(pack_meta, "id").unwrap_or("eu-gdpr");
    let is_gdpr = pack_id == "eu-gdpr";

    let jurisdiction = non_empty_str(pack_meta, "jurisdiction")
        .map(str::to_string)
        .or_else(|| is_gdpr.then(|| INSTRUMENT_JURISDICTION.to_string()))
        .or_else(|| {
            non_empty_str(regime, "jurisdiction").and_then(|rj| {
                let first = rj.split(',').next().unwrap_or("").trim();
                (!first.is_empty()).then(|| first.to_string())
            })
        })
        .unwrap_or_else(|| {
            let prefix = pack_id.split('-').next().unwrap_or("").trim();
            if prefix.is_empty() {
                "unknown".to_string()
            } else {
                prefix.to_ascii_uppercase()
            }
        });

    let title = if is_gdpr {
        None
    } else {
        non_empty_str(pack_meta, "instrument")
    }
    .or_else(|| non_empty_str(pack_meta, "title"))
    .or_else(|| is_gdpr.then_some(INSTRUMENT_TITLE))
    .unwrap_or(pack_id)
    .to_string();

    let official_id = non_empty_str(pack_meta, "official_id")
        .or_else(|| is_gdpr.then_some(INSTRUMENT_OFFICIAL_ID))
        .map(str::to_string);

    let language = non_empty_str(pack_meta, "language_of_source")
        .or_else(|| is_gdpr.then_some(INSTRUMENT_LANGUAGE))
        .map(str::to_string);

    let law_title = non_empty_str(pack_meta, "law_title")
        .or_else(|| is_gdpr.then_some(LAW_TITLE))
        .map(str::to_string)
        .unwrap_or_else(|| title.clone());

    (
        Instrument {
            jurisdiction,
            title,
            official_id,
            language,
        },
        law_title,
    )
}

fn export_citations(
    pack: &Value,
    source_text: &str,
    source_url: &str,
    http_status: Option<u16>,
    content_sha256: &str,
    method: &str,
    now: &str,
) -> (Vec<CitationRecord>, Vec<String>) {
    let pack_id = pack
        .get("pack")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("eu-gdpr");
    let (instrument, _) = instrument_and_law(pack);
    let mut citations = Vec::new();
    let mut warnings = Vec::new();
    let mut used = BTreeSet::new();

    let Some(rules) = pack.get("rules").and_then(Value::as_array) else {
        return (citations, warnings);
    };
    for rule in rules {
        let rid = rule.get("id").and_then(Value::as_str).unwrap_or("");
        let citation = rule.get("citation").unwrap_or(&Value::Null);
        let entries: Vec<(Option<&str>, Option<&str>)> =
            match citation.get("quotes").and_then(Value::as_array) {
                Some(list) if !list.is_empty() => list
                    .iter()
                    .filter(|e| e.is_object())
                    .map(|e| {
                        (
                            e.get("ref").and_then(Value::as_str),
                            e.get("text").and_then(Value::as_str),
                        )
                    })
                    .collect(),
                _ => match citation.get("quote").and_then(Value::as_str) {
                    Some(q) if !q.is_empty() => vec![(None, Some(q))],
                    _ => Vec::new(),
                },
            };
        for (ref_opt, text_opt) in entries {
            let Some(text) = text_opt.filter(|t| !t.trim().is_empty()) else {
                warnings.push(format!("{rid}: empty quote; skipped"));
                continue;
            };
            let Some(found) = find_quote(source_text, text) else {
                if let Some(r) = ref_opt {
                    warnings.push(format!(
                        "{rid} {r}: quote not found in the source text; skipped"
                    ));
                } else {
                    warnings.push(format!(
                        "{rid}: quote not found in the source text; skipped"
                    ));
                }
                continue;
            };
            let Some(provision) = provision_for(citation, ref_opt) else {
                warnings.push(format!("{rid}: could not tell the article; skipped"));
                continue;
            };
            let rule_tail = rid.split_once('/').map(|(_, t)| t).unwrap_or(rid);
            let rule_short = {
                let s = slug(rule_tail);
                if s.is_empty() { "rule".to_string() } else { s }
            };
            let clause_or_ref = ref_opt
                .or_else(|| citation.get("clause").and_then(Value::as_str))
                .unwrap_or("");
            let qslug = {
                let s = slug(clause_or_ref);
                if s.is_empty() { "quote".to_string() } else { s }
            };
            let raw_base = format!("{pack_id}/{rule_short}/{qslug}");
            let base: String = raw_base.chars().take(128).collect();
            let mut cid = base.clone();
            let mut suffix = 2usize;
            while used.contains(&cid) {
                let tail = format!("-{suffix}");
                let keep = 128usize.saturating_sub(tail.len());
                let prefix: String = base.chars().take(keep).collect();
                cid = format!("{prefix}{tail}");
                suffix += 1;
            }
            if !is_valid_citation_id(&cid) {
                warnings.push(format!("{rid}: citation id '{cid}' is not valid; skipped"));
                continue;
            }
            let record = CitationRecord {
                lexproof_version: SPEC_VERSION.into(),
                kind: "citation".into(),
                id: cid.clone(),
                instrument: instrument.clone(),
                provision,
                quote: Quote {
                    text: text.to_string(),
                    sha256: sha256_hex(text.as_bytes()),
                    language: instrument.language.clone(),
                    context_before: None,
                    context_after: None,
                },
                source: Source {
                    url: source_url.to_string(),
                    retrieved_at: now.to_string(),
                    http_status,
                    content_type: None,
                    content_sha256: content_sha256.to_string(),
                    extraction: Extraction {
                        method: method.to_string(),
                        tool: EXPORT_TOOL.to_string(),
                        page: None,
                        anchor: None,
                    },
                    snapshot: None,
                },
                match_info: MatchInfo {
                    match_type: if source_text.contains(text) {
                        "exact".into()
                    } else {
                        "normalised".into()
                    },
                    normalisation: "lp-norm-v1".into(),
                    offset: Some(found.offset),
                    occurrences: Some(found.occurrences),
                },
                checked: Checked {
                    by: "tool".into(),
                    at: now.to_string(),
                    tool: EXPORT_TOOL.to_string(),
                },
                notes: String::new(),
            };
            if let Err(e) = record.validate() {
                warnings.push(format!("{rid}: invalid citation record: {e}; skipped"));
                continue;
            }
            used.insert(cid);
            citations.push(record);
        }
    }
    citations.sort_by(|a, b| a.id.cmp(&b.id));
    (citations, warnings)
}

fn parse_law_status(raw: &str) -> LawStatus {
    match raw {
        "draft" => LawStatus::Draft,
        "enacted" => LawStatus::Enacted,
        "repealed" => LawStatus::Repealed,
        _ => LawStatus::InForce,
    }
}

fn build_release(
    pack: &Value,
    citations: &[CitationRecord],
    version: &str,
    now: &str,
) -> Result<ReleaseRecord, String> {
    let pack_meta = pack.get("pack").unwrap_or(&Value::Null);
    let pack_id = pack_meta
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("eu-gdpr");
    let (instrument, law_title) = instrument_and_law(pack);
    let law_status = pack_meta.get("law_status").unwrap_or(&Value::Null);
    let status_str = law_status
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("in_force");
    let opt_str = |k: &str| {
        law_status.get(k).and_then(|v| match v {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        })
    };
    let mut rules: Vec<String> = pack
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("id").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    rules.sort();
    let digest = citations_digest(citations).map_err(|e| e.to_string())?;
    let release = ReleaseRecord {
        lexproof_version: SPEC_VERSION.into(),
        kind: "release".into(),
        pack: pack_id.to_string(),
        version: version.to_string(),
        created_at: now.to_string(),
        rules,
        law: Law {
            id: pack_id.to_string(),
            jurisdiction: instrument.jurisdiction,
            title: law_title,
            status: parse_law_status(status_str),
            adopted_on: opt_str("adopted_on"),
            applies_from: opt_str("applies_from"),
            repealed_on: opt_str("repealed_on"),
            checked_on: opt_str("checked_on"),
            checked_by: "computer".to_string(),
        },
        digests: Digests {
            citations_sha256: digest,
            tests_sha256: None,
        },
        tests: None,
        changelog: format!("Exported from Evidex pack {pack_id}"),
        licences: Licences {
            code: "MIT".into(),
            pack: "CC-BY-4.0".into(),
        },
        compatibility: Compatibility {
            lexproof: SPEC_VERSION.into(),
            evidex_pack_schema: Some("1".into()),
        },
        signature: None,
    };
    release.validate().map_err(|e| e.to_string())?;
    Ok(release)
}

fn write_release(
    out: &Path,
    citations: &[CitationRecord],
    release: &ReleaseRecord,
) -> Result<Vec<String>, String> {
    if out.as_os_str() == "." || out.file_name().is_none() {
        return Err(format!(
            "{}: pass a named subdirectory for --out; nothing written",
            out.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(out)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(format!(
            "{}: exists and is not a directory; nothing written",
            out.display()
        ));
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let name = out
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lexproof");
    let nonce = format!(
        "{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let stage = parent.join(format!(".{name}.tmp.{nonce}"));
    fs::create_dir(&stage).map_err(|e| format!("{}: {e}", stage.display()))?;
    let write_json = |file_name: &str, value: &Value| -> Result<(), String> {
        let mut s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        s.push('\n');
        fs::write(stage.join(file_name), s)
            .map_err(|e| format!("{}: {e}", stage.join(file_name).display()))
    };
    let res = (|| {
        write_json(
            "citations.json",
            &serde_json::to_value(citations).map_err(|e| e.to_string())?,
        )?;
        write_json(
            "release.json",
            &serde_json::to_value(release).map_err(|e| e.to_string())?,
        )?;
        write_json("reviews.json", &json!([]))?;
        write_json("keys.json", &json!([]))?;
        Ok::<(), String>(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    let mut warnings = Vec::new();
    match fs::symlink_metadata(out) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Err(e) = fs::rename(&stage, out) {
                let _ = fs::remove_dir_all(&stage);
                return Err(format!("{}: {e}", out.display()));
            }
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&stage);
            return Err(format!("{}: {e}", out.display()));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                let _ = fs::remove_dir_all(&stage);
                return Err(format!(
                    "{}: exists and is not a directory; nothing written",
                    out.display()
                ));
            }
            const FILES: [&str; 4] = [
                "citations.json",
                "release.json",
                "reviews.json",
                "keys.json",
            ];
            for file_name in FILES {
                let target = out.join(file_name);
                if let Ok(tmeta) = fs::symlink_metadata(&target)
                    && tmeta.file_type().is_symlink()
                {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(format!(
                        "{}: refusing to overwrite symlink; nothing written",
                        target.display()
                    ));
                }
            }
            let backup = parent.join(format!(".{name}.bak.{nonce}"));
            fs::create_dir(&backup).map_err(|e| {
                let _ = fs::remove_dir_all(&stage);
                format!("{}: {e}", backup.display())
            })?;
            let mut backed_up: Vec<&str> = Vec::new();
            let mut replaced: Vec<&str> = Vec::new();
            for file_name in FILES {
                let target = out.join(file_name);
                if let Ok(tmeta) = fs::symlink_metadata(&target)
                    && tmeta.is_file()
                {
                    if let Err(e) = fs::rename(&target, backup.join(file_name)) {
                        for prev in &backed_up {
                            let _ = fs::rename(backup.join(prev), out.join(prev));
                        }
                        let _ = fs::remove_dir_all(&backup);
                        let _ = fs::remove_dir_all(&stage);
                        return Err(format!("{}: {e}", target.display()));
                    }
                    backed_up.push(file_name);
                }
            }
            for file_name in FILES {
                let target = out.join(file_name);
                if let Err(e) = fs::rename(stage.join(file_name), &target) {
                    for prev in &replaced {
                        let _ = fs::remove_file(out.join(prev));
                    }
                    for prev in &backed_up {
                        let _ = fs::rename(backup.join(prev), out.join(prev));
                    }
                    let _ = fs::remove_dir_all(&backup);
                    let _ = fs::remove_dir_all(&stage);
                    return Err(format!("{}: {e}", target.display()));
                }
                replaced.push(file_name);
            }
            let _ = fs::remove_dir_all(&backup);
            let _ = fs::remove_dir(&stage);
            if fs::symlink_metadata(out.join("currency.json")).is_ok() {
                warnings.push(
                    "existing currency.json was kept in the output directory; re-run currency check for this export"
                        .to_string(),
                );
            }
        }
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTE_13_1: &str = "Where personal data relating to a data subject are collected from the data subject, the controller shall, at the time when personal data are obtained, provide the data subject with all of the following information:";
    const QUOTE_13_1_A: &str = "the identity and the contact details of the controller and, where applicable, of the controller's representative;";

    fn gdpr_pack_path() -> PathBuf {
        PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packs/eu-gdpr.yaml"
        ))
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "evidex-lexproof-cli-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn html_to_text_skips_scripts_and_decodes_entities() {
        let html = "<html><head><style>body{}</style><script>alert(1)</script></head>\
            <body><h1>GDPR</h1><p>controller&#39;s &amp; processor&apos;s</p></body></html>";
        let text = html_to_text(html);
        assert!(!text.contains("alert"));
        assert!(!text.contains("body{}"));
        assert!(text.contains("GDPR\n"));
        assert!(text.contains("controller's & processor's"));
    }

    #[test]
    fn parse_ref_and_clause_shapes() {
        assert_eq!(
            parse_ref("13(1)(a)"),
            Some(("13".into(), Some("1".into()), Some("a".into())))
        );
        assert_eq!(
            parse_ref("13(1)"),
            Some(("13".into(), Some("1".into()), None))
        );
        assert_eq!(parse_ref("32"), Some(("32".into(), None, None)));
        assert_eq!(parse_ref("bad"), None);
        assert_eq!(parse_clause("1(e)"), Some(("1".into(), "e".into())));
        assert_eq!(parse_clause("1-2, 4"), None);
    }

    #[test]
    fn export_writes_valid_unsigned_release_and_matches_jcs() {
        let dir = temp_dir("export");
        let source = dir.join("source.txt");
        let out_dir = dir.join("lp-out");
        let content = format!("Preamble text.\n{QUOTE_13_1}\n(a) {QUOTE_13_1_A}\n");
        fs::write(&source, &content).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_lexproof(
            &[
                "export".into(),
                "--pack".into(),
                gdpr_pack_path().into_os_string(),
                "--source-file".into(),
                source.into_os_string(),
                "--out".into(),
                out_dir.clone().into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
        let out_text = String::from_utf8(stdout).unwrap();
        assert!(out_text.contains("eu-gdpr/A5-1-e: quote not found"));
        assert!(out_text.contains("2 citation(s) written"));

        let citations: Vec<CitationRecord> =
            serde_json::from_str(&fs::read_to_string(out_dir.join("citations.json")).unwrap())
                .unwrap();
        assert_eq!(citations.len(), 2);
        assert_eq!(citations[0].id, "eu-gdpr/a13/13-1");
        assert_eq!(citations[1].id, "eu-gdpr/a13/13-1-a");
        assert_eq!(citations[0].provision.article, "13");
        assert_eq!(citations[0].provision.paragraph.as_deref(), Some("1"));
        assert_eq!(citations[1].provision.point.as_deref(), Some("a"));
        assert_eq!(citations[0].match_info.match_type, "exact");
        assert_eq!(citations[0].source.extraction.method, "plain_text");
        assert_eq!(citations[0].source.http_status, None);

        let verdict = lexproof_core::verify_dir(&out_dir).unwrap();
        let status_of = |name: &str| {
            verdict
                .checks
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.status)
        };
        assert_eq!(verdict.status, lexproof_core::VerdictStatus::Invalid);
        assert_eq!(status_of("schema"), Some(lexproof_core::CheckStatus::Pass));
        assert_eq!(status_of("digests"), Some(lexproof_core::CheckStatus::Pass));
        assert_eq!(
            status_of("citations"),
            Some(lexproof_core::CheckStatus::Pass)
        );
        assert_eq!(
            status_of("release_signature"),
            Some(lexproof_core::CheckStatus::Fail)
        );
        assert_eq!(status_of("reviews"), Some(lexproof_core::CheckStatus::Fail));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_html_normalised_and_refuses_empty_or_conflicting_sources() {
        let dir = temp_dir("html");
        let spaced = QUOTE_13_1.replace(' ', "  ");
        let escaped_a = QUOTE_13_1_A.replace('\'', "&#39;");
        let html =
            format!("<html><body><h1>GDPR</h1><p>{spaced}</p><p>({escaped_a})</p></body></html>");
        let src = dir.join("source.html");
        fs::write(&src, html).unwrap();
        let out_dir = dir.join("lp-html");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_lexproof(
            &[
                "export".into(),
                "--pack".into(),
                gdpr_pack_path().into_os_string(),
                "--source-file".into(),
                src.clone().into_os_string(),
                "--extract".into(),
                "html".into(),
                "--out".into(),
                out_dir.clone().into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let citations: Vec<CitationRecord> =
            serde_json::from_str(&fs::read_to_string(out_dir.join("citations.json")).unwrap())
                .unwrap();
        assert_eq!(citations[0].match_info.match_type, "normalised");
        assert_eq!(citations[1].match_info.match_type, "exact");
        assert!(
            citations
                .iter()
                .all(|c| c.source.extraction.method == "html_text")
        );

        // Neither source -> error, writes nothing.
        let none_out = dir.join("lp-none");
        stderr.clear();
        assert_eq!(
            run_lexproof(
                &[
                    "export".into(),
                    "--pack".into(),
                    gdpr_pack_path().into_os_string(),
                    "--out".into(),
                    none_out.clone().into_os_string(),
                ],
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::from(1)
        );
        assert!(!none_out.exists());

        // Both sources -> error.
        stderr.clear();
        assert_eq!(
            run_lexproof(
                &[
                    "export".into(),
                    "--pack".into(),
                    gdpr_pack_path().into_os_string(),
                    "--source-file".into(),
                    src.into_os_string(),
                    "--online".into(),
                    "--out".into(),
                    none_out.clone().into_os_string(),
                ],
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::from(1)
        );

        // No matching quote -> error, writes nothing.
        let empty = dir.join("empty.txt");
        fs::write(&empty, "nothing about data protection here\n").unwrap();
        stderr.clear();
        assert_eq!(
            run_lexproof(
                &[
                    "export".into(),
                    "--pack".into(),
                    gdpr_pack_path().into_os_string(),
                    "--source-file".into(),
                    empty.into_os_string(),
                    "--out".into(),
                    none_out.clone().into_os_string(),
                ],
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::from(1)
        );
        assert!(!none_out.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_url_origin_checks_scheme_and_port() {
        let o = parse_url_origin("https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng").unwrap();
        assert_eq!(o.scheme, "https");
        assert_eq!(o.host, "eur-lex.europa.eu");
        assert_eq!(o.port, 443);
        assert!(parse_url_origin("file:///etc/passwd").is_err());
        assert!(parse_url_origin("https://user@example.com/").is_err());
    }

    #[test]
    fn html_to_text_handles_quoted_gt_and_raw_script_string() {
        let html =
            r#"<p title="a > b">Hello</p><script>const s = "<script>";</script><p>World</p>"#;
        let text = html_to_text(html);
        assert!(text.contains("Hello"), "{text:?}");
        assert!(text.contains("World"), "{text:?}");
        assert!(!text.contains("b\""), "{text:?}");
        assert!(!text.contains("const s"), "{text:?}");
    }

    #[test]
    fn resolve_redirect_url_blocks_protocol_relative_and_resolves_relative() {
        let origin = parse_url_origin("https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng").unwrap();
        assert!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "//evil.example/x"
            )
            .is_err()
        );
        assert!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "https://evil.example/x"
            )
            .is_err()
        );
        assert_eq!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "next.html"
            )
            .unwrap(),
            "https://eur-lex.europa.eu/eli/reg/2016/679/oj/next.html"
        );
        assert_eq!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "/legal-content/EN/TXT/"
            )
            .unwrap(),
            "https://eur-lex.europa.eu/legal-content/EN/TXT/"
        );
    }

    #[test]
    fn parse_export_args_rejects_duplicates() {
        assert!(
            parse_export_args(&["--out".into(), "a".into(), "--out".into(), "b".into()]).is_err()
        );
        assert!(parse_export_args(&["--online".into(), "--online".into()]).is_err());
        assert!(
            parse_export_args(&[
                "--extract".into(),
                "html".into(),
                "--extract".into(),
                "text".into()
            ])
            .is_err()
        );
    }

    #[test]
    fn export_refuses_file_target_without_clobbering() {
        let dir = temp_dir("file-target");
        let source = dir.join("source.txt");
        let file_out = dir.join("already-a-file");
        fs::write(&source, format!("Preamble.\n{QUOTE_13_1}\n")).unwrap();
        fs::write(&file_out, "keep-me").unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_lexproof(
            &[
                "export".into(),
                "--pack".into(),
                gdpr_pack_path().into_os_string(),
                "--source-file".into(),
                source.into_os_string(),
                "--out".into(),
                file_out.clone().into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, ExitCode::from(1));
        assert_eq!(fs::read_to_string(&file_out).unwrap(), "keep-me");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_to_text_handles_nested_template_and_unquoted_apostrophe() {
        let html = concat!(
            "<p>Before</p>",
            "<template><template>inner</template>still-hidden",
            "<script>const x = \"</template>\";</script></template>",
            "<a title=Bob's page>Article 13</a>",
            "<p>After</p>"
        );
        let text = html_to_text(html);
        assert!(text.contains("Before"), "{text:?}");
        assert!(text.contains("Article 13"), "{text:?}");
        assert!(text.contains("After"), "{text:?}");
        assert!(!text.contains("inner"), "{text:?}");
        assert!(!text.contains("still-hidden"), "{text:?}");
        assert!(!text.contains("const x"), "{text:?}");
    }

    #[test]
    fn resolve_redirect_url_handles_query_fragment_and_rejects_bad_schemes() {
        let origin = parse_url_origin("https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng").unwrap();
        assert_eq!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng?a=1#old",
                &origin,
                " ?page=2 "
            )
            .unwrap(),
            "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng?page=2"
        );
        assert_eq!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng?a=1#old",
                &origin,
                "#sec-13"
            )
            .unwrap(),
            "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng?a=1#sec-13"
        );
        assert!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "https:evil.example"
            )
            .is_err()
        );
        assert!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "data:text/html,hi"
            )
            .is_err()
        );
        assert!(
            resolve_redirect_url(
                "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng",
                &origin,
                "/\\evil.example"
            )
            .is_err()
        );
    }

    #[test]
    fn export_warns_when_currency_json_exists_in_target_dir() {
        let dir = temp_dir("existing-currency");
        let source = dir.join("source.txt");
        let out_dir = dir.join("rel");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&source, format!("Preamble.\n{QUOTE_13_1}\n")).unwrap();
        fs::write(out_dir.join("currency.json"), "{}").unwrap();
        fs::write(out_dir.join("release.json"), "old").unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_lexproof(
            &[
                "export".into(),
                "--pack".into(),
                gdpr_pack_path().into_os_string(),
                "--source-file".into(),
                source.into_os_string(),
                "--out".into(),
                out_dir.clone().into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        let out_str = String::from_utf8_lossy(&stdout);
        assert!(
            out_str.contains("existing currency.json was kept"),
            "{out_str}"
        );
        let rel_text = fs::read_to_string(out_dir.join("release.json")).unwrap();
        assert_ne!(rel_text, "old");
        let rel_json: Value = serde_json::from_str(&rel_text).unwrap();
        assert_eq!(rel_json["kind"], "release");
        assert_eq!(
            fs::read_to_string(out_dir.join("currency.json")).unwrap(),
            "{}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_to_text_does_not_self_close_skip_tags() {
        let html = concat!(
            "<p>Before</p>",
            "<script/>alert(1)</script>",
            "<script src=https://example.com/a/>code()</script>",
            "<template/>hidden</template>",
            "<p>After</p>"
        );
        let text = html_to_text(html);
        assert!(text.contains("Before"), "{text:?}");
        assert!(text.contains("After"), "{text:?}");
        assert!(!text.contains("alert(1)"), "{text:?}");
        assert!(!text.contains("code()"), "{text:?}");
        assert!(!text.contains("hidden"), "{text:?}");
    }

    #[test]
    fn export_refuses_dot_and_symlink_record_file() {
        let dir = temp_dir("dot-and-sym");
        let source = dir.join("source.txt");
        fs::write(&source, format!("Preamble.\n{QUOTE_13_1}\n")).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_lexproof(
            &[
                "export".into(),
                "--pack".into(),
                gdpr_pack_path().into_os_string(),
                "--source-file".into(),
                source.clone().into_os_string(),
                "--out".into(),
                ".".into(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(code, ExitCode::from(1));

        #[cfg(unix)]
        {
            let out_dir = dir.join("rel");
            let real = dir.join("real.json");
            fs::create_dir_all(&out_dir).unwrap();
            fs::write(&real, "keep-target").unwrap();
            std::os::unix::fs::symlink(&real, out_dir.join("release.json")).unwrap();
            let mut stdout2 = Vec::new();
            let mut stderr2 = Vec::new();
            let code = run_lexproof(
                &[
                    "export".into(),
                    "--pack".into(),
                    gdpr_pack_path().into_os_string(),
                    "--source-file".into(),
                    source.into_os_string(),
                    "--out".into(),
                    out_dir.clone().into_os_string(),
                ],
                &mut stdout2,
                &mut stderr2,
            );
            assert_eq!(code, ExitCode::from(1));
            assert_eq!(fs::read_to_string(&real).unwrap(), "keep-target");
            assert!(
                fs::symlink_metadata(out_dir.join("release.json"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_gdpr_pack_derives_instrument_and_law_without_gdpr_defaults() {
        let pack = json!({
            "pack": {
                "id": "kh-pdpl",
                "instrument": "Draft Law on Personal Data Protection (Cambodia)",
                "language_of_source": "km",
                "law_status": { "status": "draft" }
            },
            "regime": {
                "jurisdiction": "KH, Kingdom of Cambodia"
            },
            "rules": [
                {
                    "id": "kh-pdpl/art-1",
                    "citation": {
                        "quotes": [{ "ref": "1(1)", "text": "Personal data means any data." }]
                    }
                }
            ]
        });
        let source = "Intro. Personal data means any data.";
        let (citations, warnings) = export_citations(
            &pack,
            source,
            "https://example.org/pdpl",
            Some(200),
            &"a".repeat(64),
            "text",
            "2026-12-30T00:00:00Z",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(citations.len(), 1);
        assert_eq!(citations[0].instrument.jurisdiction, "KH");
        assert_eq!(
            citations[0].instrument.title,
            "Draft Law on Personal Data Protection (Cambodia)"
        );
        assert_eq!(citations[0].instrument.official_id, None);
        assert_eq!(citations[0].instrument.language.as_deref(), Some("km"));
        assert_eq!(citations[0].quote.language.as_deref(), Some("km"));

        let release = build_release(&pack, &citations, "0.1.0", "2026-12-30T00:00:00Z").unwrap();
        assert_eq!(release.law.jurisdiction, "KH");
        assert_eq!(
            release.law.title,
            "Draft Law on Personal Data Protection (Cambodia)"
        );
        assert_eq!(release.law.status, LawStatus::Draft);
    }
}
