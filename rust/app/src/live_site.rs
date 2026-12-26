//! Pure-Rust live website check (`evidex discover --site`), mirroring
//! `src/evidex/discover/live/{site,site_parts}.py`.
//!
//! Safety: GET only, no cookies sent back, never signs in or submits forms, stays strictly
//! on the target origin, follows robots.txt, respects crawl delay and page/byte limits,
//! and drops cookie values immediately after reading metadata.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use discover_rs::build::scan_entry;
use discover_rs::ids::slug;
use discover_rs::live::now_utc;
use discover_rs::model::{Failure, Findings, FlowFinding, FormFinding};
use rustls::pki_types::ServerName;
use serde_json::{Map, Value, json};

#[allow(deprecated)]
fn install_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

use crate::EVIDEX_VERSION;

pub const COLLECTOR: &str = "site-live";
pub const MAX_BYTES: usize = 2_000_000;
pub const TIMEOUT_SECS: u64 = 10;
const ROBOTS_AGENT: &str = "evidex";

const SECURITY_HEADERS: &[&str] = &[
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
];

const SCRIPT_TYPES: &[&str] = &[
    "",
    "module",
    "text/javascript",
    "application/javascript",
    "application/ecmascript",
    "text/ecmascript",
    "text/jscript",
];

fn user_agent() -> String {
    format!("evidex/{EVIDEX_VERSION} (read-only site check)")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    fn text(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            format!("{}://{h}", self.scheme)
        } else {
            format!("{}://{h}:{}", self.scheme, self.port)
        }
    }

    fn same(&self, url: &str) -> bool {
        let Ok(p) = parse_url(url) else {
            return false;
        };
        if p.has_userinfo {
            return false;
        }
        let port = p.port.unwrap_or(if p.scheme == "https" { 443 } else { 80 });
        p.scheme == self.scheme && p.host.to_lowercase() == self.host && port == self.port
    }
}

struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    has_userinfo: bool,
}

fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    let s = raw.trim().split('#').next().unwrap_or("");
    let Some((scheme_raw, rest)) = s.split_once("://") else {
        return Err("missing scheme".to_string());
    };
    let scheme = scheme_raw.to_lowercase();
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        },
    };
    let (has_userinfo, hostport) = match authority.rsplit_once('@') {
        Some((_, hp)) => (true, hp),
        None => (false, authority),
    };
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return Err("invalid IPv6 literal".to_string());
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            Some(
                p_str
                    .parse::<u16>()
                    .map_err(|_| "invalid port".to_string())?,
            )
        } else if tail.is_empty() {
            None
        } else {
            return Err("invalid host".to_string());
        };
        (h.to_string(), port)
    } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| "invalid port".to_string())?;
        (h.to_string(), Some(port))
    } else {
        (hostport.to_string(), None)
    };
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (
            if p.is_empty() { "/" } else { p }.to_string(),
            if q.is_empty() {
                None
            } else {
                Some(q.to_string())
            },
        ),
        None => (
            if path_and_query.is_empty() {
                "/"
            } else {
                path_and_query
            }
            .to_string(),
            None,
        ),
    };
    Ok(ParsedUrl {
        scheme,
        host,
        port,
        path,
        query,
        has_userinfo,
    })
}

fn resolve_url(base: &str, link: &str) -> String {
    let trimmed = link.trim().split('#').next().unwrap_or("");
    if trimmed.is_empty() {
        return base.split('#').next().unwrap_or(base).to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let Ok(b) = parse_url(base) else {
        return trimmed.to_string();
    };
    let origin = Origin {
        scheme: b.scheme,
        host: b.host.to_lowercase(),
        port: b
            .port
            .unwrap_or(if base.starts_with("https") { 443 } else { 80 }),
    };
    if trimmed.starts_with("//") {
        return format!("{}:{trimmed}", origin.scheme);
    }
    if trimmed.starts_with('/') {
        return format!("{}{trimmed}", origin.text());
    }
    if trimmed.starts_with('?') {
        return format!("{}{}{trimmed}", origin.text(), b.path);
    }
    let base_dir = match b.path.rfind('/') {
        Some(idx) => &b.path[..=idx],
        None => "/",
    };
    let joined = format!("{base_dir}{trimmed}");
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let trailing = if joined.ends_with('/') && !parts.is_empty() {
        "/"
    } else {
        ""
    };
    format!("{}/{}{trailing}", origin.text(), parts.join("/"))
}

fn check_url(url: &str) -> Result<(Origin, String), String> {
    let p = parse_url(url).map_err(|e| format!("--site: not a web address ({e})"))?;
    if p.scheme != "http" && p.scheme != "https" {
        return Err("--site: give a full address that starts with https:// or http://".to_string());
    }
    if p.has_userinfo {
        return Err(
            "--site: the address holds a user name or password. The site check never signs in; give the address without them."
                .to_string(),
        );
    }
    let port = p.port.unwrap_or(if p.scheme == "https" { 443 } else { 80 });
    let origin = Origin {
        scheme: p.scheme,
        host: p.host.to_lowercase(),
        port,
    };
    let mut start = format!("{}{}", origin.text(), p.path);
    if let Some(q) = p.query {
        start.push('?');
        start.push_str(&q);
    }
    Ok((origin, start))
}

fn host_of(url: &str) -> Option<String> {
    parse_url(url).ok().map(|p| p.host.to_lowercase())
}

fn origin_of(url: &str) -> String {
    match parse_url(url) {
        Ok(p) => {
            let port = p.port.unwrap_or(if p.scheme == "https" { 443 } else { 80 });
            Origin {
                scheme: p.scheme,
                host: p.host.to_lowercase(),
                port,
            }
            .text()
        }
        Err(_) => url.to_string(),
    }
}

fn sends_to_https(location: &str, host: &str) -> bool {
    let Ok(p) = parse_url(location) else {
        return false;
    };
    p.scheme == "https"
        && p.host.to_lowercase() == host.to_lowercase()
        && !p.has_userinfo
        && matches!(p.port, None | Some(443))
}

fn is_action_link(path: &str, query: Option<&str>) -> bool {
    let combined = match query {
        Some(q) => format!("{path}?{q}").to_lowercase(),
        None => path.to_lowercase(),
    };
    [
        "logout",
        "log-out",
        "signout",
        "sign-out",
        "logoff",
        "log-off",
        "delete",
        "remove",
        "unsubscribe",
        "cancel",
        "confirm",
        "/api/",
    ]
    .iter()
    .any(|kw| combined.contains(kw))
}

fn is_not_page(path: &str) -> bool {
    let low = path.to_lowercase();
    [
        ".pdf", ".zip", ".gz", ".tar", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".css", ".js", ".mjs", ".json", ".xml", ".txt", ".mp4", ".mp3", ".woff", ".woff2", ".ttf",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

fn is_control_field(name: &str) -> bool {
    let low = name.to_lowercase();
    let base = low.strip_suffix("[]").unwrap_or(&low);
    matches!(
        base,
        "q" | "s"
            | "query"
            | "search"
            | "search_term"
            | "searchterm"
            | "keyword"
            | "keywords"
            | "term"
            | "lang"
            | "language"
            | "locale"
            | "hl"
            | "sort"
            | "sort_by"
            | "sortby"
            | "order"
            | "page"
            | "per_page"
            | "perpage"
            | "limit"
            | "filter"
            | "category"
            | "currency"
            | "view"
            | "tab"
            | "format"
            | "theme"
    )
}

fn is_tracking_cookie(name: &str) -> bool {
    let low = name.to_lowercase();
    low == "_ga"
        || low.starts_with("_ga_")
        || low == "_gid"
        || low.starts_with("_gat")
        || low.starts_with("_gcl_")
        || matches!(low.as_str(), "__utma" | "__utmb" | "__utmc" | "__utmz")
        || low == "_fbp"
        || low == "_fbc"
        || low == "fr"
        || low.starts_with("_hj")
        || low == "_clck"
        || low == "_clsk"
        || low.starts_with("ajs_")
        || low.starts_with("mp_")
        || low == "_pk_id"
        || low == "_pk_ses"
        || low.starts_with("_ttp")
        || low.starts_with("_uetsid")
        || low.starts_with("_uetvid")
        || low == "ide"
        || low == "test_cookie"
        || low.starts_with("li_")
        || low == "bcookie"
        || low.starts_with("_tt_")
        || low.starts_with("__hs")
        || low == "hubspotutk"
}

fn parse_cookie(header: &str, host: &str) -> Option<Value> {
    let parts: Vec<&str> = header.split(';').map(str::trim).collect();
    let (name_raw, _) = parts.first()?.split_once('=')?;
    let name = name_raw.trim();
    if name.is_empty() {
        return None;
    }
    let mut domain = host.to_string();
    let mut path = "/".to_string();
    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<String> = None;
    let mut max_age: Option<i64> = None;
    let mut has_expires = false;

    for p in parts.iter().skip(1) {
        if let Some((k, v)) = p.split_once('=') {
            let kl = k.trim().to_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "domain" => {
                    let d = vt.trim_start_matches('.').to_lowercase();
                    if !d.is_empty() {
                        domain = d;
                    }
                }
                "path" => path = vt.to_string(),
                "samesite" => same_site = Some(vt.to_string()),
                "max-age" => max_age = vt.parse::<i64>().ok(),
                "expires" => has_expires = true,
                _ => {}
            }
        } else {
            match p.to_lowercase().as_str() {
                "secure" => secure = true,
                "httponly" => http_only = true,
                _ => {}
            }
        }
    }
    let (lifetime, lifetime_days): (String, Value) = match max_age {
        Some(secs) => {
            if secs <= 0 {
                return None;
            }
            let days = ((secs as f64) / 86400.0 * 10.0).round() / 10.0;
            (format!("{days} days"), json!(days))
        }
        None if has_expires => ("unknown".to_string(), Value::Null),
        None => ("until the browser closes".to_string(), Value::Null),
    };
    let mut m = Map::new();
    m.insert("name".into(), json!(name));
    m.insert("domain".into(), json!(domain));
    m.insert("path".into(), json!(path));
    m.insert("lifetime".into(), json!(lifetime));
    m.insert("lifetime_days".into(), lifetime_days);
    m.insert("secure".into(), json!(secure));
    m.insert("http_only".into(), json!(http_only));
    m.insert("same_site".into(), json!(same_site));
    if is_tracking_cookie(name) {
        m.insert(
            "name_suggests".into(),
            json!("a common analytics or advertising cookie"),
        );
    }
    Some(Value::Object(m))
}

struct Robots {
    disallow: Vec<String>,
    allow: Vec<String>,
    disallow_all: bool,
    crawl_delay: Option<f64>,
}

impl Robots {
    fn allow_all() -> Self {
        Self {
            disallow: Vec::new(),
            allow: Vec::new(),
            disallow_all: false,
            crawl_delay: None,
        }
    }

    fn disallow_all() -> Self {
        Self {
            disallow: Vec::new(),
            allow: Vec::new(),
            disallow_all: true,
            crawl_delay: None,
        }
    }

    fn parse(text: &str) -> Self {
        let mut out = Self::allow_all();
        let mut in_matching = false;
        let mut saw_agent_specific = false;
        let mut specific_disallow = Vec::new();
        let mut specific_allow = Vec::new();
        let mut specific_delay = None;
        let mut star_disallow = Vec::new();
        let mut star_allow = Vec::new();
        let mut star_delay = None;
        let mut current_kind: Option<bool> = None; // Some(true)=evidex, Some(false)=*
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                in_matching = false;
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_lowercase();
            let val = v.trim();
            if key == "user-agent" {
                let agent = val.to_lowercase();
                if !in_matching {
                    current_kind = None;
                    in_matching = true;
                }
                if agent == ROBOTS_AGENT {
                    current_kind = Some(true);
                    saw_agent_specific = true;
                } else if agent == "*" && current_kind != Some(true) {
                    current_kind = Some(false);
                }
            } else if let Some(is_spec) = current_kind {
                match key.as_str() {
                    "disallow" if !val.is_empty() => {
                        if is_spec {
                            specific_disallow.push(val.to_string());
                        } else {
                            star_disallow.push(val.to_string());
                        }
                    }
                    "allow" if !val.is_empty() => {
                        if is_spec {
                            specific_allow.push(val.to_string());
                        } else {
                            star_allow.push(val.to_string());
                        }
                    }
                    "crawl-delay" => {
                        if let Ok(d) = val.parse::<f64>() {
                            if is_spec {
                                specific_delay = Some(d);
                            } else {
                                star_delay = Some(d);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if saw_agent_specific {
            out.disallow = specific_disallow;
            out.allow = specific_allow;
            out.crawl_delay = specific_delay;
        } else {
            out.disallow = star_disallow;
            out.allow = star_allow;
            out.crawl_delay = star_delay;
        }
        out
    }

    fn can_fetch(&self, url: &str) -> bool {
        if self.disallow_all {
            return false;
        }
        let path = parse_url(url)
            .map(|p| p.path)
            .unwrap_or_else(|_| "/".to_string());
        let best_allow = self
            .allow
            .iter()
            .filter(|r| path.starts_with(r.as_str()))
            .map(|r| r.len())
            .max()
            .unwrap_or(0);
        let best_disallow = self
            .disallow
            .iter()
            .filter(|r| path.starts_with(r.as_str()))
            .map(|r| r.len())
            .max()
            .unwrap_or(0);
        if best_disallow == 0 {
            return true;
        }
        best_allow >= best_disallow
    }
}

struct Fetch {
    status: Option<u16>,
    location: Option<String>,
    content_type: String,
    set_cookies: Vec<String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    too_big: bool,
    error: Option<String>,
}

fn build_tls_client_config(cafile: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    install_ring_provider();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = cafile {
        let bytes =
            std::fs::read(ca_path).map_err(|e| format!("--site-ca: cannot read {ca_path}: {e}"))?;
        let mut count = 0usize;
        for item in rustls_pki_types::pem::PemObject::pem_slice_iter(&bytes) {
            let cert: rustls_pki_types::CertificateDer<'static> =
                item.map_err(|e| format!("--site-ca: invalid PEM in {ca_path}: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("--site-ca: invalid certificate in {ca_path}: {e}"))?;
            count += 1;
        }
        if count == 0 {
            return Err(format!("--site-ca: no certificates found in {ca_path}"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn probe_tls(origin: &Origin, tls_cfg: Arc<rustls::ClientConfig>) -> Value {
    let addr_str = format!("{}:{}", origin.host, origin.port);
    let addrs = match addr_str.to_socket_addrs() {
        Ok(a) => a,
        Err(e) => {
            return json!({
                "trusted": null,
                "tls_version": null,
                "certificate_expires": null,
                "problem": e.to_string().lines().next().unwrap_or("DNS error"),
            });
        }
    };
    let mut last_err = String::from("no connection");
    for addr in addrs {
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(TIMEOUT_SECS))
        {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(TIMEOUT_SECS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(TIMEOUT_SECS)));
        let server_name = match ServerName::try_from(origin.host.clone()) {
            Ok(n) => n,
            Err(e) => {
                return json!({
                    "trusted": false,
                    "tls_version": null,
                    "certificate_expires": null,
                    "problem": e.to_string(),
                });
            }
        };
        let mut conn = match rustls::ClientConnection::new(tls_cfg.clone(), server_name) {
            Ok(c) => c,
            Err(e) => {
                return json!({
                    "trusted": false,
                    "tls_version": null,
                    "certificate_expires": null,
                    "problem": e.to_string(),
                });
            }
        };
        match conn.complete_io(&mut stream) {
            Ok(_) => {
                let ver = conn.protocol_version().map(|v| match v {
                    rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
                    rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
                    _ => "TLS",
                });
                return json!({
                    "trusted": true,
                    "tls_version": ver,
                    "certificate_expires": null,
                });
            }
            Err(e) => {
                return json!({
                    "trusted": false,
                    "tls_version": null,
                    "certificate_expires": null,
                    "problem": e.to_string().lines().next().unwrap_or("TLS error"),
                });
            }
        }
    }
    json!({
        "trusted": null,
        "tls_version": null,
        "certificate_expires": null,
        "problem": last_err.lines().next().unwrap_or("no connection"),
    })
}

fn make_agent(cafile: Option<&str>) -> Result<ureq::Agent, String> {
    install_ring_provider();
    let mut builder = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::Rustls);
    if let Some(ca_path) = cafile {
        let pem =
            std::fs::read(ca_path).map_err(|e| format!("--site-ca: cannot read {ca_path}: {e}"))?;
        let mut certs = Vec::new();
        for item in rustls_pki_types::pem::PemObject::pem_slice_iter(&pem) {
            let cert: rustls_pki_types::CertificateDer<'static> =
                item.map_err(|e| format!("--site-ca: invalid PEM in {ca_path}: {e}"))?;
            certs.push(ureq::tls::Certificate::from_der(cert.as_ref()).to_owned());
        }
        builder = builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
    } else {
        builder = builder.root_certs(ureq::tls::RootCerts::WebPki);
    }
    Ok(ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .tls_config(builder.build())
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(TIMEOUT_SECS)))
            .build(),
    ))
}

struct Reader {
    agent: ureq::Agent,
    origin: Origin,
    delay: f64,
    last: Option<Instant>,
    requests: usize,
}

impl Reader {
    fn get(&mut self, url: &str) -> Fetch {
        if let Some(prev) = self.last {
            let elapsed = prev.elapsed().as_secs_f64();
            if elapsed < self.delay {
                std::thread::sleep(Duration::from_secs_f64(self.delay - elapsed));
            }
        }
        self.last = Some(Instant::now());
        self.requests += 1;
        let resp = match self
            .agent
            .get(url)
            .header("User-Agent", &user_agent())
            .header("Accept", "text/html,*/*;q=0.5")
            .call()
        {
            Ok(r) => r,
            Err(e) => {
                return Fetch {
                    status: None,
                    location: None,
                    content_type: String::new(),
                    set_cookies: Vec::new(),
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                    too_big: false,
                    error: Some(
                        e.to_string()
                            .lines()
                            .next()
                            .unwrap_or("request error")
                            .to_string(),
                    ),
                };
            }
        };
        let status = resp.status().as_u16();
        let mut headers = BTreeMap::new();
        let mut set_cookies = Vec::new();
        let mut location = None;
        let mut content_type = String::new();
        for (k, v) in resp.headers() {
            let kl = k.as_str().to_lowercase();
            let vs = v.to_str().unwrap_or("").to_string();
            if kl == "set-cookie" {
                set_cookies.push(vs);
            } else if kl == "location" {
                location = Some(vs);
            } else if kl == "content-type" {
                content_type = vs.to_lowercase();
            } else {
                headers.insert(kl, vs);
            }
        }
        let mut body = Vec::new();
        let mut too_big = false;
        if status == 200 {
            let mut rdr = resp.into_body().into_reader().take((MAX_BYTES + 1) as u64);
            let _ = rdr.read_to_end(&mut body);
            if body.len() > MAX_BYTES {
                too_big = true;
                body.truncate(MAX_BYTES);
            }
        }
        Fetch {
            status: Some(status),
            location,
            content_type,
            set_cookies,
            headers,
            body,
            too_big,
            error: None,
        }
    }
}

fn fetch_robots(reader: &mut Reader) -> (Robots, String) {
    let mut url = format!("{}/robots.txt", reader.origin.text());
    let mut got = Fetch {
        status: None,
        location: None,
        content_type: String::new(),
        set_cookies: Vec::new(),
        headers: BTreeMap::new(),
        body: Vec::new(),
        too_big: false,
        error: Some("not fetched".to_string()),
    };
    for _ in 0..6 {
        got = reader.get(&url);
        let Some(st) = got.status else {
            break;
        };
        if !(300..400).contains(&st) {
            break;
        }
        let Some(loc) = got
            .location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            break;
        };
        let nxt = resolve_url(&url, loc);
        if !reader.origin.same(&nxt) {
            break;
        }
        url = nxt;
    }
    match got.status {
        Some(200) => {
            let text = String::from_utf8_lossy(&got.body);
            (Robots::parse(&text), "followed".to_string())
        }
        Some(401 | 403) => (
            Robots::disallow_all(),
            format!(
                "robots.txt refused ({}), so no page was read",
                got.status.unwrap_or(403)
            ),
        ),
        Some(400..=499) => (Robots::allow_all(), "none found".to_string()),
        Some(st) => (
            Robots::disallow_all(),
            format!("robots.txt could not be read ({st}), so no page was read"),
        ),
        None => (
            Robots::disallow_all(),
            format!(
                "robots.txt could not be read ({}), so no page was read",
                got.error.as_deref().unwrap_or("unknown")
            ),
        ),
    }
}

struct ExtractedRefs {
    links: Vec<String>,
    embeds: Vec<(String, String)>,
    scripts: usize,
}

struct RefsHandler {
    links: Vec<String>,
    embeds: Vec<(String, String)>,
    scripts: usize,
}

impl discover_rs::html::Handler for RefsHandler {
    fn handle_starttag(&mut self, tag: &str, attrs: &[(String, Option<String>)], _line: u32) {
        let attr = |k: &str| {
            attrs
                .iter()
                .find(|(ak, _)| ak == k)
                .and_then(|(_, v)| v.as_deref())
        };
        match tag {
            "a" => {
                if let Some(href) = attr("href")
                    && !href.is_empty()
                {
                    self.links.push(href.to_string());
                }
            }
            "script" => {
                let kind = attr("type")
                    .unwrap_or("")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                if SCRIPT_TYPES.contains(&kind.as_str()) {
                    self.scripts += 1;
                    if let Some(src) = attr("src")
                        && !src.is_empty()
                    {
                        self.embeds.push(("script".to_string(), src.to_string()));
                    }
                }
            }
            "iframe" | "frame" => {
                if let Some(src) = attr("src")
                    && !src.is_empty()
                {
                    self.embeds.push(("frame".to_string(), src.to_string()));
                }
            }
            "img" | "audio" | "video" | "source" => {
                if let Some(src) = attr("src")
                    && !src.is_empty()
                {
                    let kind = if tag == "img" { "image" } else { "media" };
                    self.embeds.push((kind.to_string(), src.to_string()));
                }
            }
            "link" => {
                if let Some(href) = attr("href")
                    && !href.is_empty()
                {
                    let rel = attr("rel").unwrap_or("").to_lowercase();
                    let words: Vec<&str> = rel.split_whitespace().collect();
                    if words.contains(&"stylesheet") {
                        self.embeds
                            .push(("style sheet".to_string(), href.to_string()));
                    } else if words.iter().any(|w| {
                        matches!(*w, "preconnect" | "dns-prefetch" | "prefetch" | "preload")
                    }) {
                        self.embeds
                            .push(("early connection".to_string(), href.to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_endtag(&mut self, _tag: &str, _line: u32) {}
    fn handle_data(&mut self, _data: &str, _line: u32) {}
}

fn extract_refs(text: &str) -> ExtractedRefs {
    let mut handler = RefsHandler {
        links: Vec::new(),
        embeds: Vec::new(),
        scripts: 0,
    };
    discover_rs::html::parse_html(text, &mut handler);
    ExtractedRefs {
        links: handler.links,
        embeds: handler.embeds,
        scripts: handler.scripts,
    }
}

fn security_headers(headers: &BTreeMap<String, String>, https: bool) -> Value {
    let csp = headers
        .get("content-security-policy")
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let mut out = Map::new();
    for &name in SECURITY_HEADERS {
        let key = name.to_lowercase();
        let val = headers.get(&key);
        if name == "Strict-Transport-Security" && !https {
            out.insert(name.to_string(), json!("not applicable over plain HTTP"));
        } else if name == "X-Frame-Options" && val.is_none() && csp.contains("frame-ancestors") {
            out.insert(
                name.to_string(),
                json!("set through Content-Security-Policy frame-ancestors"),
            );
        } else {
            let truncated = val.map(|s| s.chars().take(300).collect::<String>());
            out.insert(name.to_string(), json!(truncated));
        }
    }
    Value::Object(out)
}

pub fn read_site(
    url: &str,
    delay: f64,
    max_pages: usize,
    cafile: Option<&str>,
) -> Result<(Findings, Value, Value), String> {
    let (origin, start) = check_url(url)?;
    let agent = make_agent(cafile)?;
    let mut reader = Reader {
        agent,
        origin: origin.clone(),
        delay,
        last: None,
        requests: 0,
    };
    let read_at = now_utc();
    let mut found = Findings::default();
    found.readers_run.push(COLLECTOR.to_string());
    let mut check = Map::new();
    check.insert("site".into(), json!(origin.text()));
    check.insert("read_at".into(), json!(read_at));
    check.insert("https".into(), json!(origin.scheme == "https"));

    let mut pages: Vec<Value> = Vec::new();
    let mut not_read: Vec<(String, String)> = Vec::new();
    let mut cookies: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    let mut other_hosts: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    let mut left_site: Vec<Value> = Vec::new();
    let mut first_headers: Option<BTreeMap<String, String>> = None;

    if origin.scheme == "https" {
        let tls_cfg = build_tls_client_config(cafile)?;
        let tls = probe_tls(&origin, tls_cfg);
        let trusted = tls.get("trusted").and_then(Value::as_bool) == Some(true);
        let prob = tls
            .get("problem")
            .and_then(Value::as_str)
            .unwrap_or("no connection")
            .to_string();
        check.insert("tls".into(), tls);
        if !trusted {
            found.failures.push(Failure::new(
                COLLECTOR,
                origin.text(),
                "its certificate could not be checked, so no page was read",
            ));
            found.scans.push(scan_entry(
                COLLECTOR,
                "pages",
                &[],
                &std::collections::HashSet::new(),
                1,
            ));
            found.not_seen.push(format!(
                "pages of {}: its certificate could not be checked ({prob}), so no page was read",
                origin.text()
            ));
            return finish_site(
                check,
                pages,
                not_read,
                cookies,
                other_hosts,
                left_site,
                None,
                found,
                &reader,
                &origin,
            );
        }
    }

    let (robots, robots_note) = fetch_robots(&mut reader);
    check.insert("robots_txt".into(), json!(robots_note));
    if let Some(cd) = robots.crawl_delay {
        reader.delay = reader.delay.max(cd.min(60.0));
    }

    let mut queue = VecDeque::new();
    let mut queued = BTreeSet::new();
    queue.push_back(start.clone());
    queued.insert(start.clone());
    let max_queued = (max_pages * 20).max(500);
    let mut queue_capped = false;
    let mut tried = 0usize;
    let mut seen_forms: BTreeMap<(String, Vec<String>), String> = BTreeMap::new();

    while let Some(page) = queue.pop_front() {
        if tried >= max_pages {
            not_read.push((page, format!("page limit of {max_pages} reached")));
            continue;
        }
        if !robots.can_fetch(&page) {
            not_read.push((page, "robots.txt asks tools not to read it".to_string()));
            continue;
        }
        let got = reader.get(&page);
        tried += 1;
        for h in &got.set_cookies {
            if let Some(mut c) = parse_cookie(h, &origin.host) {
                let key = (
                    c.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    c.get("domain")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    c.get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                );
                cookies.entry(key).or_insert_with(|| {
                    c.as_object_mut()
                        .unwrap()
                        .insert("first_seen_on".into(), json!(page));
                    c
                });
            }
        }
        if let Some(st) = got.status
            && (300..400).contains(&st)
        {
            let target = resolve_url(&page, got.location.as_deref().unwrap_or(""));
            if origin.same(&target) {
                if !queued.contains(&target) {
                    if queued.len() < max_queued {
                        queued.insert(target.clone());
                        queue.push_back(target.clone());
                    } else if !queue_capped {
                        queue_capped = true;
                        not_read.push((
                            target.clone(),
                            format!("queued link limit of {max_queued} reached"),
                        ));
                    }
                }
            } else {
                let to = host_of(&target).unwrap_or_else(|| target.clone());
                left_site.push(json!({ "from": page, "to": to }));
                if page == start {
                    check.insert("start_redirects_to".into(), json!(to));
                    found.not_seen.push(format!(
                        "{}: the address given sends visitors to {}, which the check does not follow; check that address instead",
                        origin.text(),
                        origin_of(&target)
                    ));
                }
            }
            pages.push(json!({ "page": page, "status": st, "redirects_to": target }));
            continue;
        }
        if got.status != Some(200) {
            let why = match got.status {
                Some(st) => format!("the site answered {st}"),
                None => format!(
                    "could not be read ({})",
                    got.error.as_deref().unwrap_or("unknown")
                ),
            };
            not_read.push((page.clone(), why.clone()));
            if got.status.is_none() || got.status.is_some_and(|s| s >= 500 || s == 429) {
                found.failures.push(Failure::new(COLLECTOR, page, why));
            }
            continue;
        }
        if first_headers.is_none() {
            first_headers = Some(got.headers.clone());
        }
        if !got.content_type.contains("html") {
            pages.push(json!({
                "page": page,
                "status": 200,
                "kind": if got.content_type.is_empty() { "unknown" } else { &got.content_type },
            }));
            continue;
        }
        let text = String::from_utf8_lossy(&got.body);
        let refs = extract_refs(&text);
        let form_info = discover_rs::forms::parse_page(&text);
        let link_raw = discover_rs::forms::privacy_link(&form_info);
        let privacy = link_raw.as_deref().map(|l| {
            if l.starts_with("http:") || l.starts_with("https:") {
                l.to_string()
            } else {
                resolve_url(&page, l)
            }
        });
        for (kind, addr) in &refs.embeds {
            let target = resolve_url(&page, addr);
            if let Some(h) = host_of(&target)
                && !origin.same(&target)
                && (target.starts_with("http://") || target.starts_with("https://"))
            {
                let entry = other_hosts
                    .entry(h)
                    .or_insert_with(|| (Vec::new(), Vec::new()));
                if !entry.0.contains(kind) {
                    entry.0.push(kind.clone());
                }
                if !entry.1.contains(&page) {
                    entry.1.push(page.clone());
                }
            }
        }
        let stem = parse_url(&page)
            .ok()
            .and_then(|p| {
                Path::new(p.path.trim_end_matches('/'))
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "home".to_string());
        let non_empty_forms: Vec<_> = form_info
            .forms
            .iter()
            .filter(|f| !f.fields.is_empty())
            .collect();
        let mut no_personal = Vec::new();
        let mut repeated = Vec::new();
        for (idx, form) in non_empty_forms.iter().enumerate() {
            let fields: Vec<String> = form.fields.iter().map(|(n, _)| n.clone()).collect();
            let action = resolve_url(
                &page,
                if form.action.is_empty() {
                    &page
                } else {
                    &form.action
                },
            );
            if fields.iter().all(|f| is_control_field(f)) {
                no_personal.push(fields);
                continue;
            }
            let key = (
                action.split('#').next().unwrap_or(&action).to_string(),
                fields.clone(),
            );
            if let Some(prev) = seen_forms.get(&key) {
                repeated.push(prev.clone());
                continue;
            }
            let loc = format!("{page}:{}", form.line);
            seen_forms.insert(key, loc.clone());
            let name = if !form.name.is_empty() {
                form.name.clone()
            } else if non_empty_forms.len() == 1 {
                stem.clone()
            } else {
                format!("{stem}_{}", idx + 1)
            };
            found.forms.push(FormFinding {
                id: slug(&format!("site_{name}")),
                locator: loc.clone(),
                fields: form.fields.clone(),
                notice_link: privacy.clone(),
                page_complete: refs.scripts == 0,
                confidence: "medium".to_string(),
                collector: COLLECTOR.to_string(),
            });
            if let Some(h) = host_of(&action)
                && (action.starts_with("http://") || action.starts_with("https://"))
                && !origin.same(&action)
            {
                found.flows.push(FlowFinding {
                    id: slug(&format!("form_to_{h}")),
                    host: h,
                    locator: loc,
                    fields,
                    confidence: "medium".to_string(),
                    source: "traffic".to_string(),
                    collector: COLLECTOR.to_string(),
                });
            }
        }
        let mut entry = Map::new();
        entry.insert("page".into(), json!(page));
        entry.insert("status".into(), json!(200));
        entry.insert("forms".into(), json!(non_empty_forms.len()));
        entry.insert("privacy_link".into(), json!(privacy));
        entry.insert("scripts".into(), json!(refs.scripts));
        if got.too_big {
            entry.insert("cut_at_bytes".into(), json!(MAX_BYTES));
            found.not_seen.push(format!(
                "the end of {page}: it is larger than {MAX_BYTES} bytes, so only the start was read"
            ));
        }
        if !no_personal.is_empty() {
            entry.insert("forms_without_personal_fields".into(), json!(no_personal));
        }
        if !repeated.is_empty() {
            entry.insert("forms_listed_on_another_page".into(), json!(repeated));
        }
        pages.push(Value::Object(entry));

        for link in refs.links {
            if queued.len() >= max_queued {
                if !queue_capped {
                    queue_capped = true;
                    not_read.push((
                        page.clone(),
                        format!("queued link limit of {max_queued} reached"),
                    ));
                }
                break;
            }
            let target = resolve_url(&page, &link);
            if queued.contains(&target)
                || !(target.starts_with("http://") || target.starts_with("https://"))
                || !origin.same(&target)
            {
                continue;
            }
            if let Ok(p) = parse_url(&target)
                && (is_action_link(&p.path, p.query.as_deref()) || is_not_page(&p.path))
            {
                continue;
            }
            queued.insert(target.clone());
            queue.push_back(target);
        }
    }

    if origin.scheme == "https"
        && origin.port == 443
        && robots.can_fetch(&format!("{}/", origin.text()))
    {
        let probe_host = if origin.host.contains(':') {
            format!("[{}]", origin.host)
        } else {
            origin.host.clone()
        };
        let plain = reader.get(&format!("http://{probe_host}/"));
        let loc = plain.location.as_deref().unwrap_or("");
        match plain.status {
            Some(st) => {
                let ok = (300..400).contains(&st) && sends_to_https(loc, &origin.host);
                check.insert("http_redirects_to_https".into(), json!(ok));
            }
            None => {
                check.insert("http_redirects_to_https".into(), Value::Null);
                check.insert("http_problem".into(), json!(plain.error));
            }
        }
    }

    finish_site(
        check,
        pages,
        not_read,
        cookies,
        other_hosts,
        left_site,
        first_headers.as_ref(),
        found,
        &reader,
        &origin,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_site(
    mut check: Map<String, Value>,
    pages: Vec<Value>,
    not_read: Vec<(String, String)>,
    cookies: BTreeMap<(String, String, String), Value>,
    other_hosts: BTreeMap<String, (Vec<String>, Vec<String>)>,
    left_site: Vec<Value>,
    headers: Option<&BTreeMap<String, String>>,
    mut found: Findings,
    reader: &Reader,
    origin: &Origin,
) -> Result<(Findings, Value, Value), String> {
    let mut by_why: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (p, w) in &not_read {
        by_why.entry(w.clone()).or_default().push(p.clone());
    }
    for (why, ps) in by_why {
        let shown = if ps.len() > 3 {
            format!("{} and {} more", ps[..3].join(", "), ps.len() - 3)
        } else {
            ps.join(", ")
        };
        found
            .not_seen
            .push(format!("{} page(s) not read ({why}): {shown}", ps.len()));
    }
    let pages_read = pages
        .iter()
        .filter(|p| p.get("status").and_then(Value::as_u64) == Some(200))
        .count();
    let https = check.get("https").and_then(Value::as_bool).unwrap_or(false);
    check.insert("pages_read".into(), json!(pages_read));
    if let Some(h) = headers {
        check.insert("security_headers".into(), security_headers(h, https));
    }
    let mut cookie_list: Vec<Value> = cookies.into_values().collect();
    cookie_list.sort_by(|a, b| {
        let ka = (
            a.get("domain").and_then(Value::as_str).unwrap_or(""),
            a.get("name").and_then(Value::as_str).unwrap_or(""),
        );
        let kb = (
            b.get("domain").and_then(Value::as_str).unwrap_or(""),
            b.get("name").and_then(Value::as_str).unwrap_or(""),
        );
        ka.cmp(&kb)
    });
    check.insert("cookies_before_consent".into(), Value::Array(cookie_list));
    let mut hosts_list: Vec<Value> = other_hosts
        .into_iter()
        .map(|(h, (kinds, ps))| {
            found.flows.push(FlowFinding {
                id: slug(&format!("site_to_{h}")),
                host: h.clone(),
                locator: format!("{} ({} from {h})", ps[0], kinds.join(", ")),
                fields: Vec::new(),
                confidence: "medium".to_string(),
                source: "traffic".to_string(),
                collector: COLLECTOR.to_string(),
            });
            json!({ "host": h, "kinds": kinds, "pages": ps })
        })
        .collect();
    hosts_list.sort_by(|a, b| {
        a.get("host")
            .and_then(Value::as_str)
            .cmp(&b.get("host").and_then(Value::as_str))
    });
    check.insert("other_hosts".into(), Value::Array(hosts_list));
    if !left_site.is_empty() {
        check.insert("links_off_site".into(), Value::Array(left_site));
    }
    if !not_read.is_empty() {
        let capped: Vec<Value> = not_read
            .iter()
            .take(100)
            .map(|(p, w)| json!({ "page": p, "why": w }))
            .collect();
        check.insert("pages_not_read".into(), Value::Array(capped));
        if not_read.len() > 100 {
            check.insert("pages_not_read_total".into(), json!(not_read.len()));
        }
    }
    let mut rec = check.clone();
    check.insert(
        "provenance".into(),
        json!({
            "source": "traffic",
            "locator": origin.text(),
            "collector": COLLECTOR,
            "confidence": "high",
            "confirmed_by": null,
        }),
    );
    rec.insert("kind".into(), json!("site"));
    rec.insert("target".into(), json!(origin.text()));
    rec.insert("pages".into(), Value::Array(pages));
    rec.insert("requests_made".into(), json!(reader.requests));
    rec.insert("request_delay_seconds".into(), json!(reader.delay));
    rec.insert("user_agent".into(), json!(user_agent()));

    let read_pages: Vec<String> = rec
        .get("pages")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|p| p.get("status").and_then(Value::as_u64) == Some(200))
                .filter_map(|p| p.get("page").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let hit: std::collections::HashSet<String> = read_pages
        .iter()
        .filter(|p| {
            found
                .forms
                .iter()
                .any(|f| f.locator.starts_with(&format!("{p}:")))
                || found.flows.iter().any(|f| {
                    f.locator.starts_with(&format!("{p}:"))
                        || f.locator.starts_with(&format!("{p} "))
                })
        })
        .cloned()
        .collect();
    found.scans.push(scan_entry(
        COLLECTOR,
        "pages",
        &read_pages,
        &hit,
        found.failures.len(),
    ));

    Ok((found, Value::Object(rec), Value::Object(check)))
}
