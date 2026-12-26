//! Pure-Rust live PostgreSQL reader (`evidex discover --postgres`), mirroring
//! `src/evidex/discover/live/postgres.py` over the PostgreSQL v3 wire protocol.
//!
//! Safety:
//! - Refuses passwords in CLI `--postgres` strings (via `discover_rs::live::check_conninfo`).
//! - Uses optional TLS upgrade via `rustls` (respecting `sslmode`).
//! - Supports trust, cleartext, and SCRAM-SHA-256 authentication (no unsafe C/libpq).
//! - Always starts `BEGIN READ ONLY`, verifies `SHOW transaction_read_only` == `"on"`,
//!   sets `statement_timeout = '30s'` and `lock_timeout = '5s'`, rolls back and terminates.
//! - Samples text columns inside savepoints, passes values to `PatternDetector`, and drops them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use discover_rs::detect::PatternDetector;
use discover_rs::ids::slug;
use discover_rs::live::{
    check_conninfo, display_target, now_utc, sqlstate_reason, statement_log_notes, textish,
};
use discover_rs::model::{Collected, Column};
use rustls::pki_types::ServerName;
use serde_json::{Map, Value, json};

pub const COLLECTOR: &str = "postgres";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SAMPLE_MAX: i64 = 1000;
const SAMPLE_CHARS: i64 = 2000;
const SAMPLE_BUDGET: Duration = Duration::from_secs(300);

const Q_ME: &str = "SELECT current_user, pg_catalog.current_database(), pg_catalog.current_setting('server_version'), pg_catalog.pg_is_in_recovery()::text, r.rolsuper::text, r.rolbypassrls::text FROM pg_catalog.pg_roles r WHERE r.rolname = current_user";
const Q_MY_TLS: &str =
    "SELECT ssl::text, version FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()";
const Q_SETTINGS: &str = "SELECT name, setting FROM pg_catalog.pg_settings WHERE name IN ('ssl','password_encryption','data_checksums','log_connections','log_disconnections','log_statement','log_min_duration_statement','shared_preload_libraries','pgaudit.log','pgaudit.log_relation') ORDER BY name";
const Q_EXTENSIONS: &str =
    "SELECT extname, extversion FROM pg_catalog.pg_extension ORDER BY extname";
const Q_ROLES: &str = "SELECT rolname, rolsuper::text, rolbypassrls::text, rolcanlogin::text FROM pg_catalog.pg_roles WHERE (rolsuper OR rolbypassrls) AND rolname NOT LIKE 'pg\\_%' ORDER BY rolname";
const Q_TABLES: &str = "SELECT c.oid::text, n.nspname, c.relname, c.relkind::text, c.relrowsecurity::text, c.relforcerowsecurity::text, pg_catalog.pg_get_userbyid(c.relowner), pg_catalog.obj_description(c.oid, 'pg_class'), pg_catalog.has_table_privilege(c.oid, 'SELECT')::text, (pg_catalog.has_table_privilege(c.oid, 'INSERT') OR pg_catalog.has_table_privilege(c.oid, 'UPDATE') OR pg_catalog.has_table_privilege(c.oid, 'DELETE') OR pg_catalog.has_table_privilege(c.oid, 'TRUNCATE'))::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%' ORDER BY n.nspname, c.relname";
const Q_CONSTRAINTS: &str = "SELECT con.conrelid::text, con.conname, con.contype::text, pg_catalog.pg_get_constraintdef(con.oid) FROM pg_catalog.pg_constraint con JOIN pg_catalog.pg_class c ON c.oid = con.conrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE con.contype IN ('p', 'f', 'u') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%' ORDER BY con.conrelid, con.conname";
const Q_GRANTS: &str = "SELECT c.oid::text, CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a WHERE c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%' ORDER BY c.oid, 2, 3";
const Q_COLUMNS: &str = "SELECT c.oid::text, a.attnum::text, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull::text, pg_catalog.col_description(c.oid, a.attnum), t.typcategory::text, t.typname, pg_catalog.has_column_privilege(c.oid, a.attnum, 'SELECT')::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_type t ON t.oid = a.atttypid WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'm', 'f', 'v') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%' ORDER BY c.oid, a.attnum";

enum PgStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for PgStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for PgStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

struct PgClient {
    stream: PgStream,
}

impl PgClient {
    fn read_msg(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut head = [0u8; 5];
        self.stream
            .read_exact(&mut head)
            .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
        let tag = head[0];
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len < 4 {
            return Err("PostgreSQL sent a malformed message".to_string());
        }
        let body_len = len - 4;
        if body_len > 64 * 1024 * 1024 {
            return Err("PostgreSQL message exceeded size limit".to_string());
        }
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            self.stream
                .read_exact(&mut body)
                .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
        }
        Ok((tag, body))
    }

    fn write_msg(&mut self, tag: u8, body: &[u8]) -> Result<(), String> {
        let len = (body.len() + 4) as u32;
        let mut buf = Vec::with_capacity(5 + body.len());
        buf.push(tag);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(body);
        self.stream
            .write_all(&buf)
            .map_err(|e| format!("PostgreSQL connection error: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("PostgreSQL connection error: {e}"))
    }

    fn query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.write_msg(b'Q', &body)?;
        let mut rows = Vec::new();
        let mut err_state: Option<String> = None;
        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'D' => {
                    if payload.len() < 2 {
                        continue;
                    }
                    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let mut pos = 2usize;
                    let mut row = Vec::with_capacity(count);
                    for _ in 0..count {
                        if pos + 4 > payload.len() {
                            break;
                        }
                        let col_len = i32::from_be_bytes([
                            payload[pos],
                            payload[pos + 1],
                            payload[pos + 2],
                            payload[pos + 3],
                        ]);
                        pos += 4;
                        if col_len < 0 {
                            row.push(None);
                        } else {
                            let end = pos + col_len as usize;
                            if end > payload.len() {
                                break;
                            }
                            row.push(Some(
                                String::from_utf8_lossy(&payload[pos..end]).into_owned(),
                            ));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
                b'E' => {
                    err_state = parse_error_sqlstate(&payload);
                }
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(st) = err_state {
            return Err(st);
        }
        Ok(rows)
    }

    fn terminate(&mut self) {
        let _ = self.write_msg(b'X', &[]);
    }
}

fn parse_error_sqlstate(payload: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let code = payload[pos];
        if code == 0 {
            break;
        }
        pos += 1;
        let end = payload[pos..].iter().position(|&b| b == 0)?;
        let val = String::from_utf8_lossy(&payload[pos..pos + end]).into_owned();
        if code == b'C' {
            return Some(val);
        }
        pos += end + 1;
    }
    Some(String::new())
}

fn pg_bool(s: &str) -> bool {
    matches!(s, "t" | "true" | "on" | "1")
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

// Pure-Rust RFC 2104 HMAC-SHA256 using ring (already in Cargo.toml) — wait, ring has hmac!
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iterations.max(1)).unwrap(),
        salt,
        password,
        &mut out,
    );
    out
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".to_string()),
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn scram_sha256_auth(client: &mut PgClient, password: &str) -> Result<(), String> {
    let mut nonce_raw = [0u8; 18];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce_raw);
    let c_nonce = b64_encode(&nonce_raw);
    let client_first_bare = format!("n=,r={c_nonce}");
    let client_first = format!("n,,{client_first_bare}");
    let mech = b"SCRAM-SHA-256\0";
    let mut init_body = Vec::with_capacity(mech.len() + 4 + client_first.len());
    init_body.extend_from_slice(mech);
    init_body.extend_from_slice(&(client_first.len() as u32).to_be_bytes());
    init_body.extend_from_slice(client_first.as_bytes());
    client.write_msg(b'p', &init_body)?;

    let (tag, payload) = client.read_msg()?;
    if tag != b'R' || payload.len() < 4 {
        return Err("could not authenticate to PostgreSQL (SCRAM step 1)".to_string());
    }
    let server_first = String::from_utf8_lossy(&payload[4..]).into_owned();
    let mut s_nonce = String::new();
    let mut salt_b64 = String::new();
    let mut iters = 0u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v.to_string();
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = v.to_string();
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse::<u32>().unwrap_or(0);
        }
    }
    if !s_nonce.starts_with(&c_nonce) || iters == 0 {
        return Err("PostgreSQL SCRAM challenge was invalid".to_string());
    }
    let salt = b64_decode(&salt_b64)?;
    let salted = pbkdf2_sha256(password.as_bytes(), &salt, iters);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256_bytes(&client_key);
    let client_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{client_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let client_final = format!("{client_final_no_proof},p={}", b64_encode(&proof));
    client.write_msg(b'p', client_final.as_bytes())?;

    let (tag2, _) = client.read_msg()?;
    if tag2 != b'R' {
        return Err("PostgreSQL authentication failed".to_string());
    }
    Ok(())
}

fn connect_pg(
    params: &BTreeMap<String, String>,
) -> Result<(PgClient, String, String, u16, String), String> {
    let host = params
        .get("host")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| std::env::var("PGHOST").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "localhost".to_string());
    let port_str = params
        .get("port")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| std::env::var("PGPORT").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "5432".to_string());
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid PostgreSQL port {port_str:?}"))?;
    let user = params
        .get("user")
        .cloned()
        .or_else(|| std::env::var("PGUSER").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("USER").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "postgres".to_string());
    let dbname = params
        .get("dbname")
        .cloned()
        .or_else(|| std::env::var("PGDATABASE").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| user.clone());
    let password = params
        .get("password")
        .cloned()
        .or_else(|| std::env::var("PGPASSWORD").ok())
        .unwrap_or_default();
    let sslmode = params
        .get("sslmode")
        .cloned()
        .or_else(|| std::env::var("PGSSLMODE").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "prefer".to_string());

    let addr = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?
        .next()
        .ok_or_else(|| "could not connect to PostgreSQL: address not resolved".to_string())?;
    let mut tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(35)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    let stream = if sslmode != "disable" {
        // Send SSLRequest (length 8, code 80877103)
        let ssl_req = [0u8, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        tcp.write_all(&ssl_req)
            .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
        let mut resp = [0u8; 1];
        tcp.read_exact(&mut resp)
            .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
        if resp[0] == b'S' {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let sn = ServerName::try_from(host.clone())
                .map_err(|e| format!("invalid PostgreSQL hostname: {e}"))?;
            let conn = rustls::ClientConnection::new(cfg, sn)
                .map_err(|e| format!("could not start TLS with PostgreSQL: {e}"))?;
            PgStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
        } else if matches!(sslmode.as_str(), "require" | "verify-ca" | "verify-full") {
            return Err("PostgreSQL server refused TLS, required by sslmode".to_string());
        } else {
            PgStream::Plain(tcp)
        }
    } else {
        PgStream::Plain(tcp)
    };

    let mut client = PgClient { stream };
    // StartupMessage (protocol 3.0)
    let mut startup = Vec::new();
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    for (k, v) in [
        ("user", user.as_str()),
        ("database", dbname.as_str()),
        ("application_name", "evidex (read-only)"),
    ] {
        startup.extend_from_slice(k.as_bytes());
        startup.push(0);
        startup.extend_from_slice(v.as_bytes());
        startup.push(0);
    }
    startup.push(0);
    let len = (startup.len() + 4) as u32;
    let mut packet = Vec::with_capacity(4 + startup.len());
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&startup);
    client
        .stream
        .write_all(&packet)
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;

    // Auth loop
    loop {
        let (tag, payload) = client.read_msg()?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err("PostgreSQL authentication response invalid".to_string());
                }
                let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match code {
                    0 => {} // AuthenticationOk
                    3 => {
                        // CleartextPassword
                        let mut body = password.as_bytes().to_vec();
                        body.push(0);
                        client.write_msg(b'p', &body)?;
                    }
                    10 => {
                        // SASL (SCRAM-SHA-256)
                        scram_sha256_auth(&mut client, &password)?;
                    }
                    12 => {} // SASLFinal
                    other => {
                        return Err(format!(
                            "PostgreSQL authentication method {other} is not supported in the pure-Rust build (use SCRAM-SHA-256 or trust)"
                        ));
                    }
                }
            }
            b'E' => {
                let st = parse_error_sqlstate(&payload).unwrap_or_default();
                return Err(format!(
                    "could not connect to PostgreSQL ({})",
                    sqlstate_reason(Some(&st))
                ));
            }
            b'Z' => break,
            _ => {}
        }
    }

    Ok((client, sslmode, host, port, dbname))
}

fn pg_err(state: &str) -> String {
    let why = match state {
        "42501" => "no permission".to_string(),
        "57014" => "a query took too long".to_string(),
        "55P03" => "a lock wait".to_string(),
        other => format!(
            "error class {}",
            if other.len() >= 2 {
                &other[..2]
            } else {
                "unknown"
            }
        ),
    };
    format!("PostgreSQL stopped the read ({why})")
}

pub fn read_postgres(
    conninfo: &str,
    store_id: Option<&str>,
    sample: i64,
    detector: Option<&PatternDetector>,
    password_allowed: bool,
) -> Result<(Collected, Value), String> {
    let pairs = check_conninfo(conninfo, password_allowed).map_err(|e| e.to_string())?;
    let params: BTreeMap<String, String> = pairs.into_iter().collect();
    let sample = sample.clamp(0, SAMPLE_MAX);
    let (mut client, sslmode, host, port, dbname) = connect_pg(&params)?;

    let res = read_pg_inner(
        &mut client,
        &sslmode,
        &host,
        port,
        &dbname,
        store_id,
        sample,
        detector,
    );
    let _ = client.query("ROLLBACK");
    client.terminate();
    res
}

#[allow(clippy::too_many_arguments)]
fn read_pg_inner(
    client: &mut PgClient,
    sslmode: &str,
    host: &str,
    port: u16,
    dbname: &str,
    store_id: Option<&str>,
    sample: i64,
    detector: Option<&PatternDetector>,
) -> Result<(Collected, Value), String> {
    client.query("BEGIN READ ONLY").map_err(|e| pg_err(&e))?;
    let ro = client
        .query("SHOW transaction_read_only")
        .map_err(|e| pg_err(&e))?;
    if ro
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_deref())
        != Some("on")
    {
        return Err(
            "the database did not start a read-only transaction; nothing was read".to_string(),
        );
    }
    client
        .query("SET LOCAL statement_timeout = '30s'")
        .map_err(|e| pg_err(&e))?;
    client
        .query("SET LOCAL lock_timeout = '5s'")
        .map_err(|e| pg_err(&e))?;

    let me = client.query(Q_ME).map_err(|e| pg_err(&e))?;
    let me_row = me
        .first()
        .ok_or_else(|| "PostgreSQL returned no session info".to_string())?;
    let cell =
        |r: &[Option<String>], i: usize| r.get(i).and_then(|x| x.clone()).unwrap_or_default();
    let user = cell(me_row, 0);
    let db = cell(me_row, 1);
    let version = cell(me_row, 2);
    let replica = pg_bool(&cell(me_row, 3));
    let superuser = pg_bool(&cell(me_row, 4));
    let bypass_rls = pg_bool(&cell(me_row, 5));

    let target = display_target(
        Some(host),
        Some(&port.to_string()),
        Some(if db.is_empty() { dbname } else { &db }),
    );
    let store = store_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| slug(&db));
    let mut found = Collected::new(
        store.clone(),
        "relational_database",
        target.clone(),
        "schema",
        COLLECTOR,
    );
    found.live = true;

    let tls_rows = client.query(Q_MY_TLS).map_err(|e| pg_err(&e))?;
    let (encrypted, tls_ver) = match tls_rows.first() {
        Some(r) if pg_bool(&cell(r, 0)) => (true, r.get(1).cloned().flatten()),
        _ => (false, None),
    };

    let mut settings = Map::new();
    for r in client.query(Q_SETTINGS).map_err(|e| pg_err(&e))? {
        settings.insert(cell(&r, 0), json!(cell(&r, 1)));
    }
    let extensions: Vec<Value> = client
        .query(Q_EXTENSIONS)
        .map_err(|e| pg_err(&e))?
        .into_iter()
        .map(|r| json!({ "name": cell(&r, 0), "version": cell(&r, 1) }))
        .collect();
    found
        .not_seen
        .extend(statement_log_notes(&settings, &extensions));

    let roles: Vec<Value> = client
        .query(Q_ROLES)
        .map_err(|e| pg_err(&e))?
        .into_iter()
        .map(|r| {
            json!({
                "name": cell(&r, 0),
                "superuser": pg_bool(&cell(&r, 1)),
                "bypasses_row_level_security": pg_bool(&cell(&r, 2)),
                "can_log_in": pg_bool(&cell(&r, 3)),
            })
        })
        .collect();

    struct TableInfo {
        schema: String,
        name: String,
        kind: String,
        relkind: String,
        label: String,
        owner: String,
        comment: Option<String>,
        rls: bool,
        force_rls: bool,
        can_select: bool,
        columns: Vec<Value>,
        constraints: Vec<Value>,
        grants: BTreeMap<String, Vec<String>>,
    }

    let mut tables: BTreeMap<String, TableInfo> = BTreeMap::new();
    let mut can_write = Vec::new();
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in client.query(Q_TABLES).map_err(|e| pg_err(&e))? {
        let oid = cell(&r, 0);
        let schema = cell(&r, 1);
        let name = cell(&r, 2);
        let rk = cell(&r, 3);
        let kind = match rk.as_str() {
            "r" => "table",
            "p" => "partitioned table",
            "m" => "materialized view",
            "f" => "foreign table",
            "v" => "view",
            other => other,
        }
        .to_string();
        let holds_rows = matches!(rk.as_str(), "r" | "p" | "m" | "f");
        if holds_rows {
            *name_counts.entry(name.clone()).or_insert(0) += 1;
        }
        if pg_bool(&cell(&r, 9)) && holds_rows {
            can_write.push(format!("{schema}.{name}"));
        }
        tables.insert(
            oid,
            TableInfo {
                schema,
                name: name.clone(),
                kind,
                relkind: rk,
                label: name,
                owner: cell(&r, 6),
                comment: r.get(7).cloned().flatten(),
                rls: pg_bool(&cell(&r, 4)),
                force_rls: pg_bool(&cell(&r, 5)),
                can_select: pg_bool(&cell(&r, 8)),
                columns: Vec::new(),
                constraints: Vec::new(),
                grants: BTreeMap::new(),
            },
        );
    }
    let twice: BTreeSet<String> = name_counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(n, _)| n)
        .collect();
    for t in tables.values_mut() {
        if twice.contains(&t.name) {
            t.label = format!("{}.{}", t.schema, t.name);
        }
    }

    for r in client.query(Q_CONSTRAINTS).map_err(|e| pg_err(&e))? {
        let oid = cell(&r, 0);
        if let Some(t) = tables.get_mut(&oid) {
            let ct_raw = cell(&r, 2);
            let ct = match ct_raw.as_str() {
                "p" => "primary key",
                "f" => "foreign key",
                "u" => "unique",
                other => other,
            };
            t.constraints.push(json!({
                "name": cell(&r, 1),
                "type": ct,
                "definition": cell(&r, 3),
            }));
        }
    }

    for r in client.query(Q_GRANTS).map_err(|e| pg_err(&e))? {
        let oid = cell(&r, 0);
        if let Some(t) = tables.get_mut(&oid) {
            t.grants.entry(cell(&r, 1)).or_default().push(cell(&r, 2));
        }
    }

    let mut to_sample: Vec<(String, String, String, String)> = Vec::new();
    for r in client.query(Q_COLUMNS).map_err(|e| pg_err(&e))? {
        let oid = cell(&r, 0);
        let Some(t) = tables.get_mut(&oid) else {
            continue;
        };
        let col = cell(&r, 2);
        let ctype = cell(&r, 3);
        let not_null = pg_bool(&cell(&r, 4));
        let comment = r.get(5).cloned().flatten();
        let category = cell(&r, 6);
        let typname = cell(&r, 7);
        let col_select = pg_bool(&cell(&r, 8));
        t.columns.push(json!({
            "name": col,
            "type": ctype,
            "not_null": not_null,
            "comment": comment,
        }));
        if !matches!(t.relkind.as_str(), "r" | "p" | "m" | "f") {
            continue;
        }
        found.columns.push(Column::new(
            t.label.clone(),
            col.clone(),
            ctype.to_lowercase(),
            format!("{target}/{} ({}.{col})", t.schema, t.label),
            "schema",
            COLLECTOR,
            store.clone(),
        ));
        if sample > 0 && detector.is_some() && textish(&category, &typname) {
            if t.relkind == "f" {
                found.not_sampled.push(format!(
                    "{}.{}.{col}: a foreign table, whose rows live on another server; the reader does not make the database reach it",
                    t.schema, t.name
                ));
            } else if col_select {
                to_sample.push((t.schema.clone(), t.name.clone(), t.label.clone(), col));
            } else {
                found.not_sampled.push(format!(
                    "{}.{}.{col}: no permission to read it",
                    t.schema, t.name
                ));
            }
        }
    }

    let mut sampled_count = 0usize;
    let deadline = Instant::now() + SAMPLE_BUDGET;
    for (schema, tname, label, col) in to_sample {
        if Instant::now() > deadline {
            found.not_sampled.push(format!(
                "{schema}.{tname}.{col}: the time allowed for sampling (300 seconds) ran out"
            ));
            continue;
        }
        let q = format!(
            "SELECT left({}::text, {SAMPLE_CHARS}) FROM {}.{} WHERE {} IS NOT NULL LIMIT {sample}",
            quote_ident(&col),
            quote_ident(&schema),
            quote_ident(&tname),
            quote_ident(&col),
        );
        let _ = client.query("SAVEPOINT evidex_sample");
        match client.query(&q) {
            Ok(rows) => {
                let _ = client.query("RELEASE SAVEPOINT evidex_sample");
                let values: Vec<String> = rows
                    .into_iter()
                    .filter_map(|mut r| r.pop().flatten())
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                if !values.is_empty()
                    && let Some(det) = detector
                {
                    sampled_count += 1;
                    found
                        .sampled
                        .insert((label.clone(), col.clone()), values.len() as u64);
                    let hits = det.analyze(&values);
                    if !hits.is_empty() {
                        found.entity_hits.insert((label, col), hits);
                    }
                }
            }
            Err(state) => {
                let _ = client.query("ROLLBACK TO SAVEPOINT evidex_sample");
                let _ = client.query("RELEASE SAVEPOINT evidex_sample");
                found.not_sampled.push(format!(
                    "{schema}.{tname}.{col}: {}",
                    sqlstate_reason(Some(&state))
                ));
            }
        }
    }

    let tables_json: Vec<Value> = tables
        .into_values()
        .map(|t| {
            json!({
                "schema": t.schema,
                "name": t.name,
                "kind": t.kind,
                "owner": t.owner,
                "comment": t.comment,
                "row_level_security": t.rls,
                "row_level_security_forced": t.force_rls,
                "you_can_select": t.can_select,
                "columns": t.columns,
                "constraints": t.constraints,
                "grants": t.grants,
            })
        })
        .collect();
    let mut entity_counts = Map::new();
    for ((t, c), h) in &found.entity_hits {
        entity_counts.insert(format!("{t}.{c}"), json!(h));
    }
    let cert_checked = matches!(sslmode, "verify-ca" | "verify-full");
    let record = json!({
        "kind": "postgres",
        "target": target,
        "read_at": now_utc(),
        "connected_as": user,
        "server_version": version,
        "database": db,
        "read_only_replica": replica,
        "read_only_transaction": true,
        "connection": {
            "encrypted": encrypted,
            "tls_version": tls_ver,
            "sslmode": sslmode,
            "certificate_checked": cert_checked,
        },
        "your_role": {
            "superuser": superuser,
            "bypasses_row_level_security": bypass_rls,
            "tables_it_could_change": can_write,
        },
        "settings": Value::Object(settings),
        "extensions": extensions,
        "privileged_roles": roles,
        "tables": tables_json,
        "sampling": {
            "rows_per_column": sample,
            "detector": if sample > 0 && detector.is_some() { Some("patterns") } else { None },
            "columns_sampled": sampled_count,
            "entity_counts": Value::Object(entity_counts),
            "not_sampled": found.not_sampled,
        },
    });
    Ok((found, record))
}
