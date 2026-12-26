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
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use discover_rs::detect::PatternDetector;
use discover_rs::ids::slug;
use discover_rs::live::{
    check_conninfo, display_target, now_utc, sqlstate_reason, statement_log_notes, textish,
};
use discover_rs::model::{Collected, Column};
use md5::{Digest as _, Md5};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Map, Value, json};

pub const COLLECTOR: &str = "postgres";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SAMPLE_MAX: i64 = 1000;
const SAMPLE_CHARS: i64 = 2000;
const SAMPLE_BUDGET: Duration = Duration::from_secs(300);
const MAX_ROWS: usize = 100_000;
const MAX_TOTAL_ROW_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCRAM_ITERS: u32 = 1_000_000;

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
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Read for PgStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for PgStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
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
        if sql.as_bytes().contains(&0) {
            return Err("PostgreSQL query contains an invalid NUL byte".to_string());
        }
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.write_msg(b'Q', &body)?;
        let mut rows = Vec::new();
        let mut total_bytes = 0usize;
        let mut skipped_msgs = 0usize;
        let mut err_state: Option<String> = None;
        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'D' => {
                    if rows.len() >= MAX_ROWS {
                        return Err("PostgreSQL result exceeded row limit".to_string());
                    }
                    if payload.len() < 2 {
                        return Err("PostgreSQL sent a truncated row".to_string());
                    }
                    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let mut pos = 2usize;
                    let mut row = Vec::with_capacity(count);
                    for _ in 0..count {
                        if pos + 4 > payload.len() {
                            return Err("PostgreSQL sent a truncated row column".to_string());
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
                            let end = pos.checked_add(col_len as usize).ok_or_else(|| {
                                "PostgreSQL sent a malformed row length".to_string()
                            })?;
                            if end > payload.len() {
                                return Err("PostgreSQL sent a truncated row value".to_string());
                            }
                            let text = String::from_utf8_lossy(&payload[pos..end]).into_owned();
                            total_bytes = total_bytes
                                .checked_add(text.len())
                                .filter(|&b| b <= MAX_TOTAL_ROW_BYTES)
                                .ok_or_else(|| {
                                    "PostgreSQL result exceeded memory limit".to_string()
                                })?;
                            row.push(Some(text));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
                b'E' => {
                    if err_state.is_none() {
                        err_state = parse_error_sqlstate(&payload);
                    }
                }
                b'Z' => break,
                _ => {
                    skipped_msgs += 1;
                    if skipped_msgs > MAX_ROWS {
                        return Err("PostgreSQL sent too many control messages".to_string());
                    }
                }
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
    format!("\"{}\"", name.replace('\0', "").replace('"', "\"\""))
}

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

fn read_pgpass(host: &str, port: u16, dbname: &str, user: &str) -> Option<String> {
    let path = std::env::var_os("PGPASSFILE")
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".pgpass"))
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&path).ok()?;
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let content = std::fs::read_to_string(&path).ok()?;
    let port_s = port.to_string();
    for line in content.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = Vec::with_capacity(5);
        let mut cur = String::new();
        let mut esc = false;
        for ch in trimmed.chars() {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == ':' && fields.len() < 4 {
                fields.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
        }
        fields.push(cur);
        if fields.len() != 5 {
            continue;
        }
        let matches = |pat: &str, val: &str| pat == "*" || pat == val;
        if matches(&fields[0], host)
            && matches(&fields[1], &port_s)
            && matches(&fields[2], dbname)
            && matches(&fields[3], user)
        {
            return Some(fields[4].clone());
        }
    }
    None
}

fn md5_auth(client: &mut PgClient, user: &str, password: &str, salt: &[u8]) -> Result<(), String> {
    let mut inner = Md5::new();
    inner.update(password.as_bytes());
    inner.update(user.as_bytes());
    let inner_hex: String = inner
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut outer = Md5::new();
    outer.update(inner_hex.as_bytes());
    outer.update(salt);
    let outer_hex: String = outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut body = format!("md5{outer_hex}").into_bytes();
    body.push(0);
    client.write_msg(b'p', &body)
}

fn scram_sha256_auth(client: &mut PgClient, password: &str) -> Result<(), String> {
    let mut nonce_raw = [0u8; 18];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce_raw)
        .map_err(|_| "could not generate random SCRAM nonce".to_string())?;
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
    let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if code != 11 {
        return Err("could not authenticate to PostgreSQL (expected SCRAM continue)".to_string());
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
    if !s_nonce.starts_with(&c_nonce)
        || s_nonce.len() <= c_nonce.len()
        || iters == 0
        || iters > MAX_SCRAM_ITERS
    {
        return Err("PostgreSQL SCRAM challenge was invalid".to_string());
    }
    let salt = b64_decode(&salt_b64)?;
    let salted = pbkdf2_sha256(password.as_bytes(), &salt, iters);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256_bytes(&client_key);
    let server_key = hmac_sha256(&salted, b"Server Key");
    let client_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{client_first_bare},{server_first},{client_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let expected_server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let client_final = format!("{client_final_no_proof},p={}", b64_encode(&proof));
    client.write_msg(b'p', client_final.as_bytes())?;

    let (tag2, payload2) = client.read_msg()?;
    if tag2 == b'E' {
        let st = parse_error_sqlstate(&payload2).unwrap_or_default();
        return Err(format!(
            "PostgreSQL authentication failed ({})",
            sqlstate_reason(Some(&st))
        ));
    }
    if tag2 != b'R' || payload2.len() < 4 {
        return Err("PostgreSQL authentication failed".to_string());
    }
    let code2 = u32::from_be_bytes([payload2[0], payload2[1], payload2[2], payload2[3]]);
    if code2 != 12 {
        return Err("PostgreSQL authentication failed (expected SCRAM final)".to_string());
    }
    let server_final = String::from_utf8_lossy(&payload2[4..]);
    let mut server_sig_b64 = None;
    for part in server_final.split(',') {
        if let Some(v) = part.strip_prefix("v=") {
            server_sig_b64 = Some(v);
        }
    }
    let Some(sig_b64) = server_sig_b64 else {
        return Err("PostgreSQL SCRAM server signature missing".to_string());
    };
    let server_sig = b64_decode(sig_b64)?;
    if !ct_eq(&server_sig, &expected_server_sig) {
        return Err("PostgreSQL SCRAM server signature mismatch".to_string());
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

#[derive(Debug)]
struct VerifyCaOnly {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for VerifyCaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Verify CA chain against roots; skip hostname match (libpq sslmode=verify-ca).
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            _server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn load_pg_roots(sslrootcert: Option<&str>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = sslrootcert.filter(|s| !s.is_empty()) {
        let bytes = std::fs::read(Path::new(ca_path))
            .map_err(|e| format!("could not read sslrootcert {ca_path}: {e}"))?;
        let mut count = 0usize;
        for cert in CertificateDer::pem_slice_iter(&bytes) {
            let c = cert.map_err(|e| format!("invalid sslrootcert {ca_path}: {e}"))?;
            roots
                .add(c)
                .map_err(|e| format!("invalid sslrootcert {ca_path}: {e}"))?;
            count += 1;
        }
        if count == 0 {
            return Err(format!("sslrootcert {ca_path} contains no certificates"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

fn upgrade_pg_tls(
    tcp: TcpStream,
    host: &str,
    sslmode: &str,
    sslrootcert: Option<&str>,
) -> Result<PgStream, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = match sslmode {
        "verify-full" => {
            let roots = load_pg_roots(sslrootcert)?;
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        }
        "verify-ca" => {
            let roots = Arc::new(load_pg_roots(sslrootcert)?);
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                roots,
                provider.clone(),
            )
            .build()
            .map_err(|e| e.to_string())?;
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(VerifyCaOnly { inner }))
                    .with_no_client_auth(),
            )
        }
        "allow" | "prefer" | "require" => Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
                .with_no_client_auth(),
        ),
        other => {
            return Err(format!("unknown PostgreSQL sslmode: {other}"));
        }
    };
    let sn = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid PostgreSQL hostname: {e}"))?;
    let conn = rustls::ClientConnection::new(cfg, sn)
        .map_err(|e| format!("could not start TLS with PostgreSQL: {e}"))?;
    Ok(PgStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

fn connect_tcp_multi(host: &str, port: u16) -> Result<TcpStream, String> {
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = target
        .to_socket_addrs()
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("could not connect to PostgreSQL: address not resolved".to_string());
    }
    let mut last_err = String::from("could not connect to PostgreSQL");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(tcp) => {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(35)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
                return Ok(tcp);
            }
            Err(e) => last_err = format!("could not connect to PostgreSQL: {e}"),
        }
    }
    Err(last_err)
}

fn open_pg_stream(
    host: &str,
    port: u16,
    sslmode: &str,
    sslrootcert: Option<&str>,
    try_tls: bool,
) -> Result<PgStream, String> {
    #[cfg(unix)]
    if host.starts_with('/') {
        let sock_path = Path::new(host).join(format!(".s.PGSQL.{port}"));
        let sock = std::os::unix::net::UnixStream::connect(&sock_path).map_err(|e| {
            format!(
                "could not connect to PostgreSQL socket {}: {e}",
                sock_path.display()
            )
        })?;
        let _ = sock.set_read_timeout(Some(Duration::from_secs(35)));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
        return Ok(PgStream::Unix(sock));
    }
    let mut tcp = connect_tcp_multi(host, port)?;
    if !try_tls {
        return Ok(PgStream::Plain(tcp));
    }
    let ssl_req = [0u8, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    tcp.write_all(&ssl_req)
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
    let mut resp = [0u8; 1];
    tcp.read_exact(&mut resp)
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
    match resp[0] {
        b'S' => upgrade_pg_tls(tcp, host, sslmode, sslrootcert),
        b'N' => {
            if matches!(sslmode, "require" | "verify-ca" | "verify-full") {
                Err("PostgreSQL server refused TLS, required by sslmode".to_string())
            } else {
                Ok(PgStream::Plain(tcp))
            }
        }
        b'E' => Err("PostgreSQL server returned an error during SSL negotiation".to_string()),
        _ => Err("PostgreSQL server sent an unexpected SSL negotiation response".to_string()),
    }
}

fn handshake_pg(
    mut client: PgClient,
    user: &str,
    dbname: &str,
    password: &str,
) -> Result<PgClient, String> {
    let mut startup = Vec::new();
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    for (k, v) in [
        ("user", user),
        ("database", dbname),
        ("client_encoding", "UTF8"),
        ("application_name", "evidex (read-only)"),
    ] {
        if k.contains('\0') || v.contains('\0') {
            return Err("PostgreSQL connection parameter must not contain NUL bytes".to_string());
        }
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
                        let mut body = password.as_bytes().to_vec();
                        body.push(0);
                        client.write_msg(b'p', &body)?;
                    }
                    5 => {
                        if payload.len() < 8 {
                            return Err("PostgreSQL MD5 salt missing".to_string());
                        }
                        md5_auth(&mut client, user, password, &payload[4..8])?;
                    }
                    10 => {
                        let mechs = &payload[4..];
                        let offered: Vec<&str> = mechs
                            .split(|&b| b == 0)
                            .filter(|s| !s.is_empty())
                            .filter_map(|s| std::str::from_utf8(s).ok())
                            .collect();
                        if !offered.contains(&"SCRAM-SHA-256") {
                            return Err(
                                "PostgreSQL server did not offer SCRAM-SHA-256 authentication"
                                    .to_string(),
                            );
                        }
                        scram_sha256_auth(&mut client, password)?;
                    }
                    12 => {} // SASLFinal
                    other => {
                        return Err(format!(
                            "PostgreSQL authentication method {other} is not supported in the pure-Rust build (use SCRAM-SHA-256, md5, cleartext, or trust)"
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
    Ok(client)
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
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| std::env::var("PGUSER").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("USER").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "postgres".to_string());
    let dbname = params
        .get("dbname")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| std::env::var("PGDATABASE").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| user.clone());
    let password = params
        .get("password")
        .cloned()
        .or_else(|| std::env::var("PGPASSWORD").ok())
        .or_else(|| read_pgpass(&host, port, &dbname, &user))
        .unwrap_or_default();
    let sslmode = params
        .get("sslmode")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| std::env::var("PGSSLMODE").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "prefer".to_string());
    if !matches!(
        sslmode.as_str(),
        "disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full"
    ) {
        return Err(format!("invalid PostgreSQL sslmode {sslmode:?}"));
    }
    let sslrootcert = params
        .get("sslrootcert")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            std::env::var("PGSSLROOTCERT")
                .ok()
                .filter(|s| !s.is_empty())
        });

    let client = match sslmode.as_str() {
        "disable" => {
            let s = open_pg_stream(&host, port, &sslmode, sslrootcert.as_deref(), false)?;
            handshake_pg(PgClient { stream: s }, &user, &dbname, &password)?
        }
        "allow" => {
            let s = open_pg_stream(&host, port, &sslmode, sslrootcert.as_deref(), false)?;
            match handshake_pg(PgClient { stream: s }, &user, &dbname, &password) {
                Ok(c) => c,
                Err(_) => {
                    let s2 = open_pg_stream(&host, port, &sslmode, sslrootcert.as_deref(), true)?;
                    handshake_pg(PgClient { stream: s2 }, &user, &dbname, &password)?
                }
            }
        }
        _ => {
            let s = open_pg_stream(&host, port, &sslmode, sslrootcert.as_deref(), true)?;
            handshake_pg(PgClient { stream: s }, &user, &dbname, &password)?
        }
    };

    Ok((client, sslmode, host, port, dbname))
}

fn pg_err(state: &str) -> String {
    let why = match state {
        "42501" => "no permission".to_string(),
        "57014" => "a query took too long".to_string(),
        "55P03" => "a lock wait".to_string(),
        other => {
            let class: String = other.chars().take(2).collect();
            format!(
                "error class {}",
                if class.len() == 2 {
                    class.as_str()
                } else {
                    "unknown"
                }
            )
        }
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
        if let Err(state) = client.query("SAVEPOINT evidex_sample") {
            found.not_sampled.push(format!(
                "{schema}.{tname}.{col}: {}",
                sqlstate_reason(Some(&state))
            ));
            continue;
        }
        match client.query(&q) {
            Ok(rows) => {
                if let Err(state) = client.query("RELEASE SAVEPOINT evidex_sample") {
                    return Err(pg_err(&state));
                }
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

    let mut tables_sorted: Vec<_> = tables.into_values().collect();
    tables_sorted.sort_by(|a, b| a.schema.cmp(&b.schema).then_with(|| a.name.cmp(&b.name)));
    let tables_json: Vec<Value> = tables_sorted
        .into_iter()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_checks_slices_properly() {
        assert!(ct_eq(b"abcdef", b"abcdef"));
        assert!(!ct_eq(b"abcdef", b"abcdeg"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
