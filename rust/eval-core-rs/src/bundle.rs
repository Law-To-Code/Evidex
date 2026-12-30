//! Evidence-bundle writing, Ed25519 key generation/signing, and record cross-checks,
//! mirroring `src/evidex/bundle.py`, `bundle_keys.py`, and `bundle_checks.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use history_rs::canonical_bytes;
use record_files_rs::acceptances::load_acceptances;
use record_files_rs::date::{parse_date_iso, today};
use record_files_rs::duties::{check_duties as eval_duties, load_duties};
use record_files_rs::imports::{SHOWN, load_imports};
use record_files_rs::retention::load_schedule;
use record_files_rs::signoff::{load_signoff, status as signoff_status};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use validation_rs::bundle::inventory_hash_matches;
use yaml_rs::load_document;

use crate::evaluate::inventory_hash;
use crate::packs::{load_pack, rego_path};
use crate::{EVIDEX_VERSION, format_json_pretty};

pub const FORMAT: &str = "evidex-bundle/1";
pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.sig";
pub const PASSPHRASE_ENV: &str = "EVIDEX_KEY_PASSPHRASE";

pub const RECORD_ROLES: &[&str] = &[
    "acceptances",
    "plan",
    "incident",
    "duties",
    "history",
    "imports",
    "signoff",
    "crosswalk",
    "retention",
];

// RFC 8410 DER prefixes for Ed25519 PKCS#8 PrivateKeyInfo and SubjectPublicKeyInfo.
const ED25519_PKCS8_PREFIX: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn decode_pem(data: &[u8], expected_label: &str, label: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(data).map_err(|_| format!("{label}: not a PEM key"))?;
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut inside = false;
    let mut finished = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !inside {
            if trimmed == begin {
                inside = true;
            }
        } else if trimmed == end {
            finished = true;
            break;
        } else {
            b64.push_str(trimmed);
        }
    }
    if !inside || !finished {
        return Err(format!("{label}: not a PEM {expected_label}"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| format!("{label}: not a PEM {expected_label}"))
}

fn read_passphrase(label: &str) -> Result<Vec<u8>, String> {
    if let Ok(pw) = std::env::var(PASSPHRASE_ENV)
        && !pw.is_empty()
    {
        return Ok(pw.into_bytes());
    }
    Err(format!(
        "{label} is protected by a passphrase; set {PASSPHRASE_ENV} or run this in a terminal"
    ))
}

fn new_passphrase() -> Result<Vec<u8>, String> {
    if let Ok(pw) = std::env::var(PASSPHRASE_ENV)
        && !pw.is_empty()
    {
        return Ok(pw.into_bytes());
    }
    Err(format!(
        "set {PASSPHRASE_ENV}, or run this in a terminal to type a passphrase"
    ))
}

pub fn public_hex(key: &VerifyingKey) -> String {
    let mut out = String::from("ed25519:");
    for b in key.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn load_signing_key(data: &[u8], label: &str) -> Result<SigningKey, String> {
    let text = std::str::from_utf8(data).map_err(|_| format!("{label}: not a PEM private key"))?;
    let mut plain_der = if text
        .lines()
        .any(|l| l.trim() == "-----BEGIN ENCRYPTED PRIVATE KEY-----")
    {
        let enc_der = decode_pem(data, "ENCRYPTED PRIVATE KEY", label)?;
        let mut pw = read_passphrase(label)?;
        let res = crate::pbes2::decrypt_pkcs8_pbes2(&enc_der, &pw);
        zeroize::Zeroize::zeroize(&mut pw);
        res.map_err(|_| format!("{label}: wrong passphrase, or not a private key"))?
    } else {
        decode_pem(data, "PRIVATE KEY", label)?
    };
    let seed_res =
        crate::pbes2::parse_ed25519_pkcs8_der(&plain_der).map_err(|e| format!("{label}: {e}"));
    zeroize::Zeroize::zeroize(&mut plain_der);
    let mut seed = seed_res?;
    let key = SigningKey::from_bytes(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    Ok(key)
}

pub fn load_private_key(path: &Path) -> Result<SigningKey, String> {
    const MAX_KEY_BYTES: u64 = 1_000_000;
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_KEY_BYTES {
        return Err(format!(
            "{}: key file exceeds {MAX_KEY_BYTES} bytes",
            path.display()
        ));
    }
    use std::io::Read as _;
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() as u64 > MAX_KEY_BYTES {
        zeroize::Zeroize::zeroize(&mut data);
        return Err(format!(
            "{}: key file exceeds {MAX_KEY_BYTES} bytes",
            path.display()
        ));
    }
    let res = load_signing_key(&data, &path.display().to_string());
    zeroize::Zeroize::zeroize(&mut data);
    res
}

pub fn make_keys(
    private_path: &Path,
    passphrase: bool,
) -> Result<(PathBuf, PathBuf, String), String> {
    let mut pw = if passphrase {
        Some(new_passphrase()?)
    } else {
        None
    };
    let pub_path = PathBuf::from(format!("{}.pub", private_path.display()));
    for p in [private_path, pub_path.as_path()] {
        if p.exists() {
            if let Some(ref mut b) = pw {
                zeroize::Zeroize::zeroize(b);
            }
            return Err(format!(
                "{} already exists; not overwriting a key",
                p.display()
            ));
        }
    }
    let mut seed = [0u8; 32];
    if let Err(e) = getrandom::getrandom(&mut seed) {
        if let Some(ref mut b) = pw {
            zeroize::Zeroize::zeroize(b);
        }
        return Err(format!("random bytes failed: {e}"));
    }
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key();

    let mut priv_der = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
    priv_der.extend_from_slice(ED25519_PKCS8_PREFIX);
    priv_der.extend_from_slice(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    let priv_pem = if let Some(ref mut pw_bytes) = pw {
        let enc_res = crate::pbes2::encrypt_pkcs8_pbes2(&priv_der, pw_bytes);
        zeroize::Zeroize::zeroize(pw_bytes);
        zeroize::Zeroize::zeroize(&mut priv_der);
        encode_pem("ENCRYPTED PRIVATE KEY", &enc_res?)
    } else {
        let pem = encode_pem("PRIVATE KEY", &priv_der);
        zeroize::Zeroize::zeroize(&mut priv_der);
        pem
    };

    let mut pub_der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    pub_der.extend_from_slice(ED25519_SPKI_PREFIX);
    pub_der.extend_from_slice(pk.as_bytes());
    let pub_pem = encode_pem("PUBLIC KEY", &pub_der);

    let mut priv_opts = fs::OpenOptions::new();
    priv_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        priv_opts.mode(0o600);
    }
    let mut pf = priv_opts.open(private_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; not overwriting a key",
                private_path.display()
            )
        } else {
            e.to_string()
        }
    })?;
    std::io::Write::write_all(&mut pf, priv_pem.as_bytes()).map_err(|e| e.to_string())?;

    let mut pub_opts = fs::OpenOptions::new();
    pub_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        pub_opts.mode(0o644);
    }
    let mut pubf = pub_opts.open(&pub_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; not overwriting a key",
                pub_path.display()
            )
        } else {
            e.to_string()
        }
    })?;
    std::io::Write::write_all(&mut pubf, pub_pem.as_bytes()).map_err(|e| e.to_string())?;

    Ok((private_path.to_path_buf(), pub_path, public_hex(&pk)))
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = String::from("sha256:");
    for b in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn is_fact_record(node: &Map<String, Value>) -> bool {
    node.contains_key("confirmed_by")
        || (node.contains_key("source")
            && node.contains_key("locator")
            && node.contains_key("collector"))
}

fn walk_facts<'a>(node: &'a Value, path: &str, out: &mut Vec<(String, &'a Map<String, Value>)>) {
    match node {
        Value::Object(map) => {
            if is_fact_record(map) {
                let p = if path.is_empty() { "/" } else { path };
                out.push((p.to_string(), map));
            }
            let superseded = map
                .get("confirmed")
                .and_then(Value::as_object)
                .and_then(|c| c.get("confirmed_by"))
                .is_some_and(yaml_rs::py::is_truthy);
            for (k, v) in map {
                if superseded && k == "provenance" {
                    continue;
                }
                walk_facts(v, &format!("{path}/{k}"), out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                walk_facts(v, &format!("{path}/{i}"), out);
            }
        }
        _ => {}
    }
}

fn split_who_on(raw: &str) -> (String, Option<String>) {
    if let Some(stripped) = raw.strip_suffix(')')
        && let Some((who, date_part)) = stripped.rsplit_once(" (")
        && !who.trim_end().is_empty()
        && parse_date_iso(date_part).is_some()
        && date_part.len() == 10
    {
        return (who.to_string(), Some(date_part.to_string()));
    }
    (raw.to_string(), None)
}

pub fn confirmations(inv: &Value, answers: &BTreeMap<String, Value>) -> (Vec<Value>, usize) {
    let mut by_person: BTreeMap<(String, String), String> = BTreeMap::new();
    for (name, doc) in answers {
        let by = doc
            .get("answered_by")
            .map(yaml_rs::py::py_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let on = doc
            .get("answered_on")
            .map(yaml_rs::py::py_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        by_person.insert((by, on), name.clone());
    }
    let mut found = Vec::new();
    walk_facts(inv, "", &mut found);
    let mut rows = Vec::new();
    let mut open_ = 0usize;
    for (where_, node) in found {
        let Some(raw) = node
            .get("confirmed_by")
            .filter(|v| yaml_rs::py::is_truthy(v))
        else {
            open_ += 1;
            continue;
        };
        let raw_s = yaml_rs::py::py_str(raw);
        let (who, on) = split_who_on(&raw_s);
        let mut row = Map::new();
        row.insert("fact".into(), Value::String(where_));
        row.insert("confirmed_by".into(), Value::String(who.clone()));
        row.insert(
            "confirmed_on".into(),
            on.as_deref()
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        if let Some(loc) = node.get("locator")
            && yaml_rs::py::is_truthy(loc)
        {
            row.insert("locator".into(), loc.clone());
        }
        let ans_file = by_person
            .get(&(who, on.unwrap_or_default()))
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null);
        row.insert("answer_file".into(), ans_file);
        rows.push(Value::Object(row));
    }
    rows.sort_by(|a, b| {
        a.get("fact")
            .and_then(Value::as_str)
            .cmp(&b.get("fact").and_then(Value::as_str))
    });
    (rows, open_)
}

fn copy_into(
    src: &Path,
    out: &Path,
    role: &str,
    used: &mut BTreeSet<String>,
) -> Result<(Value, PathBuf), String> {
    if !src.is_file() {
        return Err(format!("{}: no such file", src.display()));
    }
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("{}: invalid file name", src.display()))?;
    let name = format!("{role}/{fname}");
    if !used.insert(name.clone()) {
        return Err(format!("two {role} files are both named {fname}"));
    }
    let dest = out.join(&name);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(src, &dest).map_err(|e| e.to_string())?;
    let bytes = fs::metadata(&dest).map_err(|e| e.to_string())?.len();
    let sha = sha256_file(&dest)?;
    Ok((
        json!({
            "role": role,
            "name": name,
            "sha256": sha,
            "bytes": bytes,
        }),
        dest,
    ))
}

fn arr_slice(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn check_imports(rep: &Value, files: &[PathBuf]) -> Result<(), String> {
    let mut shown: Vec<(String, &Value)> = Vec::new();
    for f in arr_slice(rep.get("findings")) {
        let rid = f.get("rule_id").and_then(Value::as_str).unwrap_or("");
        for imp in arr_slice(f.get("supporting_imports")) {
            shown.push((rid.to_string(), imp));
        }
    }
    if shown.is_empty() {
        return Ok(());
    }
    if files.is_empty() {
        return Err("the report shows findings imported from other tools; add the imports file they came from (--imports), so the bundle shows who linked them".to_string());
    }
    let mut have: BTreeMap<String, Value> = BTreeMap::new();
    for p in files {
        let doc = load_imports(p).map_err(|e| e.to_string())?;
        for item in arr_slice(doc.get("items")) {
            if item.get("status").and_then(Value::as_str) == Some("linked")
                && let Some(id) = item.get("id").and_then(Value::as_str)
            {
                have.insert(id.to_string(), item.clone());
            }
        }
    }
    let mut wrong = BTreeSet::new();
    for (rule_id, entry) in shown {
        let fid = entry.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(src) = have.get(fid) else {
            wrong.insert(fid.to_string());
            continue;
        };
        if src.get("linked_to").and_then(Value::as_str) != Some(rule_id.as_str()) {
            wrong.insert(fid.to_string());
            continue;
        }
        let mut expected = Map::new();
        for k in SHOWN {
            if let Some(v) = src.get(*k)
                && !v.is_null()
            {
                expected.insert((*k).to_string(), v.clone());
            }
        }
        let in_last = src.get("in_last_import").and_then(Value::as_bool) != Some(false);
        expected.insert("in_last_import".into(), Value::Bool(in_last));
        if entry != &Value::Object(expected) {
            wrong.insert(fid.to_string());
        }
    }
    if !wrong.is_empty() {
        let list: Vec<String> = wrong.into_iter().collect();
        return Err(format!(
            "imported finding(s) {} are not linked that way in the imports file given; give the file the report was made with",
            list.join(", ")
        ));
    }
    Ok(())
}

fn check_retention(rep: &Value, files: &[PathBuf]) -> Result<(), String> {
    let rows = arr_slice(rep.get("retention_schedule"));
    if rows.is_empty() {
        return Ok(());
    }
    if files.len() != 1 {
        return Err("the report compares a retention schedule; add the one schedule file it used (--retention)".to_string());
    }
    let sched = load_schedule(&files[0]).map_err(|e| e.to_string())?;
    let mut periods: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for e in &sched.categories {
        periods.insert(e.category.clone(), Some(e.period_days));
    }
    for r in rows {
        if r.get("state").and_then(Value::as_str) != Some("not_scheduled") {
            let cat = r.get("category").and_then(Value::as_str).unwrap_or("");
            let got = r.get("period_days").and_then(Value::as_i64);
            if periods.get(cat).copied().flatten() != got {
                return Err(format!(
                    "retention schedule: {cat} differs between the schedule file and the report"
                ));
            }
        }
    }
    Ok(())
}

fn check_duties(rep: &Value, files: &[PathBuf]) -> Result<(), String> {
    let shown = arr_slice(rep.get("periodic_duties"));
    if shown.is_empty() {
        return Ok(());
    }
    if files.len() != 1 {
        return Err(
            "the report shows periodic duties; add the one duties file it used (--duties)"
                .to_string(),
        );
    }
    let checked_on = shown[0]
        .get("checked_on")
        .and_then(Value::as_str)
        .ok_or_else(|| "periodic duty missing checked_on".to_string())?;
    let on = parse_date_iso(checked_on).ok_or_else(|| format!("invalid date {checked_on}"))?;
    let doc = load_duties(&files[0]).map_err(|e| e.to_string())?;
    let again = eval_duties(&doc, Some(on)).map_err(|e| e.to_string())?;
    let by_id: BTreeMap<String, &Value> = again
        .iter()
        .filter_map(|d| {
            d.get("id")
                .and_then(Value::as_str)
                .map(|id| (id.to_string(), d))
        })
        .collect();
    for d in shown {
        let id = d.get("id").and_then(Value::as_str).unwrap_or("");
        if by_id.get(id).copied() != Some(d) {
            return Err(format!(
                "periodic duty {id} differs between the duties file and the report"
            ));
        }
    }
    Ok(())
}

fn check_records(rep: &Value, copied: &[(String, PathBuf)]) -> Result<(), String> {
    let mut listed: BTreeMap<String, &Value> = BTreeMap::new();
    for a in arr_slice(rep.get("risk_acceptances")) {
        if let Some(rec) = a.get("record").and_then(Value::as_str) {
            listed.insert(rec.to_string(), a);
        }
    }
    let acc_files: Vec<PathBuf> = copied
        .iter()
        .filter(|(r, _)| r == "acceptances")
        .map(|(_, p)| p.clone())
        .collect();
    if !listed.is_empty() && acc_files.is_empty() {
        return Err("the report lists accepted risks; add the acceptances file they came from (--acceptances), so the bundle shows who accepted what".to_string());
    }
    let mut have: BTreeMap<String, Value> = BTreeMap::new();
    if !acc_files.is_empty() {
        for a in load_acceptances(&acc_files).map_err(|e| e.to_string())? {
            if let Some(id) = a.get("id").and_then(Value::as_str) {
                have.insert(id.to_string(), a);
            }
        }
    }
    let missing: Vec<String> = listed
        .keys()
        .filter(|k| !have.contains_key(*k))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the report lists accepted risk(s) {}, but the acceptances file(s) given do not hold them; give the file the report was made with",
            missing.join(", ")
        ));
    }
    for (rid, a) in &listed {
        let h = &have[rid];
        if h.get("rule") != a.get("rule_id") || h.get("review_by") != a.get("review_by") {
            return Err(format!(
                "accepted risk {rid} differs between the acceptances file and the report"
            ));
        }
    }
    let imp_files: Vec<PathBuf> = copied
        .iter()
        .filter(|(r, _)| r == "imports")
        .map(|(_, p)| p.clone())
        .collect();
    check_imports(rep, &imp_files)?;
    let ret_files: Vec<PathBuf> = copied
        .iter()
        .filter(|(r, _)| r == "retention")
        .map(|(_, p)| p.clone())
        .collect();
    check_retention(rep, &ret_files)?;
    let duty_files: Vec<PathBuf> = copied
        .iter()
        .filter(|(r, _)| r == "duties")
        .map(|(_, p)| p.clone())
        .collect();
    check_duties(rep, &duty_files)?;
    Ok(())
}

fn check_signoffs(
    rep: &Value,
    files: &[PathBuf],
    pack_hashes: &BTreeSet<String>,
) -> Result<(), String> {
    let mut loaded = Vec::new();
    for f in files {
        loaded.push(load_signoff(f).map_err(|e| e.to_string())?);
    }
    let shown = arr_slice(rep.get("signoffs"));
    if !shown.is_empty() && files.is_empty() {
        return Err(
            "the report shows sign-offs; add the sign-off record(s) it used (--signoff)"
                .to_string(),
        );
    }
    for s in shown {
        let s_sha = s
            .get("subject_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let s_title = s.get("title").and_then(Value::as_str).unwrap_or("");
        let Some(so) = loaded.iter().find(|x| {
            let subj = x.get("subject");
            subj.and_then(|u| u.get("sha256")).and_then(Value::as_str) == Some(s_sha)
                && subj.and_then(|u| u.get("title")).and_then(Value::as_str) == Some(s_title)
        }) else {
            return Err(format!(
                "sign-off {}: no sign-off record in the bundle covers it",
                yaml_rs::py::py_repr_str(s_title)
            ));
        };
        let again =
            signoff_status(so, Some(Path::new("/nonexistent"))).map_err(|e| e.to_string())?;
        let has_steps = s.get("steps").is_some();
        if !has_steps
            || again.get("kind") != s.get("kind")
            || again.get("decided") != s.get("decided")
            || again.get("steps") != s.get("steps")
            || again.get("people") != s.get("people")
        {
            return Err(format!(
                "sign-off {} differs between its record and the report",
                yaml_rs::py::py_repr_str(s_title)
            ));
        }
        let a_state = again.get("state").and_then(Value::as_str).unwrap_or("");
        let s_state = s.get("state").and_then(Value::as_str).unwrap_or("");
        if a_state == "subject_missing" {
            if !matches!(s_state, "approved" | "subject_changed" | "subject_missing") {
                return Err(format!(
                    "sign-off {} state differs between its record and the report",
                    yaml_rs::py::py_repr_str(s_title)
                ));
            }
        } else if s_state != a_state {
            return Err(format!(
                "sign-off {} state differs between its record and the report",
                yaml_rs::py::py_repr_str(s_title)
            ));
        }
        if s_state == "approved"
            && s.get("kind").and_then(Value::as_str) == Some("rule_pack")
            && !pack_hashes.contains(s_sha)
        {
            return Err(format!(
                "sign-off {} approves another version of the pack than the one in this bundle",
                yaml_rs::py::py_repr_str(s_title)
            ));
        }
    }
    Ok(())
}

fn add_live(
    work: &Path,
    inv: &Value,
    records: &[PathBuf],
    used: &mut BTreeSet<String>,
    files: &mut Vec<Value>,
) -> Result<Vec<Value>, String> {
    let scope = inv.get("system").and_then(|s| s.get("scan_scope"));
    let wanted: BTreeSet<String> = arr_slice(scope.and_then(|s| s.get("environments")))
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let reads: BTreeSet<(String, Option<String>)> =
        arr_slice(scope.and_then(|s| s.get("live_reads")))
            .iter()
            .filter_map(|x| {
                let t = x.get("target").and_then(Value::as_str)?;
                let ra = x.get("read_at").and_then(Value::as_str).map(str::to_string);
                Some((t.to_string(), ra))
            })
            .collect();
    let mut seen: Vec<Value> = Vec::new();
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();
    for r in records {
        let (entry, dest) = copy_into(r, work, "live", used)?;
        let doc = load_document(&dest).map_err(|e| e.to_string())?;
        let fname = r
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("live-record.json");
        if doc.get("format").and_then(Value::as_str) != Some("evidex-live-record/1") {
            return Err(format!("{fname}: not a supported live record file"));
        }
        let Some(sources) = doc.get("sources").and_then(Value::as_array) else {
            return Err(format!("{fname}: not a supported live record file"));
        };
        for src in sources {
            let Some(target) = src
                .as_object()
                .and_then(|o| o.get("target"))
                .and_then(Value::as_str)
            else {
                return Err(format!("{fname}: not a supported live record file"));
            };
            if !wanted.contains(target) {
                return Err(format!(
                    "{fname}: the live record covers {target}, not named in the inventory"
                ));
            }
            let ra = src
                .get("read_at")
                .and_then(Value::as_str)
                .map(str::to_string);
            if !reads.is_empty() && !reads.contains(&(target.to_string(), ra.clone())) {
                let ra_disp = ra.as_deref().unwrap_or("None");
                return Err(format!(
                    "{fname}: the live record of {target} is from another reading ({ra_disp}) than the one the inventory was made from; give the live record written by the same `evidex discover` run"
                ));
            }
            seen_targets.insert(target.to_string());
            seen.push(json!({
                "target": target,
                "kind": src.get("kind").cloned().unwrap_or(Value::Null),
                "read_at": src.get("read_at").cloned().unwrap_or(Value::Null),
            }));
        }
        files.push(entry);
    }
    let missing: Vec<String> = wanted.difference(&seen_targets).cloned().collect();
    if !missing.is_empty() {
        return Err(format!(
            "the inventory was read from running systems ({}); give the live record that `evidex discover` wrote with --live-record FILE",
            missing.join(", ")
        ));
    }
    Ok(seen)
}

pub struct BundleRequest<'a> {
    pub out_dir: &'a Path,
    pub report: &'a Path,
    pub inventory: &'a Path,
    pub packs: &'a [PathBuf],
    pub answers: &'a [PathBuf],
    pub key: Option<&'a Path>,
    pub signer: Option<&'a SigningKey>,
    pub made_on: Option<&'a str>,
    pub live_records: &'a [PathBuf],
    pub records: &'a [(String, PathBuf)],
    /// Optional strictly positive monotonic bundle sequence number (`bundle_seq`).
    pub bundle_seq: Option<u64>,
    /// When true, emit `pack_currency_digest` computed from bundled rule-pack files.
    pub include_pack_currency_digest: bool,
    /// Optional Lexproof release directory to embed as `lexproof/` (auto-discovered beside report/pack when None).
    pub lexproof: Option<&'a Path>,
}

pub fn make_bundle(req: &BundleRequest<'_>) -> Result<Value, String> {
    let out = req.out_dir;
    if out.exists()
        && (!out.is_dir()
            || fs::read_dir(out)
                .map(|mut d| d.next().is_some())
                .unwrap_or(true))
    {
        return Err(format!("{} is not empty; give a new folder", out.display()));
    }
    if req.packs.is_empty() {
        return Err("give at least one rule pack".to_string());
    }
    if req.key.is_some() && req.signer.is_some() {
        return Err("give a key file or a loaded key, not both".to_string());
    }
    let loaded_key = match req.key {
        Some(kp) => Some(load_private_key(kp)?),
        None => None,
    };
    let signer = req.signer.or(loaded_key.as_ref());

    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let name = out.file_name().and_then(|s| s.to_str()).unwrap_or("bundle");
    let work = parent.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&work).map_err(|e| e.to_string())?;

    let built = build_bundle(&work, req, signer);
    match built {
        Ok(manifest) => {
            if out.exists() {
                let _ = fs::remove_dir(out);
            }
            if let Err(e) = fs::rename(&work, out) {
                let _ = fs::remove_dir_all(&work);
                return Err(e.to_string());
            }
            Ok(manifest)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&work);
            Err(e)
        }
    }
}

fn build_bundle(
    work: &Path,
    req: &BundleRequest<'_>,
    signer: Option<&SigningKey>,
) -> Result<Value, String> {
    let mut used = BTreeSet::new();
    let (rep_entry, rep_copy) = copy_into(req.report, work, "report", &mut used)?;
    let (inv_entry, inv_copy) = copy_into(req.inventory, work, "inventory", &mut used)?;
    let rep = load_document(&rep_copy).map_err(|e| e.to_string())?;
    if !validation_rs::report::is_valid_report(&rep) {
        return Err("report does not match the report schema".to_string());
    }
    let inv = load_document(&inv_copy).map_err(|e| e.to_string())?;
    if let Err(errs) = record_files_rs::inventory::validate_inventory_value(&inv) {
        let mut msg = format!("inventory: {} problem(s)", errs.len());
        for e in errs {
            msg.push_str("\n  - ");
            msg.push_str(&e);
        }
        return Err(msg);
    }
    let have = inventory_hash(&inv);
    let made = rep
        .get("run")
        .and_then(|r| r.get("inventory_hash"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !inventory_hash_matches(&inv, made) {
        return Err(format!(
            "the report was not written from this inventory (report has {made}, inventory is {have})"
        ));
    }

    let mut files = vec![rep_entry, inv_entry];
    let mut answer_docs: BTreeMap<String, Value> = BTreeMap::new();
    for a in req.answers {
        let (entry, dest) = copy_into(a, work, "answers", &mut used)?;
        files.push(entry);
        let fname = dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let doc = load_document(&dest).map_err(|e| e.to_string())?;
        answer_docs.insert(fname, doc);
    }

    let mut pack_ids: Vec<String> = Vec::new();
    let mut pack_hashes: BTreeSet<String> = BTreeSet::new();
    let mut pack_digest_entries: Vec<(String, PathBuf)> = Vec::new();
    for p in req.packs {
        let (entry, dest) = copy_into(p, work, "pack", &mut used)?;
        if let Some(sha) = entry.get("sha256").and_then(Value::as_str) {
            pack_hashes.insert(sha.to_string());
            pack_digest_entries.push((sha.to_string(), dest.clone()));
        }
        files.push(entry);
        let pack = load_pack(&dest)?;
        let pid = pack
            .get("pack")
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        pack_ids.push(pid);
        if let Some(rego) = rego_path(&pack, p)? {
            let (re, _) = copy_into(&rego, work, "rules", &mut used)?;
            files.push(re);
        }
    }
    pack_ids.sort();
    let mut report_ids: Vec<String> = arr_slice(rep.get("run").and_then(|r| r.get("packs")))
        .iter()
        .filter_map(|p| p.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();
    report_ids.sort();
    if pack_ids != report_ids {
        let fmt_list = |xs: &[String]| {
            let inner: Vec<String> = xs.iter().map(|s| yaml_rs::py::py_repr_str(s)).collect();
            format!("[{}]", inner.join(", "))
        };
        return Err(format!(
            "the report used packs {}, but these packs were given: {}",
            fmt_list(&report_ids),
            fmt_list(&pack_ids)
        ));
    }

    let live = add_live(work, &inv, req.live_records, &mut used, &mut files)?;
    let mut copied: Vec<(String, PathBuf)> = Vec::new();
    for (role, path) in req.records {
        if !RECORD_ROLES.contains(&role.as_str()) {
            return Err(format!(
                "unknown record kind {}; use one of {}",
                yaml_rs::py::py_repr_str(role),
                RECORD_ROLES.join(", ")
            ));
        }
        let (entry, dest) = copy_into(path, work, role, &mut used)?;
        files.push(entry);
        copied.push((role.clone(), dest));
    }
    for one in ["history", "retention", "duties"] {
        if copied.iter().filter(|(r, _)| r == one).count() > 1 {
            return Err(format!("give one {one} file; a bundle holds at most one"));
        }
    }
    check_records(&rep, &copied)?;
    let signoff_files: Vec<PathBuf> = copied
        .iter()
        .filter(|(r, _)| r == "signoff")
        .map(|(_, p)| p.clone())
        .collect();
    check_signoffs(&rep, &signoff_files, &pack_hashes)?;
    for (role, p) in &copied {
        if role == "history" {
            let entries = history_rs::read_history(p)?;
            let probs = history_rs::unrecorded(&entries, &inv);
            if !probs.is_empty() {
                let extra = if probs.len() > 1 {
                    format!(" (and {} more)", probs.len() - 1)
                } else {
                    String::new()
                };
                return Err(format!(
                    "confirmation history: {}{extra}; run `evidex history record` first",
                    probs[0]
                ));
            }
        }
    }

    let lexproof_meta = build_manifest_lexproof(work, req, &mut used, &mut files)?;
    let (rows, open_) = confirmations(&inv, &answer_docs);
    let made_on = req
        .made_on
        .map(str::to_string)
        .unwrap_or_else(|| today().isoformat());
    let mut manifest = Map::new();
    manifest.insert("format".into(), Value::String(FORMAT.to_string()));
    manifest.insert("made_on".into(), Value::String(made_on));
    manifest.insert(
        "tool_version".into(),
        Value::String(EVIDEX_VERSION.to_string()),
    );
    if let Some(seq) = req.bundle_seq {
        if seq == 0 {
            return Err("bundle_seq must be a positive integer (>= 1)".to_string());
        }
        manifest.insert("bundle_seq".into(), json!(seq));
    }
    if req.include_pack_currency_digest {
        let pcd = validation_rs::bundle::compute_pack_currency_digest(&pack_digest_entries)?;
        manifest.insert("pack_currency_digest".into(), Value::String(pcd));
    }
    manifest.insert(
        "report".into(),
        json!({
            "date": rep.get("run").and_then(|r| r.get("date")).cloned().unwrap_or(Value::Null),
            "inventory_hash": made,
            "packs": rep.get("run").and_then(|r| r.get("packs")).cloned().unwrap_or_else(|| json!([])),
            "summary_by_law": rep.get("summary_by_law").cloned().unwrap_or_else(|| json!({})),
        }),
    );
    manifest.insert("files".into(), Value::Array(files));
    if !live.is_empty() {
        manifest.insert("live_sources".into(), Value::Array(live));
    }
    manifest.insert("confirmations".into(), Value::Array(rows));
    manifest.insert("facts_not_confirmed".into(), json!(open_));
    finish_manifest_lexproof(&mut manifest, lexproof_meta);
    manifest.insert(
        "note".into(),
        json!("Hashes show whether a file changed after this bundle was made. They do not show that the facts are true. Evidence for a person to review, not legal advice."),
    );
    if let Some(sk) = signer {
        manifest.insert(
            "signature".into(),
            json!({
                "algorithm": "ed25519",
                "public_key": public_hex(&sk.verifying_key()),
            }),
        );
    }
    let manifest_val = Value::Object(manifest);
    fs::write(work.join(MANIFEST), format_json_pretty(&manifest_val)).map_err(|e| e.to_string())?;
    if let Some(sk) = signer {
        let sig = sk.sign(&canonical_bytes(&manifest_val));
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        fs::write(work.join(SIGNATURE), format!("{b64}\n")).map_err(|e| e.to_string())?;
    }
    Ok(manifest_val)
}
fn find_lexproof_beside(report: &Path, packs: &[PathBuf]) -> Option<PathBuf> {
    let mut bases = Vec::with_capacity(1 + packs.len());
    if let Some(p) = report.parent() {
        bases.push(if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        });
    }
    for pack in packs {
        if let Some(p) = pack.parent() {
            bases.push(if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            });
        }
    }
    for base in bases {
        for name in ["lexproof-eu-gdpr", "lexproof"] {
            let candidate = base.join(name);
            let is_sym = fs::symlink_metadata(&candidate)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            if !is_sym && candidate.is_dir() && candidate.join("release.json").is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

const MAX_LEXPROOF_DEPTH: usize = 16;
const MAX_LEXPROOF_ENTRIES: usize = 1_000;
const MAX_LEXPROOF_FILE_BYTES: u64 = 20 * 1024 * 1024;
const MAX_LEXPROOF_TOTAL_BYTES: u64 = 100 * 1024 * 1024;

fn collect_regular_files_sorted(
    cur: &Path,
    depth: usize,
    seen_entries: &mut usize,
    total_bytes: &mut u64,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_LEXPROOF_DEPTH {
        return Err(format!(
            "{}: Lexproof release directory nesting exceeds {MAX_LEXPROOF_DEPTH} levels",
            cur.display()
        ));
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .map_err(|e| format!("{}: {e}", cur.display()))?
        .map(|res| res.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        if *seen_entries >= MAX_LEXPROOF_ENTRIES {
            return Err(format!(
                "{}: Lexproof release directory exceeds {MAX_LEXPROOF_ENTRIES} entries",
                cur.display()
            ));
        }
        *seen_entries += 1;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "{}: a link, not a file in the Lexproof release",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_regular_files_sorted(&path, depth + 1, seen_entries, total_bytes, out)?;
        } else if meta.is_file() {
            let len = meta.len();
            if len > MAX_LEXPROOF_FILE_BYTES {
                return Err(format!(
                    "{}: file exceeds {MAX_LEXPROOF_FILE_BYTES} byte limit",
                    path.display()
                ));
            }
            *total_bytes = total_bytes.saturating_add(len);
            if *total_bytes > MAX_LEXPROOF_TOTAL_BYTES {
                return Err(format!(
                    "{}: Lexproof release directory exceeds {MAX_LEXPROOF_TOTAL_BYTES} byte total limit",
                    cur.display()
                ));
            }
            out.push(path);
        } else {
            return Err(format!(
                "{}: not a regular file or directory in the Lexproof release",
                path.display()
            ));
        }
    }
    Ok(())
}

fn read_bounded_utf8_file(path: &Path, limit: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > limit {
        return Err(format!("file exceeds {limit} byte limit"));
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(|e| e.to_string())?;
        if !opened.is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err("file changed while opening".into());
        }
    }
    let mut buf = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > limit {
        return Err(format!("file exceeds {limit} byte limit"));
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

fn copy_lexproof_file(src: &Path, dest: &Path, limit: u64) -> Result<u64, String> {
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{}: not a regular file", src.display()));
    }
    let mut reader = fs::File::open(src).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = reader.metadata().map_err(|e| e.to_string())?;
        if !opened.is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(format!("{}: file changed while opening", src.display()));
        }
    }
    let mut writer = fs::File::create(dest).map_err(|e| e.to_string())?;
    let mut limited = reader.by_ref().take(limit + 1);
    let copied = std::io::copy(&mut limited, &mut writer).map_err(|e| e.to_string())?;
    if copied > limit {
        let _ = fs::remove_file(dest);
        return Err(format!(
            "{}: file exceeds {limit} byte limit",
            src.display()
        ));
    }
    Ok(copied)
}

fn copy_lexproof(
    src: &Path,
    work: &Path,
    used: &mut BTreeSet<String>,
    files: &mut Vec<Value>,
) -> Result<Value, String> {
    let src_meta = fs::symlink_metadata(src)
        .map_err(|_| format!("{}: not a Lexproof release directory", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        return Err(format!(
            "{}: not a Lexproof release directory",
            src.display()
        ));
    }
    let rel_path = src.join("release.json");
    let rel_meta = fs::symlink_metadata(&rel_path).map_err(|_| {
        format!(
            "{}: release.json is missing from the Lexproof release directory",
            src.display()
        )
    })?;
    if rel_meta.file_type().is_symlink() || !rel_meta.is_file() {
        return Err(format!(
            "{}: release.json is missing from the Lexproof release directory",
            src.display()
        ));
    }
    let raw_rel = read_bounded_utf8_file(&rel_path, MAX_LEXPROOF_FILE_BYTES).map_err(|e| {
        format!(
            "{}: release.json cannot be read as a Lexproof release ({e})",
            src.display()
        )
    })?;
    let rel_doc: Value = serde_json::from_str(&raw_rel).map_err(|_| {
        format!(
            "{}: release.json cannot be read as a Lexproof release",
            src.display()
        )
    })?;
    let Some(rid) = validation_rs::bundle::compute_lexproof_release_id(&rel_doc) else {
        return Err(format!(
            "{}: release.json cannot be read as a Lexproof release",
            src.display()
        ));
    };

    let mut paths = Vec::new();
    let mut seen_entries = 0usize;
    let mut total_bytes = 0u64;
    collect_regular_files_sorted(src, 0, &mut seen_entries, &mut total_bytes, &mut paths)?;
    paths.sort();
    let mut copied = 0usize;
    let mut copied_total = 0u64;
    for path in paths {
        let rel = path
            .strip_prefix(src)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let name = format!("lexproof/{rel}");
        if !used.insert(name.clone()) {
            return Err(format!("two lexproof files are both named {rel}"));
        }
        let dest = work.join(&name);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let size = copy_lexproof_file(&path, &dest, MAX_LEXPROOF_FILE_BYTES)?;
        copied_total = copied_total.saturating_add(size);
        if copied_total > MAX_LEXPROOF_TOTAL_BYTES {
            let _ = fs::remove_file(&dest);
            return Err(format!(
                "{}: Lexproof release directory exceeds {MAX_LEXPROOF_TOTAL_BYTES} byte total limit",
                src.display()
            ));
        }
        files.push(json!({
            "role": "lexproof",
            "name": name,
            "sha256": sha256_file(&dest)?,
            "bytes": size,
        }));
        copied += 1;
    }
    if copied == 0 {
        return Err(format!(
            "{}: the Lexproof release directory is empty",
            src.display()
        ));
    }
    Ok(json!({
        "dir": "lexproof",
        "release_id": rid,
    }))
}

fn build_manifest_lexproof(
    work: &Path,
    req: &BundleRequest<'_>,
    used: &mut BTreeSet<String>,
    files: &mut Vec<Value>,
) -> Result<Option<Value>, String> {
    let chosen = req
        .lexproof
        .map(Path::to_path_buf)
        .or_else(|| find_lexproof_beside(req.report, req.packs));
    match chosen {
        Some(src) => copy_lexproof(&src, work, used, files).map(Some),
        None => Ok(None),
    }
}

fn finish_manifest_lexproof(manifest: &mut Map<String, Value>, meta: Option<Value>) {
    if let Some(m) = meta {
        manifest.insert("lexproof".into(), m);
    }
}

#[cfg(test)]
mod lexproof_bundle_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "evidex-eval-core-lp-{tag}-{}-{}",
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
    fn find_lexproof_beside_discovers_report_and_pack_siblings() {
        let dir = temp_dir("beside");
        let rep = dir.join("rep/report.json");
        let pack = dir.join("packs/eu-gdpr.yaml");
        fs::create_dir_all(rep.parent().unwrap()).unwrap();
        fs::create_dir_all(pack.parent().unwrap()).unwrap();
        assert!(find_lexproof_beside(&rep, std::slice::from_ref(&pack)).is_none());

        let pack_lp = dir.join("packs/lexproof");
        fs::create_dir_all(&pack_lp).unwrap();
        fs::write(pack_lp.join("release.json"), "{}").unwrap();
        assert_eq!(
            find_lexproof_beside(&rep, std::slice::from_ref(&pack)).as_deref(),
            Some(pack_lp.as_path())
        );

        let rep_lp = dir.join("rep/lexproof-eu-gdpr");
        fs::create_dir_all(&rep_lp).unwrap();
        fs::write(rep_lp.join("release.json"), "{}").unwrap();
        assert_eq!(
            find_lexproof_beside(&rep, std::slice::from_ref(&pack)).as_deref(),
            Some(rep_lp.as_path())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_lexproof_copies_files_computes_jcs_id_and_rejects_bad_inputs() {
        let dir = temp_dir("copy");
        let src = dir.join("lp-src");
        let work = dir.join("work");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&work).unwrap();

        let mut used = BTreeSet::new();
        let mut files = Vec::new();
        assert!(copy_lexproof(&src, &work, &mut used, &mut files).is_err());

        let rel = json!({"pack": "eu-gdpr", "version": "0.1.0", "note": "é"});
        fs::write(
            src.join("release.json"),
            serde_json::to_string(&rel).unwrap(),
        )
        .unwrap();
        fs::write(src.join("citations.json"), "[]").unwrap();
        let meta = copy_lexproof(&src, &work, &mut used, &mut files).unwrap();
        assert_eq!(meta["dir"], "lexproof");
        assert_eq!(
            meta["release_id"].as_str(),
            validation_rs::bundle::compute_lexproof_release_id(&rel).as_deref()
        );
        assert_eq!(files.len(), 2);
        assert!(work.join("lexproof/release.json").is_file());
        assert!(work.join("lexproof/citations.json").is_file());

        #[cfg(unix)]
        {
            let target = dir.join("secret.txt");
            fs::write(&target, "secret").unwrap();
            std::os::unix::fs::symlink(&target, src.join("extra")).unwrap();
            let mut used2 = BTreeSet::new();
            let mut files2 = Vec::new();
            let err = copy_lexproof(&src, &dir.join("work2"), &mut used2, &mut files2).unwrap_err();
            assert!(err.contains("a link"), "{err}");

            let fifo_src = dir.join("fifo-src");
            fs::create_dir_all(&fifo_src).unwrap();
            fs::write(
                fifo_src.join("release.json"),
                serde_json::to_string(&rel).unwrap(),
            )
            .unwrap();
            let ok = std::process::Command::new("mkfifo")
                .arg(fifo_src.join("pipe"))
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                let mut used3 = BTreeSet::new();
                let mut files3 = Vec::new();
                let err = copy_lexproof(&fifo_src, &dir.join("work3"), &mut used3, &mut files3)
                    .unwrap_err();
                assert!(err.contains("not a regular file or directory"), "{err}");
            }
        }
        let mut seen = 0usize;
        let mut total = MAX_LEXPROOF_TOTAL_BYTES;
        let mut out_paths = Vec::new();
        let err = collect_regular_files_sorted(&dir, 0, &mut seen, &mut total, &mut out_paths);
        assert!(err.is_err(), "expected total byte cap error");

        let mut seen_full = MAX_LEXPROOF_ENTRIES;
        let mut total_ok = 0u64;
        let mut out_dirs = Vec::new();
        let empty_dirs = dir.join("empty-dirs");
        fs::create_dir_all(empty_dirs.join("sub")).unwrap();
        let err = collect_regular_files_sorted(
            &empty_dirs,
            0,
            &mut seen_full,
            &mut total_ok,
            &mut out_dirs,
        );
        assert!(err.is_err(), "expected entry cap error on subdirectory");
        let _ = fs::remove_dir_all(&dir);
    }
}
