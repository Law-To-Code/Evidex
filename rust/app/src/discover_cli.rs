#![allow(clippy::question_mark, clippy::collapsible_if)]
//! Native handler for `evidex discover` (file-based sources).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use discover_rs::detect::PatternDetector;
use discover_rs::model::Error as DiscoverError;
use discover_rs::questions::questions_document;
use discover_rs::run::{FileSources, names_line, unmatched_databases};
use serde_json::Value;
use yaml_rs::{DumpOptions, dump_yaml};

const HEADER: &str = "# Draft inventory written by evidex discover: the personal data this system holds,\n# where it goes and what it is used for. A fact with confirmed_by: null is something the\n# tool read in a file and nobody has confirmed yet. Treat it as a lead, not a finding.\n";

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn text_args(args: &[OsString]) -> Option<Vec<String>> {
    args.iter().map(|a| a.clone().into_string().ok()).collect()
}

fn is_neg_number(s: &str) -> bool {
    s.starts_with('-')
        && s.len() > 1
        && s[1..].starts_with(|c: char| c.is_ascii_digit() || c == '.')
        && s.parse::<f64>().is_ok()
}

fn take_value(tokens: &[String], i: &mut usize, flag: &str) -> Option<Option<String>> {
    let tok = tokens.get(*i)?;
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Some(Some(rest.to_string()));
    }
    if tok == flag {
        let next = tokens.get(*i + 1)?;
        if next.starts_with('-') && next != "-" && !is_neg_number(next) {
            return None;
        }
        *i += 1;
        return Some(Some(next.clone()));
    }
    Some(None)
}

struct Args {
    name: String,
    version: Option<String>,
    ddl: Vec<String>,
    sqlite: Vec<String>,
    models: Vec<String>,
    code: Vec<String>,
    iac: Vec<String>,
    ui: Vec<String>,
    postgres: Vec<String>,
    postgres_env: Vec<String>,
    site: Vec<String>,
    site_delay: f64,
    site_pages: usize,
    site_ca: Option<String>,
    live_record: String,
    answers: Vec<String>,
    store: Option<String>,
    sample: i64,
    detector: String,
    out: String,
    questions: String,
    briefs: Option<String>,
    lineage: Option<String>,
    five_op_ir: Option<String>,
    pack: Option<String>,
    trace: Option<String>,
}

fn parse_args(tokens: &[String]) -> Option<Args> {
    let mut name: Option<String> = None;
    let mut version = None;
    let mut ddl = Vec::new();
    let mut sqlite = Vec::new();
    let mut models = Vec::new();
    let mut code = Vec::new();
    let mut iac = Vec::new();
    let mut ui = Vec::new();
    let mut postgres = Vec::new();
    let mut postgres_env = Vec::new();
    let mut site = Vec::new();
    let mut site_delay: f64 = 1.0;
    let mut site_pages: usize = 20;
    let mut site_ca: Option<String> = None;
    let mut live_record = "live-record.json".to_string();
    let mut answers = Vec::new();
    let mut store = None;
    let mut sample: i64 = 0;
    let mut detector = "patterns".to_string();
    let mut out = "inventory.yaml".to_string();
    let mut questions = "questions.yaml".to_string();
    let mut briefs: Option<String> = None;
    let mut lineage: Option<String> = None;
    let mut five_op_ir: Option<String> = None;
    let mut pack: Option<String> = None;
    let mut trace: Option<String> = None;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--help" || tok == "-h" || tok == "--" {
            return None;
        }
        if tok == "-o" {
            let next = tokens.get(i + 1)?;
            if next.starts_with('-') && next != "-" {
                return None;
            }
            out = next.clone();
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("-o")
            && !v.is_empty()
            && !tok.starts_with("--")
        {
            out = v.to_string();
            i += 1;
            continue;
        }
        if !tok.starts_with("--") {
            return None;
        }
        let flag = tok.split('=').next().unwrap_or(tok);
        macro_rules! single {
            ($slot:expr) => {{
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => $slot = Some(v),
                    None => return None,
                }
                i += 1;
            }};
        }
        macro_rules! append {
            ($slot:expr) => {{
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => $slot.push(v),
                    None => return None,
                }
                i += 1;
            }};
        }
        match flag {
            "--name" => single!(name),
            "--version" => single!(version),
            "--ddl" => append!(ddl),
            "--sqlite" => append!(sqlite),
            "--models" => append!(models),
            "--code" => append!(code),
            "--iac" => append!(iac),
            "--ui" => append!(ui),
            "--postgres" => append!(postgres),
            "--postgres-env" => append!(postgres_env),
            "--site" => append!(site),
            "--answers" => append!(answers),
            "--store" => single!(store),
            "--live-record" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => live_record = v,
                    None => return None,
                }
                i += 1;
            }
            "--site-ca" => single!(site_ca),
            "--spacy-model" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(_) => {}
                    None => return None,
                }
                i += 1;
            }
            "--site-delay" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => {
                        site_delay = v.trim().parse().ok()?;
                    }
                    None => return None,
                }
                i += 1;
            }
            "--site-pages" => {
                match take_value(tokens, &mut i, flag)? {
                    Some(v) => {
                        let n: i64 = v.trim().parse().ok()?;
                        site_pages = n.max(0) as usize;
                    }
                    None => return None,
                }
                i += 1;
            }
            "--sample" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    sample = v.trim().parse().ok()?;
                    i += 1;
                }
                None => return None,
            },
            "--detector" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    if !matches!(v.as_str(), "patterns" | "presidio") {
                        return None;
                    }
                    detector = v;
                    i += 1;
                }
                None => return None,
            },
            "--out" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    out = v;
                    i += 1;
                }
                None => return None,
            },
            "--questions" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    questions = v;
                    i += 1;
                }
                None => return None,
            },
            "--briefs" => single!(briefs),
            "--lineage" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    if lineage.is_some() {
                        return None;
                    }
                    lineage = Some(v);
                    i += 1;
                }
                None => return None,
            },
            "--five-op-ir" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    if five_op_ir.is_some() {
                        return None;
                    }
                    five_op_ir = Some(v);
                    i += 1;
                }
                None => return None,
            },
            "--pack" => match take_value(tokens, &mut i, flag)? {
                Some(v) => {
                    if pack.is_some() || v.is_empty() || v.starts_with('-') {
                        return None;
                    }
                    pack = Some(v);
                    i += 1;
                }
                None => return None,
            },
            "--trace" => single!(trace),
            _ => return None,
        }
    }
    let name = name?;
    Some(Args {
        name,
        version,
        ddl,
        sqlite,
        models,
        code,
        iac,
        ui,
        postgres,
        postgres_env,
        site,
        site_delay,
        site_pages,
        site_ca,
        live_record,
        answers,
        store,
        sample,
        detector,
        out,
        questions,
        briefs,
        lineage,
        five_op_ir,
        pack,
        trace,
    })
}

fn is_unconfirmed(item: &Value) -> bool {
    item.get("provenance")
        .and_then(Value::as_object)
        .and_then(|p| p.get("confirmed_by"))
        .is_none_or(|v| !yaml_rs::py::is_truthy(v))
}

fn is_user_answer(item: &Value) -> bool {
    item.get("provenance")
        .and_then(Value::as_object)
        .and_then(|p| p.get("source"))
        .and_then(Value::as_str)
        == Some("user_answer")
}

pub(crate) fn resolve_path_for_guard(path: &Path) -> Result<std::path::PathBuf, String> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::{Component, PathBuf};

    const MAX_SYMLINK_HOPS: usize = 40;
    let mut cur = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        fs::canonicalize(&cwd).unwrap_or(cwd)
    };
    let mut pending: VecDeque<OsString> = path
        .components()
        .filter_map(|c| match c {
            Component::CurDir | Component::RootDir => None,
            Component::ParentDir => Some(OsString::from("..")),
            Component::Normal(s) => Some(s.to_os_string()),
            Component::Prefix(p) => Some(p.as_os_str().to_os_string()),
        })
        .collect();
    let mut hops = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            cur.pop();
            continue;
        }
        let next = cur.join(&part);
        if let Ok(meta) = fs::symlink_metadata(&next)
            && meta.file_type().is_symlink()
        {
            if hops >= MAX_SYMLINK_HOPS {
                return Err(format!(
                    "{}: too many levels of symbolic links",
                    path.display()
                ));
            }
            let target = fs::read_link(&next)
                .map_err(|e| format!("{}: cannot read symlink: {e}", path.display()))?;
            hops += 1;
            if target.is_absolute() {
                cur = PathBuf::from("/");
            }
            for comp in target.components().rev() {
                match comp {
                    Component::CurDir | Component::RootDir => {}
                    Component::ParentDir => pending.push_front(OsString::from("..")),
                    Component::Normal(s) => pending.push_front(s.to_os_string()),
                    Component::Prefix(p) => pending.push_front(p.as_os_str().to_os_string()),
                }
            }
            continue;
        }
        cur = next;
    }
    Ok(cur)
}

pub(crate) fn paths_alias_ignore_ascii_case(a: &Path, b: &Path) -> bool {
    let mut ia = a.components();
    let mut ib = b.components();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => {
                if !ca
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&cb.as_os_str().to_string_lossy())
                {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

pub(crate) fn same_existing_inode(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
    }
    false
}

struct SidecarFileGuard {
    file: fs::File,
    remove_on_drop: Option<std::path::PathBuf>,
}

impl SidecarFileGuard {
    fn disarm(&mut self) {
        self.remove_on_drop = None;
    }
}

impl Drop for SidecarFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.remove_on_drop {
            let _ = fs::remove_file(p);
        }
    }
}

fn open_file_nofollow_writable(path: &Path) -> std::io::Result<SidecarFileGuard> {
    let mut create_opts = fs::OpenOptions::new();
    create_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        create_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let (file, created) = match create_opts.open(path) {
        Ok(f) => (f, true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).create(false).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            (open_opts.open(path)?, false)
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        if created {
            let _ = fs::remove_file(path);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite hardlinked file in place",
            ));
        }
    }
    Ok(SidecarFileGuard {
        file,
        remove_on_drop: created.then(|| path.to_path_buf()),
    })
}

pub(crate) fn write_file_nofollow(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite hardlinked file in place",
            ));
        }
    }
    f.set_len(0)?;
    f.write_all(bytes)?;
    f.flush()
}

pub(crate) const MAX_PACK_BYTES: u64 = 20_000_000;

pub(crate) fn file_sha256_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::io::Read as _;

    let raw = path.to_string_lossy();
    if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
        return Err(format!("{}: Is a directory", path.display()));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if pre.file_type().is_symlink() {
        return Err(format!("{}: refusing to read symlink", path.display()));
    }
    if pre.is_dir() {
        return Err(format!("{}: Is a directory", path.display()));
    }
    if !pre.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "{}: exceeds {max_bytes}-byte limit",
            path.display()
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(format!(
                "{}: file changed during open (possible symlink swap)",
                path.display()
            ));
        }
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(format!(
            "{}: exceeds {max_bytes}-byte limit",
            path.display()
        ));
    }
    let sum = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in sum.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub fn run_discover(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let parsed = parse_args(&tokens)?;
    if let Some(ref pack_raw) = parsed.pack {
        let pack_p = Path::new(pack_raw);
        let pack_abs = match resolve_path_for_guard(pack_p) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("discover: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        let mut output_paths: Vec<(&str, std::path::PathBuf)> = vec![
            ("--out", yaml_rs::py::py_path(Path::new(&parsed.out))),
            (
                "--questions",
                yaml_rs::py::py_path(Path::new(&parsed.questions)),
            ),
        ];
        for (flag, raw) in [
            ("--briefs", parsed.briefs.as_deref()),
            ("--lineage", parsed.lineage.as_deref()),
            ("--five-op-ir", parsed.five_op_ir.as_deref()),
            ("--trace", parsed.trace.as_deref()),
        ]
        .into_iter()
        {
            if let Some(r) = raw.filter(|s| !s.is_empty()) {
                output_paths.push((flag, yaml_rs::py::py_path(Path::new(r))));
            }
        }
        output_paths.push((
            "--live-record",
            yaml_rs::py::py_path(Path::new(&parsed.live_record)),
        ));
        for (flag, out_p) in &output_paths {
            let out_abs = match resolve_path_for_guard(out_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if paths_alias_ignore_ascii_case(&pack_abs, &out_abs)
                || same_existing_inode(pack_p, out_p)
            {
                let _ = write_line(
                    err,
                    &format!("discover: --pack path must differ from {flag}"),
                );
                return Some(ExitCode::from(1));
            }
        }
    }
    let pack_sha256 = match parsed.pack.as_deref() {
        Some(raw) => match file_sha256_nofollow(Path::new(raw), MAX_PACK_BYTES) {
            Ok(h) => Some(h),
            Err(e) => {
                let _ = write_line(err, &format!("discover: --pack: {e}"));
                return Some(ExitCode::from(1));
            }
        },
        None => None,
    };
    let mut pg_env_conns: Vec<String> = Vec::new();
    for env_name in &parsed.postgres_env {
        match std::env::var(env_name) {
            Ok(v) if !v.is_empty() => pg_env_conns.push(v),
            _ => {
                let _ = write_line(
                    err,
                    &format!(
                        "discover: --postgres-env {env_name}: the environment variable {env_name} is not set"
                    ),
                );
                return Some(ExitCode::from(1));
            }
        }
    }
    if !parsed.site.is_empty() && !(0.2..=60.0).contains(&parsed.site_delay) {
        let _ = write_line(
            err,
            "discover: --site-delay: give a number of seconds from 0.2 to 60",
        );
        return Some(ExitCode::from(1));
    }
    if !parsed.site.is_empty() && !(1..=200).contains(&parsed.site_pages) {
        let _ = write_line(err, "discover: --site-pages: give a number from 1 to 200");
        return Some(ExitCode::from(1));
    }
    if parsed.sample != 0 && parsed.detector == "presidio" {
        let _ = write_line(
            err,
            "discover: Presidio is not available in the pure-Rust build; use --detector patterns",
        );
        return Some(ExitCode::from(1));
    }
    let detector = if parsed.sample != 0 {
        Some(PatternDetector::new())
    } else {
        None
    };
    let briefs_path = match parsed.briefs.as_deref() {
        Some(raw) => {
            if raw.is_empty() {
                let _ = write_line(err, "discover: --briefs: path must not be empty");
                return Some(ExitCode::from(1));
            }
            if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
                let _ = write_line(
                    err,
                    &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                );
                return Some(ExitCode::from(1));
            }
            let bp = yaml_rs::py::py_path(Path::new(raw));
            if let Ok(meta) = fs::symlink_metadata(&bp) {
                if meta.file_type().is_symlink() {
                    let _ = write_line(err, "discover: --briefs: refusing to write to a symlink");
                    return Some(ExitCode::from(1));
                }
                if meta.is_dir() {
                    let _ = write_line(
                        err,
                        &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                    );
                    return Some(ExitCode::from(1));
                }
                if !meta.is_file() {
                    let _ = write_line(err, "discover: --briefs: not a regular file");
                    return Some(ExitCode::from(1));
                }
            }
            if let Some(parent) = bp.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                let _ = write_line(
                    err,
                    &format!("discover: [Errno 2] No such file or directory: '{raw}'"),
                );
                return Some(ExitCode::from(1));
            }
            let bp_abs = match resolve_path_for_guard(&bp) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let out_p = yaml_rs::py::py_path(Path::new(&parsed.out));
            let q_p = yaml_rs::py::py_path(Path::new(&parsed.questions));
            let out_abs = match resolve_path_for_guard(&out_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let q_abs = match resolve_path_for_guard(&q_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if paths_alias_ignore_ascii_case(&bp_abs, &out_abs)
                || paths_alias_ignore_ascii_case(&bp_abs, &q_abs)
                || same_existing_inode(&bp, &out_p)
                || same_existing_inode(&bp, &q_p)
            {
                let _ = write_line(
                    err,
                    "discover: --briefs path must differ from --out and --questions",
                );
                return Some(ExitCode::from(1));
            }
            let has_live =
                !parsed.postgres.is_empty() || !pg_env_conns.is_empty() || !parsed.site.is_empty();
            let live_p = yaml_rs::py::py_path(Path::new(&parsed.live_record));
            if has_live {
                let live_abs = match resolve_path_for_guard(&live_p) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_line(err, &format!("discover: {e}"));
                        return Some(ExitCode::from(1));
                    }
                };
                if paths_alias_ignore_ascii_case(&bp_abs, &live_abs)
                    || same_existing_inode(&bp, &live_p)
                {
                    let _ = write_line(
                        err,
                        "discover: --briefs path must differ from --live-record",
                    );
                    return Some(ExitCode::from(1));
                }
            }
            Some(bp)
        }
        None => None,
    };

    let lineage_path = match parsed.lineage.as_deref() {
        Some(raw) => {
            if raw.is_empty() {
                let _ = write_line(err, "discover: --lineage: path must not be empty");
                return Some(ExitCode::from(1));
            }
            if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
                let _ = write_line(
                    err,
                    &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                );
                return Some(ExitCode::from(1));
            }
            let lp = yaml_rs::py::py_path(Path::new(raw));
            if let Ok(meta) = fs::symlink_metadata(&lp) {
                if meta.file_type().is_symlink() {
                    let _ = write_line(err, "discover: --lineage: refusing to write to a symlink");
                    return Some(ExitCode::from(1));
                }
                if meta.is_dir() {
                    let _ = write_line(
                        err,
                        &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                    );
                    return Some(ExitCode::from(1));
                }
                if !meta.is_file() {
                    let _ = write_line(err, "discover: --lineage: not a regular file");
                    return Some(ExitCode::from(1));
                }
            }
            if let Some(parent) = lp.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                let _ = write_line(
                    err,
                    &format!("discover: [Errno 2] No such file or directory: '{raw}'"),
                );
                return Some(ExitCode::from(1));
            }
            let lp_abs = match resolve_path_for_guard(&lp) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let out_p = yaml_rs::py::py_path(Path::new(&parsed.out));
            let q_p = yaml_rs::py::py_path(Path::new(&parsed.questions));
            let out_abs = match resolve_path_for_guard(&out_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let q_abs = match resolve_path_for_guard(&q_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if paths_alias_ignore_ascii_case(&lp_abs, &out_abs)
                || paths_alias_ignore_ascii_case(&lp_abs, &q_abs)
                || same_existing_inode(&lp, &out_p)
                || same_existing_inode(&lp, &q_p)
            {
                let _ = write_line(
                    err,
                    "discover: --lineage path must differ from --out and --questions",
                );
                return Some(ExitCode::from(1));
            }
            let has_live =
                !parsed.postgres.is_empty() || !pg_env_conns.is_empty() || !parsed.site.is_empty();
            let live_p = yaml_rs::py::py_path(Path::new(&parsed.live_record));
            if has_live {
                let live_abs = match resolve_path_for_guard(&live_p) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_line(err, &format!("discover: {e}"));
                        return Some(ExitCode::from(1));
                    }
                };
                if paths_alias_ignore_ascii_case(&lp_abs, &live_abs)
                    || same_existing_inode(&lp, &live_p)
                {
                    let _ = write_line(
                        err,
                        "discover: --lineage path must differ from --live-record",
                    );
                    return Some(ExitCode::from(1));
                }
            }
            Some(lp)
        }
        None => None,
    };
    let five_op_ir_path = match parsed.five_op_ir.as_deref() {
        Some(raw) => {
            if raw.is_empty() {
                let _ = write_line(err, "discover: --five-op-ir: path must not be empty");
                return Some(ExitCode::from(1));
            }
            if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
                let _ = write_line(
                    err,
                    &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                );
                return Some(ExitCode::from(1));
            }
            let ip = yaml_rs::py::py_path(Path::new(raw));
            if let Ok(meta) = fs::symlink_metadata(&ip) {
                if meta.file_type().is_symlink() {
                    let _ = write_line(
                        err,
                        "discover: --five-op-ir: refusing to write to a symlink",
                    );
                    return Some(ExitCode::from(1));
                }
                if meta.is_dir() {
                    let _ = write_line(
                        err,
                        &format!("discover: [Errno 21] Is a directory: '{raw}'"),
                    );
                    return Some(ExitCode::from(1));
                }
                if !meta.is_file() {
                    let _ = write_line(err, "discover: --five-op-ir: not a regular file");
                    return Some(ExitCode::from(1));
                }
            }
            if let Some(parent) = ip.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                let msg = if parent.exists() {
                    format!("discover: [Errno 20] Not a directory: '{raw}'")
                } else {
                    format!("discover: [Errno 2] No such file or directory: '{raw}'")
                };
                let _ = write_line(err, &msg);
                return Some(ExitCode::from(1));
            }
            let ip_abs = match resolve_path_for_guard(&ip) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let out_p = yaml_rs::py::py_path(Path::new(&parsed.out));
            let q_p = yaml_rs::py::py_path(Path::new(&parsed.questions));
            let out_abs = match resolve_path_for_guard(&out_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let q_abs = match resolve_path_for_guard(&q_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if paths_alias_ignore_ascii_case(&ip_abs, &out_abs)
                || paths_alias_ignore_ascii_case(&ip_abs, &q_abs)
                || same_existing_inode(&ip, &out_p)
                || same_existing_inode(&ip, &q_p)
            {
                let _ = write_line(
                    err,
                    "discover: --five-op-ir path must differ from --out and --questions",
                );
                return Some(ExitCode::from(1));
            }
            let has_live =
                !parsed.postgres.is_empty() || !pg_env_conns.is_empty() || !parsed.site.is_empty();
            let live_p = yaml_rs::py::py_path(Path::new(&parsed.live_record));
            if has_live {
                let live_abs = match resolve_path_for_guard(&live_p) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_line(err, &format!("discover: {e}"));
                        return Some(ExitCode::from(1));
                    }
                };
                if paths_alias_ignore_ascii_case(&ip_abs, &live_abs)
                    || same_existing_inode(&ip, &live_p)
                {
                    let _ = write_line(
                        err,
                        "discover: --five-op-ir path must differ from --live-record",
                    );
                    return Some(ExitCode::from(1));
                }
            }
            for (flag, other_opt) in [
                ("--briefs", briefs_path.as_ref()),
                ("--lineage", lineage_path.as_ref()),
            ] {
                if let Some(other) = other_opt {
                    let other_abs = match resolve_path_for_guard(other) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = write_line(err, &format!("discover: {e}"));
                            return Some(ExitCode::from(1));
                        }
                    };
                    if paths_alias_ignore_ascii_case(&ip_abs, &other_abs)
                        || same_existing_inode(&ip, other)
                    {
                        let _ = write_line(
                            err,
                            &format!("discover: --five-op-ir path must differ from {flag}"),
                        );
                        return Some(ExitCode::from(1));
                    }
                }
            }
            Some(ip)
        }
        None => None,
    };
    let trace_path_opt = if let Some(ref tp) = parsed.trace {
        if tp.is_empty() {
            let _ = write_line(err, "discover: --trace path cannot be empty");
            return Some(ExitCode::from(2));
        }
        if tp.ends_with('/') || tp.ends_with(std::path::MAIN_SEPARATOR) {
            let _ = write_line(err, &format!("discover: --trace {tp}: Is a directory"));
            return Some(ExitCode::from(1));
        }
        let tp_buf = yaml_rs::py::py_path(Path::new(tp));
        if let Ok(meta) = fs::symlink_metadata(&tp_buf) {
            if meta.file_type().is_symlink() {
                let _ = write_line(
                    err,
                    &format!("discover: --trace {tp}: refusing to write to symlink"),
                );
                return Some(ExitCode::from(1));
            }
            if meta.is_dir() {
                let _ = write_line(err, &format!("discover: --trace {tp}: Is a directory"));
                return Some(ExitCode::from(1));
            }
            if !meta.is_file() {
                let _ = write_line(err, &format!("discover: --trace {tp}: not a regular file"));
                return Some(ExitCode::from(1));
            }
        }
        let trace_abs = match resolve_path_for_guard(&tp_buf) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("discover: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        let out_p = yaml_rs::py::py_path(Path::new(&parsed.out));
        let q_p = yaml_rs::py::py_path(Path::new(&parsed.questions));
        let out_abs = match resolve_path_for_guard(&out_p) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("discover: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        let q_abs = match resolve_path_for_guard(&q_p) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("discover: {e}"));
                return Some(ExitCode::from(1));
            }
        };
        if paths_alias_ignore_ascii_case(&trace_abs, &out_abs)
            || paths_alias_ignore_ascii_case(&trace_abs, &q_abs)
            || same_existing_inode(&tp_buf, &out_p)
            || same_existing_inode(&tp_buf, &q_p)
        {
            let _ = write_line(
                err,
                "discover: --trace path must differ from --out and --questions",
            );
            return Some(ExitCode::from(1));
        }
        let has_live =
            !parsed.postgres.is_empty() || !pg_env_conns.is_empty() || !parsed.site.is_empty();
        let live_p = yaml_rs::py::py_path(Path::new(&parsed.live_record));
        if has_live {
            let live_abs = match resolve_path_for_guard(&live_p) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            if paths_alias_ignore_ascii_case(&trace_abs, &live_abs)
                || same_existing_inode(&tp_buf, &live_p)
            {
                let _ = write_line(err, "discover: --trace path must differ from --live-record");
                return Some(ExitCode::from(1));
            }
        }
        for (flag, other_opt) in [
            ("--briefs", briefs_path.as_ref()),
            ("--lineage", lineage_path.as_ref()),
            ("--five-op-ir", five_op_ir_path.as_ref()),
        ] {
            if let Some(other) = other_opt {
                let other_abs = match resolve_path_for_guard(other) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = write_line(err, &format!("discover: {e}"));
                        return Some(ExitCode::from(1));
                    }
                };
                if paths_alias_ignore_ascii_case(&trace_abs, &other_abs)
                    || same_existing_inode(&tp_buf, other)
                {
                    let _ = write_line(
                        err,
                        &format!("discover: --trace path must differ from {flag}"),
                    );
                    return Some(ExitCode::from(1));
                }
            }
        }
        if let Some(parent) = tp_buf.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            let _ = write_line(
                err,
                &format!("discover: [Errno 2] No such file or directory: '{tp}'"),
            );
            return Some(ExitCode::from(1));
        }
        Some(tp_buf)
    } else {
        None
    };

    let mut live_collected = Vec::new();
    let mut site_findings = discover_rs::model::Findings::default();
    let mut has_site = false;
    let mut records: Vec<Value> = Vec::new();
    let mut web_checks: Vec<Value> = Vec::new();
    for conn in &parsed.postgres {
        match crate::live_postgres::read_postgres(
            conn,
            parsed.store.as_deref(),
            parsed.sample,
            detector.as_ref(),
            false,
        ) {
            Ok((col, rec)) => {
                live_collected.push(col);
                records.push(rec);
            }
            Err(msg) => {
                let _ = write_line(err, &format!("discover: {msg}. Nothing was written."));
                return Some(ExitCode::from(1));
            }
        }
    }
    for conn in &pg_env_conns {
        match crate::live_postgres::read_postgres(
            conn,
            parsed.store.as_deref(),
            parsed.sample,
            detector.as_ref(),
            true,
        ) {
            Ok((col, rec)) => {
                live_collected.push(col);
                records.push(rec);
            }
            Err(msg) => {
                let _ = write_line(err, &format!("discover: {msg}. Nothing was written."));
                return Some(ExitCode::from(1));
            }
        }
    }
    for url in &parsed.site {
        match crate::live_site::read_site(
            url,
            parsed.site_delay,
            parsed.site_pages,
            parsed.site_ca.as_deref(),
        ) {
            Ok((found, rec, check)) => {
                site_findings.extend(found);
                has_site = true;
                records.push(rec);
                web_checks.push(check);
            }
            Err(msg) => {
                let _ = write_line(err, &format!("discover: {msg}. Nothing was written."));
                return Some(ExitCode::from(1));
            }
        }
    }

    let has_files = !parsed.ddl.is_empty()
        || !parsed.sqlite.is_empty()
        || !parsed.models.is_empty()
        || !parsed.code.is_empty()
        || !parsed.iac.is_empty()
        || !parsed.ui.is_empty();
    let want_briefs = parsed.briefs.is_some();
    let want_lineage = lineage_path.is_some();
    let want_ir = five_op_ir_path.is_some();
    let trace_versions = trace_path_opt
        .as_ref()
        .map(|_| discover_rs::trace::TraceVersions::new(crate::EVIDEX_VERSION, pack_sha256));
    let (mut inv, mut open_qs, briefs, lineage_graph, mut five_op_program, trace_doc) = if has_files
    {
        let src = FileSources {
            name: &parsed.name,
            ddl: &parsed.ddl,
            sqlite: &parsed.sqlite,
            models: &parsed.models,
            code: &parsed.code,
            iac: &parsed.iac,
            ui: &parsed.ui,
            answers: &[],
            store: parsed.store.as_deref(),
            sample: parsed.sample,
            detector: detector.as_ref(),
            scanned_on: None,
            version: parsed.version.as_deref(),
        };
        match discover_rs::run::discover_sources_all_with_ir_and_trace(
            &src,
            &live_collected,
            has_site.then_some(&site_findings),
            want_briefs,
            want_lineage,
            want_ir,
            trace_versions.as_ref(),
        ) {
            Ok(v) => v,
            Err(DiscoverError::Fallback) => {
                let _ = write_line(err, "discover: could not read input sources");
                return Some(ExitCode::from(1));
            }
            Err(DiscoverError::Message(msg)) => {
                let _ = write_line(err, &format!("discover: {msg}"));
                return Some(ExitCode::from(1));
            }
            Err(DiscoverError::Live(msg)) => {
                let _ = write_line(err, &format!("discover: {msg}. Nothing was written."));
                return Some(ExitCode::from(1));
            }
        }
    } else if !live_collected.is_empty() || has_site {
        let ir = want_ir.then(|| discover_rs::five_op::from_collected(&live_collected));
        let td = trace_versions
            .as_ref()
            .map(|v| discover_rs::trace::build_trace_document(&live_collected, v));
        let briefs = if want_briefs {
            let mut all = Vec::new();
            for c in &live_collected {
                all.extend(discover_rs::evidence_brief::build_evidence_briefs(c));
            }
            discover_rs::run::sort_evidence_briefs(&mut all);
            all
        } else {
            Vec::new()
        };
        let mut inv = discover_rs::build::build_inventory(
            &parsed.name,
            &live_collected,
            None,
            parsed.version.as_deref(),
        );
        if parsed.sample != 0 {
            let det_name = detector.as_ref().map(|d| d.name()).unwrap_or("patterns");
            if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
                let mut runs: std::collections::BTreeSet<String> = cov
                    .get("collectors_run")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                runs.insert(format!("values:{det_name}"));
                cov.insert(
                    "collectors_run".into(),
                    Value::Array(runs.into_iter().map(Value::String).collect()),
                );
            }
        }
        let lg = want_lineage.then(|| {
            discover_rs::lineage::build_lineage_graph(&live_collected, &site_findings, &[])
        });
        let qs = discover_rs::questions::questions(&inv);
        (inv, qs, briefs, lg, ir, td)
    } else {
        let _ = write_line(
            err,
            "discover: give at least one --ddl, --sqlite, --models, --code, --iac, --ui, --postgres or --site source",
        );
        return Some(ExitCode::from(1));
    };
    if has_site {
        site_findings.readers_run.sort();
        site_findings.readers_run.dedup();
        if let Some(ref mut prog) = five_op_program {
            prog.merge(discover_rs::five_op::from_findings(&site_findings));
        }
        inv = discover_rs::findings::add_findings(&inv, &site_findings);
    }
    if !records.is_empty()
        && let Some(scope) = inv
            .get_mut("system")
            .and_then(|s| s.get_mut("scan_scope"))
            .and_then(Value::as_object_mut)
    {
        let live_reads: Vec<Value> = records
            .iter()
            .map(|r| {
                serde_json::json!({
                    "target": r.get("target").cloned().unwrap_or(Value::Null),
                    "read_at": r.get("read_at").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        scope.insert("live_reads".into(), Value::Array(live_reads));
    }
    if !web_checks.is_empty() {
        if let Some(obj) = inv.as_object_mut() {
            obj.insert("web_checks".into(), Value::Array(web_checks.clone()));
        }
        if let Some(scope) = inv
            .get_mut("system")
            .and_then(|s| s.get_mut("scan_scope"))
            .and_then(Value::as_object_mut)
        {
            let mut envs: std::collections::BTreeSet<String> = scope
                .get("environments")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            for w in &web_checks {
                if let Some(s) = w.get("site").and_then(Value::as_str) {
                    envs.insert(s.to_string());
                }
            }
            scope.insert(
                "environments".into(),
                Value::Array(envs.into_iter().map(Value::String).collect()),
            );
        }
    }
    if !parsed.answers.is_empty() {
        for a in &parsed.answers {
            let ap = yaml_rs::py::py_path(Path::new(a));
            let doc = match yaml_rs::load_document(&ap) {
                Ok(v) => v,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            };
            let label = ap
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("answers.yaml");
            match discover_rs::answers::apply_answers(&inv, &doc, label, false, None) {
                Ok(updated) => inv = updated,
                Err(e) => {
                    let _ = write_line(err, &format!("discover: {e}"));
                    return Some(ExitCode::from(1));
                }
            }
        }
    }
    if has_site || !parsed.answers.is_empty() || (!has_files && !live_collected.is_empty()) {
        open_qs = discover_rs::questions::questions(&inv);
        if let Some(cov) = inv.get_mut("coverage").and_then(Value::as_object_mut) {
            cov.insert(
                "open_questions".into(),
                Value::Array(
                    open_qs
                        .iter()
                        .map(|q| Value::String(q.id.clone()))
                        .collect(),
                ),
            );
        }
    }
    if let Err(inv_errs) = record_files_rs::inventory::validate_inventory_value(&inv) {
        let _ = write_line(err, &format!("discover: inventory: {}", inv_errs[0]));
        return Some(ExitCode::from(1));
    }
    let out_path = yaml_rs::py::py_path(Path::new(&parsed.out));
    let q_path = yaml_rs::py::py_path(Path::new(&parsed.questions));
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        let _ = write_line(
            err,
            &format!(
                "discover: [Errno 2] No such file or directory: '{}'",
                parsed.out
            ),
        );
        return Some(ExitCode::from(1));
    }
    if let Some(parent) = q_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        let _ = write_line(
            err,
            &format!(
                "discover: [Errno 2] No such file or directory: '{}'",
                parsed.questions
            ),
        );
        return Some(ExitCode::from(1));
    }
    if !records.is_empty() {
        let lr_path = yaml_rs::py::py_path(Path::new(&parsed.live_record));
        if let Some(parent) = lr_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            let _ = write_line(
                err,
                &format!(
                    "discover: [Errno 2] No such file or directory: '{}'",
                    parsed.live_record
                ),
            );
            return Some(ExitCode::from(1));
        }
    }
    let mut five_op_handle = if let Some(ip) = five_op_ir_path.as_ref() {
        match open_file_nofollow_writable(ip) {
            Ok(g) => Some(g),
            Err(e) => {
                let _ = write_line(err, &format!("discover: --five-op-ir: {e}"));
                return Some(ExitCode::from(1));
            }
        }
    } else {
        None
    };
    if !records.is_empty() {
        let lrec =
            discover_rs::live::live_record(&parsed.name, records.clone(), crate::EVIDEX_VERSION);
        let lr_path = yaml_rs::py::py_path(Path::new(&parsed.live_record));
        let lr_json = eval_core_rs::format_json_pretty(&lrec);
        if let Err(e) = fs::write(&lr_path, lr_json.as_bytes()) {
            let _ = write_line(err, &format!("discover: {e}"));
            return Some(ExitCode::from(1));
        }
    }
    let inv_dump = dump_yaml(
        &inv,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 80,
            default_flow_style: Some(false),
        },
    );
    let inv_out = format!("{HEADER}{inv_dump}");
    let q_doc = questions_document(&open_qs);
    let q_dump = dump_yaml(
        &q_doc,
        DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        },
    );
    if let Err(e) = fs::write(&out_path, inv_out.as_bytes()) {
        let _ = write_line(err, &format!("discover: {e}"));
        return Some(ExitCode::from(1));
    }
    if let Err(e) = fs::write(&q_path, q_dump.as_bytes()) {
        let _ = write_line(err, &format!("discover: {e}"));
        return Some(ExitCode::from(1));
    }
    if let Some(ref bp) = briefs_path {
        let masked_inv = discover_rs::evidence_brief::UnconfirmedInventory::from_raw(&inv);
        let briefs_doc = serde_json::json!({
            "format": "evidex-evidence-briefs/1",
            "structure_only": true,
            "system": { "name": parsed.name },
            "masked_fields": masked_inv.masked_fields(),
            "briefs": briefs.iter().map(|b| b.to_json()).collect::<Vec<_>>(),
        });
        let briefs_json = eval_core_rs::format_json_pretty(&briefs_doc);
        if let Err(e) = write_file_nofollow(bp, briefs_json.as_bytes()) {
            let _ = write_line(err, &format!("discover: {e}"));
            return Some(ExitCode::from(1));
        }
    }
    if let (Some(lp), Some(graph)) = (lineage_path.as_ref(), lineage_graph.as_ref()) {
        let mut doc = graph.to_json();
        let flows: Vec<Value> = graph
            .code_flows()
            .into_iter()
            .map(|p| {
                let mut v = p.to_sarif_code_flow();
                if let Some(m) = v.as_object_mut() {
                    m.insert("rule_id".into(), Value::String(p.rule_id));
                }
                v
            })
            .collect();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("format".into(), Value::String("evidex-lineage/1".into()));
            obj.insert("system".into(), serde_json::json!({ "name": parsed.name }));
            obj.insert(
                "note".into(),
                Value::String(
                    "Static lineage graph only — broken hops are recorded as blind_spots; unlisted stores are not proven untouched."
                        .into(),
                ),
            );
            obj.insert("code_flows".into(), Value::Array(flows));
        }
        let text = eval_core_rs::format_json_pretty(&doc);
        if let Err(e) = write_file_nofollow(lp, text.as_bytes()) {
            let _ = write_line(err, &format!("discover: {e}"));
            return Some(ExitCode::from(1));
        }
    }
    if let (Some(g), Some(program)) = (five_op_handle.as_mut(), five_op_program.as_ref()) {
        let mut doc = program.to_json();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("system".into(), serde_json::json!({ "name": parsed.name }));
            obj.insert(
                "note".into(),
                Value::String(
                    "Internal typed 5-op adapter IR sidecar (Collect/Read/Write/Transfer/Delete) built from raw reader outputs before --answers overrides — evidence only, not a compliance or anonymization guarantee."
                        .into(),
                ),
            );
        }
        let text = eval_core_rs::format_json_pretty(&doc);
        if let Err(e) = g
            .file
            .set_len(0)
            .and_then(|()| g.file.write_all(text.as_bytes()))
            .and_then(|()| g.file.flush())
        {
            let _ = write_line(err, &format!("discover: {e}"));
            return Some(ExitCode::from(1));
        }
        g.disarm();
    }
    if let (Some(tp_buf), Some(td)) = (trace_path_opt, trace_doc) {
        let t_json = eval_core_rs::format_json_pretty(&td);
        if let Err(e) = write_file_nofollow(&tp_buf, t_json.as_bytes()) {
            let _ = write_line(err, &format!("discover: {e}"));
            return Some(ExitCode::from(1));
        }
    }
    let cats = inv
        .get("data_categories")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let stores = inv
        .get("stores")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let columns = inv
        .get("coverage")
        .and_then(|c| c.get("columns_seen"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if !write_line(
        out,
        &format!(
            "{}: found {cats} kind(s) of personal data in {stores} data store(s), from {columns} database column(s)",
            parsed.out
        ),
    ) {
        return Some(ExitCode::FAILURE);
    }
    let kinds = [
        "flows",
        "automated_decisions",
        "deletion_jobs",
        "collection_points",
    ];
    let mut counts: Vec<usize> = Vec::new();
    let mut open_count = 0usize;
    let mut total = 0usize;
    for kind in kinds {
        let items: Vec<&Value> = inv
            .get(kind)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter(|x| !is_user_answer(x)).collect())
            .unwrap_or_default();
        counts.push(items.len());
        for x in items {
            total += 1;
            if is_unconfirmed(x) {
                open_count += 1;
            }
        }
    }
    if total > 0 {
        let state = if open_count == total {
            "none confirmed yet".to_string()
        } else if open_count == 0 {
            "all confirmed".to_string()
        } else {
            format!("{open_count} not confirmed yet")
        };
        if !write_line(
            out,
            &format!(
                "  in the files: {} outside service(s), {} automated decision(s), {} deletion job(s), {} form(s); {state}",
                counts[0], counts[1], counts[2], counts[3]
            ),
        ) {
            return Some(ExitCode::FAILURE);
        }
    }
    for rec in &records {
        if !print_live(out, rec, &parsed.live_record) {
            return Some(ExitCode::FAILURE);
        }
    }
    let (read_dbs, infra_dbs) = unmatched_databases(&inv);
    if !read_dbs.is_empty() && !infra_dbs.is_empty() {
        if !write_line(
            out,
            &format!(
                "  note: the database in your SQL or models is called {} here, and your Terraform sets up {}. If they are the same database, run this command again with --store {} so the tool treats them as one.",
                names_line(&read_dbs),
                names_line(&infra_dbs),
                infra_dbs[0]
            ),
        ) {
            return Some(ExitCode::FAILURE);
        }
    }
    let line = if open_qs.is_empty() {
        format!(
            "{}: no open questions. Next: run `evidex evaluate --inventory {}`.",
            parsed.questions, parsed.out
        )
    } else {
        format!(
            "{}: {} question(s) only a person can answer. Answer them in a new file, then run this command again with --answers FILE.",
            parsed.questions,
            open_qs.len()
        )
    };
    if !write_line(out, &line) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}

fn print_live(out: &mut impl Write, rec: &Value, path: &str) -> bool {
    let kind = rec.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind == "postgres" {
        let tables_count = rec
            .get("tables")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|t| t.get("kind").and_then(Value::as_str) != Some("view"))
                    .count()
            })
            .unwrap_or(0);
        let conn = rec.get("connection");
        let encrypted = conn
            .and_then(|c| c.get("encrypted"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tls = if encrypted {
            let ver = conn
                .and_then(|c| c.get("tls_version"))
                .map(yaml_rs::py::py_str)
                .unwrap_or_else(|| "None".to_string());
            format!("encrypted ({ver})")
        } else {
            "NOT encrypted".to_string()
        };
        let target = rec.get("target").and_then(Value::as_str).unwrap_or("");
        let connected_as = rec
            .get("connected_as")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !write_line(
            out,
            &format!(
                "  {target}: read {tables_count} table(s) as {connected_as} in a read-only transaction; connection {tls}. What it saw: {path}"
            ),
        ) {
            return false;
        }
        let cert_checked = conn
            .and_then(|c| c.get("certificate_checked"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if encrypted && !cert_checked && !target.contains("localhost") {
            let sslmode = conn
                .and_then(|c| c.get("sslmode"))
                .map(yaml_rs::py::py_str)
                .unwrap_or_else(|| "None".to_string());
            if !write_line(
                out,
                &format!(
                    "  note: the server's certificate was not checked (sslmode={sslmode}). Add sslmode=verify-full to the connection string so nobody can pose as the server"
                ),
            ) {
                return false;
            }
        }
        let role = rec.get("your_role");
        let superuser = role
            .and_then(|r| r.get("superuser"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let changeable = role
            .and_then(|r| r.get("tables_it_could_change"))
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if superuser || changeable > 0 {
            let what = if superuser {
                "is a superuser".to_string()
            } else {
                format!("may change {changeable} table(s)")
            };
            if !write_line(
                out,
                &format!(
                    "  note: {connected_as} {what}. Evidex only read, but a role that can only read is safer: see docs/live-sources.md"
                ),
            ) {
                return false;
            }
        }
        let not_sampled = rec
            .get("sampling")
            .and_then(|s| s.get("not_sampled"))
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if not_sampled > 0
            && !write_line(
                out,
                &format!("  note: {not_sampled} column(s) could not be sampled; see {path}"),
            )
        {
            return false;
        }
    } else if kind == "site" {
        let tls = rec.get("tls");
        let is_https = rec.get("https").and_then(Value::as_bool).unwrap_or(false);
        let https = if !is_https {
            "plain HTTP".to_string()
        } else if tls
            .and_then(|t| t.get("trusted"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let ver = tls
                .and_then(|t| t.get("tls_version"))
                .map(yaml_rs::py::py_str)
                .unwrap_or_else(|| "None".to_string());
            let exp = tls
                .and_then(|t| t.get("certificate_expires"))
                .map(yaml_rs::py::py_str)
                .unwrap_or_else(|| "None".to_string());
            format!("HTTPS ({ver}, certificate expires {exp})")
        } else {
            let prob = tls
                .and_then(|t| t.get("problem"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            format!("HTTPS certificate could not be checked ({prob})")
        };
        let target = rec.get("target").and_then(Value::as_str).unwrap_or("");
        let pages_read = rec.get("pages_read").and_then(Value::as_u64).unwrap_or(0);
        let reqs = rec
            .get("requests_made")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cookies = rec
            .get("cookies_before_consent")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let other_hosts = rec
            .get("other_hosts")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if !write_line(
            out,
            &format!(
                "  {target}: read {pages_read} page(s) with {reqs} request(s); {https}; {cookies} cookie(s) set before any choice; content from {other_hosts} other host(s). What it saw: {path}"
            ),
        ) {
            return false;
        }
        if let Some(sec) = rec.get("security_headers").and_then(Value::as_object) {
            let missing: Vec<&str> = sec
                .iter()
                .filter(|(_, v)| !yaml_rs::py::is_truthy(v))
                .map(|(k, _)| k.as_str())
                .collect();
            if !missing.is_empty()
                && !write_line(
                    out,
                    &format!("  note: security headers missing: {}", missing.join(", ")),
                )
            {
                return false;
            }
        }
        let not_read = rec
            .get("pages_not_read")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if not_read > 0
            && !write_line(
                out,
                &format!("  note: {not_read} page(s) not read; the reasons are in {path}"),
            )
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "evidex-discover-cli-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn os(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    #[test]
    fn pack_flag_validation_and_trace_sha256() {
        let dir = tmp_dir("pack");
        let ddl = dir.join("schema.sql");
        fs::write(&ddl, "CREATE TABLE users (id INT, email TEXT);\n").unwrap();
        let pack = dir.join("pack.yaml");
        let pack_bytes = b"pack: 1\nname: test\n";
        fs::write(&pack, pack_bytes).unwrap();
        let expected_sha = file_sha256_nofollow(&pack, MAX_PACK_BYTES).unwrap();
        assert!(expected_sha.starts_with("sha256:") && expected_sha.len() == 71);

        // Omitted --pack: versions.pack_sha256 is null
        let inv0 = dir.join("inv0.yaml");
        let q0 = dir.join("q0.yaml");
        let tr0 = dir.join("tr0.json");
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_discover(
                &os(&[
                    "--name",
                    "T",
                    "--ddl",
                    ddl.to_str().unwrap(),
                    "-o",
                    inv0.to_str().unwrap(),
                    "--questions",
                    q0.to_str().unwrap(),
                    "--trace",
                    tr0.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        let t0: Value = serde_json::from_slice(&fs::read(&tr0).unwrap()).unwrap();
        assert!(t0["versions"]["pack_sha256"].is_null());

        // --pack FILE sets real sha256 and leaves inventory byte-identical
        let inv1 = dir.join("inv1.yaml");
        let q1 = dir.join("q1.yaml");
        let tr1 = dir.join("tr1.json");
        out.clear();
        err.clear();
        assert_eq!(
            run_discover(
                &os(&[
                    "--name",
                    "T",
                    "--ddl",
                    ddl.to_str().unwrap(),
                    "--pack",
                    pack.to_str().unwrap(),
                    "-o",
                    inv1.to_str().unwrap(),
                    "--questions",
                    q1.to_str().unwrap(),
                    "--trace",
                    tr1.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(fs::read(&inv0).unwrap(), fs::read(&inv1).unwrap());
        let t1: Value = serde_json::from_slice(&fs::read(&tr1).unwrap()).unwrap();
        assert_eq!(
            t1["versions"]["pack_sha256"].as_str(),
            Some(expected_sha.as_str())
        );

        // --pack=FILE form also works
        let inv2 = dir.join("inv2.yaml");
        let q2 = dir.join("q2.yaml");
        let tr2 = dir.join("tr2.json");
        let pack_eq = format!("--pack={}", pack.display());
        out.clear();
        err.clear();
        assert_eq!(
            run_discover(
                &os(&[
                    "--name",
                    "T",
                    "--ddl",
                    ddl.to_str().unwrap(),
                    &pack_eq,
                    "-o",
                    inv2.to_str().unwrap(),
                    "--questions",
                    q2.to_str().unwrap(),
                    "--trace",
                    tr2.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        assert_eq!(fs::read(&tr1).unwrap(), fs::read(&tr2).unwrap());

        // Duplicates, empty, and dash-prefixed values return None (exit 2)
        for bad in [
            vec![
                "--name",
                "T",
                "--pack",
                pack.to_str().unwrap(),
                "--pack",
                pack.to_str().unwrap(),
            ],
            vec!["--name", "T", "--pack="],
            vec!["--name", "T", "--pack", ""],
            vec!["--name", "T", "--pack", "-foo"],
            vec!["--name", "T", "--pack=-foo"],
            vec!["--name", "T", "--pack", "-"],
            vec!["--name", "T", "--pack", "-1"],
        ] {
            out.clear();
            err.clear();
            assert_eq!(run_discover(&os(&bad), &mut out, &mut err), None, "{bad:?}");
        }

        // Directory rejected
        out.clear();
        err.clear();
        assert_eq!(
            run_discover(
                &os(&[
                    "--name",
                    "T",
                    "--ddl",
                    ddl.to_str().unwrap(),
                    "--pack",
                    dir.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(1))
        );

        // Symlink rejected (and fails early before writing outputs)
        #[cfg(unix)]
        {
            let link = dir.join("pack-link.yaml");
            std::os::unix::fs::symlink(&pack, &link).unwrap();
            let inv_s = dir.join("inv_s.yaml");
            let q_s = dir.join("q_s.yaml");
            out.clear();
            err.clear();
            assert_eq!(
                run_discover(
                    &os(&[
                        "--name",
                        "T",
                        "--ddl",
                        ddl.to_str().unwrap(),
                        "--pack",
                        link.to_str().unwrap(),
                        "-o",
                        inv_s.to_str().unwrap(),
                        "--questions",
                        q_s.to_str().unwrap(),
                    ]),
                    &mut out,
                    &mut err
                ),
                Some(ExitCode::from(1))
            );
            assert!(String::from_utf8_lossy(&err).contains("symlink"));
            assert!(!inv_s.exists());
            assert!(!q_s.exists());
        }

        // Oversized rejected
        assert!(
            file_sha256_nofollow(&pack, 4)
                .unwrap_err()
                .contains("limit")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_flag_rejects_output_path_collisions() {
        let dir = tmp_dir("pack-collision");
        let ddl = dir.join("schema.sql");
        fs::write(&ddl, "CREATE TABLE users (id INT, email TEXT);\n").unwrap();
        let pack = dir.join("pack.yaml");
        fs::write(&pack, "pack: 1\nname: test\n").unwrap();
        let pack_before = fs::read(&pack).unwrap();
        let other_out = dir.join("inv.yaml");
        let other_q = dir.join("q.yaml");

        for flag in [
            "-o",
            "--questions",
            "--briefs",
            "--lineage",
            "--five-op-ir",
            "--trace",
            "--live-record",
        ] {
            let mut args: Vec<OsString> = vec![
                OsString::from("--name"),
                OsString::from("T"),
                OsString::from("--ddl"),
                OsString::from(ddl.to_str().unwrap()),
                OsString::from("--pack"),
                OsString::from(pack.to_str().unwrap()),
            ];
            if flag == "-o" {
                args.push(OsString::from("--questions"));
                args.push(OsString::from(other_q.to_str().unwrap()));
            } else if flag == "--questions" {
                args.push(OsString::from("-o"));
                args.push(OsString::from(other_out.to_str().unwrap()));
            }
            args.push(OsString::from(flag));
            args.push(OsString::from(pack.to_str().unwrap()));
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run_discover(&args, &mut out, &mut err),
                Some(ExitCode::from(1)),
                "{flag}"
            );
            let stderr = String::from_utf8_lossy(&err);
            assert!(
                stderr.contains("--pack path must differ from"),
                "{flag}: {stderr}"
            );
            assert_eq!(fs::read(&pack).unwrap(), pack_before, "{flag}");
        }
        assert!(!other_out.exists());
        assert!(!other_q.exists());

        // Hardlink and symlink aliases are rejected too.
        #[cfg(unix)]
        {
            let hard = dir.join("pack-hard.yaml");
            fs::hard_link(&pack, &hard).unwrap();
            let link = dir.join("pack-link.yaml");
            std::os::unix::fs::symlink(&pack, &link).unwrap();
            for alias in [&hard, &link] {
                let mut out = Vec::new();
                let mut err = Vec::new();
                assert_eq!(
                    run_discover(
                        &os(&[
                            "--name",
                            "T",
                            "--ddl",
                            ddl.to_str().unwrap(),
                            "--pack",
                            pack.to_str().unwrap(),
                            "--trace",
                            alias.to_str().unwrap(),
                        ]),
                        &mut out,
                        &mut err
                    ),
                    Some(ExitCode::from(1))
                );
                assert_eq!(fs::read(&pack).unwrap(), pack_before);
                assert!(
                    String::from_utf8_lossy(&err).contains("--pack path must differ from --trace")
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
