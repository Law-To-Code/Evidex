//! Native handlers for the Wave 1 record commands: signoff, duties, crosswalk, accept and
//! import-findings.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use record_files_rs::acceptances;
use record_files_rs::crosswalk;
use record_files_rs::date::{parse_date_iso, today};
use record_files_rs::duties;
use record_files_rs::imports;
use record_files_rs::records::Error;
use record_files_rs::signoff;
use yaml_rs::load_document;

use crate::report_check::is_valid_report;

fn write_line(w: &mut impl Write, line: &str) -> bool {
    match writeln!(w, "{line}") {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => true,
        Err(_) => false,
    }
}

fn py_path_str(path: &str) -> String {
    yaml_rs::py::py_path(Path::new(path))
        .to_string_lossy()
        .into_owned()
}

fn text_args(args: &[OsString]) -> Option<Vec<String>> {
    args.iter()
        .map(|a| a.clone().into_string().ok())
        .collect::<Option<Vec<_>>>()
}

fn error_exit(cmd: &str, err: Error, errw: &mut impl Write) -> Option<ExitCode> {
    match err {
        Error::Record(msg) => {
            let _ = write_line(errw, &format!("{cmd}: {msg}"));
            Some(ExitCode::from(1))
        }
        Error::Fallback => {
            let _ = write_line(errw, &format!("{cmd}: could not complete operation"));
            Some(ExitCode::from(1))
        }
    }
}

fn take_long_value(tokens: &[String], i: &mut usize, flag: &str) -> Option<Option<String>> {
    let tok = tokens.get(*i)?;
    if let Some(rest) = tok.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Some(Some(rest.to_string()));
    }
    if tok == flag {
        let next = tokens.get(*i + 1)?;
        if next.starts_with('-') {
            return None;
        }
        *i += 1;
        return Some(Some(next.clone()));
    }
    Some(None)
}

fn take_short_value(tokens: &[String], i: &mut usize, short: &str) -> Option<Option<String>> {
    let tok = tokens.get(*i)?;
    if tok == short {
        let next = tokens.get(*i + 1)?;
        if next.starts_with('-') {
            return None;
        }
        *i += 1;
        return Some(Some(next.clone()));
    }
    if let Some(rest) = tok.strip_prefix(short)
        && !rest.is_empty()
        && !tok.starts_with("--")
    {
        return Some(Some(rest.to_string()));
    }
    Some(None)
}

#[derive(Debug)]
enum SignoffCmd {
    Start {
        subject: String,
        kind: String,
        title: String,
        roles: String,
        by: String,
        out: String,
    },
    Decide {
        file: String,
        step: String,
        by: String,
        role: String,
        decision: String,
        note: Option<String>,
    },
    Check {
        file: String,
    },
}

fn parse_signoff(args: &[String]) -> Option<SignoffCmd> {
    let sub = args.first()?;
    let rest = &args[1..];
    match sub.as_str() {
        "start" => {
            let (mut subject, mut kind, mut title, mut roles, mut by, mut out) =
                (None, None, None, None, None, None);
            let mut i = 0;
            while i < rest.len() {
                if let Some(v) = take_long_value(rest, &mut i, "--subject")? {
                    subject = Some(v);
                } else if let Some(v) = take_long_value(rest, &mut i, "--kind")? {
                    kind = Some(v);
                } else if let Some(v) = take_long_value(rest, &mut i, "--title")? {
                    title = Some(v);
                } else if let Some(v) = take_long_value(rest, &mut i, "--roles")? {
                    roles = Some(v);
                } else if let Some(v) = take_long_value(rest, &mut i, "--by")? {
                    by = Some(v);
                } else if let Some(v) = take_short_value(rest, &mut i, "-o")? {
                    out = Some(v);
                } else {
                    let v = take_long_value(rest, &mut i, "--out")??;
                    out = Some(v);
                }
                i += 1;
            }
            let kind = kind?;
            if !signoff::KINDS.contains(&kind.as_str()) {
                return None;
            }
            Some(SignoffCmd::Start {
                subject: subject?,
                kind,
                title: title?,
                roles: roles?,
                by: by?,
                out: out?,
            })
        }
        "decide" => {
            let mut file: Option<String> = None;
            let mut step = None;
            let mut by = None;
            let mut role = None;
            let mut approve = false;
            let mut reject = false;
            let mut skip = false;
            let mut note = None;
            let mut i = 0;
            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--step" || tok.starts_with("--step=") {
                    step = take_long_value(rest, &mut i, "--step")?;
                } else if tok == "--by" || tok.starts_with("--by=") {
                    by = take_long_value(rest, &mut i, "--by")?;
                } else if tok == "--role" || tok.starts_with("--role=") {
                    role = take_long_value(rest, &mut i, "--role")?;
                } else if tok == "--note" || tok.starts_with("--note=") {
                    note = take_long_value(rest, &mut i, "--note")?;
                } else if tok == "--approve" {
                    approve = true;
                } else if tok == "--reject" {
                    reject = true;
                } else if tok == "--skip" {
                    skip = true;
                } else if tok.starts_with('-') {
                    return None;
                } else if file.is_none() {
                    file = Some(tok.clone());
                } else {
                    return None;
                }
                i += 1;
            }
            let chosen = usize::from(approve) + usize::from(reject) + usize::from(skip);
            if chosen != 1 {
                return None;
            }
            let decision = if approve {
                "approved"
            } else if reject {
                "rejected"
            } else {
                "skipped"
            };
            Some(SignoffCmd::Decide {
                file: file?,
                step: step?,
                by: by?,
                role: role?,
                decision: decision.to_string(),
                note,
            })
        }
        "check" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return None;
            }
            Some(SignoffCmd::Check {
                file: rest[0].clone(),
            })
        }
        _ => None,
    }
}

fn print_signoff_status(out_text: &str, st: &serde_json::Value, out: &mut impl Write) -> bool {
    let text = st["text"].as_str().unwrap_or("");
    let decided = st["decided"].as_u64().unwrap_or(0);
    let steps = st["steps"].as_u64().unwrap_or(0);
    write_line(
        out,
        &format!("{out_text}: {text} ({decided} of {steps} steps decided)"),
    )
}

pub fn run_signoff(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let cmd = parse_signoff(&tokens)?;
    match cmd {
        SignoffCmd::Start {
            subject,
            kind,
            title,
            roles,
            by,
            out: out_path,
        } => {
            let role_list: Vec<String> = roles
                .split(',')
                .map(|r| yaml_rs::py::py_strip(r).to_string())
                .filter(|r| !r.is_empty())
                .collect();
            let out_display = py_path_str(&out_path);
            let path = Path::new(&out_display);
            let so = match signoff::start(
                path,
                Path::new(&subject),
                &kind,
                &title,
                &role_list,
                &by,
                today(),
            ) {
                Ok(so) => so,
                Err(e) => return error_exit("signoff", e, err),
            };
            let st = match signoff::status(&so, None) {
                Ok(st) => st,
                Err(Error::Record(msg)) => {
                    let _ = write_line(err, &format!("signoff: {msg}"));
                    return Some(ExitCode::from(1));
                }
                Err(Error::Fallback) => {
                    let _ = write_line(err, "signoff: could not compute sign-off status");
                    return Some(ExitCode::from(1));
                }
            };
            let ok = print_signoff_status(&out_display, &st, out);
            Some(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        SignoffCmd::Decide {
            file,
            step,
            by,
            role,
            decision,
            note,
        } => {
            let file_display = py_path_str(&file);
            let path = Path::new(&file_display);
            let so =
                match signoff::decide(path, &step, &by, &role, &decision, today(), note.as_deref())
                {
                    Ok(so) => so,
                    Err(e) => return error_exit("signoff", e, err),
                };
            let st = match signoff::status(&so, None) {
                Ok(st) => st,
                Err(Error::Record(msg)) => {
                    let _ = write_line(err, &format!("signoff: {msg}"));
                    return Some(ExitCode::from(1));
                }
                Err(Error::Fallback) => {
                    let _ = write_line(err, "signoff: could not compute sign-off status");
                    return Some(ExitCode::from(1));
                }
            };
            let ok = print_signoff_status(&file_display, &st, out);
            Some(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        SignoffCmd::Check { file } => {
            let file = py_path_str(&file);
            let path = Path::new(&file);
            let so = match signoff::load_signoff(path) {
                Ok(so) => so,
                Err(e) => return error_exit("signoff", e, err),
            };
            let st = match signoff::status(&so, None) {
                Ok(st) => st,
                Err(e) => return error_exit("signoff", e, err),
            };
            let ok = print_signoff_status(&file, &st, out);
            if !ok {
                return Some(ExitCode::FAILURE);
            }
            let state = st["state"].as_str().unwrap_or("");
            Some(if state == "approved" || state == "in_progress" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

pub fn run_duties(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut file: Option<String> = None;
    let mut on: Option<String> = None;
    let mut fail_on_overdue = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--on" || tok.starts_with("--on=") {
            on = take_long_value(&tokens, &mut i, "--on")?;
        } else if tok == "--fail-on-overdue" {
            fail_on_overdue = true;
        } else if tok.starts_with('-') {
            return None;
        } else if file.is_none() {
            file = Some(tok.clone());
        } else {
            return None;
        }
        i += 1;
    }
    let file = file?;
    let on_date = match on {
        None => None,
        Some(text) => match parse_date_iso(&text) {
            Some(parsed) => Some(parsed),
            None => {
                let _ = write_line(err, &format!("duties: --on: not an ISO date: {text}"));
                return Some(ExitCode::from(1));
            }
        },
    };
    let doc = match duties::load_duties(Path::new(&file)) {
        Ok(doc) => doc,
        Err(e) => return error_exit("duties", e, err),
    };
    let rows = match duties::check_duties(&doc, on_date) {
        Ok(rows) => rows,
        Err(e) => return error_exit("duties", e, err),
    };
    for row in &rows {
        let text = row["text"].as_str().unwrap_or("");
        if !write_line(out, text) {
            return Some(ExitCode::FAILURE);
        }
    }
    let count = |state: &str| -> usize {
        rows.iter()
            .filter(|r| r["state"].as_str() == Some(state))
            .count()
    };
    let on_time = count("on_time");
    let gapped = count("gapped");
    let overdue = count("overdue");
    let unknown = count("unknown");
    if !write_line(
        out,
        &format!(
            "{file}: {on_time} on time, {gapped} gapped, {overdue} overdue, {unknown} unknown"
        ),
    ) {
        return Some(ExitCode::FAILURE);
    }
    Some(if fail_on_overdue && overdue > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

pub fn run_crosswalk(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut file: Option<String> = None;
    let mut article: Option<String> = None;
    let mut reverse_flag = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--article" || tok.starts_with("--article=") {
            article = take_long_value(&tokens, &mut i, "--article")?;
        } else if tok == "--reverse" {
            reverse_flag = true;
        } else if tok.starts_with('-') {
            return None;
        } else if file.is_none() {
            file = Some(tok.clone());
        } else {
            return None;
        }
        i += 1;
    }
    let file = file?;
    let cw = match crosswalk::load_crosswalk(Path::new(&file)) {
        Ok(cw) => cw,
        Err(e) => return error_exit("crosswalk", e, err),
    };
    let cw = if reverse_flag {
        crosswalk::reverse(&cw)
    } else {
        cw
    };
    let links = match article.as_deref() {
        Some(art) if !art.is_empty() => crosswalk::counterparts(&cw, art),
        _ => cw.links.clone(),
    };
    for link in &links {
        if !write_line(out, &crosswalk::line(&cw, link)) {
            return Some(ExitCode::FAILURE);
        }
    }
    let s = crosswalk::summary(&cw);
    if !write_line(
        out,
        &format!(
            "{file}: {} to {}, {} link(s); {} reviewed by a lawyer, {} not yet",
            cw.from.law, cw.to.law, s.links, s.reviewed, s.not_reviewed
        ),
    ) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}

pub fn run_accept(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let mut report: Option<String> = None;
    let mut rule: Option<String> = None;
    let mut by: Option<String> = None;
    let mut role: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut review_by: Option<String> = None;
    let mut on: Option<String> = None;
    let mut file = "acceptances.yaml".to_string();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--report" || tok.starts_with("--report=") {
            report = take_long_value(&tokens, &mut i, "--report")?;
        } else if tok == "--rule" || tok.starts_with("--rule=") {
            rule = take_long_value(&tokens, &mut i, "--rule")?;
        } else if tok == "--by" || tok.starts_with("--by=") {
            by = take_long_value(&tokens, &mut i, "--by")?;
        } else if tok == "--role" || tok.starts_with("--role=") {
            role = take_long_value(&tokens, &mut i, "--role")?;
        } else if tok == "--reason" || tok.starts_with("--reason=") {
            reason = take_long_value(&tokens, &mut i, "--reason")?;
        } else if tok == "--review-by" || tok.starts_with("--review-by=") {
            review_by = take_long_value(&tokens, &mut i, "--review-by")?;
        } else if tok == "--on" || tok.starts_with("--on=") {
            on = take_long_value(&tokens, &mut i, "--on")?;
        } else if tok.starts_with("-f") && !tok.starts_with("--") {
            file = take_short_value(&tokens, &mut i, "-f")??;
        } else if tok == "--file" || tok.starts_with("--file=") {
            file = take_long_value(&tokens, &mut i, "--file")??;
        } else {
            return None;
        }
        i += 1;
    }
    let report_path = report?;
    let rule = rule?;
    let by = by?;
    let role = role?;
    let reason = reason?;
    let review_text = review_by?;
    let Some(review_date) = parse_date_iso(&review_text) else {
        let _ = write_line(
            err,
            &format!("accept: --review-by: not an ISO date: {review_text}"),
        );
        return Some(ExitCode::from(1));
    };
    let on_date = match on {
        None => None,
        Some(text) => match parse_date_iso(&text) {
            Some(d) => Some(d),
            None => {
                let _ = write_line(err, &format!("accept: --on: not an ISO date: {text}"));
                return Some(ExitCode::from(1));
            }
        },
    };
    let mut report_doc = match load_document(Path::new(&report_path)) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_line(err, &format!("accept: {report_path}: {e}"));
            return Some(ExitCode::from(1));
        }
    };
    if !is_valid_report(&report_doc) {
        let _ = write_line(err, &format!("accept: {report_path}: invalid report"));
        return Some(ExitCode::from(1));
    }
    let entry = match acceptances::new_acceptance(
        &mut report_doc,
        &rule,
        &by,
        &role,
        &reason,
        review_date,
        on_date,
    ) {
        Ok(entry) => entry,
        Err(e) => return error_exit("accept", e, err),
    };
    if let Err(e) = acceptances::add_to_file(Path::new(&file), &entry) {
        return error_exit("accept", e, err);
    }
    let id = entry["id"].as_str().unwrap_or("");
    let rule_val = entry["rule"].as_str().unwrap_or("");
    let review = entry["review_by"].as_str().unwrap_or("");
    let line = format!(
        "{file}: accepted risk {id} for {rule_val} until {review}. The row stays as it is and is shown as accepted risk; it lapses if its facts change. Use it with: evidex evaluate ... --acceptances {file}"
    );
    if !write_line(out, &line) {
        return Some(ExitCode::FAILURE);
    }
    Some(ExitCode::SUCCESS)
}

#[derive(Debug)]
enum ImportFindingsCmd {
    Add {
        sarif: String,
        imports: String,
        on: Option<String>,
    },
    Link {
        id: String,
        rule: String,
        by: String,
        role: String,
        note: Option<String>,
        on: Option<String>,
        imports: String,
    },
    Unlink {
        id: String,
        imports: String,
    },
    List {
        imports: String,
    },
}

fn parse_import_findings(args: &[String]) -> Option<ImportFindingsCmd> {
    let sub = args.first()?;
    let rest = &args[1..];
    let mut positional: Option<String> = None;
    let mut imports = "imports.yaml".to_string();
    let mut on: Option<String> = None;
    let mut rule: Option<String> = None;
    let mut by: Option<String> = None;
    let mut role: Option<String> = None;
    let mut note: Option<String> = None;
    let mut i = 0usize;
    while i < rest.len() {
        let tok = &rest[i];
        if tok == "--imports" || tok.starts_with("--imports=") {
            imports = take_long_value(rest, &mut i, "--imports")??;
        } else if (sub == "add" || sub == "link") && (tok == "--on" || tok.starts_with("--on=")) {
            on = take_long_value(rest, &mut i, "--on")?;
        } else if sub == "link" && (tok == "--rule" || tok.starts_with("--rule=")) {
            rule = take_long_value(rest, &mut i, "--rule")?;
        } else if sub == "link" && (tok == "--by" || tok.starts_with("--by=")) {
            by = take_long_value(rest, &mut i, "--by")?;
        } else if sub == "link" && (tok == "--role" || tok.starts_with("--role=")) {
            role = take_long_value(rest, &mut i, "--role")?;
        } else if sub == "link" && (tok == "--note" || tok.starts_with("--note=")) {
            note = take_long_value(rest, &mut i, "--note")?;
        } else if tok.starts_with('-') {
            return None;
        } else if positional.is_none() {
            positional = Some(tok.clone());
        } else {
            return None;
        }
        i += 1;
    }
    match sub.as_str() {
        "add" => Some(ImportFindingsCmd::Add {
            sarif: positional?,
            imports,
            on,
        }),
        "link" => Some(ImportFindingsCmd::Link {
            id: positional?,
            rule: rule?,
            by: by?,
            role: role?,
            note,
            on,
            imports,
        }),
        "unlink" => Some(ImportFindingsCmd::Unlink {
            id: positional?,
            imports,
        }),
        "list" => {
            if positional.is_some() {
                return None;
            }
            Some(ImportFindingsCmd::List { imports })
        }
        _ => None,
    }
}

pub fn run_import_findings(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = text_args(args)?;
    let cmd = parse_import_findings(&tokens)?;
    let cmd = match cmd {
        ImportFindingsCmd::Add { sarif, imports, on } => ImportFindingsCmd::Add {
            sarif,
            imports: py_path_str(&imports),
            on,
        },
        ImportFindingsCmd::Link {
            id,
            rule,
            by,
            role,
            note,
            on,
            imports,
        } => ImportFindingsCmd::Link {
            id,
            rule,
            by,
            role,
            note,
            on,
            imports: py_path_str(&imports),
        },
        ImportFindingsCmd::Unlink { id, imports } => ImportFindingsCmd::Unlink {
            id,
            imports: py_path_str(&imports),
        },
        ImportFindingsCmd::List { imports } => ImportFindingsCmd::List {
            imports: py_path_str(&imports),
        },
    };
    match cmd {
        ImportFindingsCmd::Add {
            sarif,
            imports: imports_path,
            on,
        } => {
            let on_date = match on {
                None => today(),
                Some(text) => parse_date_iso(&text)?,
            };
            let path = Path::new(&imports_path);
            let mut doc = if path.exists() {
                match imports::load_imports(path) {
                    Ok(doc) => doc,
                    Err(e) => return error_exit("import-findings", e, err),
                }
            } else {
                imports::new_file()
            };
            let (found, warnings) = match imports::read_sarif(Path::new(&sarif)) {
                Ok(pair) => pair,
                Err(e) => return error_exit("import-findings", e, err),
            };
            let (counts, merge_warnings) =
                match imports::merge_with_warnings(&mut doc, &found, on_date) {
                    Ok(pair) => pair,
                    Err(e) => return error_exit("import-findings", e, err),
                };
            if let Err(e) = imports::save(path, &doc) {
                return error_exit("import-findings", e, err);
            }
            for w in warnings.into_iter().chain(merge_warnings) {
                let _ = write_line(err, &format!("note: {w}"));
            }
            let new = counts["new"].as_i64().unwrap_or(0);
            let seen_again = counts["seen_again"].as_i64().unwrap_or(0);
            let not_in = counts["not_in_this_scan"].as_i64().unwrap_or(0);
            let line = format!(
                "{imports_path}: {new} new candidate(s), {seen_again} seen again, {not_in} no longer in this tool's scan. A candidate supports no rule until a person links it: evidex import-findings link ID --rule ... --by ... --role ..."
            );
            if !write_line(out, &line) {
                return Some(ExitCode::FAILURE);
            }
            Some(ExitCode::SUCCESS)
        }
        ImportFindingsCmd::Link {
            id,
            rule,
            by,
            role,
            note,
            on,
            imports: imports_path,
        } => {
            let on_date = match on {
                None => today(),
                Some(text) => parse_date_iso(&text)?,
            };
            let path = Path::new(&imports_path);
            let mut doc = match imports::load_imports(path) {
                Ok(doc) => doc,
                Err(e) => return error_exit("import-findings", e, err),
            };
            let item =
                match imports::link(&mut doc, &id, &rule, &by, &role, on_date, note.as_deref()) {
                    Ok(item) => item,
                    Err(e) => return error_exit("import-findings", e, err),
                };
            if let Err(e) = imports::save(path, &doc) {
                return error_exit("import-findings", e, err);
            }
            let item_id = item["id"].as_str().unwrap_or("");
            let linked_to = item["linked_to"].as_str().unwrap_or("");
            let linked_by = item["linked_by"].as_str().unwrap_or("");
            let line = format!(
                "{imports_path}: {item_id} linked to {linked_to} by {linked_by}. It shows next to that row and never changes its result."
            );
            if !write_line(out, &line) {
                return Some(ExitCode::FAILURE);
            }
            Some(ExitCode::SUCCESS)
        }
        ImportFindingsCmd::Unlink {
            id,
            imports: imports_path,
        } => {
            let path = Path::new(&imports_path);
            let mut doc = match imports::load_imports(path) {
                Ok(doc) => doc,
                Err(e) => return error_exit("import-findings", e, err),
            };
            let item = match imports::unlink(&mut doc, &id) {
                Ok(item) => item,
                Err(e) => return error_exit("import-findings", e, err),
            };
            if let Err(e) = imports::save(path, &doc) {
                return error_exit("import-findings", e, err);
            }
            let item_id = item["id"].as_str().unwrap_or("");
            let line = format!("{imports_path}: {item_id} is a candidate again");
            if !write_line(out, &line) {
                return Some(ExitCode::FAILURE);
            }
            Some(ExitCode::SUCCESS)
        }
        ImportFindingsCmd::List {
            imports: imports_path,
        } => {
            let doc = match imports::load_imports(Path::new(&imports_path)) {
                Ok(doc) => doc,
                Err(e) => return error_exit("import-findings", e, err),
            };
            let mut items: Vec<&serde_json::Value> = doc
                .get("items")
                .and_then(serde_json::Value::as_array)
                .map(|a| a.iter().collect())
                .unwrap_or_default();
            items.sort_by_key(|item| {
                let status = item
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let tool = item
                    .get("tool")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let id = item
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                (status != "linked", tool.to_string(), id.to_string())
            });
            for item in items {
                let id = yaml_rs::py::py_str(item.get("id").unwrap_or(&serde_json::Value::Null));
                let status = item
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let tool =
                    yaml_rs::py::py_str(item.get("tool").unwrap_or(&serde_json::Value::Null));
                let tool_rule =
                    yaml_rs::py::py_str(item.get("tool_rule").unwrap_or(&serde_json::Value::Null));
                let where_ = match item.get("location") {
                    Some(v) if yaml_rs::py::is_truthy(v) => {
                        format!(" at {}", yaml_rs::py::py_str(v))
                    }
                    _ => String::new(),
                };
                let gone = if matches!(
                    item.get("in_last_import"),
                    Some(serde_json::Value::Bool(false))
                ) {
                    " (not in the last scan)"
                } else {
                    ""
                };
                let link = if status == "linked" {
                    format!(
                        " -> {} ({})",
                        yaml_rs::py::py_str(
                            item.get("linked_to").unwrap_or(&serde_json::Value::Null)
                        ),
                        yaml_rs::py::py_str(
                            item.get("linked_by").unwrap_or(&serde_json::Value::Null)
                        )
                    )
                } else {
                    String::new()
                };
                let line = format!("{id}  {status:<9} {tool}: {tool_rule}{where_}{link}{gone}");
                if !write_line(out, &line) {
                    return Some(ExitCode::FAILURE);
                }
            }
            Some(ExitCode::SUCCESS)
        }
    }
}
