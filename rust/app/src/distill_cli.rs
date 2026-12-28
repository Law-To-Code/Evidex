//! Native handler for `evidex distill` (`propose`, `check-promote` and `holdout-report`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use eval_core_rs::distill::{
    HoldoutCase, MAX_CANDIDATE_RULES, MAX_HOLDOUT_IDS, MAX_SUPPORT_PARAM, PromoteOptions,
    ProposeOptions, check_promote, evaluate_candidate_rules, holdout_cases_digest,
    holdout_ids_digest, load_holdout_cases, load_holdout_ids, propose_shadow_rules,
    semantic_rules_digest,
};
use serde_json::{Value, json};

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
        if rest.is_empty() {
            return Err(format!("argument {flag}: value cannot be empty"));
        }
        return Ok(Some(rest.to_string()));
    }
    if tok == flag {
        let Some(next) = tokens.get(*i + 1) else {
            return Err(format!("argument {flag}: expected one argument"));
        };
        if next.starts_with('-') && next.len() > 1 {
            return Err(format!("argument {flag}: expected one argument"));
        }
        if next.is_empty() {
            return Err(format!("argument {flag}: value cannot be empty"));
        }
        *i += 1;
        return Ok(Some(next.clone()));
    }
    Ok(None)
}

fn starts_with_ignore_ascii_case(path: &Path, prefix: &Path) -> bool {
    let mut p_it = path.components();
    for pre in prefix.components() {
        let Some(p) = p_it.next() else {
            return false;
        };
        if !p
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&pre.as_os_str().to_string_lossy())
        {
            return false;
        }
    }
    true
}

fn is_under_packs_dir(path: &Path, pack_path: Option<&Path>) -> Result<bool, String> {
    let resolved = crate::discover_cli::resolve_path_for_guard(path)?;
    let cwd_packs = std::env::current_dir()
        .ok()
        .map(|d| crate::discover_cli::resolve_path_for_guard(&d.join("packs")))
        .transpose()?;
    if let Some(ref cp) = cwd_packs
        && starts_with_ignore_ascii_case(&resolved, cp)
    {
        return Ok(true);
    }
    if let Some(pp) = pack_path {
        let pp_res = crate::discover_cli::resolve_path_for_guard(pp)?;
        if let Some(pp_dir) = pp_res.parent()
            && starts_with_ignore_ascii_case(&resolved, pp_dir)
        {
            return Ok(true);
        }
    }
    for anc in resolved.ancestors() {
        if anc
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("packs"))
            && let Some(parent) = anc.parent()
            && (parent.join(".git").exists()
                || parent.join("pyproject.toml").exists()
                || parent.join("Cargo.toml").exists())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn run_distill(
    args: &[OsString],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<ExitCode> {
    let tokens = match text_args(args) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_line(err, &format!("distill: {e}"));
            return Some(ExitCode::from(2));
        }
    };
    let Some(sub) = tokens.first().map(String::as_str) else {
        let _ = write_line(
            err,
            "evidex distill: error: the following arguments are required: {propose,check-promote,holdout-report}",
        );
        return Some(ExitCode::from(2));
    };
    match sub {
        "propose" => Some(run_propose(&tokens[1..], out, err)),
        "check-promote" => Some(run_check_promote(&tokens[1..], out, err)),
        "holdout-report" => Some(run_holdout_report(&tokens[1..], out, err)),
        other => {
            let _ = write_line(
                err,
                &format!(
                    "evidex distill: error: invalid choice: '{other}' (choose from 'propose', 'check-promote', 'holdout-report')"
                ),
            );
            Some(ExitCode::from(2))
        }
    }
}

fn set_once(slot: &mut Option<String>, val: String, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("argument {flag}: given more than once"));
    }
    *slot = Some(val);
    Ok(())
}

fn run_propose(tokens: &[String], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let mut history: Option<String> = None;
    let mut inventory: Option<String> = None;
    let mut answers: Option<String> = None;
    let mut holdout: Option<String> = None;
    let mut holdout_cases: Option<String> = None;
    let mut benchmark: Option<String> = None;
    let mut pack: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut min_support: Option<usize> = None;
    let mut allow_empty_holdout = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        macro_rules! opt {
            ($flag:expr) => {
                match take_opt(tokens, &mut i, $flag) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_line(err, &format!("evidex distill propose: error: {e}"));
                        return ExitCode::from(2);
                    }
                }
            };
        }
        macro_rules! once {
            ($slot:expr, $flag:expr, $val:expr) => {
                if let Err(e) = set_once($slot, $val, $flag) {
                    let _ = write_line(err, &format!("evidex distill propose: error: {e}"));
                    return ExitCode::from(2);
                }
            };
        }
        if tok.starts_with("-o=") {
            let _ = write_line(
                err,
                "evidex distill propose: error: unrecognized arguments: use -o FILE or --out=FILE",
            );
            return ExitCode::from(2);
        }
        if tok == "--allow-empty-holdout" {
            if allow_empty_holdout {
                let _ = write_line(
                    err,
                    "evidex distill propose: error: argument --allow-empty-holdout: given more than once",
                );
                return ExitCode::from(2);
            }
            allow_empty_holdout = true;
        } else if let Some(v) = opt!("--history") {
            once!(&mut history, "--history", v);
        } else if let Some(v) = opt!("--inventory") {
            once!(&mut inventory, "--inventory", v);
        } else if let Some(v) = opt!("--answers") {
            once!(&mut answers, "--answers", v);
        } else if let Some(v) = opt!("--holdout") {
            once!(&mut holdout, "--holdout", v);
        } else if let Some(v) = opt!("--holdout-cases") {
            once!(&mut holdout_cases, "--holdout-cases", v);
        } else if let Some(v) = opt!("--benchmark") {
            once!(&mut benchmark, "--benchmark", v);
        } else if let Some(v) = opt!("--pack") {
            once!(&mut pack, "--pack", v);
        } else if let Some(v) = opt!("--min-support") {
            if min_support.is_some() {
                let _ = write_line(
                    err,
                    "evidex distill propose: error: argument --min-support: given more than once",
                );
                return ExitCode::from(2);
            }
            if !v.bytes().all(|b| b.is_ascii_digit()) {
                let _ = write_line(
                    err,
                    "evidex distill propose: error: --min-support must be a positive integer",
                );
                return ExitCode::from(2);
            }
            match v.parse::<usize>() {
                Ok(n) if (1..=MAX_SUPPORT_PARAM).contains(&n) => min_support = Some(n),
                _ => {
                    let _ = write_line(
                        err,
                        &format!(
                            "evidex distill propose: error: --min-support must be between 1 and {MAX_SUPPORT_PARAM}"
                        ),
                    );
                    return ExitCode::from(2);
                }
            }
        } else if let Some(v) = opt!("-o") {
            once!(&mut out_path, "-o/--out", v);
        } else if let Some(v) = opt!("--out") {
            once!(&mut out_path, "-o/--out", v);
        } else if let Some(v) = tok.strip_prefix("-o")
            && !v.is_empty()
            && !tok.starts_with("--")
        {
            once!(&mut out_path, "-o/--out", v.to_string());
        } else {
            let _ = write_line(
                err,
                &format!("evidex distill propose: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    if holdout_cases.is_some() && (holdout.is_some() || benchmark.is_some()) {
        let _ = write_line(
            err,
            "evidex distill propose: error: --holdout-cases cannot be combined with --holdout or --benchmark",
        );
        return ExitCode::from(2);
    }
    let Some(history) = history else {
        let _ = write_line(
            err,
            "evidex distill propose: error: the following arguments are required: --history",
        );
        return ExitCode::from(2);
    };
    if let Some(ref op) = out_path {
        if op == "-" {
            let _ = write_line(
                err,
                "evidex distill propose: error: --out cannot be '-' (omit -o for stdout)",
            );
            return ExitCode::from(2);
        }
        if op.ends_with('/') || op.ends_with(std::path::MAIN_SEPARATOR) {
            let _ = write_line(err, &format!("distill: {op}: Is a directory"));
            return ExitCode::from(1);
        }
        let op_path = Path::new(op);
        if let Ok(meta) = fs::symlink_metadata(op_path) {
            if meta.file_type().is_symlink() {
                let _ = write_line(err, &format!("distill: {op}: refusing to write to symlink"));
                return ExitCode::from(1);
            }
            if meta.is_dir() {
                let _ = write_line(err, &format!("distill: {op}: Is a directory"));
                return ExitCode::from(1);
            }
            if !meta.is_file() {
                let _ = write_line(err, &format!("distill: {op}: not a regular file"));
                return ExitCode::from(1);
            }
        }
        match is_under_packs_dir(op_path, pack.as_deref().map(Path::new)) {
            Ok(true) => {
                let _ = write_line(
                    err,
                    &format!("distill: {op}: refusing to write shadow candidate under packs/"),
                );
                return ExitCode::from(1);
            }
            Ok(false) => {}
            Err(e) => {
                let _ = write_line(err, &format!("distill: {e}"));
                return ExitCode::from(1);
            }
        }
        let out_abs = match crate::discover_cli::resolve_path_for_guard(op_path) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("distill: {e}"));
                return ExitCode::from(1);
            }
        };
        for inp in [
            Some(history.as_str()),
            inventory.as_deref(),
            answers.as_deref(),
            holdout.as_deref(),
            holdout_cases.as_deref(),
            benchmark.as_deref(),
            pack.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let inp_path = Path::new(inp);
            let inp_abs = match crate::discover_cli::resolve_path_for_guard(inp_path) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("distill: {e}"));
                    return ExitCode::from(1);
                }
            };
            if crate::discover_cli::paths_alias_ignore_ascii_case(&inp_abs, &out_abs)
                || crate::discover_cli::same_existing_inode(inp_path, op_path)
            {
                let _ = write_line(
                    err,
                    &format!("distill: {op}: --out must differ from input file {inp}"),
                );
                return ExitCode::from(1);
            }
        }
    }

    let mut holdout_ids = BTreeSet::new();
    let mut holdout_cases_doc: Option<Vec<HoldoutCase>> = None;
    if let Some(hcp) = holdout_cases.as_deref() {
        match load_holdout_cases(Path::new(hcp)) {
            Ok(cases) => {
                for c in &cases {
                    holdout_ids.insert(c.id.clone());
                }
                holdout_cases_doc = Some(cases);
            }
            Err(e) => {
                let _ = write_line(err, &format!("distill: {e}"));
                return ExitCode::from(1);
            }
        }
    } else {
        for hp in [holdout.as_deref(), benchmark.as_deref()]
            .into_iter()
            .flatten()
        {
            match load_holdout_ids(Path::new(hp)) {
                Ok(ids) => {
                    for id in ids {
                        if !holdout_ids.contains(&id) && holdout_ids.len() >= MAX_HOLDOUT_IDS {
                            let _ = write_line(
                                err,
                                &format!(
                                    "distill: combined holdout list exceeds {MAX_HOLDOUT_IDS} entries"
                                ),
                            );
                            return ExitCode::from(1);
                        }
                        holdout_ids.insert(id);
                    }
                }
                Err(e) => {
                    let _ = write_line(err, &format!("distill: {e}"));
                    return ExitCode::from(1);
                }
            }
        }
    }
    if holdout_ids.is_empty() {
        if !allow_empty_holdout {
            let _ = write_line(
                err,
                "evidex distill propose: error: at least one holdout ID is required (pass --holdout, --holdout-cases or --benchmark, or --allow-empty-holdout to override)",
            );
            return ExitCode::from(2);
        }
        let _ = write_line(
            err,
            "note: distill propose ran with zero holdout IDs excluded; pass --holdout, --holdout-cases or --benchmark to separate evaluation cases",
        );
    }
    let pack_sha256 = match pack.as_deref() {
        Some(p) => match crate::discover_cli::file_sha256_nofollow(
            Path::new(p),
            crate::discover_cli::MAX_PACK_BYTES,
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                let _ = write_line(err, &format!("distill: {e}"));
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let doc = match propose_shadow_rules(&ProposeOptions {
        history_path: Path::new(&history),
        inventory_path: inventory.as_deref().map(Path::new),
        answers_path: answers.as_deref().map(Path::new),
        holdout_ids: &holdout_ids,
        holdout_cases: holdout_cases_doc.as_deref(),
        min_support: min_support.unwrap_or(1),
        pack_sha256,
    }) {
        Ok(d) => d,
        Err(e) => {
            let _ = write_line(err, &format!("distill: {e}"));
            return ExitCode::from(1);
        }
    };
    let s1 = doc["stage1_rules"].as_array().map_or(0, Vec::len);
    let s2 = doc["stage2_rules"].as_array().map_or(0, Vec::len);
    let body = yaml_rs::dump_yaml(
        &doc,
        yaml_rs::DumpOptions {
            sort_keys: false,
            allow_unicode: true,
            width: 100,
            default_flow_style: Some(false),
        },
    );
    let text = format!(
        "# Shadow-mode candidate rules proposed by evidex distill. Never auto-applied.\n{body}"
    );
    if let Some(op) = out_path {
        if let Err(e) = crate::discover_cli::write_file_nofollow(Path::new(&op), text.as_bytes()) {
            let _ = write_line(err, &format!("distill: {op}: {e}"));
            return ExitCode::from(1);
        }
        let _ = write_line(
            out,
            &format!(
                "{op}: wrote shadow-mode candidate rules ({s1} stage-1, {s2} stage-2); active rules were not modified"
            ),
        );
    } else if !write_line(out, text.trim_end()) {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_check_promote(tokens: &[String], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let mut candidate: Option<String> = None;
    let mut signoff: Option<String> = None;
    let mut history: Option<String> = None;
    let mut holdout_report: Option<String> = None;
    let mut holdout_cases: Option<String> = None;
    let mut baseline: Option<String> = None;
    let mut allow_reduction = false;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        macro_rules! opt {
            ($flag:expr) => {
                match take_opt(tokens, &mut i, $flag) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ =
                            write_line(err, &format!("evidex distill check-promote: error: {e}"));
                        return ExitCode::from(2);
                    }
                }
            };
        }
        macro_rules! once {
            ($slot:expr, $flag:expr, $val:expr) => {
                if let Err(e) = set_once($slot, $val, $flag) {
                    let _ = write_line(err, &format!("evidex distill check-promote: error: {e}"));
                    return ExitCode::from(2);
                }
            };
        }
        if tok == "--allow-protection-reduction" {
            allow_reduction = true;
        } else if let Some(v) = opt!("--candidate") {
            once!(&mut candidate, "--candidate", v);
        } else if let Some(v) = opt!("--signoff") {
            once!(&mut signoff, "--signoff", v);
        } else if let Some(v) = opt!("--history") {
            once!(&mut history, "--history", v);
        } else if let Some(v) = opt!("--holdout-report") {
            once!(&mut holdout_report, "--holdout-report", v);
        } else if let Some(v) = opt!("--holdout-cases") {
            once!(&mut holdout_cases, "--holdout-cases", v);
        } else if let Some(v) = opt!("--baseline-rules") {
            once!(&mut baseline, "--baseline-rules", v);
        } else {
            let _ = write_line(
                err,
                &format!("evidex distill check-promote: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let (Some(candidate), Some(signoff), Some(history)) = (candidate, signoff, history) else {
        let _ = write_line(
            err,
            "evidex distill check-promote: error: the following arguments are required: --candidate, --signoff, --history",
        );
        return ExitCode::from(2);
    };
    let result = match check_promote(&PromoteOptions {
        candidate_path: Path::new(&candidate),
        signoff_path: Path::new(&signoff),
        history_path: Path::new(&history),
        holdout_report_path: holdout_report.as_deref().map(Path::new),
        holdout_cases_path: holdout_cases.as_deref().map(Path::new),
        baseline_rules_path: baseline.as_deref().map(Path::new),
        allow_protection_reduction: allow_reduction,
    }) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_line(err, &format!("distill: {e}"));
            return ExitCode::from(1);
        }
    };
    for w in &result.warnings {
        let _ = write_line(err, &format!("note: {w}"));
    }
    if !result.ok {
        let _ = write_line(
            err,
            &format!(
                "{candidate}: promotion refused ({} problem(s)):",
                result.problems.len()
            ),
        );
        for p in &result.problems {
            let _ = write_line(err, &format!("  - {p}"));
        }
        return ExitCode::from(1);
    }
    let _ = write_line(
        out,
        &format!(
            "{candidate}: promotion checks passed (semantic_digest={}); active rules were not modified",
            result.semantic_digest
        ),
    );
    ExitCode::SUCCESS
}

fn run_holdout_report(tokens: &[String], out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let mut candidate: Option<String> = None;
    let mut holdout_cases: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        macro_rules! opt {
            ($flag:expr) => {
                match take_opt(tokens, &mut i, $flag) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_line(
                            err,
                            &format!("evidex distill holdout-report: error: {e}"),
                        );
                        return ExitCode::from(2);
                    }
                }
            };
        }
        macro_rules! once {
            ($slot:expr, $flag:expr, $val:expr) => {
                if let Err(e) = set_once($slot, $val, $flag) {
                    let _ = write_line(
                        err,
                        &format!("evidex distill holdout-report: error: {e}"),
                    );
                    return ExitCode::from(2);
                }
            };
        }
        if tok.starts_with("-o=") {
            let _ = write_line(
                err,
                "evidex distill holdout-report: error: unrecognized arguments: use -o FILE or --out=FILE",
            );
            return ExitCode::from(2);
        }
        if let Some(v) = opt!("--candidate") {
            once!(&mut candidate, "--candidate", v);
        } else if let Some(v) = opt!("--holdout-cases") {
            once!(&mut holdout_cases, "--holdout-cases", v);
        } else if let Some(v) = opt!("-o") {
            once!(&mut out_path, "-o/--out", v);
        } else if let Some(v) = opt!("--out") {
            once!(&mut out_path, "-o/--out", v);
        } else if let Some(v) = tok.strip_prefix("-o")
            && !v.is_empty()
            && !tok.starts_with("--")
        {
            once!(&mut out_path, "-o/--out", v.to_string());
        } else {
            let _ = write_line(
                err,
                &format!("evidex distill holdout-report: error: unrecognized arguments: {tok}"),
            );
            return ExitCode::from(2);
        }
        i += 1;
    }
    let (Some(candidate), Some(holdout_cases)) = (candidate, holdout_cases) else {
        let _ = write_line(
            err,
            "evidex distill holdout-report: error: the following arguments are required: --candidate, --holdout-cases",
        );
        return ExitCode::from(2);
    };
    if let Some(ref op) = out_path {
        if op == "-" {
            let _ = write_line(
                err,
                "evidex distill holdout-report: error: --out cannot be '-' (omit -o for stdout)",
            );
            return ExitCode::from(2);
        }
        if op.ends_with('/') || op.ends_with(std::path::MAIN_SEPARATOR) {
            let _ = write_line(err, &format!("distill: {op}: Is a directory"));
            return ExitCode::from(1);
        }
        let op_path = Path::new(op);
        if let Ok(meta) = fs::symlink_metadata(op_path) {
            if meta.file_type().is_symlink() {
                let _ = write_line(err, &format!("distill: {op}: refusing to write to symlink"));
                return ExitCode::from(1);
            }
            if meta.is_dir() {
                let _ = write_line(err, &format!("distill: {op}: Is a directory"));
                return ExitCode::from(1);
            }
            if !meta.is_file() {
                let _ = write_line(err, &format!("distill: {op}: not a regular file"));
                return ExitCode::from(1);
            }
        }
        let out_abs = match crate::discover_cli::resolve_path_for_guard(op_path) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_line(err, &format!("distill: {e}"));
                return ExitCode::from(1);
            }
        };
        for inp in [candidate.as_str(), holdout_cases.as_str()].into_iter() {
            let inp_path = Path::new(inp);
            let inp_abs = match crate::discover_cli::resolve_path_for_guard(inp_path) {
                Ok(p) => p,
                Err(e) => {
                    let _ = write_line(err, &format!("distill: {e}"));
                    return ExitCode::from(1);
                }
            };
            if crate::discover_cli::paths_alias_ignore_ascii_case(&inp_abs, &out_abs)
                || crate::discover_cli::same_existing_inode(inp_path, op_path)
            {
                let _ = write_line(
                    err,
                    &format!("distill: {op}: --out must differ from input file {inp}"),
                );
                return ExitCode::from(1);
            }
        }
    }
    let cand = match yaml_rs::load_document(Path::new(&candidate)) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_line(err, &format!("distill: {candidate}: {e}"));
            return ExitCode::from(1);
        }
    };
    let Some(co) = cand.as_object() else {
        let _ = write_line(
            err,
            &format!("distill: {candidate}: candidate file must be a YAML/JSON object"),
        );
        return ExitCode::from(1);
    };
    let empty = Vec::new();
    let stage1 = match co.get("stage1_rules") {
        Some(Value::Array(a)) => a,
        None => &empty,
        Some(_) => {
            let _ = write_line(err, "distill: candidate stage1_rules must be a list");
            return ExitCode::from(1);
        }
    };
    let stage2 = match co.get("stage2_rules") {
        Some(Value::Array(a)) => a,
        None => &empty,
        Some(_) => {
            let _ = write_line(err, "distill: candidate stage2_rules must be a list");
            return ExitCode::from(1);
        }
    };
    let total_rules = stage1.len().saturating_add(stage2.len());
    if total_rules == 0 {
        let _ = write_line(err, "distill: candidate contains no rules to evaluate");
        return ExitCode::from(1);
    }
    if total_rules > MAX_CANDIDATE_RULES {
        let _ = write_line(
            err,
            &format!(
                "distill: candidate has {total_rules} rules (exceeds {MAX_CANDIDATE_RULES}-rule limit)"
            ),
        );
        return ExitCode::from(1);
    }
    let semantic_digest = semantic_rules_digest(stage1, stage2);
    match co.get("semantic_digest").and_then(Value::as_str) {
        Some(claimed) if claimed == semantic_digest => {}
        Some(claimed) => {
            let _ = write_line(
                err,
                &format!(
                    "distill: semantic_digest mismatch: candidate claims {claimed}, computed {semantic_digest}"
                ),
            );
            return ExitCode::from(1);
        }
        None => {
            let _ = write_line(err, "distill: candidate missing required semantic_digest");
            return ExitCode::from(1);
        }
    }
    let holdout_digest_kind = match co.get("holdout_digest_kind") {
        None | Some(Value::Null) => "ids",
        Some(Value::String(s)) if s == "ids" => "ids",
        Some(Value::String(s)) if s == "cases" => "cases",
        Some(other) => {
            let _ = write_line(
                err,
                &format!(
                    "distill: candidate holdout_digest_kind must be \"ids\" or \"cases\" (got {other})"
                ),
            );
            return ExitCode::from(1);
        }
    };
    let cand_holdout_digest: Option<String> = match co.get("holdout_digest") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(other) => {
            let _ = write_line(
                err,
                &format!(
                    "distill: candidate holdout_digest must be a non-empty string or null (got {other})"
                ),
            );
            return ExitCode::from(1);
        }
    };
    let cases = match load_holdout_cases(Path::new(&holdout_cases)) {
        Ok(c) => c,
        Err(e) => {
            let _ = write_line(err, &format!("distill: {e}"));
            return ExitCode::from(1);
        }
    };
    if cases.is_empty() {
        let _ = write_line(
            err,
            &format!("distill: {holdout_cases}: holdout cases file contains no cases"),
        );
        return ExitCode::from(1);
    }
    if let Some(expected_hd) = cand_holdout_digest.as_deref() {
        let actual_hd = match holdout_digest_kind {
            "cases" => holdout_cases_digest(&cases),
            _ => {
                let case_ids: BTreeSet<String> = cases.iter().map(|c| c.id.clone()).collect();
                holdout_ids_digest(&case_ids)
            }
        };
        if actual_hd.as_deref() != Some(expected_hd) {
            let _ = write_line(
                err,
                &format!(
                    "distill: holdout cases holdout_digest mismatch: cases hash to {}, candidate requires {expected_hd}",
                    actual_hd.as_deref().unwrap_or("null")
                ),
            );
            return ExitCode::from(1);
        }
    }
    let eval = evaluate_candidate_rules(stage1, stage2, &cases);
    let ok = eval.mismatches.is_empty() && eval.recall >= 1.0;
    let mismatches: Vec<Value> = eval
        .mismatches
        .iter()
        .take(20)
        .map(|m| {
            json!({
                "case_id": m.case_id.clone(),
                "expected_category": m.expected_category.clone(),
                "matched_categories": m.matched_categories.clone(),
                "reason": m.reason.clone(),
            })
        })
        .collect();
    let report = json!({
        "ok": ok,
        "cases": eval.total_cases,
        "planted_recall": eval.recall,
        "candidate_semantic_digest": semantic_digest,
        "holdout_digest": cand_holdout_digest,
        "holdout_digest_kind": holdout_digest_kind,
        "metrics_v2": {
            "brake_state": if ok { "observing" } else { "pausing" },
            "holdout_mismatches": eval.mismatches.len(),
            "holdout_count": eval.total_cases,
        },
        "mismatches": mismatches,
        "notice": "Shadow-mode holdout evaluation only — evidence for human review, not a promotion.",
    });
    let body = eval_core_rs::format_json_pretty(&report);
    if let Some(op) = out_path {
        if let Err(e) = crate::discover_cli::write_file_nofollow(Path::new(&op), body.as_bytes()) {
            let _ = write_line(err, &format!("distill: {op}: {e}"));
            return ExitCode::from(1);
        }
        let _ = write_line(
            out,
            &format!(
                "{op}: wrote holdout report (ok={ok}, cases={}, planted_recall={:.3})",
                eval.total_cases, eval.recall
            ),
        );
    } else if !write_line(out, body.trim_end()) {
        return ExitCode::FAILURE;
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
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
            "evidex-distill-cli-test-{}-{}-{name}",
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
    fn propose_fails_closed_without_holdout_and_handles_flags() {
        let dir = tmp_dir("propose-gate");
        let hist = dir.join("history.jsonl");
        fs::write(&hist, "").unwrap();
        let empty_holdout = dir.join("empty.json");
        fs::write(&empty_holdout, "[]\n").unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        // Missing --holdout/--benchmark without --allow-empty-holdout -> exit 2
        assert_eq!(
            run_distill(
                &os(&["propose", "--history", hist.to_str().unwrap()]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );
        assert!(String::from_utf8_lossy(&err).contains("--allow-empty-holdout"));

        // Empty holdout file without --allow-empty-holdout -> exit 2
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--holdout",
                    empty_holdout.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );

        // Duplicate --allow-empty-holdout -> exit 2
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--allow-empty-holdout",
                    "--allow-empty-holdout",
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );
        assert!(String::from_utf8_lossy(&err).contains("given more than once"));

        // Explicit --allow-empty-holdout proceeds with warning and null holdout_digest
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--allow-empty-holdout",
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        let stderr = String::from_utf8_lossy(&err);
        assert!(stderr.contains("zero holdout IDs excluded"), "{stderr}");
        let stdout = String::from_utf8_lossy(&out);
        let doc = yaml_rs::load_yaml(&stdout).unwrap();
        assert!(doc["holdout_digest"].is_null());
        assert_eq!(doc["holdout_digest_kind"], "ids");
        assert_eq!(doc["holdout_count"], 0);

        // --holdout-cases records content-bound "cases" digest kind.
        let cases_file = dir.join("cases.json");
        fs::write(
            &cases_file,
            "[{\"id\":\"holdout_tbl.cell_num\",\"table\":\"holdout_tbl\",\"column\":\"cell_num\",\"expected_category\":null}]\n",
        )
        .unwrap();
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--holdout-cases",
                    cases_file.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::SUCCESS)
        );
        let cases_stdout = String::from_utf8_lossy(&out);
        let cases_doc = yaml_rs::load_yaml(&cases_stdout).unwrap();
        assert_eq!(cases_doc["holdout_digest_kind"], "cases");
        assert_eq!(cases_doc["holdout_count"], 1);
        assert!(
            cases_doc["holdout_digest"]
                .as_str()
                .is_some_and(|s| s.starts_with("sha256:") && s.len() == 71)
        );

        // Duplicate --holdout-cases in propose -> exit 2
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--holdout-cases",
                    empty_holdout.to_str().unwrap(),
                    "--holdout-cases",
                    empty_holdout.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );
        assert!(String::from_utf8_lossy(&err).contains("given more than once"));

        // --holdout-cases combined with --holdout -> exit 2
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "propose",
                    "--history",
                    hist.to_str().unwrap(),
                    "--holdout",
                    empty_holdout.to_str().unwrap(),
                    "--holdout-cases",
                    empty_holdout.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );
        assert!(String::from_utf8_lossy(&err).contains("cannot be combined"));

        // Duplicate --holdout-cases in check-promote -> exit 2
        out.clear();
        err.clear();
        assert_eq!(
            run_distill(
                &os(&[
                    "check-promote",
                    "--candidate",
                    hist.to_str().unwrap(),
                    "--signoff",
                    hist.to_str().unwrap(),
                    "--history",
                    hist.to_str().unwrap(),
                    "--holdout-cases",
                    empty_holdout.to_str().unwrap(),
                    "--holdout-cases",
                    empty_holdout.to_str().unwrap(),
                ]),
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(2))
        );
        assert!(String::from_utf8_lossy(&err).contains("given more than once"));

        let _ = fs::remove_dir_all(&dir);
    }
}
