//! Port of `src/evidex/discover/run.py` for file-based sources.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use serde_json::Value;

use crate::answers::apply_answers;
use crate::build::build_inventory;
use crate::detect::PatternDetector;
use crate::evidence_brief::{EvidenceBrief, build_evidence_briefs};
use crate::findings::add_findings;
use crate::forms::read_forms;
use crate::ids::slug;
use crate::model::{Collected, Column, Error, Findings, Result};
use crate::models::read_models;
use crate::questions::{Question, questions};
use crate::sqlite::read_sqlite;
use crate::terraform::read_terraform;
use crate::walk::{display_path, normalize_newlines};

pub struct FileSources<'a> {
    pub name: &'a str,
    pub ddl: &'a [String],
    pub sqlite: &'a [String],
    pub models: &'a [String],
    pub code: &'a [String],
    pub iac: &'a [String],
    pub ui: &'a [String],
    pub answers: &'a [String],
    pub store: Option<&'a str>,
    pub sample: i64,
    pub detector: Option<&'a PatternDetector>,
    pub scanned_on: Option<&'a str>,
    pub version: Option<&'a str>,
}

const MAX_LINEAGE_DDL_BYTES: u64 = 20_000_000;

fn read_ddl_file_with_lineage(
    path: &str,
    store_id: Option<&str>,
    want_lineage: bool,
) -> Result<(Collected, Option<sql_ddl_rs::SqlLineageResult>)> {
    let p = yaml_rs::py::py_path(Path::new(path));
    let bytes = if want_lineage {
        use std::io::Read as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts
            .open(&p)
            .map_err(|e| Error::Message(format!("{path}: {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| Error::Message(format!("{path}: {e}")))?;
        if !meta.is_file() {
            return Err(Error::Message(format!("{path}: not a regular file")));
        }
        let mut buf = Vec::new();
        file.take(MAX_LINEAGE_DDL_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| Error::Message(format!("{path}: {e}")))?;
        if (buf.len() as u64) > MAX_LINEAGE_DDL_BYTES {
            return Err(Error::Message(format!(
                "{path}: exceeds {MAX_LINEAGE_DDL_BYTES}-byte limit"
            )));
        }
        buf
    } else {
        std::fs::read(&p).map_err(|e| Error::Message(format!("{path}: {e}")))?
    };
    let raw = String::from_utf8_lossy(&bytes);
    let normalized = normalize_newlines(&raw);
    let display = display_path(&p);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("unnamed");
    let store = store_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| slug(stem));
    let got = sql_ddl_rs::read_ddl_str(&normalized, &display, Some(&store));
    let lineage =
        want_lineage.then(|| sql_ddl_rs::read_ddl_lineage_str(&normalized, &display, Some(&store)));
    let mut collected = Collected::new(
        got.store_id.clone(),
        got.store_type,
        got.store_locator.clone(),
        got.source,
        got.collector,
    );
    for c in got.columns {
        collected.columns.push(Column::new(
            c.table,
            c.name,
            c.col_type,
            c.locator,
            c.source,
            c.collector,
            c.store,
        ));
    }
    Ok((collected, lineage))
}

pub fn discover_files(src: &FileSources) -> Result<(Value, Vec<Question>)> {
    discover_sources(src, &[])
}

pub fn discover_sources(
    src: &FileSources,
    extra_collected: &[Collected],
) -> Result<(Value, Vec<Question>)> {
    let (inv, qs, _, _, _, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        None,
        false,
        false,
        false,
        None,
    )?;
    Ok((inv, qs))
}

/// Runs file-based discovery and returns the inventory, open questions, and an opt-in
/// replayable `evidex-trace/1` sidecar document. Default inventory JSON is unchanged.
pub fn discover_sources_with_trace(
    src: &FileSources,
    extra_collected: &[Collected],
    versions: &crate::trace::TraceVersions,
) -> Result<(Value, Vec<Question>, Value)> {
    let (inv, open_qs, _, _, _, trace) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        None,
        false,
        false,
        false,
        Some(versions),
    )?;
    Ok((inv, open_qs, trace.unwrap_or(Value::Null)))
}

/// Runs file-based discovery and returns the inventory, open questions, and internal typed 5-op
/// adapter IR (`Collect`, `Read`, `Write`, `Transfer`, `Delete`) built from the raw reader
/// outputs (before `answers.yaml` overrides). Call `five_op::from_inventory(&inv)` to inspect
/// the post-answer inventory through the same IR. Default inventory JSON is unchanged.
pub fn discover_sources_with_ir(
    src: &FileSources,
    extra_collected: &[Collected],
) -> Result<(Value, Vec<Question>, crate::five_op::AdapterProgram)> {
    let (inv, open_qs, _, _, ir, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        None,
        false,
        false,
        true,
        None,
    )?;
    Ok((inv, open_qs, ir.unwrap_or_default()))
}

/// Deterministically sort evidence briefs (including `source` as tiebreaker).
pub fn sort_evidence_briefs(briefs: &mut [EvidenceBrief]) {
    briefs.sort_by(|a, b| {
        a.table
            .cmp(&b.table)
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.locator.cmp(&b.locator))
            .then_with(|| a.source.cmp(&b.source))
    });
}

pub fn discover_sources_with_briefs(
    src: &FileSources,
    extra_collected: &[Collected],
    with_briefs: bool,
) -> Result<(Value, Vec<Question>, Vec<EvidenceBrief>)> {
    let (inv, qs, briefs, _, _, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        None,
        with_briefs,
        false,
        false,
        None,
    )?;
    Ok((inv, qs, briefs))
}

pub fn discover_sources_with_lineage(
    src: &FileSources,
    extra_collected: &[Collected],
    want_lineage: bool,
) -> Result<(Value, Vec<Question>, Option<crate::lineage::LineageGraph>)> {
    let (inv, qs, _, lin, _, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        None,
        false,
        want_lineage,
        false,
        None,
    )?;
    Ok((inv, qs, lin))
}

pub fn discover_sources_with_lineage_and_findings(
    src: &FileSources,
    extra_collected: &[Collected],
    extra_findings: Option<&Findings>,
    want_lineage: bool,
) -> Result<(Value, Vec<Question>, Option<crate::lineage::LineageGraph>)> {
    let (inv, qs, _, lin, _, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        extra_findings,
        false,
        want_lineage,
        false,
        None,
    )?;
    Ok((inv, qs, lin))
}

pub fn discover_sources_all(
    src: &FileSources,
    extra_collected: &[Collected],
    extra_findings: Option<&Findings>,
    with_briefs: bool,
    want_lineage: bool,
) -> Result<(
    Value,
    Vec<Question>,
    Vec<EvidenceBrief>,
    Option<crate::lineage::LineageGraph>,
)> {
    let (inv, qs, briefs, lin, _, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        extra_findings,
        with_briefs,
        want_lineage,
        false,
        None,
    )?;
    Ok((inv, qs, briefs, lin))
}

pub fn discover_sources_all_with_ir(
    src: &FileSources,
    extra_collected: &[Collected],
    extra_findings: Option<&Findings>,
    with_briefs: bool,
    want_lineage: bool,
    build_ir: bool,
) -> Result<(
    Value,
    Vec<Question>,
    Vec<EvidenceBrief>,
    Option<crate::lineage::LineageGraph>,
    Option<crate::five_op::AdapterProgram>,
)> {
    let (inv, qs, briefs, lin, ir, _) = discover_sources_all_with_ir_and_trace(
        src,
        extra_collected,
        extra_findings,
        with_briefs,
        want_lineage,
        build_ir,
        None,
    )?;
    Ok((inv, qs, briefs, lin, ir))
}

pub fn discover_sources_all_with_ir_and_trace(
    src: &FileSources,
    extra_collected: &[Collected],
    extra_findings: Option<&Findings>,
    with_briefs: bool,
    want_lineage: bool,
    build_ir: bool,
    trace_versions: Option<&crate::trace::TraceVersions>,
) -> Result<(
    Value,
    Vec<Question>,
    Vec<EvidenceBrief>,
    Option<crate::lineage::LineageGraph>,
    Option<crate::five_op::AdapterProgram>,
    Option<Value>,
)> {
    if src.ddl.is_empty()
        && src.sqlite.is_empty()
        && src.models.is_empty()
        && src.code.is_empty()
        && src.iac.is_empty()
        && src.ui.is_empty()
        && extra_collected.is_empty()
    {
        return Err(Error::Message(
            "give at least one --ddl, --sqlite, --models, --code, --iac, --ui, --postgres or --site source".into(),
        ));
    }
    let mut collected: Vec<Collected> = Vec::new();
    let mut sql_lineages: Vec<sql_ddl_rs::SqlLineageResult> = Vec::new();
    for p in src.ddl {
        let (col, lin) = read_ddl_file_with_lineage(p, src.store, want_lineage)?;
        collected.push(col);
        if let Some(l) = lin {
            sql_lineages.push(l);
        }
    }
    for p in src.sqlite {
        collected.push(read_sqlite(p, src.store, src.sample, src.detector)?);
    }
    for p in src.models {
        collected.push(read_models(p, src.store));
    }
    collected.extend_from_slice(extra_collected);
    let trace_doc = trace_versions.map(|v| crate::trace::build_trace_document(&collected, v));
    let briefs = if with_briefs {
        let mut all = Vec::new();
        for c in &collected {
            all.extend(build_evidence_briefs(c));
        }
        sort_evidence_briefs(&mut all);
        all
    } else {
        Vec::new()
    };
    let mut inv = build_inventory(src.name, &collected, src.scanned_on, src.version);
    let mut ir_findings: Option<Findings> = None;
    let mut lineage_findings = Findings::default();
    if !(src.code.is_empty() && src.iac.is_empty() && src.ui.is_empty()) {
        let mut found = Findings::default();
        let tables: HashSet<String> = collected
            .iter()
            .flat_map(|c| c.columns.iter().map(|col| col.table.clone()))
            .collect();
        for path in src.iac {
            found.extend(read_terraform(path));
        }
        for path in src.code {
            found.extend(crate::python_code::read_python(path, &tables)?);
        }
        for path in src.ui {
            found.extend(read_forms(path));
        }
        let mut readers: Vec<String> = found.readers_run.clone();
        readers.sort();
        readers.dedup();
        found.readers_run = readers;
        inv = add_findings(&inv, &found);
        if build_ir {
            ir_findings = Some(found.clone());
        }
        if want_lineage {
            lineage_findings = found;
        }
        let scope = inv
            .get_mut("system")
            .and_then(|s| s.get_mut("scan_scope"))
            .and_then(Value::as_object_mut)
            .unwrap();
        let mut repos: BTreeSet<String> = scope
            .get("repos")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        for path in src.code.iter().chain(src.iac.iter()).chain(src.ui.iter()) {
            repos.insert(path.clone());
        }
        scope.insert(
            "repos".into(),
            Value::Array(repos.into_iter().map(Value::String).collect()),
        );
    }
    let ir = build_ir.then(|| crate::five_op::build_program(&collected, ir_findings.as_ref()));
    if src.sample != 0 {
        let det_name = src.detector.map(|d| d.name()).unwrap_or("patterns");
        let cov = inv
            .get_mut("coverage")
            .and_then(Value::as_object_mut)
            .unwrap();
        let mut runs: BTreeSet<String> = cov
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
    for path in src.answers {
        let p = yaml_rs::py::py_path(Path::new(path));
        let doc = yaml_rs::load_document(&p).map_err(|e| Error::Message(format!("{path}: {e}")))?;
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("answers.yaml");
        inv = apply_answers(&inv, &doc, name, false, None)?;
    }
    let open_qs = questions(&inv);
    {
        let cov = inv
            .get_mut("coverage")
            .and_then(Value::as_object_mut)
            .unwrap();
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
    if let Err(inv_errs) = record_files_rs::inventory::validate_inventory_value(&inv) {
        return Err(Error::Message(format!("inventory: {}", inv_errs[0])));
    }
    let lineage = want_lineage.then(|| {
        if let Some(ef) = extra_findings {
            lineage_findings.extend(ef.clone());
        }
        crate::lineage::build_lineage_graph(&collected, &lineage_findings, &sql_lineages)
    });
    Ok((inv, open_qs, briefs, lineage, ir, trace_doc))
}

pub fn unmatched_databases(inv: &Value) -> (Vec<String>, Vec<String>) {
    let mut read = Vec::new();
    let mut infra = Vec::new();
    if let Some(stores) = inv.get("stores").and_then(Value::as_array) {
        for s in stores {
            if s.get("type").and_then(Value::as_str) != Some("relational_database") {
                continue;
            }
            let source = s
                .get("provenance")
                .and_then(Value::as_object)
                .and_then(|p| p.get("source"))
                .and_then(Value::as_str);
            let id = s
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if source == Some("iac") {
                infra.push(id);
            } else {
                read.push(id);
            }
        }
    }
    if read.is_empty() || infra.is_empty() {
        return (Vec::new(), Vec::new());
    }
    (read, infra)
}

pub fn make_detector(kind: &str, _model: Option<&str>) -> Result<PatternDetector> {
    if kind == "presidio" {
        return Err(Error::Fallback);
    }
    Ok(PatternDetector::new())
}

pub fn names_line(ids: &[String]) -> String {
    if ids.is_empty() {
        return String::new();
    }
    let joined = ids.join(", ");
    match joined.rsplit_once(", ") {
        Some((head, tail)) => format!("{head} and {tail}"),
        None => joined,
    }
}
