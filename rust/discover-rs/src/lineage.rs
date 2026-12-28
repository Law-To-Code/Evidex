//! Bounded, cycle-safe static lineage graph for offline privacy evidence.
//!
//! Connects `collection_point -> code_symbol -> store/table.column -> transfer/sink`,
//! derived SQL objects (`VIEW`, `MATERIALIZED VIEW`, CTAS, `INSERT ... SELECT`) with
//! `propagated_from` provenance, and `deletion_job -> store/table.column`.
//!
//! Every broken hop (dynamic SQL, triggers, stored procedures, unresolved Python calls,
//! ORMs, cycles, and budget truncations) is recorded as an explicit blind spot so
//! downstream SARIF `codeFlows` never imply an unlisted store is untouched.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{Value, json};
use sql_ddl_rs::SqlLineageResult;

use crate::model::{Collected, Findings};

/// Explicit graph budgets to bound CPU and memory on untrusted repositories.
pub const MAX_NODES: usize = 4_096;
pub const MAX_EDGES: usize = 16_384;
pub const MAX_ALIAS_FAN_OUT: usize = 64;
pub const MAX_PATH_LENGTH: usize = 16;
pub const MAX_PATHS_PER_QUERY: usize = 64;
pub const MAX_BLIND_SPOTS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeKind {
    CollectionPoint,
    CodeSymbol,
    Store,
    TableColumn,
    TransferSink,
    DeletionJob,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::CollectionPoint => "collection_point",
            NodeKind::CodeSymbol => "code_symbol",
            NodeKind::Store => "store",
            NodeKind::TableColumn => "table_column",
            NodeKind::TransferSink => "transfer_sink",
            NodeKind::DeletionJob => "deletion_job",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageNode {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub locator: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    Collects,
    Reads,
    Writes,
    PropagatesTo,
    TransfersTo,
    Deletes,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::Collects => "collects",
            EdgeKind::Reads => "reads",
            EdgeKind::Writes => "writes",
            EdgeKind::PropagatesTo => "propagates_to",
            EdgeKind::TransfersTo => "transfers_to",
            EdgeKind::Deletes => "deletes",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub propagated_from: Option<String>,
    pub locator: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageBlindSpot {
    pub kind: String,
    pub locator: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageHop {
    pub node_id: String,
    pub locator: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineagePath {
    pub rule_id: String,
    pub message: String,
    pub hops: Vec<LineageHop>,
    pub incomplete: bool,
}

impl LineagePath {
    pub fn to_sarif_code_flow(&self) -> Value {
        json!({
            "message": self.message,
            "incomplete": self.incomplete,
            "hops": self.hops.iter().map(|h| json!({
                "node_id": h.node_id,
                "locator": h.locator,
                "message": h.message,
            })).collect::<Vec<_>>(),
        })
    }
}

type EdgeKey = (String, String, EdgeKind, Option<String>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageGraph {
    pub nodes: BTreeMap<String, LineageNode>,
    pub edges: Vec<LineageEdge>,
    pub blind_spots: Vec<LineageBlindSpot>,
    /// Non-trivial strongly connected components (cycles of length >= 2 or self-loops).
    pub sccs: Vec<Vec<String>>,
    /// Derived tables reachable via `PropagatesTo` from deleted tables that lack a `Deletes` edge.
    pub unreached_derived_tables: Vec<String>,
    edge_keys: BTreeSet<EdgeKey>,
    out_counts: BTreeMap<String, usize>,
}

impl LineageGraph {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            blind_spots: Vec::new(),
            sccs: Vec::new(),
            unreached_derived_tables: Vec::new(),
            edge_keys: BTreeSet::new(),
            out_counts: BTreeMap::new(),
        }
    }

    fn push_blind_spot(&mut self, kind: impl Into<String>, locator: String, detail: String) {
        if self.blind_spots.len() < MAX_BLIND_SPOTS {
            self.blind_spots.push(LineageBlindSpot {
                kind: kind.into(),
                locator,
                detail,
            });
        } else if self.blind_spots.len() == MAX_BLIND_SPOTS {
            self.blind_spots.push(LineageBlindSpot {
                kind: "budget_exceeded".to_string(),
                locator,
                detail: format!("lineage blind-spot cap ({MAX_BLIND_SPOTS}) reached; more omitted"),
            });
        }
    }

    fn add_node(&mut self, id: String, kind: NodeKind, label: String, locator: String) -> bool {
        if self.nodes.contains_key(&id) {
            return true;
        }
        if self.nodes.len() >= MAX_NODES {
            self.push_blind_spot(
                "budget_exceeded",
                locator,
                format!("lineage node budget ({MAX_NODES}) reached"),
            );
            return false;
        }
        self.nodes.insert(
            id.clone(),
            LineageNode {
                id,
                kind,
                label,
                locator,
            },
        );
        true
    }

    fn add_edge(
        &mut self,
        from: String,
        to: String,
        kind: EdgeKind,
        propagated_from: Option<String>,
        locator: String,
    ) -> bool {
        // Never insert dangling edges referencing nodes rejected by MAX_NODES.
        if !self.nodes.contains_key(&from) || !self.nodes.contains_key(&to) {
            return false;
        }
        let key: EdgeKey = (from.clone(), to.clone(), kind, propagated_from.clone());
        if self.edge_keys.contains(&key) {
            return true;
        }
        if self.edges.len() >= MAX_EDGES {
            self.push_blind_spot(
                "budget_exceeded",
                locator,
                format!("lineage edge budget ({MAX_EDGES}) reached"),
            );
            return false;
        }
        let fan_out = self.out_counts.get(&from).copied().unwrap_or(0);
        if fan_out >= MAX_ALIAS_FAN_OUT {
            self.push_blind_spot(
                "fan_out_budget_exceeded",
                locator,
                format!("alias fan-out budget ({MAX_ALIAS_FAN_OUT}) reached from node '{from}'"),
            );
            return false;
        }
        self.edge_keys.insert(key);
        *self.out_counts.entry(from.clone()).or_insert(0) += 1;
        self.edges.push(LineageEdge {
            from,
            to,
            kind,
            propagated_from,
            locator,
        });
        true
    }

    /// Compute non-trivial strongly connected components using iterative Tarjan's algorithm
    /// so deeply nested cycles never overflow the call stack.
    fn compute_sccs(&mut self) {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut self_loops: BTreeSet<&str> = BTreeSet::new();
        for e in &self.edges {
            if e.from == e.to {
                self_loops.insert(e.from.as_str());
            }
            adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
        }
        let keys: Vec<&str> = self.nodes.keys().map(String::as_str).collect();
        let mut index = 0usize;
        let mut indices: BTreeMap<&str, usize> = BTreeMap::new();
        let mut lowlink: BTreeMap<&str, usize> = BTreeMap::new();
        let mut on_stack: BTreeSet<&str> = BTreeSet::new();
        let mut tarjan_stack: Vec<&str> = Vec::new();
        let mut sccs: Vec<Vec<String>> = Vec::new();

        for &start in &keys {
            if indices.contains_key(start) {
                continue;
            }
            let mut call_stack: Vec<(&str, usize)> = vec![(start, 0)];
            indices.insert(start, index);
            lowlink.insert(start, index);
            index += 1;
            tarjan_stack.push(start);
            on_stack.insert(start);

            while let Some((v, ni)) = call_stack.last_mut() {
                let v = *v;
                let neighbors = adj.get(v).map(Vec::as_slice).unwrap_or(&[]);
                if *ni < neighbors.len() {
                    let w = neighbors[*ni];
                    *ni += 1;
                    if !self.nodes.contains_key(w) {
                        continue;
                    }
                    if !indices.contains_key(w) {
                        indices.insert(w, index);
                        lowlink.insert(w, index);
                        index += 1;
                        tarjan_stack.push(w);
                        on_stack.insert(w);
                        call_stack.push((w, 0));
                    } else if on_stack.contains(w) {
                        let w_idx = indices[w];
                        let entry = lowlink.get_mut(v).unwrap();
                        if w_idx < *entry {
                            *entry = w_idx;
                        }
                    }
                } else {
                    call_stack.pop();
                    if let Some((parent, _)) = call_stack.last() {
                        let v_low = lowlink[v];
                        let p_low = lowlink.get_mut(*parent).unwrap();
                        if v_low < *p_low {
                            *p_low = v_low;
                        }
                    }
                    if lowlink[v] == indices[v] {
                        let mut comp = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack.remove(w);
                            comp.push(w.to_string());
                            if w == v {
                                break;
                            }
                        }
                        comp.sort();
                        if comp.len() >= 2
                            || (comp.len() == 1 && self_loops.contains(comp[0].as_str()))
                        {
                            sccs.push(comp);
                        }
                    }
                }
            }
        }
        sccs.sort();
        for comp in sccs.clone() {
            let loc = comp
                .first()
                .and_then(|id| self.nodes.get(id))
                .map_or_else(String::new, |n| n.locator.clone());
            self.push_blind_spot(
                "lineage_cycle",
                loc,
                format!("cycle detected across lineage nodes: {}", comp.join(" -> ")),
            );
        }
        self.sccs = sccs;
    }

    /// Extract bounded hop-by-hop paths for `dsr.deletion_reaches_all_stores` and `eu-gdpr/A44-46`.
    pub fn code_flows(&self) -> Vec<LineagePath> {
        let mut adj: BTreeMap<&str, Vec<&LineageEdge>> = BTreeMap::new();
        let mut rev_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut sinks: Vec<&str> = Vec::new();
        for n in self.nodes.values() {
            if n.kind == NodeKind::TransferSink {
                sinks.push(n.id.as_str());
            }
        }
        for e in &self.edges {
            if matches!(
                e.kind,
                EdgeKind::Collects
                    | EdgeKind::Reads
                    | EdgeKind::Writes
                    | EdgeKind::PropagatesTo
                    | EdgeKind::TransfersTo
            ) {
                adj.entry(e.from.as_str()).or_default().push(e);
                rev_adj
                    .entry(e.to.as_str())
                    .or_default()
                    .push(e.from.as_str());
            }
        }

        let mut truncated = false;
        let mut paths = Vec::new();

        // 1. Cross-border / external transfer paths (`eu-gdpr/A44-46`).
        // Precompute reverse-reachable nodes from all sinks so graphs with no sinks do zero BFS work.
        if !sinks.is_empty() {
            let mut can_reach_sink: BTreeSet<&str> = BTreeSet::new();
            let mut rq: VecDeque<&str> = sinks.into_iter().collect();
            for &s in &rq {
                can_reach_sink.insert(s);
            }
            while let Some(cur) = rq.pop_front() {
                for &prev in rev_adj.get(cur).map(Vec::as_slice).unwrap_or(&[]) {
                    if can_reach_sink.insert(prev) {
                        rq.push_back(prev);
                    }
                }
            }

            let mut transfer_roots: Vec<&str> = self
                .nodes
                .values()
                .filter(|n| {
                    matches!(n.kind, NodeKind::CollectionPoint | NodeKind::TableColumn)
                        && can_reach_sink.contains(n.id.as_str())
                })
                .map(|n| n.id.as_str())
                .collect();
            transfer_roots.sort();

            for start in transfer_roots {
                if paths.len() >= MAX_PATHS_PER_QUERY {
                    truncated = true;
                    break;
                }
                let Some(sn) = self.nodes.get(start) else {
                    continue;
                };
                let mut queue: VecDeque<Vec<LineageHop>> = VecDeque::new();
                queue.push_back(vec![LineageHop {
                    node_id: sn.id.clone(),
                    locator: sn.locator.clone(),
                    message: format!("source: {}", sn.label),
                }]);
                let mut visited: BTreeSet<&str> = BTreeSet::new();
                visited.insert(start);

                while let Some(cur) = queue.pop_front() {
                    let last_id = cur.last().unwrap().node_id.clone();
                    if let Some(node) = self.nodes.get(&last_id)
                        && node.kind == NodeKind::TransferSink
                        && cur.len() >= 2
                    {
                        paths.push(LineagePath {
                            rule_id: "eu-gdpr/A44-46".to_string(),
                            message: format!(
                                "Data flow from {} to external sink {}",
                                cur[0].node_id, node.label
                            ),
                            hops: cur.clone(),
                            incomplete: !self.blind_spots.is_empty(),
                        });
                        if paths.len() >= MAX_PATHS_PER_QUERY {
                            truncated = true;
                            break;
                        }
                        continue;
                    }
                    if cur.len() >= MAX_PATH_LENGTH {
                        truncated = true;
                        continue;
                    }
                    for edge in adj.get(last_id.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
                        if !can_reach_sink.contains(edge.to.as_str()) {
                            continue;
                        }
                        if !visited.insert(edge.to.as_str()) {
                            continue;
                        }
                        let Some(tn) = self.nodes.get(&edge.to) else {
                            continue;
                        };
                        let via = edge.propagated_from.as_deref().map_or_else(
                            || edge.kind.as_str().to_string(),
                            |p| format!("{} via {p}", edge.kind.as_str()),
                        );
                        let mut next = cur.clone();
                        next.push(LineageHop {
                            node_id: tn.id.clone(),
                            locator: if edge.locator.is_empty() {
                                tn.locator.clone()
                            } else {
                                edge.locator.clone()
                            },
                            message: format!("{via} -> {}", tn.label),
                        });
                        queue.push_back(next);
                    }
                }
            }
        }

        // 2. Unreached derived tables for deletion completeness (`dsr.deletion_reaches_all_stores`).
        let cap_total = MAX_PATHS_PER_QUERY * 2;
        for derived in &self.unreached_derived_tables {
            if paths.len() >= cap_total {
                truncated = true;
                break;
            }
            // Prefer an edge with explicit SQL provenance over structural `store -> table` containment.
            let edge = self
                .edges
                .iter()
                .find(|e| {
                    e.kind == EdgeKind::PropagatesTo
                        && &e.to == derived
                        && e.propagated_from.is_some()
                })
                .or_else(|| {
                    self.edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::PropagatesTo && &e.to == derived)
                });
            if let Some(edge) = edge {
                let src_loc = self
                    .nodes
                    .get(&edge.from)
                    .map_or_else(String::new, |n| n.locator.clone());
                let dst_loc = edge.locator.clone();
                paths.push(LineagePath {
                    rule_id: "dsr.deletion_reaches_all_stores".to_string(),
                    message: format!(
                        "Derived target {derived} receives data from {} without a matching deletion job",
                        edge.from
                    ),
                    hops: vec![
                        LineageHop {
                            node_id: edge.from.clone(),
                            locator: src_loc,
                            message: format!("source table: {}", edge.from),
                        },
                        LineageHop {
                            node_id: derived.clone(),
                            locator: dst_loc,
                            message: format!(
                                "propagated to {derived} ({}); no deletion job reaches it",
                                edge.propagated_from.as_deref().unwrap_or("derived")
                            ),
                        },
                    ],
                    incomplete: !self.blind_spots.is_empty(),
                });
            }
        }
        if truncated {
            for p in &mut paths {
                p.incomplete = true;
            }
        }
        paths
    }

    pub fn to_json(&self) -> Value {
        json!({
            "format": "evidex-lineage/1",
            "budgets": {
                "max_nodes": MAX_NODES,
                "max_edges": MAX_EDGES,
                "max_alias_fan_out": MAX_ALIAS_FAN_OUT,
                "max_path_length": MAX_PATH_LENGTH,
                "max_paths_per_query": MAX_PATHS_PER_QUERY,
                "max_blind_spots": MAX_BLIND_SPOTS,
            },
            "nodes": self.nodes.values().map(|n| json!({
                "id": n.id,
                "kind": n.kind.as_str(),
                "label": n.label,
                "locator": n.locator,
            })).collect::<Vec<_>>(),
            "edges": self.edges.iter().map(|e| json!({
                "from": e.from,
                "to": e.to,
                "kind": e.kind.as_str(),
                "propagated_from": e.propagated_from,
                "locator": e.locator,
            })).collect::<Vec<_>>(),
            "sccs": self.sccs,
            "unreached_derived_tables": self.unreached_derived_tables,
            "blind_spots": self.blind_spots.iter().map(|b| json!({
                "kind": b.kind,
                "locator": b.locator,
                "detail": b.detail,
            })).collect::<Vec<_>>(),
        })
    }
}

fn norm_table_id(store: &str, table: &str) -> String {
    format!(
        "table:{}.{}",
        store.to_ascii_lowercase(),
        table.to_ascii_lowercase()
    )
}

fn norm_col_id(store: &str, table: &str, col: &str) -> String {
    format!(
        "column:{}.{}.{}",
        store.to_ascii_lowercase(),
        table.to_ascii_lowercase(),
        col.to_ascii_lowercase()
    )
}

/// Build a bounded, cycle-safe lineage graph from collected schemas, reader findings,
/// and parsed SQL propagation results.
pub fn build_lineage_graph(
    collected: &[Collected],
    findings: &Findings,
    sql_lineages: &[SqlLineageResult],
) -> LineageGraph {
    let mut g = LineageGraph::new();
    let mut tables_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cols_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // 1. Register stores and table/columns (normalized lowercase IDs so SQL casing never severs links).
    for col_set in collected {
        let store_node = format!("store:{}", col_set.store_id.to_ascii_lowercase());
        g.add_node(
            store_node.clone(),
            NodeKind::Store,
            col_set.store_id.clone(),
            col_set.store_locator.clone(),
        );
        for c in &col_set.columns {
            let tbl_id = norm_table_id(&c.store, &c.table);
            let col_id = norm_col_id(&c.store, &c.table, &c.name);
            g.add_node(
                tbl_id.clone(),
                NodeKind::Store,
                c.table.clone(),
                c.locator.clone(),
            );
            g.add_node(
                col_id.clone(),
                NodeKind::TableColumn,
                format!("{}.{}", c.table, c.name),
                c.locator.clone(),
            );
            g.add_edge(
                store_node.clone(),
                tbl_id.clone(),
                EdgeKind::PropagatesTo,
                None,
                c.locator.clone(),
            );
            g.add_edge(
                tbl_id.clone(),
                col_id.clone(),
                EdgeKind::PropagatesTo,
                None,
                c.locator.clone(),
            );
            tables_by_name
                .entry(c.table.to_ascii_lowercase())
                .or_default()
                .push(tbl_id);
            cols_by_name
                .entry(c.name.to_ascii_lowercase())
                .or_default()
                .push(col_id);
        }
    }

    // 2. Register SQL view/CTAS/INSERT...SELECT propagation edges & broken-hop blind spots.
    let mut derived_tables: BTreeSet<String> = BTreeSet::new();
    for sl in sql_lineages {
        for bs in &sl.blind_spots {
            g.push_blind_spot(bs.kind, bs.locator.clone(), bs.detail.clone());
        }
        for e in &sl.edges {
            let src_tbl = norm_table_id(&e.store, &e.source_table);
            let dst_tbl = norm_table_id(&e.store, &e.target_table);
            g.add_node(
                src_tbl.clone(),
                NodeKind::Store,
                e.source_table.clone(),
                e.locator.clone(),
            );
            g.add_node(
                dst_tbl.clone(),
                NodeKind::Store,
                e.target_table.clone(),
                e.locator.clone(),
            );
            tables_by_name
                .entry(e.source_table.to_ascii_lowercase())
                .or_default()
                .push(src_tbl.clone());
            tables_by_name
                .entry(e.target_table.to_ascii_lowercase())
                .or_default()
                .push(dst_tbl.clone());
            derived_tables.insert(dst_tbl.clone());
            let (from_id, to_id) = match (&e.source_column, &e.target_column) {
                (Some(sc), Some(tc)) => {
                    let s_col = norm_col_id(&e.store, &e.source_table, sc);
                    let t_col = norm_col_id(&e.store, &e.target_table, tc);
                    g.add_node(
                        s_col.clone(),
                        NodeKind::TableColumn,
                        format!("{}.{}", e.source_table, sc),
                        e.locator.clone(),
                    );
                    g.add_node(
                        t_col.clone(),
                        NodeKind::TableColumn,
                        format!("{}.{}", e.target_table, tc),
                        e.locator.clone(),
                    );
                    cols_by_name
                        .entry(sc.to_ascii_lowercase())
                        .or_default()
                        .push(s_col.clone());
                    cols_by_name
                        .entry(tc.to_ascii_lowercase())
                        .or_default()
                        .push(t_col.clone());
                    // Keep table-level propagation connected for deletion reachability.
                    g.add_edge(
                        src_tbl,
                        dst_tbl,
                        EdgeKind::PropagatesTo,
                        Some(e.propagated_from.clone()),
                        e.locator.clone(),
                    );
                    (s_col, t_col)
                }
                _ => (src_tbl, dst_tbl),
            };
            g.add_edge(
                from_id,
                to_id,
                EdgeKind::PropagatesTo,
                Some(e.propagated_from.clone()),
                e.locator.clone(),
            );
        }
    }

    // Re-sort and deduplicate lookup indexes after Step 2 so Step 3–5 never duplicate edges.
    for v in tables_by_name.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in cols_by_name.values_mut() {
        v.sort();
        v.dedup();
    }

    // 3. Collection points -> matching table columns.
    for form in &findings.forms {
        let fid = format!("form:{}", form.id);
        g.add_node(
            fid.clone(),
            NodeKind::CollectionPoint,
            form.id.clone(),
            form.locator.clone(),
        );
        for (field, _) in &form.fields {
            if let Some(cols) = cols_by_name.get(&field.to_ascii_lowercase()) {
                for col_id in cols {
                    g.add_edge(
                        fid.clone(),
                        col_id.clone(),
                        EdgeKind::Collects,
                        None,
                        form.locator.clone(),
                    );
                }
            }
        }
    }

    // 4. Outbound flows / sinks <- matching table columns.
    for flow in &findings.flows {
        let sink_id = format!("sink:{}", flow.id);
        g.add_node(
            sink_id.clone(),
            NodeKind::TransferSink,
            if flow.host.is_empty() {
                flow.id.clone()
            } else {
                flow.host.clone()
            },
            flow.locator.clone(),
        );
        for field in &flow.fields {
            let key = field.to_ascii_lowercase();
            if let Some(cols) = cols_by_name.get(&key) {
                for col_id in cols {
                    g.add_edge(
                        col_id.clone(),
                        sink_id.clone(),
                        EdgeKind::TransfersTo,
                        Some(format!("code:{}", flow.id)),
                        flow.locator.clone(),
                    );
                }
            }
        }
    }

    // 5. Deletion jobs -> matching tables.
    let mut directly_deleted: BTreeSet<String> = BTreeSet::new();
    for del in &findings.deletions {
        let did = format!("deletion:{}", del.id);
        g.add_node(
            did.clone(),
            NodeKind::DeletionJob,
            del.id.clone(),
            del.locator.clone(),
        );
        for tbl in &del.tables {
            if let Some(targets) = tables_by_name.get(&tbl.to_ascii_lowercase()) {
                for tid in targets {
                    directly_deleted.insert(tid.clone());
                    g.add_edge(
                        did.clone(),
                        tid.clone(),
                        EdgeKind::Deletes,
                        None,
                        del.locator.clone(),
                    );
                }
            }
        }
    }

    // 6. O(V + E) BFS to identify derived tables reachable from deleted tables without a deletion edge.
    let mut prop_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in &g.edges {
        if e.kind == EdgeKind::PropagatesTo {
            prop_adj
                .entry(e.from.as_str())
                .or_default()
                .push(e.to.as_str());
        }
    }
    let mut unreached: BTreeSet<String> = BTreeSet::new();
    let mut q: VecDeque<&str> = directly_deleted.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&str> = directly_deleted.iter().map(String::as_str).collect();
    while let Some(cur) = q.pop_front() {
        for &next in prop_adj.get(cur).map(Vec::as_slice).unwrap_or(&[]) {
            if seen.insert(next) {
                if derived_tables.contains(next) && !directly_deleted.contains(next) {
                    unreached.insert(next.to_string());
                }
                q.push_back(next);
            }
        }
    }
    g.unreached_derived_tables = unreached.into_iter().collect();

    // 7. Record unresolved code calls as explicit broken-hop blind spots.
    for u in &findings.unresolved {
        g.push_blind_spot(
            "unresolved_call",
            u.clone(),
            "unresolved cross-file call or dynamic dispatch; flow may continue outside graph"
                .to_string(),
        );
    }

    g.compute_sccs();
    g.blind_spots.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.locator.cmp(&b.locator))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    g.blind_spots.dedup();
    g
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Column, DeletionFinding, FlowFinding, FormFinding};
    use sql_ddl_rs::read_ddl_lineage_str;

    #[test]
    fn traces_multi_hop_hireflow_lineage_and_unreached_derived_tables() {
        let sql = r#"
CREATE TABLE candidates (id bigint, email varchar(255));
CREATE VIEW candidate_view AS SELECT email FROM candidates;
CREATE TABLE rejected_archive AS SELECT email FROM candidate_view;
CREATE TRIGGER trg_audit AFTER INSERT ON candidates BEGIN SELECT 1; END;
"#;
        let sl = read_ddl_lineage_str(sql, "app/db/schema.sql", Some("hireflow"));
        let mut col = Collected::new(
            "hireflow",
            "relational_database",
            "app/db/schema.sql:1",
            "schema",
            "sql-ddl",
        );
        col.columns.push(Column::new(
            "Candidates",
            "email",
            "varchar(255)",
            "app/db/schema.sql:2",
            "schema",
            "sql-ddl",
            "hireflow",
        ));
        col.columns.push(Column::new(
            "rejected_archive",
            "email",
            "varchar(255)",
            "app/db/schema.sql:4",
            "schema",
            "sql-ddl",
            "hireflow",
        ));

        let mut findings = Findings::default();
        findings.forms.push(FormFinding {
            id: "apply_form".into(),
            locator: "app/templates/apply.html:5".into(),
            fields: vec![("email".into(), 6)],
            ..Default::default()
        });
        findings.flows.push(FlowFinding {
            id: "cv_parser".into(),
            host: "parser.example.us".into(),
            locator: "app/integrations/cv_parser.py:12".into(),
            fields: vec!["email".into()],
            ..Default::default()
        });
        findings.deletions.push(DeletionFinding {
            id: "cleanup".into(),
            locator: "app/jobs/cleanup.py:8".into(),
            tables: vec!["candidates".into()],
            ..Default::default()
        });
        findings
            .unresolved
            .push("app/integrations/webhook.py:20".into());

        let g = build_lineage_graph(&[col], &findings, &[sl]);
        assert!(
            g.unreached_derived_tables
                .contains(&"table:hireflow.candidate_view".to_string())
        );
        assert!(
            g.unreached_derived_tables
                .contains(&"table:hireflow.rejected_archive".to_string())
        );
        let flows = g.code_flows();
        // Even though rejected_archive is in `collected`, the SQL CTAS edge must win over store containment.
        assert!(flows.iter().any(|p| {
            p.rule_id == "dsr.deletion_reaches_all_stores"
                && p.incomplete
                && p.hops.iter().any(|h| {
                    h.message.contains("ctas:rejected_archive")
                        && h.locator == "app/db/schema.sql:4"
                })
        }));
        assert!(flows.iter().any(|p| p.rule_id == "eu-gdpr/A44-46"
            && p.hops.first().unwrap().locator == "app/templates/apply.html:5"
            && p.hops.last().unwrap().locator == "app/integrations/cv_parser.py:12"));
        assert!(g.blind_spots.iter().any(|b| b.kind == "trigger"));
        assert!(g.blind_spots.iter().any(|b| b.kind == "unresolved_call"));
    }

    #[test]
    fn detects_view_cycles_without_looping() {
        let sql = r#"
CREATE VIEW v_a AS SELECT email FROM v_b;
CREATE VIEW v_b AS SELECT email FROM v_a;
"#;
        let sl = read_ddl_lineage_str(sql, "cycle.sql", Some("db"));
        let g = build_lineage_graph(&[], &Findings::default(), &[sl]);
        assert!(!g.sccs.is_empty());
        assert!(g.blind_spots.iter().any(|b| b.kind == "lineage_cycle"));
        let _ = g.code_flows();
    }

    #[test]
    fn enforces_fan_out_budget_with_blind_spot_and_no_false_positive_on_duplicate() {
        let mut g = LineageGraph::new();
        g.add_node(
            "src".into(),
            NodeKind::Store,
            "src".into(),
            "a.sql:1".into(),
        );
        for i in 0..MAX_ALIAS_FAN_OUT {
            let tid = format!("t{i}");
            g.add_node(tid.clone(), NodeKind::Store, tid.clone(), "a.sql:2".into());
            g.add_edge(
                "src".into(),
                tid,
                EdgeKind::PropagatesTo,
                None,
                "a.sql:2".into(),
            );
        }
        // Re-inserting an existing edge on a full node must NOT trigger fan_out_budget_exceeded.
        assert!(g.add_edge(
            "src".into(),
            "t0".into(),
            EdgeKind::PropagatesTo,
            None,
            "a.sql:2".into()
        ));
        assert!(
            !g.blind_spots
                .iter()
                .any(|b| b.kind == "fan_out_budget_exceeded")
        );
        // Adding a genuinely new edge past the cap DOES trigger fan_out_budget_exceeded.
        g.add_node(
            "extra".into(),
            NodeKind::Store,
            "extra".into(),
            "a.sql:3".into(),
        );
        assert!(!g.add_edge(
            "src".into(),
            "extra".into(),
            EdgeKind::PropagatesTo,
            None,
            "a.sql:3".into()
        ));
        assert!(
            g.blind_spots
                .iter()
                .any(|b| b.kind == "fan_out_budget_exceeded")
        );
    }

    #[test]
    fn code_flows_fast_path_when_no_sinks_exist() {
        let mut g = LineageGraph::new();
        for i in 0..50 {
            g.add_node(
                format!("col:{i}"),
                NodeKind::TableColumn,
                format!("t.c{i}"),
                "a.sql:1".into(),
            );
        }
        assert!(g.code_flows().is_empty());
    }
}
