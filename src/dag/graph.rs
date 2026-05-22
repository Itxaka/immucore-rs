//! Graph builder + layered topological analysis.
//!
//! This is the Rust counterpart of `spectrocloud-labs/herd`'s `Graph.Add` /
//! `Graph.Analyze`. The Go version uses `kendru/darwin/depgraph` under the
//! hood; we use `petgraph` with edge labels for strong vs weak deps.
//!
//! Two-phase API:
//!   1. `DagBuilder::add` collects `OpSpec`s. Deps may reference ops that
//!      have not been added yet (the Go side has the same constraint of
//!      "all ops must exist before run" — we enforce it at `build()`).
//!   2. `build()` validates: no duplicates, all deps resolvable, no cycles,
//!      and freezes the result as a `Dag`.
//!
//! Layering is Kahn-style topological sort: layer `n` is every node whose
//! deps all live in layers `< n`. Both strong and weak edges constrain
//! ordering — only execution gating differs (see `executor.rs`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use petgraph::Direction;
use serde_json::json;
use thiserror::Error;

use super::op::OpSpec;

/// Edge label: strong deps gate execution, weak deps just order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    Strong,
    Weak,
}

/// Build-time errors for the DAG.
#[derive(Debug, Error)]
pub enum GraphError {
    #[error("duplicate op `{0}`")]
    Duplicate(String),
    #[error("unknown dep `{dep}` referenced by `{op}`")]
    UnknownDep { op: String, dep: String },
    #[error("cycle detected involving `{0}`")]
    Cycle(String),
}

/// Internal owned node payload. We keep specs out of the petgraph nodes
/// because we want to move the callbacks out at execution time.
pub(super) struct Node {
    pub(super) spec: OpSpec,
}

/// Mutable graph under construction.
#[derive(Debug)]
pub struct DagBuilder {
    specs: Vec<OpSpec>,
    seen: BTreeSet<String>,
}

impl Default for DagBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DagBuilder {
    pub fn new() -> Self {
        Self {
            specs: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    /// Add an op. Deps are validated at `build()` time so callers may add
    /// in any order — matching the Go `herd` semantics.
    pub fn add(&mut self, spec: OpSpec) -> Result<&mut Self, GraphError> {
        if !self.seen.insert(spec.name.clone()) {
            return Err(GraphError::Duplicate(spec.name));
        }
        self.specs.push(spec);
        Ok(self)
    }

    /// Validate and freeze the graph.
    pub fn build(self) -> Result<Dag, GraphError> {
        let mut graph: petgraph::Graph<String, EdgeKind> = petgraph::Graph::new();
        let mut index: HashMap<String, NodeIndex> = HashMap::with_capacity(self.specs.len());
        let mut nodes: HashMap<String, Node> = HashMap::with_capacity(self.specs.len());

        // First pass: insert all nodes so deps can resolve.
        for spec in &self.specs {
            let idx = graph.add_node(spec.name.clone());
            index.insert(spec.name.clone(), idx);
        }

        // Second pass: wire edges (dep -> op), label them strong/weak.
        // Weak deps that are also listed as strong deps stay weak — Go's
        // `WithWeakDeps` calls `WithDeps` internally then tags them, which
        // means the *weak* flavour wins when the same name is in both lists.
        for spec in &self.specs {
            let op_idx = index[&spec.name];
            let weak_set: BTreeSet<&str> = spec.weak_deps.iter().map(String::as_str).collect();

            // Strong deps first.
            for dep in &spec.deps {
                if weak_set.contains(dep.as_str()) {
                    continue;
                }
                let dep_idx = *index.get(dep).ok_or_else(|| GraphError::UnknownDep {
                    op: spec.name.clone(),
                    dep: dep.clone(),
                })?;
                graph.add_edge(dep_idx, op_idx, EdgeKind::Strong);
            }

            // Then weak deps.
            for dep in &spec.weak_deps {
                let dep_idx = *index.get(dep).ok_or_else(|| GraphError::UnknownDep {
                    op: spec.name.clone(),
                    dep: dep.clone(),
                })?;
                graph.add_edge(dep_idx, op_idx, EdgeKind::Weak);
            }
        }

        // Cycle check: petgraph's `is_cyclic_directed` is fine, but for a
        // useful error message we run Tarjan's SCC and report a member.
        if petgraph::algo::is_cyclic_directed(&graph) {
            let sccs = petgraph::algo::tarjan_scc(&graph);
            let offender = sccs
                .into_iter()
                .find(|c| c.len() > 1)
                .and_then(|c| c.into_iter().next())
                .map(|n| graph[n].clone())
                .unwrap_or_else(|| "<unknown>".to_string());
            return Err(GraphError::Cycle(offender));
        }

        // Move specs into the owned node map keyed by name. Petgraph
        // node weight is the name itself; the spec (with callback) lives
        // separately so the executor can `mem::take` callbacks out.
        for spec in self.specs {
            nodes.insert(spec.name.clone(), Node { spec });
        }

        Ok(Dag {
            graph,
            index,
            nodes,
        })
    }
}

/// Frozen, validated DAG. Owns the callbacks until `Executor::run` drains
/// them.
pub struct Dag {
    pub(super) graph: petgraph::Graph<String, EdgeKind>,
    pub(super) index: HashMap<String, NodeIndex>,
    pub(super) nodes: HashMap<String, Node>,
}

impl std::fmt::Debug for Dag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Callbacks aren't Debug; render the layered shape instead.
        f.debug_struct("Dag")
            .field("ops", &self.names())
            .field("layers", &self.analyze())
            .finish()
    }
}

impl Dag {
    /// Names of ops sorted lexicographically — handy for deterministic
    /// rendering.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.nodes.keys().cloned().collect();
        v.sort();
        v
    }

    /// Topological layering. Each inner `Vec` is a set of ops whose deps
    /// are all in earlier layers. Within a layer, names are sorted so the
    /// output is deterministic and golden-file-diffable.
    pub fn analyze(&self) -> Vec<Vec<String>> {
        // Kahn's algorithm. Use a sorted BTreeMap as the "ready" frontier
        // for deterministic order.
        let mut in_degree: BTreeMap<NodeIndex, usize> = BTreeMap::new();
        for idx in self.graph.node_indices() {
            let deg = self
                .graph
                .edges_directed(idx, Direction::Incoming)
                .count();
            in_degree.insert(idx, deg);
        }

        let mut layers: Vec<Vec<String>> = Vec::new();
        loop {
            let mut layer: Vec<NodeIndex> = in_degree
                .iter()
                .filter(|(_, &d)| d == 0)
                .map(|(&n, _)| n)
                .collect();
            if layer.is_empty() {
                break;
            }
            layer.sort_by(|a, b| self.graph[*a].cmp(&self.graph[*b]));

            let mut names: Vec<String> = Vec::with_capacity(layer.len());
            for n in &layer {
                names.push(self.graph[*n].clone());
                in_degree.remove(n);
                for e in self.graph.edges_directed(*n, Direction::Outgoing) {
                    if let Some(d) = in_degree.get_mut(&e.target()) {
                        *d -= 1;
                    }
                }
            }
            layers.push(names);
        }
        layers
    }

    /// Diff-friendly text rendering of the layered graph. Mirrors the
    /// `WriteDAG` format used by the Go side in `pkg/state/state.go`:
    ///
    /// ```text
    /// 1.
    ///  <op-a> (background: false) (weak: false)
    ///  <op-b> (background: false) (weak: false)
    /// 2.
    ///  <op-c> (background: false) (weak: true) [deps: op-a, op-b]
    /// ```
    ///
    /// Within a layer, ops are sorted lexicographically; deps inside the
    /// bracket are sorted too. The `(run: ...)` field that Go prints is
    /// omitted here because `analyze()` runs pre-execution; `Executor`
    /// emits its own post-run summary via `OpResult`.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for (i, layer) in self.analyze().iter().enumerate() {
            out.push_str(&format!("{}.\n", i + 1));
            for name in layer {
                let node = &self.nodes[name];
                let mut strong: Vec<String> = Vec::new();
                let mut weak: Vec<String> = Vec::new();
                let idx = self.index[name];
                for e in self.graph.edges_directed(idx, Direction::Incoming) {
                    let dep_name = self.graph[e.source()].clone();
                    match e.weight() {
                        EdgeKind::Strong => strong.push(dep_name),
                        EdgeKind::Weak => weak.push(dep_name),
                    }
                }
                strong.sort();
                weak.sort();
                let has_weak = !weak.is_empty();

                out.push_str(&format!(
                    " <{name}> (background: {bg}) (weak: {weak})",
                    name = name,
                    bg = node.spec.background,
                    weak = has_weak,
                ));
                if !strong.is_empty() {
                    out.push_str(&format!(" [deps: {}]", strong.join(", ")));
                }
                if has_weak {
                    out.push_str(&format!(" [weak-deps: {}]", weak.join(", ")));
                }
                out.push('\n');
            }
        }
        out
    }

    /// JSON form of the same data for programmatic consumers.
    pub fn render_json(&self) -> serde_json::Value {
        let layers: Vec<serde_json::Value> = self
            .analyze()
            .into_iter()
            .map(|layer| {
                let ops: Vec<serde_json::Value> = layer
                    .into_iter()
                    .map(|name| {
                        let idx = self.index[&name];
                        let mut strong: Vec<String> = Vec::new();
                        let mut weak: Vec<String> = Vec::new();
                        for e in self.graph.edges_directed(idx, Direction::Incoming) {
                            let dep = self.graph[e.source()].clone();
                            match e.weight() {
                                EdgeKind::Strong => strong.push(dep),
                                EdgeKind::Weak => weak.push(dep),
                            }
                        }
                        strong.sort();
                        weak.sort();
                        json!({
                            "name": name,
                            "background": self.nodes[&name].spec.background,
                            "deps": strong,
                            "weak_deps": weak,
                        })
                    })
                    .collect();
                json!(ops)
            })
            .collect();
        json!({ "layers": layers })
    }

    /// Borrow access to the internal node map. Used by the executor.
    pub(super) fn node(&self, name: &str) -> Option<&Node> {
        self.nodes.get(name)
    }

    /// Mutable borrow of a node so the executor can `mem::take` the
    /// callback out for dispatch.
    pub(super) fn node_mut(&mut self, name: &str) -> Option<&mut Node> {
        self.nodes.get_mut(name)
    }

    /// All strong-dep parents of `name`.
    pub(super) fn strong_deps_of(&self, name: &str) -> Vec<String> {
        let Some(&idx) = self.index.get(name) else {
            return Vec::new();
        };
        self.graph
            .edges_directed(idx, Direction::Incoming)
            .filter(|e| *e.weight() == EdgeKind::Strong)
            .map(|e| self.graph[e.source()].clone())
            .collect()
    }
}
