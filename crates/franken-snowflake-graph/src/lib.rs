//! `franken-snowflake-graph` -- typed catalog lineage graph APIs.
//!
//! This crate turns `franken-snowflake-catalog` snapshots into a deterministic
//! directed graph for agent discovery and `catalog graph --mermaid` output. The
//! public API stays independent from FrankenNetworkX internals; an internal fnx
//! mirror is built for algorithm parity, while a local adjacency index remains
//! the compatibility fallback and source of deterministic rendering.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fnx_classes::digraph::DiGraph;
use franken_snowflake_catalog::model::{
    CatalogRelation, CatalogSnapshot, ColumnCatalogEntry, DatasetField, DatasetKind,
    DatasetManifest, FieldRole, ObjectRef, Provenance,
};
use serde::{Deserialize, Serialize};

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Stable node key used by catalog graph algorithms and renderers.
pub type NodeKey = String;

/// Stable directed edge index into [`CatalogGraph::edges`].
pub type EdgeIndex = usize;

/// Typed graph node class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogNodeKind {
    /// Secret-free profile identity.
    Profile,
    /// Snowflake database.
    Database,
    /// Snowflake schema.
    Schema,
    /// Snowflake table/view/external object.
    Object,
    /// Snowflake column.
    Column,
    /// Snowflake stage.
    Stage,
    /// Snowflake file format.
    FileFormat,
    /// Dataset manifest.
    Dataset,
    /// Snowflake tag.
    Tag,
}

impl CatalogNodeKind {
    /// Deterministic label prefix.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Database => "database",
            Self::Schema => "schema",
            Self::Object => "object",
            Self::Column => "column",
            Self::Stage => "stage",
            Self::FileFormat => "file_format",
            Self::Dataset => "dataset",
            Self::Tag => "tag",
        }
    }
}

/// Typed graph edge class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogEdgeKind {
    /// Container edge: profile -> database -> schema -> object -> column.
    Contains,
    /// Dataset manifest points at its backing object.
    DatasetObject,
    /// Dataset field points at a backing column.
    FieldColumn,
    /// Referencing table or column -> the referenced table or column. Column
    /// pairs come only from observed imported-key mappings; table-level
    /// relationships remain available when column mappings are unknown.
    ForeignKey,
    /// View object -> source object.
    ViewDependsOn,
    /// Derived object/dataset -> source object/dataset.
    LineageReads,
    /// Object/export plan -> stage.
    UsesStage,
    /// Object/stage/export plan -> file format.
    UsesFileFormat,
    /// Object or column -> tag set on it (the edge detail is the value).
    Tagged,
}

impl CatalogEdgeKind {
    /// Deterministic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::DatasetObject => "dataset_object",
            Self::FieldColumn => "field_column",
            Self::ForeignKey => "foreign_key",
            Self::ViewDependsOn => "view_depends_on",
            Self::LineageReads => "lineage_reads",
            Self::UsesStage => "uses_stage",
            Self::UsesFileFormat => "uses_file_format",
            Self::Tagged => "tagged",
        }
    }

    /// Whether the edge is a dependency: its source reads, references, or is
    /// built on its target. Containment and tags are not lineage.
    #[must_use]
    pub const fn is_dependency(self) -> bool {
        !matches!(self, Self::Contains | Self::Tagged)
    }
}

/// Direction of a [`CatalogGraph::lineage`] walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageDirection {
    /// What the node reads or references, transitively (its sources).
    Upstream,
    /// What reads or references the node, transitively (its dependents).
    Downstream,
}

/// One node reached by a lineage walk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageStep {
    /// The node reached.
    pub node: NodeKey,
    /// Dependency hops from the seed.
    pub depth: usize,
    /// The kind of the edge that first reached it.
    pub via: CatalogEdgeKind,
    /// The node it was reached from.
    pub from: NodeKey,
}

/// Secret-free graph node payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogNode {
    /// Stable key.
    pub key: NodeKey,
    /// Node class.
    pub kind: CatalogNodeKind,
    /// Short label intended for Mermaid/SVG output.
    pub label: String,
    /// Optional fully-qualified display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified_name: Option<String>,
    /// Source artifact provenance.
    pub provenance: Provenance,
    /// Redaction markers applied before graph emission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions_applied: Vec<String>,
}

/// Secret-free directed edge payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEdge {
    /// Source node key.
    pub source: NodeKey,
    /// Target node key.
    pub target: NodeKey,
    /// Edge class.
    pub kind: CatalogEdgeKind,
    /// Optional role/detail appended to the edge label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Source artifact provenance.
    pub provenance: Provenance,
    /// Redaction markers applied before graph emission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactions_applied: Vec<String>,
}

/// Deterministic neighborhood entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedNode {
    /// Related node key.
    pub node: NodeKey,
    /// Traversal distance from the seed.
    pub depth: usize,
    /// True when the node was found by following an incoming edge.
    pub incoming: bool,
    /// True when the node was found by following an outgoing edge.
    pub outgoing: bool,
}

/// Internal adapter proof that the fnx graph mirrors the public graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnxAlgorithmEvidence {
    /// Node count seen by fnx.
    pub node_count: usize,
    /// Edge count seen by fnx after collapsing parallel typed edges.
    pub edge_count: usize,
    /// Ancestors returned by fnx for the requested node.
    pub ancestors: Vec<NodeKey>,
    /// Descendants returned by fnx for the requested node.
    pub descendants: Vec<NodeKey>,
}

/// Typed directed multigraph with deterministic adjacency indexes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CatalogGraph {
    /// Nodes keyed by stable catalog identity.
    pub nodes: BTreeMap<NodeKey, CatalogNode>,
    /// Directed typed edges.
    pub edges: Vec<CatalogEdge>,
    #[serde(skip)]
    outgoing: BTreeMap<NodeKey, BTreeSet<EdgeIndex>>,
    #[serde(skip)]
    incoming: BTreeMap<NodeKey, BTreeSet<EdgeIndex>>,
    #[serde(skip)]
    edge_keys: BTreeSet<(NodeKey, CatalogEdgeKind, NodeKey, Option<String>)>,
}

#[derive(Deserialize)]
struct CatalogGraphWire {
    nodes: BTreeMap<NodeKey, CatalogNode>,
    edges: Vec<CatalogEdge>,
}

impl<'de> Deserialize<'de> for CatalogGraph {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = CatalogGraphWire::deserialize(deserializer)?;
        let mut graph = Self {
            nodes: wire.nodes,
            edges: wire.edges,
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            edge_keys: BTreeSet::new(),
        };
        graph.rebuild_indexes();
        Ok(graph)
    }
}

impl CatalogGraph {
    /// Construct an empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            edge_keys: BTreeSet::new(),
        }
    }

    /// Build a catalog graph from a no-account or live catalog snapshot.
    #[must_use]
    pub fn from_snapshot(snapshot: &CatalogSnapshot) -> Self {
        let mut graph = Self::new();
        let dataset_profiles = snapshot
            .datasets
            .iter()
            .map(|dataset| (dataset.id.clone(), dataset.profile.clone()))
            .collect::<BTreeMap<_, _>>();

        for dataset in &snapshot.datasets {
            graph.add_dataset(dataset);
        }
        for column in &snapshot.columns {
            let profile = dataset_profiles
                .get(&column.dataset_id)
                .cloned()
                .unwrap_or_else(|| snapshot.provenance.profile_fingerprint.clone());
            graph.add_column(&profile, column, &snapshot.provenance);
        }
        for dataset in &snapshot.datasets {
            graph.add_dataset_edges(dataset);
        }
        let profile = snapshot.datasets.first().map_or_else(
            || snapshot.provenance.profile_fingerprint.clone(),
            |dataset| dataset.profile.clone(),
        );
        graph.add_relations(&profile, snapshot);

        graph
    }

    /// Number of nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of typed edges.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Insert or replace a node and ensure adjacency rows exist.
    pub fn add_node(&mut self, node: CatalogNode) {
        self.outgoing.entry(node.key.clone()).or_default();
        self.incoming.entry(node.key.clone()).or_default();
        self.nodes.insert(node.key.clone(), node);
    }

    /// Insert a typed directed edge if the same `(source, kind, target, detail)`
    /// edge is not already present.
    pub fn add_edge(&mut self, edge: CatalogEdge) {
        let edge_key = (
            edge.source.clone(),
            edge.kind,
            edge.target.clone(),
            edge.detail.clone(),
        );
        if !self.edge_keys.insert(edge_key) {
            return;
        }
        let index = self.edges.len();
        self.outgoing
            .entry(edge.source.clone())
            .or_default()
            .insert(index);
        self.incoming
            .entry(edge.target.clone())
            .or_default()
            .insert(index);
        self.edges.push(edge);
    }

    /// Ancestors of `node`: every node with a path to `node`.
    #[must_use]
    pub fn ancestors(&self, node: &str) -> Vec<NodeKey> {
        self.walk(node, Direction::Incoming)
    }

    /// Descendants of `node`: every node reachable from `node`.
    #[must_use]
    pub fn descendants(&self, node: &str) -> Vec<NodeKey> {
        self.walk(node, Direction::Outgoing)
    }

    /// Whether `to` is reachable from `from`.
    #[must_use]
    pub fn reachable(&self, from: &str, to: &str) -> bool {
        from == to || self.descendants(from).iter().any(|node| node == to)
    }

    /// Dependency lineage of `node`: [`LineageDirection::Upstream`] follows
    /// dependency edges forward (what it reads or references),
    /// [`LineageDirection::Downstream`] follows them backward (what reads or
    /// references it). Breadth-first, each node once at its shortest depth;
    /// containment and tag edges are not followed.
    #[must_use]
    pub fn lineage(&self, node: &str, direction: LineageDirection) -> Vec<LineageStep> {
        if !self.nodes.contains_key(node) {
            return Vec::new();
        }
        let mut steps = Vec::new();
        let mut seen = BTreeSet::from([node.to_owned()]);
        let mut queue = VecDeque::from([(node.to_owned(), 0_usize)]);
        while let Some((current, depth)) = queue.pop_front() {
            let indexes = match direction {
                LineageDirection::Upstream => self.outgoing.get(&current),
                LineageDirection::Downstream => self.incoming.get(&current),
            };
            let mut next_edges = indexes
                .into_iter()
                .flat_map(|set| set.iter())
                .filter_map(|index| self.edges.get(*index))
                .filter(|edge| edge.kind.is_dependency())
                .collect::<Vec<_>>();
            next_edges.sort_by(|left, right| {
                (left.kind, &left.source, &left.target).cmp(&(
                    right.kind,
                    &right.source,
                    &right.target,
                ))
            });
            for edge in next_edges {
                let next = match direction {
                    LineageDirection::Upstream => &edge.target,
                    LineageDirection::Downstream => &edge.source,
                };
                if seen.insert(next.clone()) {
                    steps.push(LineageStep {
                        node: next.clone(),
                        depth: depth.saturating_add(1),
                        via: edge.kind,
                        from: current.clone(),
                    });
                    queue.push_back((next.clone(), depth.saturating_add(1)));
                }
            }
        }
        steps
    }

    /// Bounded bidirectional neighborhood for agent discovery.
    #[must_use]
    pub fn what_relates_to(&self, node: &str, depth: usize) -> Vec<RelatedNode> {
        if !self.nodes.contains_key(node) {
            return Vec::new();
        }
        let mut related = BTreeMap::<NodeKey, RelatedNode>::new();
        let mut queue = VecDeque::from([(node.to_owned(), 0_usize)]);
        let mut seen = BTreeSet::from([node.to_owned()]);
        while let Some((current, current_depth)) = queue.pop_front() {
            if current_depth >= depth {
                continue;
            }
            for (next, incoming) in self.neighbors_both(&current) {
                // The graph is bidirectional, so once BFS expands a direct neighbor
                // of the seed (at depth >= 2) `neighbors_both` yields the seed back.
                // "What relates to X" must not list X itself, so skip it (the seen
                // set only prevents re-queuing, not re-insertion into `related`).
                if next == node {
                    continue;
                }
                let next_depth = current_depth.saturating_add(1);
                let entry = related.entry(next.clone()).or_insert(RelatedNode {
                    node: next.clone(),
                    depth: next_depth,
                    incoming,
                    outgoing: !incoming,
                });
                entry.depth = entry.depth.min(next_depth);
                entry.incoming |= incoming;
                entry.outgoing |= !incoming;
                if seen.insert(next.clone()) {
                    queue.push_back((next, next_depth));
                }
            }
        }
        related.into_values().collect()
    }

    /// Dependency cycles over the typed directed graph.
    #[must_use]
    pub fn cycles(&self) -> Vec<Vec<NodeKey>> {
        let mut fnx_cycles = fnx_algorithms::simple_cycles(&self.to_fnx_digraph());
        // Canonicalize each cycle by ROTATING it to start at its minimum node.
        // That is deterministic without destroying the traversal direction —
        // sorting the nodes within a cycle would make A->B->C->A indistinguishable
        // from any other 3-node set, so the returned path would no longer describe
        // a traversable cycle.
        for cycle in &mut fnx_cycles {
            if let Some(min_index) = (0..cycle.len()).min_by(|&a, &b| cycle[a].cmp(&cycle[b])) {
                cycle.rotate_left(min_index);
            }
        }
        fnx_cycles.sort();
        fnx_cycles
    }

    /// Deterministic Mermaid flowchart text for `catalog graph --mermaid`.
    #[must_use]
    pub fn to_mermaid(&self) -> String {
        let mut output = String::from("flowchart LR\n");
        for node in self.nodes.values() {
            output.push_str("  ");
            output.push_str(&mermaid_node_id(&node.key));
            output.push_str("[\"");
            output.push_str(&escape_mermaid_label(&node.label));
            output.push_str("\"]\n");
        }
        for edge in self.sorted_edges() {
            output.push_str("  ");
            output.push_str(&mermaid_node_id(&edge.source));
            output.push_str(" -->|");
            output.push_str(edge.kind.as_str());
            if let Some(detail) = &edge.detail {
                output.push(' ');
                output.push_str(&escape_mermaid_label(detail));
            }
            output.push_str("| ");
            output.push_str(&mermaid_node_id(&edge.target));
            output.push('\n');
        }
        output
    }

    /// Compute a deterministic Sugiyama layered DAG layout:
    /// 1. Cycle breaking via DFS feedback-arc identification (`reversed_edges`),
    /// 2. Longest-path topological layer assignment (`layers`),
    /// 3. Two-sided barycentric crossing minimization within layers,
    /// 4. Non-overlapping horizontal coordinate assignment (`placements`).
    #[must_use]
    pub fn compute_sugiyama_layout(&self) -> SugiyamaLayout {
        const BOX_WIDTH: u32 = 220;
        const BOX_HEIGHT: u32 = 44;
        const LAYER_STRIDE_X: u32 = 300;
        const ROW_STRIDE_Y: u32 = 76;
        const MARGIN_X: u32 = 60;
        const MARGIN_Y: u32 = 60;

        if self.nodes.is_empty() {
            return SugiyamaLayout {
                width: 960,
                height: 160,
                layers: Vec::new(),
                placements: BTreeMap::new(),
                reversed_edges: BTreeSet::new(),
            };
        }

        let sorted_edges = self.sorted_edges();
        // Phase 1: Deterministic DFS feedback-arc cycle breaking.
        let mut start_order: Vec<&NodeKey> = self.nodes.keys().collect();
        start_order.sort_by_key(|key| {
            let tier = self.nodes.get(*key).map_or(99_u8, |n| kind_tier(n.kind));
            (tier, *key)
        });

        let mut adj: BTreeMap<NodeKey, Vec<(usize, NodeKey)>> = BTreeMap::new();
        for key in self.nodes.keys() {
            adj.insert(key.clone(), Vec::new());
        }
        for (edge_idx, edge) in sorted_edges.iter().enumerate() {
            if self.nodes.contains_key(&edge.source) && self.nodes.contains_key(&edge.target) {
                adj.entry(edge.source.clone())
                    .or_default()
                    .push((edge_idx, edge.target.clone()));
            }
        }

        let mut visited = BTreeSet::<NodeKey>::new();
        let mut on_stack = BTreeSet::<NodeKey>::new();
        let mut reversed_edges = BTreeSet::<usize>::new();

        for root in start_order {
            if visited.contains(root) {
                continue;
            }
            let mut stack: Vec<(NodeKey, usize)> = vec![(root.clone(), 0)];
            visited.insert(root.clone());
            on_stack.insert(root.clone());
            while let Some((curr, next_i)) = stack.last_mut() {
                let neighbors = adj.get(curr).cloned().unwrap_or_default();
                if *next_i < neighbors.len() {
                    let (edge_idx, target) = neighbors[*next_i].clone();
                    *next_i += 1;
                    if on_stack.contains(&target) {
                        reversed_edges.insert(edge_idx);
                    } else if !visited.contains(&target) {
                        visited.insert(target.clone());
                        on_stack.insert(target.clone());
                        stack.push((target, 0));
                    }
                } else {
                    let finished = curr.clone();
                    on_stack.remove(&finished);
                    stack.pop();
                }
            }
        }

        // Phase 2: Longest-path topological layer assignment on the acyclic orientation.
        let mut dag_out: BTreeMap<NodeKey, Vec<NodeKey>> = BTreeMap::new();
        let mut indegree: BTreeMap<NodeKey, usize> = BTreeMap::new();
        for key in self.nodes.keys() {
            dag_out.insert(key.clone(), Vec::new());
            indegree.insert(key.clone(), 0);
        }
        for (edge_idx, edge) in sorted_edges.iter().enumerate() {
            if !self.nodes.contains_key(&edge.source) || !self.nodes.contains_key(&edge.target) {
                continue;
            }
            if edge.source == edge.target {
                continue;
            }
            let (u, v) = if reversed_edges.contains(&edge_idx) {
                (&edge.target, &edge.source)
            } else {
                (&edge.source, &edge.target)
            };
            dag_out.entry(u.clone()).or_default().push(v.clone());
            *indegree.entry(v.clone()).or_insert(0) += 1;
        }

        let mut rank: BTreeMap<NodeKey, usize> =
            self.nodes.keys().map(|k| (k.clone(), 0_usize)).collect();
        let mut ready: BTreeSet<NodeKey> = indegree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(k, _)| k.clone())
            .collect();
        let mut processed = BTreeSet::<NodeKey>::new();

        while processed.len() < self.nodes.len() {
            let next_node = if let Some(first) = ready.iter().next().cloned() {
                ready.remove(&first);
                first
            } else {
                // Fallback if a multi-path cycle remained: pick minimum unvisited key.
                self.nodes
                    .keys()
                    .find(|k| !processed.contains(*k))
                    .cloned()
                    .unwrap_or_default()
            };
            if !processed.insert(next_node.clone()) {
                continue;
            }
            let u_rank = rank.get(&next_node).copied().unwrap_or(0);
            if let Some(targets) = dag_out.get(&next_node) {
                for v in targets {
                    if processed.contains(v) {
                        continue;
                    }
                    let entry = rank.entry(v.clone()).or_insert(0);
                    *entry = (*entry).max(u_rank.saturating_add(1));
                    if let Some(deg) = indegree.get_mut(v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(v.clone());
                        }
                    }
                }
            }
        }

        // Group into compact non-empty layers.
        let mut by_rank: BTreeMap<usize, Vec<NodeKey>> = BTreeMap::new();
        for (key, r) in &rank {
            by_rank.entry(*r).or_default().push(key.clone());
        }
        let mut layers: Vec<Vec<NodeKey>> = by_rank.into_values().collect();
        for layer in &mut layers {
            layer.sort_by_key(|key| {
                let tier = self.nodes.get(key).map_or(99_u8, |n| kind_tier(n.kind));
                (tier, key.clone())
            });
        }

        // Build DAG incoming adjacency for barycentric sweeps.
        let mut dag_in: BTreeMap<NodeKey, Vec<NodeKey>> = BTreeMap::new();
        for (u, targets) in &dag_out {
            for v in targets {
                dag_in.entry(v.clone()).or_default().push(u.clone());
            }
        }

        // Phase 3: Two-sided barycentric crossing reduction (integer x1000 arithmetic).
        for _sweep in 0..4 {
            // Forward sweep (1..layers.len())
            for layer_idx in 1..layers.len() {
                let prev_positions: BTreeMap<NodeKey, u64> = layers[layer_idx - 1]
                    .iter()
                    .enumerate()
                    .map(|(idx, k)| (k.clone(), idx as u64))
                    .collect();
                let current_layer = layers[layer_idx].clone();
                let mut scored: Vec<(u64, usize, NodeKey)> = current_layer
                    .into_iter()
                    .enumerate()
                    .map(|(cur_idx, key)| {
                        let preds: Vec<u64> = dag_in
                            .get(&key)
                            .into_iter()
                            .flatten()
                            .filter_map(|p| prev_positions.get(p).copied())
                            .collect();
                        let bary = if preds.is_empty() {
                            (cur_idx as u64).saturating_mul(1_000)
                        } else {
                            let sum: u64 = preds.iter().sum();
                            sum.saturating_mul(1_000) / (preds.len() as u64)
                        };
                        (bary, cur_idx, key)
                    })
                    .collect();
                scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
                layers[layer_idx] = scored.into_iter().map(|(_, _, k)| k).collect();
            }

            // Backward sweep
            if layers.len() >= 2 {
                for layer_idx in (0..layers.len() - 1).rev() {
                    let next_positions: BTreeMap<NodeKey, u64> = layers[layer_idx + 1]
                        .iter()
                        .enumerate()
                        .map(|(idx, k)| (k.clone(), idx as u64))
                        .collect();
                    let current_layer = layers[layer_idx].clone();
                    let mut scored: Vec<(u64, usize, NodeKey)> = current_layer
                        .into_iter()
                        .enumerate()
                        .map(|(cur_idx, key)| {
                            let succs: Vec<u64> = dag_out
                                .get(&key)
                                .into_iter()
                                .flatten()
                                .filter_map(|s| next_positions.get(s).copied())
                                .collect();
                            let bary = if succs.is_empty() {
                                (cur_idx as u64).saturating_mul(1_000)
                            } else {
                                let sum: u64 = succs.iter().sum();
                                sum.saturating_mul(1_000) / (succs.len() as u64)
                            };
                            (bary, cur_idx, key)
                        })
                        .collect();
                    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
                    layers[layer_idx] = scored.into_iter().map(|(_, _, k)| k).collect();
                }
            }
        }

        // Phase 4: Non-overlapping coordinate assignment centered vertically per layer.
        let max_rows = layers.iter().map(Vec::len).max().unwrap_or(1).max(1) as u32;
        let num_layers = layers.len().max(1) as u32;
        let width = MARGIN_X
            .saturating_mul(2)
            .saturating_add(num_layers.saturating_sub(1).saturating_mul(LAYER_STRIDE_X))
            .saturating_add(BOX_WIDTH)
            .max(960);
        let content_height = max_rows
            .saturating_sub(1)
            .saturating_mul(ROW_STRIDE_Y)
            .saturating_add(BOX_HEIGHT);
        let height = MARGIN_Y
            .saturating_mul(2)
            .saturating_add(content_height)
            .max(180);

        let mut placements = BTreeMap::new();
        for (layer_idx, layer) in layers.iter().enumerate() {
            let layer_rows = layer.len().max(1) as u32;
            let layer_height = layer_rows
                .saturating_sub(1)
                .saturating_mul(ROW_STRIDE_Y)
                .saturating_add(BOX_HEIGHT);
            let y_offset = MARGIN_Y.saturating_add(content_height.saturating_sub(layer_height) / 2);
            let x = MARGIN_X.saturating_add((layer_idx as u32).saturating_mul(LAYER_STRIDE_X));
            for (row_idx, key) in layer.iter().enumerate() {
                let y = y_offset.saturating_add((row_idx as u32).saturating_mul(ROW_STRIDE_Y));
                placements.insert(
                    key.clone(),
                    SugiyamaNodePlacement {
                        layer: layer_idx,
                        row: row_idx,
                        x,
                        y,
                        width: BOX_WIDTH,
                        height: BOX_HEIGHT,
                    },
                );
            }
        }

        SugiyamaLayout {
            width,
            height,
            layers,
            placements,
            reversed_edges,
        }
    }

    /// Deterministic layered Sugiyama SVG rendering of the catalog graph model.
    #[must_use]
    pub fn to_svg(&self) -> String {
        let layout = self.compute_sugiyama_layout();
        let width = layout.width;
        let height = layout.height;

        let mut svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" viewBox=\"0 0 {width} {height}\" data-layout=\"sugiyama\" data-layers=\"{}\">\n",
            layout.layers.len()
        );
        svg.push_str("  <title>Catalog lineage graph</title>\n");
        svg.push_str("  <defs>\n");
        svg.push_str("    <marker id=\"arrow-dependency\" markerWidth=\"10\" markerHeight=\"10\" refX=\"8\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L0,6 L9,3 z\" fill=\"#2563eb\"/></marker>\n");
        svg.push_str("    <marker id=\"arrow-contains\" markerWidth=\"10\" markerHeight=\"10\" refX=\"8\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L0,6 L9,3 z\" fill=\"#64748b\"/></marker>\n");
        svg.push_str("    <marker id=\"arrow-tag\" markerWidth=\"10\" markerHeight=\"10\" refX=\"8\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L0,6 L9,3 z\" fill=\"#0d9488\"/></marker>\n");
        svg.push_str("    <marker id=\"arrow-cycle\" markerWidth=\"10\" markerHeight=\"10\" refX=\"8\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L0,6 L9,3 z\" fill=\"#dc2626\"/></marker>\n");
        svg.push_str("  </defs>\n");
        svg.push_str("  <rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\n");

        for (edge_idx, edge) in self.sorted_edges().into_iter().enumerate() {
            let Some(src) = layout.placements.get(&edge.source) else {
                continue;
            };
            let Some(dst) = layout.placements.get(&edge.target) else {
                continue;
            };
            let is_cycle = layout.reversed_edges.contains(&edge_idx);
            let (stroke, dash, marker) = edge_svg_style(edge.kind, is_cycle);
            let dash_attr = if dash.is_empty() {
                String::new()
            } else {
                format!(" stroke-dasharray=\"{dash}\"")
            };
            let cycle_attr = if is_cycle { " data-cycle=\"true\"" } else { "" };
            let (path_d, label_x, label_y) = if !is_cycle && src.x < dst.x {
                let x1 = src.x.saturating_add(src.width);
                let y1 = src.y.saturating_add(src.height / 2);
                let x2 = dst.x;
                let y2 = dst.y.saturating_add(dst.height / 2);
                let dx = x2.saturating_sub(x1) / 2;
                let cx1 = x1.saturating_add(dx.max(24));
                let cx2 = x2.saturating_sub(dx.max(24));
                (
                    format!("M {x1} {y1} C {cx1} {y1}, {cx2} {y2}, {x2} {y2}"),
                    (x1 + x2) / 2,
                    y1.midpoint(y2).saturating_sub(6),
                )
            } else {
                // Feedback arc or intra-layer arc: curve cleanly above/below node boxes.
                let x1 = src.x.saturating_add(src.width / 2);
                let y1 = src.y;
                let x2 = dst.x.saturating_add(dst.width / 2);
                let y2 = dst.y;
                let arch_y = y1.min(y2).saturating_sub(36).max(12);
                (
                    format!("M {x1} {y1} C {x1} {arch_y}, {x2} {arch_y}, {x2} {y2}"),
                    x1.midpoint(x2),
                    arch_y.saturating_sub(4).max(10),
                )
            };
            let badge_text = match &edge.detail {
                Some(detail) => format!("{} ({detail})", edge.kind.as_str()),
                None => edge.kind.as_str().to_owned(),
            };
            svg.push_str(&format!(
                "  <g class=\"edge\" data-kind=\"{}\"{cycle_attr}><path d=\"{path_d}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"1.75\"{dash_attr} marker-end=\"url(#{marker})\"><title>{}</title></path><text x=\"{label_x}\" y=\"{label_y}\" text-anchor=\"middle\" font-family=\"Inter,Arial,sans-serif\" font-size=\"10\" fill=\"{stroke}\">{}</text></g>\n",
                escape_xml(edge.kind.as_str()),
                escape_xml(&badge_text),
                escape_xml(&truncate_label(&badge_text, 28))
            ));
        }

        for node in self.nodes.values() {
            let Some(p) = layout.placements.get(&node.key) else {
                continue;
            };
            svg.push_str(&format!(
                "  <g class=\"node\" data-key=\"{}\" data-kind=\"{}\" data-layer=\"{}\" data-row=\"{}\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"#334155\" stroke-width=\"1.25\"/><text x=\"{}\" y=\"{}\" font-family=\"Inter,Arial,sans-serif\" font-size=\"13\" fill=\"#0f172a\">{}</text></g>\n",
                escape_xml(&node.key),
                escape_xml(node.kind.as_str()),
                p.layer,
                p.row,
                p.x,
                p.y,
                p.width,
                p.height,
                node_fill(node.kind),
                p.x.saturating_add(12),
                p.y.saturating_add(27),
                escape_xml(&truncate_label(&node.label, 30))
            ));
        }
        svg.push_str("</svg>\n");
        svg
    }

    /// Build an fnx mirror and return parity evidence for a node.
    #[must_use]
    pub fn fnx_evidence_for(&self, node: &str) -> FnxAlgorithmEvidence {
        let graph = self.to_fnx_digraph();
        let mut ancestors = fnx_algorithms::ancestors(&graph, node)
            .into_iter()
            .collect::<Vec<_>>();
        let mut descendants = fnx_algorithms::descendants(&graph, node)
            .into_iter()
            .collect::<Vec<_>>();
        ancestors.sort();
        descendants.sort();
        FnxAlgorithmEvidence {
            node_count: graph.node_count(),
            edge_count: graph.edge_count(),
            ancestors,
            descendants,
        }
    }

    fn add_dataset(&mut self, dataset: &DatasetManifest) {
        let provenance = dataset.provenance.clone();
        let profile_key = profile_key(&dataset.profile);
        let database_key = database_key(&dataset.profile, &dataset.database);
        let schema_key = schema_key(&dataset.profile, &dataset.database, &dataset.schema);
        let object_key = object_key(
            &dataset.profile,
            &dataset.database,
            &dataset.schema,
            &dataset.object,
        );
        let dataset_key = dataset_key(&dataset.id);

        self.add_node(node(
            profile_key.clone(),
            CatalogNodeKind::Profile,
            format!("profile:{}", dataset.profile),
            None,
            &provenance,
        ));
        self.add_node(node(
            database_key.clone(),
            CatalogNodeKind::Database,
            format!("database:{}", dataset.database),
            Some(dataset.database.clone()),
            &provenance,
        ));
        self.add_node(node(
            schema_key.clone(),
            CatalogNodeKind::Schema,
            format!("schema:{}.{}", dataset.database, dataset.schema),
            Some(format!("{}.{}", dataset.database, dataset.schema)),
            &provenance,
        ));
        self.add_node(node(
            object_key.clone(),
            CatalogNodeKind::Object,
            format!(
                "{}:{}.{}.{}",
                dataset_kind_label(dataset.kind),
                dataset.database,
                dataset.schema,
                dataset.object
            ),
            Some(format!(
                "{}.{}.{}",
                dataset.database, dataset.schema, dataset.object
            )),
            &provenance,
        ));
        self.add_node(node(
            dataset_key.clone(),
            CatalogNodeKind::Dataset,
            format!("dataset:{}", dataset.id),
            Some(dataset.id.clone()),
            &provenance,
        ));

        self.add_edge(edge(
            &profile_key,
            CatalogEdgeKind::Contains,
            &database_key,
            None,
            &provenance,
        ));
        self.add_edge(edge(
            &database_key,
            CatalogEdgeKind::Contains,
            &schema_key,
            None,
            &provenance,
        ));
        self.add_edge(edge(
            &schema_key,
            CatalogEdgeKind::Contains,
            &object_key,
            None,
            &provenance,
        ));
        self.add_edge(edge(
            &dataset_key,
            CatalogEdgeKind::DatasetObject,
            &object_key,
            None,
            &provenance,
        ));
    }

    fn add_column(
        &mut self,
        profile: &str,
        column: &ColumnCatalogEntry,
        snapshot_provenance: &Provenance,
    ) {
        let provenance = column
            .provenance
            .as_ref()
            .unwrap_or(snapshot_provenance)
            .clone();
        let object_key = object_key(profile, &column.database, &column.schema, &column.object);
        let column_key = column_key(
            profile,
            &column.database,
            &column.schema,
            &column.object,
            &column.column,
        );
        self.add_node(node(
            column_key.clone(),
            CatalogNodeKind::Column,
            format!("column:{}", column.column),
            Some(format!(
                "{}.{}.{}.{}",
                column.database, column.schema, column.object, column.column
            )),
            &provenance,
        ));
        self.add_edge(edge(
            &object_key,
            CatalogEdgeKind::Contains,
            &column_key,
            None,
            &provenance,
        ));
    }

    fn add_dataset_edges(&mut self, dataset: &DatasetManifest) {
        let dataset_key = dataset_key(&dataset.id);
        let object_key = object_key(
            &dataset.profile,
            &dataset.database,
            &dataset.schema,
            &dataset.object,
        );
        for field in &dataset.fields {
            let column_key = column_key(
                &dataset.profile,
                &dataset.database,
                &dataset.schema,
                &dataset.object,
                &field.column,
            );
            if !self.nodes.contains_key(&column_key) {
                self.add_dataset_field_column_node(dataset, field, &column_key);
                self.add_edge(edge(
                    &object_key,
                    CatalogEdgeKind::Contains,
                    &column_key,
                    None,
                    &dataset.provenance,
                ));
            }
            self.add_edge(edge(
                &dataset_key,
                CatalogEdgeKind::FieldColumn,
                &column_key,
                Some(field_role_label(field.role).to_owned()),
                &dataset.provenance,
            ));
        }
    }

    /// Stages, file formats, relations and tags from the snapshot's relation
    /// pass. Objects a relation names outside the scanned scope (a view's
    /// source in another schema, say) get their own nodes.
    fn add_relations(&mut self, profile: &str, snapshot: &CatalogSnapshot) {
        let provenance = &snapshot.provenance;
        for stage in &snapshot.stages {
            self.ensure_named(profile, &stage.stage, CatalogNodeKind::Stage, provenance);
        }
        for file_format in &snapshot.file_formats {
            self.ensure_named(
                profile,
                &file_format.file_format,
                CatalogNodeKind::FileFormat,
                provenance,
            );
        }
        for relation in &snapshot.relations {
            let provenance = match relation {
                CatalogRelation::ForeignKey { from, .. } => {
                    foreign_key_provenance(snapshot, profile, from)
                }
                _ => provenance,
            };
            let (source, kind, target, detail) = match relation {
                CatalogRelation::ViewDependsOn {
                    view,
                    source,
                    source_type,
                } => (
                    self.ensure_object(profile, view, provenance),
                    CatalogEdgeKind::ViewDependsOn,
                    self.ensure_object(profile, source, provenance),
                    source_type.as_deref().map(str::to_ascii_lowercase),
                ),
                CatalogRelation::ForeignKey {
                    from,
                    to,
                    constraint,
                } => (
                    self.ensure_object(profile, from, provenance),
                    CatalogEdgeKind::ForeignKey,
                    self.ensure_object(profile, to, provenance),
                    Some(constraint.clone()),
                ),
                CatalogRelation::UsesStage { object, stage } => (
                    self.ensure_object(profile, object, provenance),
                    CatalogEdgeKind::UsesStage,
                    self.ensure_named(profile, stage, CatalogNodeKind::Stage, provenance),
                    None,
                ),
                CatalogRelation::UsesFileFormat {
                    object,
                    file_format,
                } => (
                    self.ensure_object(profile, object, provenance),
                    CatalogEdgeKind::UsesFileFormat,
                    self.ensure_named(
                        profile,
                        file_format,
                        CatalogNodeKind::FileFormat,
                        provenance,
                    ),
                    None,
                ),
                CatalogRelation::StageUsesFileFormat { stage, file_format } => (
                    self.ensure_named(profile, stage, CatalogNodeKind::Stage, provenance),
                    CatalogEdgeKind::UsesFileFormat,
                    self.ensure_named(
                        profile,
                        file_format,
                        CatalogNodeKind::FileFormat,
                        provenance,
                    ),
                    None,
                ),
            };
            self.add_edge(edge(&source, kind, &target, detail, provenance));
        }
        // Imported keys identify exact columns, including references outside
        // the scanned database. Inventory completeness proves absence, not
        // whether an observed mapping exists: retain these positive facts even
        // when another relation source was skipped, failed, or truncated.
        let mut foreign_keys = snapshot.foreign_keys.iter().collect::<Vec<_>>();
        foreign_keys.sort_unstable();
        for key in foreign_keys {
            let provenance = foreign_key_provenance(snapshot, profile, &key.from);
            let source = self.ensure_object(profile, &key.from, provenance);
            let target = self.ensure_object(profile, &key.to, provenance);
            self.add_edge(edge(
                &source,
                CatalogEdgeKind::ForeignKey,
                &target,
                Some(key.constraint.clone()),
                provenance,
            ));
            for (position, pair) in key.columns.iter().enumerate() {
                let source = self.ensure_column(profile, &key.from, &pair.from_column, provenance);
                let target = self.ensure_column(profile, &key.to, &pair.to_column, provenance);
                self.add_edge(edge(
                    &source,
                    CatalogEdgeKind::ForeignKey,
                    &target,
                    Some(format!(
                        "{} [{}/{}]",
                        key.constraint,
                        position + 1,
                        key.columns.len()
                    )),
                    provenance,
                ));
            }
        }
        for tag in &snapshot.tags {
            let tag_node = tag_key(profile, &tag.tag);
            self.ensure_node(node(
                tag_node.clone(),
                CatalogNodeKind::Tag,
                format!("tag:{}", tag.tag.qualified()),
                Some(tag.tag.qualified()),
                provenance,
            ));
            let object = self.ensure_object(profile, &tag.object, provenance);
            let tagged = match &tag.column {
                Some(column) => {
                    let key = column_key(
                        profile,
                        &tag.object.database,
                        &tag.object.schema,
                        &tag.object.name,
                        column,
                    );
                    self.ensure_node(node(
                        key.clone(),
                        CatalogNodeKind::Column,
                        format!("column:{column}"),
                        Some(format!("{}.{column}", tag.object.qualified())),
                        provenance,
                    ));
                    self.add_edge(edge(
                        &object,
                        CatalogEdgeKind::Contains,
                        &key,
                        None,
                        provenance,
                    ));
                    key
                }
                None => object,
            };
            self.add_edge(edge(
                &tagged,
                CatalogEdgeKind::Tagged,
                &tag_node,
                tag.value.clone(),
                provenance,
            ));
        }
    }

    /// The node for `object`, adding it (and its database/schema chain) when
    /// the snapshot has no dataset for it.
    fn ensure_object(
        &mut self,
        profile: &str,
        object: &ObjectRef,
        provenance: &Provenance,
    ) -> NodeKey {
        let key = object_key(profile, &object.database, &object.schema, &object.name);
        if !self.nodes.contains_key(&key) {
            let schema = self.ensure_schema(profile, object, provenance);
            self.add_node(node(
                key.clone(),
                CatalogNodeKind::Object,
                format!("object:{}", object.qualified()),
                Some(object.qualified()),
                provenance,
            ));
            self.add_edge(edge(
                &schema,
                CatalogEdgeKind::Contains,
                &key,
                None,
                provenance,
            ));
        }
        key
    }

    /// An exact column named by relation evidence. Preserve any discovered
    /// column node and its provenance; an external endpoint gets only its
    /// observed identity and containment, without inferred type or role facts.
    fn ensure_column(
        &mut self,
        profile: &str,
        object: &ObjectRef,
        column: &str,
        provenance: &Provenance,
    ) -> NodeKey {
        let owner = self.ensure_object(profile, object, provenance);
        let key = column_key(
            profile,
            &object.database,
            &object.schema,
            &object.name,
            column,
        );
        self.ensure_node(node(
            key.clone(),
            CatalogNodeKind::Column,
            format!("column:{column}"),
            Some(format!("{}.{column}", object.qualified())),
            provenance,
        ));
        self.add_edge(edge(
            &owner,
            CatalogEdgeKind::Contains,
            &key,
            None,
            provenance,
        ));
        key
    }

    /// The node for a named stage or file format, contained by its schema.
    fn ensure_named(
        &mut self,
        profile: &str,
        named: &ObjectRef,
        kind: CatalogNodeKind,
        provenance: &Provenance,
    ) -> NodeKey {
        let schema = self.ensure_schema(profile, named, provenance);
        let key = format!("{schema}/{}:{}", kind.as_str(), key_component(&named.name));
        if !self.nodes.contains_key(&key) {
            self.add_node(node(
                key.clone(),
                kind,
                format!("{}:{}", kind.as_str(), named.qualified()),
                Some(named.qualified()),
                provenance,
            ));
            self.add_edge(edge(
                &schema,
                CatalogEdgeKind::Contains,
                &key,
                None,
                provenance,
            ));
        }
        key
    }

    fn ensure_schema(
        &mut self,
        profile: &str,
        object: &ObjectRef,
        provenance: &Provenance,
    ) -> NodeKey {
        let profile_key = profile_key(profile);
        let database_key = database_key(profile, &object.database);
        let schema_key = schema_key(profile, &object.database, &object.schema);
        self.ensure_node(node(
            profile_key.clone(),
            CatalogNodeKind::Profile,
            format!("profile:{profile}"),
            None,
            provenance,
        ));
        self.ensure_node(node(
            database_key.clone(),
            CatalogNodeKind::Database,
            format!("database:{}", object.database),
            Some(object.database.clone()),
            provenance,
        ));
        self.ensure_node(node(
            schema_key.clone(),
            CatalogNodeKind::Schema,
            format!("schema:{}.{}", object.database, object.schema),
            Some(format!("{}.{}", object.database, object.schema)),
            provenance,
        ));
        self.add_edge(edge(
            &profile_key,
            CatalogEdgeKind::Contains,
            &database_key,
            None,
            provenance,
        ));
        self.add_edge(edge(
            &database_key,
            CatalogEdgeKind::Contains,
            &schema_key,
            None,
            provenance,
        ));
        schema_key
    }

    /// Insert `node` unless its key is already present.
    fn ensure_node(&mut self, node: CatalogNode) {
        if !self.nodes.contains_key(&node.key) {
            self.add_node(node);
        }
    }

    fn add_dataset_field_column_node(
        &mut self,
        dataset: &DatasetManifest,
        field: &DatasetField,
        column_key: &str,
    ) {
        self.add_node(node(
            column_key.to_owned(),
            CatalogNodeKind::Column,
            format!("column:{}", field.column),
            Some(format!(
                "{}.{}.{}.{}",
                dataset.database, dataset.schema, dataset.object, field.column
            )),
            &dataset.provenance,
        ));
    }

    fn sorted_edges(&self) -> Vec<&CatalogEdge> {
        let mut edges = self.edges.iter().collect::<Vec<_>>();
        edges.sort_by_key(|edge| {
            (
                edge.source.clone(),
                edge.kind,
                edge.target.clone(),
                edge.detail.clone(),
            )
        });
        edges
    }

    fn walk(&self, node: &str, direction: Direction) -> Vec<NodeKey> {
        if !self.nodes.contains_key(node) {
            return Vec::new();
        }
        let mut queue = VecDeque::from([node.to_owned()]);
        let mut seen = BTreeSet::<NodeKey>::from([node.to_owned()]);
        let mut result = BTreeSet::<NodeKey>::new();
        while let Some(current) = queue.pop_front() {
            for next in self.neighbors(&current, direction) {
                if seen.insert(next.clone()) {
                    result.insert(next.clone());
                    queue.push_back(next);
                }
            }
        }
        result.into_iter().collect()
    }

    fn neighbors(&self, node: &str, direction: Direction) -> Vec<NodeKey> {
        let indexes = match direction {
            Direction::Outgoing => self.outgoing.get(node),
            Direction::Incoming => self.incoming.get(node),
        };
        indexes
            .into_iter()
            .flat_map(|set| set.iter())
            .filter_map(|index| self.edges.get(*index))
            .map(|edge| match direction {
                Direction::Outgoing => edge.target.clone(),
                Direction::Incoming => edge.source.clone(),
            })
            .collect()
    }

    fn neighbors_both(&self, node: &str) -> Vec<(NodeKey, bool)> {
        let mut related = Vec::new();
        related.extend(
            self.neighbors(node, Direction::Incoming)
                .into_iter()
                .map(|neighbor| (neighbor, true)),
        );
        related.extend(
            self.neighbors(node, Direction::Outgoing)
                .into_iter()
                .map(|neighbor| (neighbor, false)),
        );
        related.sort();
        related
    }

    fn to_fnx_digraph(&self) -> DiGraph {
        let mut graph = DiGraph::strict();
        for key in self.nodes.keys() {
            graph.add_node(key.clone());
        }
        for edge in self.sorted_edges() {
            let _ = graph.add_edge(edge.source.clone(), edge.target.clone());
        }
        graph
    }

    fn rebuild_indexes(&mut self) {
        self.outgoing.clear();
        self.incoming.clear();
        self.edge_keys.clear();
        for key in self.nodes.keys() {
            self.outgoing.entry(key.clone()).or_default();
            self.incoming.entry(key.clone()).or_default();
        }

        let mut rebuilt_edges = Vec::with_capacity(self.edges.len());
        for edge in self.edges.drain(..) {
            let edge_key = (
                edge.source.clone(),
                edge.kind,
                edge.target.clone(),
                edge.detail.clone(),
            );
            if !self.edge_keys.insert(edge_key) {
                continue;
            }
            let index = rebuilt_edges.len();
            self.outgoing
                .entry(edge.source.clone())
                .or_default()
                .insert(index);
            self.incoming
                .entry(edge.target.clone())
                .or_default()
                .insert(index);
            rebuilt_edges.push(edge);
        }
        self.edges = rebuilt_edges;
    }
}

impl Default for CatalogGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Incoming,
    Outgoing,
}

/// Build a typed graph from a catalog snapshot.
#[must_use]
pub fn graph_from_snapshot(snapshot: &CatalogSnapshot) -> CatalogGraph {
    CatalogGraph::from_snapshot(snapshot)
}

/// Stable profile node key.
#[must_use]
pub fn profile_key(profile: &str) -> NodeKey {
    format!("profile:{}", key_component(profile))
}

/// Stable database node key.
#[must_use]
pub fn database_key(profile: &str, database: &str) -> NodeKey {
    format!("{}/db:{}", profile_key(profile), key_component(database))
}

/// Stable schema node key.
#[must_use]
pub fn schema_key(profile: &str, database: &str, schema: &str) -> NodeKey {
    format!(
        "{}/schema:{}",
        database_key(profile, database),
        key_component(schema)
    )
}

/// Stable object node key.
#[must_use]
pub fn object_key(profile: &str, database: &str, schema: &str, object: &str) -> NodeKey {
    format!(
        "{}/object:{}",
        schema_key(profile, database, schema),
        key_component(object)
    )
}

/// Stable column node key.
#[must_use]
pub fn column_key(
    profile: &str,
    database: &str,
    schema: &str,
    object: &str,
    column: &str,
) -> NodeKey {
    format!(
        "{}/column:{}",
        object_key(profile, database, schema, object),
        key_component(column)
    )
}

/// Stable dataset node key.
#[must_use]
pub fn dataset_key(dataset_id: &str) -> NodeKey {
    format!("dataset:{}", key_component(dataset_id))
}

/// Stable tag node key.
#[must_use]
pub fn tag_key(profile: &str, tag: &ObjectRef) -> NodeKey {
    let component = |value: &str| key_component(value).replace('.', "%2E");
    format!(
        "{}/tag:{}.{}.{}",
        profile_key(profile),
        component(&tag.database),
        component(&tag.schema),
        component(&tag.name)
    )
}

/// Escape separators inside exact identifiers, preserving existing keys for
/// ordinary names. A quoted object named `T/column:C` is not column C of T;
/// escaping percent itself keeps a literal `%2F` distinct from an escaped slash.
fn key_component(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '%' => escaped.push_str("%25"),
            '/' => escaped.push_str("%2F"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Composed inventory may keep an owner's earlier scan while its envelope
/// describes a later scope. Attribute the owner's imported keys to that scan.
fn foreign_key_provenance<'a>(
    snapshot: &'a CatalogSnapshot,
    profile: &str,
    owner: &ObjectRef,
) -> &'a Provenance {
    snapshot
        .datasets
        .iter()
        .find(|dataset| {
            dataset.profile == profile
                && dataset.database == owner.database
                && dataset.schema == owner.schema
                && dataset.object == owner.name
        })
        .map_or(&snapshot.provenance, |dataset| &dataset.provenance)
}

fn node(
    key: NodeKey,
    kind: CatalogNodeKind,
    label: String,
    qualified_name: Option<String>,
    provenance: &Provenance,
) -> CatalogNode {
    CatalogNode {
        key,
        kind,
        label,
        qualified_name,
        provenance: provenance.clone(),
        redactions_applied: provenance.redactions_applied.clone(),
    }
}

fn edge(
    source: &str,
    kind: CatalogEdgeKind,
    target: &str,
    detail: Option<String>,
    provenance: &Provenance,
) -> CatalogEdge {
    CatalogEdge {
        source: source.to_owned(),
        target: target.to_owned(),
        kind,
        detail,
        provenance: provenance.clone(),
        redactions_applied: provenance.redactions_applied.clone(),
    }
}

fn dataset_kind_label(kind: DatasetKind) -> &'static str {
    match kind {
        DatasetKind::Table => "table",
        DatasetKind::View => "view",
        DatasetKind::MaterializedView => "materialized_view",
        DatasetKind::ExternalTable => "external_table",
    }
}

fn field_role_label(role: FieldRole) -> &'static str {
    match role {
        FieldRole::EntityKey => "entity_key",
        FieldRole::TimeIndex => "time_index",
        FieldRole::KnownAt => "known_at",
        FieldRole::Feature => "feature",
        FieldRole::Label => "label",
        FieldRole::Metadata => "metadata",
    }
}

fn mermaid_node_id(key: &str) -> String {
    let mut id = String::from("n_");
    for character in key.chars() {
        if character.is_ascii_alphanumeric() {
            id.push(character.to_ascii_lowercase());
        } else {
            id.push('_');
        }
    }
    id.push('_');
    id.push_str(&stable_hex(key));
    id
}

fn stable_hex(value: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Escape a label for Mermaid `["..."]` node text and `-->|...|` edge labels.
///
/// Mermaid does **not** honor C-style backslash escapes inside quoted labels;
/// the supported way to carry reserved characters is the HTML entity form,
/// because Mermaid renders the label as HTML. A raw `"` closes the `["..."]`
/// quoting early, and a raw `[`/`]`/`{`/`}`/`(`/`)`/`|` can break the node or
/// inject additional flowchart syntax — and catalog-derived names (legally
/// quoted Snowflake identifiers) can contain any of these. Encode them all as
/// HTML entities, neutralize `&`/`<`/`>` against HTML injection in the rendered
/// SVG, and collapse every line separator (`\n`, `\r`, U+2028, U+2029) to a
/// space so a label always stays on one line.
fn escape_mermaid_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '"' => escaped.push_str("&quot;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '[' => escaped.push_str("&#91;"),
            ']' => escaped.push_str("&#93;"),
            '{' => escaped.push_str("&#123;"),
            '}' => escaped.push_str("&#125;"),
            '(' => escaped.push_str("&#40;"),
            ')' => escaped.push_str("&#41;"),
            '|' => escaped.push_str("&#124;"),
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => escaped.push(' '),
            control if control.is_control() => escaped.push(visible_control(control)),
            other => escaped.push(other),
        }
    }
    escaped
}

/// XML text: the five markup characters as entities, and every control
/// character (most are illegal in XML 1.0, and all of them can drive the
/// terminal that prints the SVG) as its visible symbol.
fn escape_xml(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            control if control.is_control() => escaped.push(visible_control(control)),
            other => escaped.push(other),
        }
    }
    escaped
}

/// A control character as its Unicode "Control Pictures" symbol (NUL -> U+2400,
/// ESC -> U+241B, DEL -> U+2421), or U+FFFD for the C1 range: catalog names are
/// data, and a printed diagram must never carry a terminal escape
/// (reality-check bead oj0.42).
fn visible_control(control: char) -> char {
    match u32::from(control) {
        code @ 0x00..=0x1F => char::from_u32(0x2400 + code).unwrap_or('\u{FFFD}'),
        0x7F => '\u{2421}',
        _ => '\u{FFFD}',
    }
}

fn truncate_label(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    if max_chars <= 3 {
        return value.chars().take(max_chars).collect();
    }
    let keep = max_chars.saturating_sub(3);
    let mut output = value.chars().take(keep).collect::<String>();
    output.push_str("...");
    output
}

/// Placed node coordinates and topological rank in a [`SugiyamaLayout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SugiyamaNodePlacement {
    /// Zero-based topological layer index (left to right).
    pub layer: usize,
    /// Zero-based vertical rank within `layer` after barycentric crossing reduction.
    pub row: usize,
    /// Top-left X coordinate in SVG user units.
    pub x: u32,
    /// Top-left Y coordinate in SVG user units.
    pub y: u32,
    /// Box width in SVG user units.
    pub width: u32,
    /// Box height in SVG user units.
    pub height: u32,
}

/// Deterministic Sugiyama layered DAG layout computed for a [`CatalogGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SugiyamaLayout {
    /// Total SVG viewport width.
    pub width: u32,
    /// Total SVG viewport height.
    pub height: u32,
    /// Ordered node keys per topological layer (`0..layers.len()`).
    pub layers: Vec<Vec<NodeKey>>,
    /// Per-node coordinates and layer/row assignments.
    pub placements: BTreeMap<NodeKey, SugiyamaNodePlacement>,
    /// Indices into `sorted_edges()` that were reversed during feedback-arc cycle breaking.
    pub reversed_edges: BTreeSet<usize>,
}

const fn kind_tier(kind: CatalogNodeKind) -> u8 {
    match kind {
        CatalogNodeKind::Profile => 0,
        CatalogNodeKind::Database => 1,
        CatalogNodeKind::Schema => 2,
        CatalogNodeKind::Dataset => 3,
        CatalogNodeKind::Object => 4,
        CatalogNodeKind::Stage | CatalogNodeKind::FileFormat => 5,
        CatalogNodeKind::Column => 6,
        CatalogNodeKind::Tag => 7,
    }
}

const fn edge_svg_style(
    kind: CatalogEdgeKind,
    is_cycle: bool,
) -> (&'static str, &'static str, &'static str) {
    if is_cycle {
        return ("#dc2626", "6,3", "arrow-cycle");
    }
    match kind {
        CatalogEdgeKind::Contains => ("#64748b", "3,3", "arrow-contains"),
        CatalogEdgeKind::Tagged => ("#0d9488", "4,2", "arrow-tag"),
        CatalogEdgeKind::ForeignKey
        | CatalogEdgeKind::ViewDependsOn
        | CatalogEdgeKind::LineageReads => ("#2563eb", "", "arrow-dependency"),
        CatalogEdgeKind::UsesStage | CatalogEdgeKind::UsesFileFormat => {
            ("#7c3aed", "5,2", "arrow-dependency")
        }
        CatalogEdgeKind::DatasetObject | CatalogEdgeKind::FieldColumn => {
            ("#475569", "", "arrow-contains")
        }
    }
}

fn node_fill(kind: CatalogNodeKind) -> &'static str {
    match kind {
        CatalogNodeKind::Profile => "#e0f2fe",
        CatalogNodeKind::Database => "#dcfce7",
        CatalogNodeKind::Schema => "#fef9c3",
        CatalogNodeKind::Object => "#fae8ff",
        CatalogNodeKind::Column => "#f1f5f9",
        CatalogNodeKind::Stage => "#ffedd5",
        CatalogNodeKind::FileFormat => "#ede9fe",
        CatalogNodeKind::Dataset => "#fee2e2",
        CatalogNodeKind::Tag => "#ccfbf1",
    }
}

/// Convenient re-exports for callers and tests.
pub mod prelude {
    pub use crate::{
        CatalogEdge, CatalogEdgeKind, CatalogGraph, CatalogNode, CatalogNodeKind,
        FnxAlgorithmEvidence, LineageDirection, LineageStep, RelatedNode, SugiyamaLayout,
        SugiyamaNodePlacement, VERSION, column_key, database_key, dataset_key, graph_from_snapshot,
        object_key, profile_key, schema_key, tag_key,
    };
}

#[cfg(test)]
mod tests {
    use franken_snowflake_catalog::model::{
        DataSourceClass, DatasetField, DtypeClass, FileFormatEntry, ProvenanceSource, RightsClass,
        RoleConfidence, StageEntry, TagAssignment,
    };

    use super::*;

    fn provenance() -> Provenance {
        Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: "catalog-snapshot-fixture-events-v1".to_owned(),
            discovered_at: "2026-06-25T00:00:00Z".to_owned(),
            profile_fingerprint: "profile-fp-demo".to_owned(),
            object_fingerprint: "snowflake-scope:ANALYTICS.PUBLIC.EVENTS_DAILY".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: "trace-fixture".to_owned(),
            redactions_applied: vec!["profile_host".to_owned()],
        }
    }

    fn fixture_snapshot() -> CatalogSnapshot {
        let provenance = provenance();
        let dataset = DatasetManifest {
            id: "events_daily".to_owned(),
            profile: "demo".to_owned(),
            database: "ANALYTICS".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS_DAILY".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 1_000,
            max_rows_without_export: 50_000,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance: provenance.clone(),
            fields: vec![
                DatasetField {
                    column: "EVENT_DATE".to_owned(),
                    role: FieldRole::TimeIndex,
                    dtype: DtypeClass::Date,
                    required: true,
                    role_confidence: RoleConfidence::Confirmed,
                },
                DatasetField {
                    column: "ENTITY_ID".to_owned(),
                    role: FieldRole::EntityKey,
                    dtype: DtypeClass::String,
                    required: true,
                    role_confidence: RoleConfidence::Confirmed,
                },
                DatasetField {
                    column: "VALUE".to_owned(),
                    role: FieldRole::Feature,
                    dtype: DtypeClass::Number,
                    required: false,
                    role_confidence: RoleConfidence::Inferred,
                },
            ],
        };
        let columns = dataset
            .fields
            .iter()
            .enumerate()
            .map(|(index, field)| ColumnCatalogEntry {
                dataset_id: dataset.id.clone(),
                database: dataset.database.clone(),
                schema: dataset.schema.clone(),
                object: dataset.object.clone(),
                column: field.column.clone(),
                ordinal: (index + 1) as u32,
                snowflake_type: field.dtype.sql_api_type_token().to_owned(),
                dtype_class: field.dtype,
                nullable: !field.required,
                precision: None,
                scale: None,
                length: None,
                aliases: Vec::new(),
                comment: None,
                tags: Vec::new(),
                provenance: Some(provenance.clone()),
            })
            .collect::<Vec<_>>();
        CatalogSnapshot {
            datasets: vec![dataset],
            columns,
            ..CatalogSnapshot::empty(provenance)
        }
    }

    fn analytics(name: &str) -> ObjectRef {
        ObjectRef::new("ANALYTICS", "PUBLIC", name)
    }

    /// The fixture plus a relation pass: V_DAILY reads EVENTS_DAILY, whose
    /// foreign key references ENTITIES (outside the datasets); EXT reads
    /// stage RAW with format PARQUET_FMT; ENTITY_ID carries a PII tag.
    fn related_snapshot() -> CatalogSnapshot {
        let mut snapshot = fixture_snapshot();
        snapshot.relations_discovered = true;
        snapshot.relations = vec![
            CatalogRelation::ViewDependsOn {
                view: analytics("V_DAILY"),
                source: analytics("EVENTS_DAILY"),
                source_type: Some("TABLE".to_owned()),
            },
            CatalogRelation::ForeignKey {
                from: analytics("EVENTS_DAILY"),
                to: analytics("ENTITIES"),
                constraint: "FK_EVENTS_ENTITY".to_owned(),
            },
            CatalogRelation::UsesStage {
                object: analytics("EXT"),
                stage: analytics("RAW"),
            },
            CatalogRelation::UsesFileFormat {
                object: analytics("EXT"),
                file_format: analytics("PARQUET_FMT"),
            },
        ];
        snapshot.stages = vec![StageEntry {
            stage: analytics("RAW"),
            stage_type: Some("External Named".to_owned()),
            url: Some("s3://bucket/raw/".to_owned()),
            region: None,
            comment: None,
        }];
        snapshot.file_formats = vec![FileFormatEntry {
            file_format: analytics("PARQUET_FMT"),
            format_type: Some("PARQUET".to_owned()),
            comment: None,
        }];
        snapshot.tags = vec![TagAssignment {
            tag: ObjectRef::new("GOV", "TAGS", "PII"),
            value: Some("id".to_owned()),
            object: analytics("EVENTS_DAILY"),
            column: Some("ENTITY_ID".to_owned()),
        }];
        snapshot
    }

    #[test]
    fn relations_become_typed_edges_and_lineage_follows_only_dependencies() {
        let graph = CatalogGraph::from_snapshot(&related_snapshot());
        let events = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY");
        let view = object_key("demo", "ANALYTICS", "PUBLIC", "V_DAILY");
        let entities = object_key("demo", "ANALYTICS", "PUBLIC", "ENTITIES");
        let ext = object_key("demo", "ANALYTICS", "PUBLIC", "EXT");
        let schema = schema_key("demo", "ANALYTICS", "PUBLIC");
        let stage = format!("{schema}/stage:RAW");
        let format = format!("{schema}/file_format:PARQUET_FMT");
        let tag = tag_key("demo", &ObjectRef::new("GOV", "TAGS", "PII"));
        let has = |source: &str, kind, target: &str| {
            graph
                .edges
                .iter()
                .any(|edge| edge.source == source && edge.kind == kind && edge.target == target)
        };
        assert!(has(&view, CatalogEdgeKind::ViewDependsOn, &events));
        assert!(has(&events, CatalogEdgeKind::ForeignKey, &entities));
        assert!(has(&ext, CatalogEdgeKind::UsesStage, &stage));
        assert!(has(&ext, CatalogEdgeKind::UsesFileFormat, &format));
        assert!(has(&schema, CatalogEdgeKind::Contains, &stage));
        assert!(has(
            &column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "ENTITY_ID"),
            CatalogEdgeKind::Tagged,
            &tag
        ));
        // Objects outside the datasets still get proper nodes.
        assert_eq!(
            graph
                .nodes
                .get(&entities)
                .and_then(|node| node.qualified_name.clone()),
            Some("ANALYTICS.PUBLIC.ENTITIES".to_owned())
        );

        let upstream = graph.lineage(&view, LineageDirection::Upstream);
        let reached: Vec<(&str, usize, CatalogEdgeKind)> = upstream
            .iter()
            .map(|step| (step.node.as_str(), step.depth, step.via))
            .collect();
        assert_eq!(
            reached,
            vec![
                (events.as_str(), 1, CatalogEdgeKind::ViewDependsOn),
                (entities.as_str(), 2, CatalogEdgeKind::ForeignKey),
            ],
            "containment (columns, schema) is not lineage"
        );
        let downstream: Vec<String> = graph
            .lineage(&events, LineageDirection::Downstream)
            .into_iter()
            .map(|step| step.node)
            .collect();
        assert_eq!(downstream, vec![dataset_key("events_daily"), view.clone()]);
        // A leaf has no upstream; an unknown node has no lineage at all.
        assert!(
            graph
                .lineage(&entities, LineageDirection::Upstream)
                .is_empty()
        );
        assert!(
            graph
                .lineage("nope", LineageDirection::Downstream)
                .is_empty()
        );
        // The tag relates back to the column it is set on.
        assert!(
            graph
                .what_relates_to(&tag, 1)
                .iter()
                .any(|related| related.node
                    == column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "ENTITY_ID"))
        );
        assert_eq!(graph.cycles(), Vec::<Vec<String>>::new());
        let mermaid = graph.to_mermaid();
        assert!(mermaid.contains("-->|view_depends_on table|"), "{mermaid}");
        assert!(
            mermaid.contains("-->|foreign_key FK_EVENTS_ENTITY|"),
            "{mermaid}"
        );
    }

    #[test]
    fn a_view_dependency_cycle_is_reported() {
        let mut snapshot = related_snapshot();
        snapshot.relations.push(CatalogRelation::ViewDependsOn {
            view: analytics("EVENTS_DAILY"),
            source: analytics("V_DAILY"),
            source_type: Some("VIEW".to_owned()),
        });
        let graph = CatalogGraph::from_snapshot(&snapshot);
        assert_eq!(
            graph.cycles(),
            vec![vec![
                object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY"),
                object_key("demo", "ANALYTICS", "PUBLIC", "V_DAILY"),
            ]]
        );
    }

    #[test]
    fn builds_catalog_graph_from_snapshot() {
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        assert_eq!(graph.node_count(), 8);
        assert_eq!(graph.edge_count(), 10);
        assert!(graph.reachable(
            &dataset_key("events_daily"),
            &object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY")
        ));
        assert!(graph.reachable(
            &profile_key("demo"),
            &column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "VALUE")
        ));
        assert_eq!(
            graph.ancestors(&column_key(
                "demo",
                "ANALYTICS",
                "PUBLIC",
                "EVENTS_DAILY",
                "VALUE"
            )),
            // `ancestors()` returns deterministic key-sorted order (`walk` collects
            // into a `BTreeSet<NodeKey>`), so the expected vec must be ordered by
            // node-key string, not by constructor name.
            vec![
                dataset_key("events_daily"),
                profile_key("demo"),
                database_key("demo", "ANALYTICS"),
                schema_key("demo", "ANALYTICS", "PUBLIC"),
                object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY"),
            ]
        );
        assert_eq!(graph.cycles(), Vec::<Vec<String>>::new());
    }

    #[test]
    fn quoted_object_names_cannot_replace_another_objects_column() {
        let mut snapshot = fixture_snapshot();
        let mut other = snapshot.datasets[0].clone();
        other.id = "shadow_table".to_owned();
        other.object = "EVENTS_DAILY/column:VALUE".to_owned();
        other.fields.clear();
        snapshot.datasets.push(other);
        snapshot.relations.push(CatalogRelation::ViewDependsOn {
            view: analytics("V_SHADOW"),
            source: analytics("EVENTS_DAILY/column:VALUE"),
            source_type: Some("TABLE".to_owned()),
        });

        let graph = CatalogGraph::from_snapshot(&snapshot);
        let value = column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "VALUE");
        let other = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY/column:VALUE");
        assert_ne!(value, other);
        assert_eq!(graph.nodes[&value].kind, CatalogNodeKind::Column);
        assert_eq!(graph.nodes[&other].kind, CatalogNodeKind::Object);
        assert_eq!(
            graph.nodes[&other].qualified_name.as_deref(),
            Some("ANALYTICS.PUBLIC.EVENTS_DAILY/column:VALUE")
        );
        assert!(!graph.reachable(&dataset_key("shadow_table"), &value));
        let upstream = graph.lineage(
            &object_key("demo", "ANALYTICS", "PUBLIC", "V_SHADOW"),
            LineageDirection::Upstream,
        );
        assert_eq!(upstream.len(), 1);
        assert_eq!(upstream[0].node, other);
        assert_eq!(upstream[0].via, CatalogEdgeKind::ViewDependsOn);
    }

    #[test]
    fn graph_key_components_preserve_boundaries_and_literal_escapes() {
        for (left, right) in [
            (
                database_key("demo/db:A", "B"),
                database_key("demo", "A/db:B"),
            ),
            (
                schema_key("demo", "A/schema:B", "C"),
                schema_key("demo", "A", "B/schema:C"),
            ),
            (
                object_key("demo", "DB", "A/object:B", "C"),
                object_key("demo", "DB", "A", "B/object:C"),
            ),
            (
                column_key("demo", "DB", "PUBLIC", "A/column:B", "C"),
                column_key("demo", "DB", "PUBLIC", "A", "B/column:C"),
            ),
            (
                object_key("demo", "DB", "PUBLIC", "A/B"),
                object_key("demo", "DB", "PUBLIC", "A%2FB"),
            ),
            (dataset_key("A/B"), dataset_key("A%2FB")),
        ] {
            assert_ne!(
                left, right,
                "exact identifier boundaries must survive in keys"
            );
        }
        assert_eq!(profile_key("demo"), "profile:demo");
        assert_eq!(
            column_key("demo", "DB", "PUBLIC", "EVENTS", "VALUE"),
            "profile:demo/db:DB/schema:PUBLIC/object:EVENTS/column:VALUE"
        );
        assert_eq!(dataset_key("events_daily"), "dataset:events_daily");
        assert_eq!(
            tag_key("demo", &ObjectRef::new("GOV", "TAGS", "PII")),
            "profile:demo/tag:GOV.TAGS.PII"
        );
    }

    #[test]
    fn dotted_tag_names_keep_separate_nodes_and_assignments() {
        let mut snapshot = fixture_snapshot();
        let tags = [
            ObjectRef::new("A.B", "C", "D"),
            ObjectRef::new("A", "B.C", "D"),
            ObjectRef::new("A%2EB", "C", "D"),
        ];
        for (index, tag) in tags.iter().enumerate() {
            snapshot.tags.push(TagAssignment {
                tag: tag.clone(),
                value: Some(index.to_string()),
                object: analytics("EVENTS_DAILY"),
                column: None,
            });
        }
        let graph = CatalogGraph::from_snapshot(&snapshot);
        let targets: BTreeSet<_> = graph
            .edges
            .iter()
            .filter(|edge| edge.kind == CatalogEdgeKind::Tagged)
            .map(|edge| edge.target.clone())
            .collect();
        assert_eq!(targets.len(), 3);
        for tag in &tags {
            let key = tag_key("demo", tag);
            let qualified = tag.qualified();
            assert!(targets.contains(&key));
            assert_eq!(graph.nodes[&key].kind, CatalogNodeKind::Tag);
            assert_eq!(
                graph.nodes[&key].qualified_name.as_deref(),
                Some(qualified.as_str())
            );
        }
    }

    #[test]
    fn bounded_neighborhood_marks_incoming_and_outgoing() {
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let object = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY");
        let related = graph.what_relates_to(&object, 1);
        assert!(
            related
                .iter()
                .any(|node| node.node == dataset_key("events_daily") && node.incoming)
        );
        assert!(related.iter().any(|node| node.node
            == column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "VALUE")
            && node.outgoing));
    }

    #[test]
    fn bounded_neighborhood_excludes_the_seed_at_depth_two() {
        // At depth >= 2 BFS re-expands a direct neighbor whose `neighbors_both`
        // yields the seed back. The seed must never appear in its own
        // "what relates to X" neighborhood.
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let object = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY");
        let related = graph.what_relates_to(&object, 2);
        assert!(
            related.iter().all(|node| node.node != object),
            "seed node must be excluded from its own neighborhood"
        );
    }

    #[test]
    fn detects_lineage_cycles() {
        let mut graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let first = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY");
        let second = "dataset:derived_events".to_owned();
        graph.add_node(node(
            second.clone(),
            CatalogNodeKind::Dataset,
            "dataset:derived_events".to_owned(),
            Some("derived_events".to_owned()),
            &provenance(),
        ));
        graph.add_edge(edge(
            &first,
            CatalogEdgeKind::LineageReads,
            &second,
            None,
            &provenance(),
        ));
        graph.add_edge(edge(
            &second,
            CatalogEdgeKind::LineageReads,
            &first,
            None,
            &provenance(),
        ));
        assert_eq!(graph.cycles(), vec![vec![second, first]]);
    }

    #[test]
    fn renders_deterministic_mermaid_and_svg() {
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let mermaid = graph.to_mermaid();
        assert!(mermaid.starts_with("flowchart LR\n"));
        assert!(mermaid.contains("[\"dataset:events_daily\"]"));
        assert!(mermaid.contains("-->|field_column time_index|"));
        assert!(!mermaid.contains("snowflakecomputing.com"));

        let svg = graph.to_svg();
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("Catalog lineage graph"));
        assert!(svg.contains("dataset:events_daily"));
    }

    /// Reality-check bead oj0.42: a catalog name carrying terminal escapes
    /// (an OSC 52 clipboard write, a screen clear) renders as visible symbols
    /// in both diagram formats.
    #[test]
    fn control_characters_in_names_render_as_visible_symbols() {
        let hostile = "EV\u{1b}]52;c;cHduZWQ=\u{7}\u{1b}[2JIL\u{9b}\u{7f}";
        for escaped in [escape_mermaid_label(hostile), escape_xml(hostile)] {
            assert!(
                !escaped.chars().any(char::is_control),
                "a control character survived: {escaped:?}"
            );
            assert!(escaped.contains('\u{241B}'), "{escaped}");
            assert!(escaped.contains('\u{2407}'), "{escaped}");
            assert!(escaped.contains('\u{2421}'), "{escaped}");
            assert!(escaped.contains('\u{FFFD}'), "{escaped}");
        }
        assert_eq!(escape_mermaid_label("a\tb"), "a b");
    }

    #[test]
    fn mermaid_label_escaping_neutralizes_structural_chars() {
        // A quoted Snowflake identifier can legally contain Mermaid-structural
        // characters; backslash escaping does not neutralize them in Mermaid
        // (it ignores C-style escapes inside ["..."]). They must be HTML-entity
        // encoded so they cannot close the node text or inject extra syntax.
        let escaped = escape_mermaid_label("EV\"]click[\"x");
        for raw in ['"', '[', ']', '{', '}', '(', ')', '|'] {
            assert!(
                !escaped.contains(raw),
                "raw {raw:?} must not survive escaping: {escaped}"
            );
        }
        assert!(escaped.contains("&quot;"));
        assert!(escaped.contains("&#91;")); // [
        assert!(escaped.contains("&#93;")); // ]
        // No backslash escaping is emitted (Mermaid does not honor it).
        assert!(!escaped.contains('\\'));
        // Every line separator collapses to a single space.
        assert_eq!(
            escape_mermaid_label("a\nb\rc\u{2028}d\u{2029}e"),
            "a b c d e"
        );
    }

    #[test]
    fn mermaid_injection_in_object_name_cannot_add_nodes() {
        // A catalog object name crafted to break the bracket and inject a node
        // must render as exactly one node, with no stray ["..."] openings.
        let mut snapshot = fixture_snapshot();
        if let Some(dataset) = snapshot.datasets.first_mut() {
            dataset.object = "EV\"]evil[\"x".to_owned();
        }
        for column in &mut snapshot.columns {
            column.object = "EV\"]evil[\"x".to_owned();
        }
        let graph = CatalogGraph::from_snapshot(&snapshot);
        let mermaid = graph.to_mermaid();
        // One ["..."] opening per node; injection would create extra ones.
        assert_eq!(mermaid.matches("[\"").count(), graph.node_count());
        assert!(!mermaid.contains("evil[\""));
    }

    #[test]
    fn cycles_preserve_loop_order_not_alphabetical_order() {
        // Regression for the per-cycle sort that discarded traversal order: a
        // 3-cycle a->c->b->a must come back rotated to its min node in LOOP
        // order ([a, c, b]), not alphabetized ([a, b, c]).
        let mut graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let nodes = ["cyc_a", "cyc_c", "cyc_b"];
        for key in nodes {
            graph.add_node(node(
                key.to_owned(),
                CatalogNodeKind::Dataset,
                key.to_owned(),
                None,
                &provenance(),
            ));
        }
        // Loop edges: cyc_a -> cyc_c -> cyc_b -> cyc_a.
        for (from, to) in [("cyc_a", "cyc_c"), ("cyc_c", "cyc_b"), ("cyc_b", "cyc_a")] {
            graph.add_edge(edge(
                from,
                CatalogEdgeKind::LineageReads,
                to,
                None,
                &provenance(),
            ));
        }
        let injected = graph
            .cycles()
            .into_iter()
            .find(|cycle| cycle.iter().any(|node| node == "cyc_a"))
            .unwrap_or_default();
        assert_eq!(
            injected,
            vec!["cyc_a".to_owned(), "cyc_c".to_owned(), "cyc_b".to_owned()],
            "cycle must keep loop order rotated to its min node, not be alphabetized"
        );
    }

    #[test]
    fn serde_roundtrip_rebuilds_traversal_indexes_and_edge_dedupe() -> Result<(), String> {
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let column = column_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY", "VALUE");
        let profile = profile_key("demo");
        let encoded = serde_json::to_string(&graph).map_err(|error| error.to_string())?;
        let mut roundtrip: CatalogGraph =
            serde_json::from_str(&encoded).map_err(|error| error.to_string())?;

        assert_eq!(roundtrip.ancestors(&column), graph.ancestors(&column));
        assert_eq!(roundtrip.descendants(&profile), graph.descendants(&profile));

        let edge_count = roundtrip.edge_count();
        let duplicate = roundtrip
            .edges
            .first()
            .cloned()
            .ok_or_else(|| "fixture graph should have edges".to_owned())?;
        roundtrip.add_edge(duplicate);
        assert_eq!(
            roundtrip.edge_count(),
            edge_count,
            "deserialized edge_keys index must prevent duplicate edges"
        );
        Ok(())
    }

    #[test]
    fn fnx_evidence_matches_local_queries() {
        let graph = CatalogGraph::from_snapshot(&fixture_snapshot());
        let object = object_key("demo", "ANALYTICS", "PUBLIC", "EVENTS_DAILY");
        let evidence = graph.fnx_evidence_for(&object);
        assert_eq!(evidence.node_count, graph.node_count());
        assert_eq!(evidence.ancestors, graph.ancestors(&object));
        assert_eq!(evidence.descendants, graph.descendants(&object));
    }

    #[test]
    fn truncate_label_strictly_bounds_character_count() {
        assert_eq!(truncate_label("hello world", 10), "hello w...");
        assert!(truncate_label("hello world", 10).chars().count() <= 10);
        assert_eq!(truncate_label("hello world", 5), "he...");
        assert!(truncate_label("hello world", 5).chars().count() <= 5);
        assert_eq!(truncate_label("hello", 5), "hello");
        assert_eq!(truncate_label("hello", 3), "hel");
        assert_eq!(truncate_label("hello", 0), "");
    }

    #[test]
    fn sugiyama_layout_enforces_topological_layers_non_overlapping_boxes_and_typed_svg_badges() {
        let graph = CatalogGraph::from_snapshot(&related_snapshot());
        let layout = graph.compute_sugiyama_layout();
        assert!(
            layout.reversed_edges.is_empty(),
            "acyclic related_snapshot must have 0 reversed edges"
        );
        assert!(layout.layers.len() >= 5, "expected multi-layer DAG");

        // Every directed edge strictly advances from a lower layer to a higher layer.
        for edge in graph.sorted_edges() {
            let src = layout.placements.get(&edge.source).expect("src placement");
            let dst = layout.placements.get(&edge.target).expect("dst placement");
            assert!(
                src.layer < dst.layer,
                "edge {} -> {} ({:?}) did not advance layer: {} >= {}",
                edge.source,
                edge.target,
                edge.kind,
                src.layer,
                dst.layer
            );
            assert!(src.x < dst.x);
        }

        // No two node boxes overlap.
        let boxes: Vec<(&String, &SugiyamaNodePlacement)> = layout.placements.iter().collect();
        for i in 0..boxes.len() {
            for j in (i + 1)..boxes.len() {
                let (k1, b1) = boxes[i];
                let (k2, b2) = boxes[j];
                let x_overlap = b1.x < b2.x + b2.width && b2.x < b1.x + b1.width;
                let y_overlap = b1.y < b2.y + b2.height && b2.y < b1.y + b1.height;
                assert!(
                    !(x_overlap && y_overlap),
                    "node boxes for {k1} ({b1:?}) and {k2} ({b2:?}) overlap"
                );
            }
        }

        let svg = graph.to_svg();
        assert!(svg.contains("data-layout=\"sugiyama\""));
        assert!(svg.contains("data-kind=\"view_depends_on\""));
        assert!(svg.contains("foreign_key (FK_EVENTS_ENTITY)"));
        assert!(svg.contains("data-kind=\"uses_stage\""));
        assert!(svg.contains("data-kind=\"uses_file_format\""));
        assert!(svg.contains("tagged (id)"));
    }

    #[test]
    fn sugiyama_barycentric_sweep_eliminates_two_layer_crossing_and_handles_cycles() {
        let prov = provenance();
        let mut g = CatalogGraph::new();
        for k in ["src_a", "src_b", "dst_x", "dst_y"] {
            g.add_node(node(
                k.to_owned(),
                CatalogNodeKind::Object,
                k.to_owned(),
                None,
                &prov,
            ));
        }
        // Without crossing reduction, alphabetical order puts [src_a, src_b] -> [dst_x, dst_y],
        // so src_a -> dst_y and src_b -> dst_x cross!
        g.add_edge(edge(
            "src_a",
            CatalogEdgeKind::ForeignKey,
            "dst_y",
            None,
            &prov,
        ));
        g.add_edge(edge(
            "src_b",
            CatalogEdgeKind::ForeignKey,
            "dst_x",
            None,
            &prov,
        ));

        let layout = g.compute_sugiyama_layout();
        let sa = layout.placements.get("src_a").unwrap();
        let sb = layout.placements.get("src_b").unwrap();
        let dx = layout.placements.get("dst_x").unwrap();
        let dy = layout.placements.get("dst_y").unwrap();
        assert_eq!(sa.layer, 0);
        assert_eq!(sb.layer, 0);
        assert_eq!(dx.layer, 1);
        assert_eq!(dy.layer, 1);
        // After barycentric ordering, (sa.row < sb.row) iff (dy.row < dx.row), i.e. 0 crossings!
        assert_eq!(
            sa.row < sb.row,
            dy.row < dx.row,
            "barycentric sweep must untangle crossing: sa={} sb={} dx={} dy={}",
            sa.row,
            sb.row,
            dx.row,
            dy.row
        );

        // Now add a cycle back from dst_y -> src_a and verify feedback-arc reversal & SVG rendering.
        g.add_edge(edge(
            "dst_y",
            CatalogEdgeKind::ViewDependsOn,
            "src_a",
            None,
            &prov,
        ));
        let cyclic_layout = g.compute_sugiyama_layout();
        assert_eq!(cyclic_layout.reversed_edges.len(), 1);
        let cyclic_svg = g.to_svg();
        assert!(cyclic_svg.contains("data-cycle=\"true\""));
        assert!(cyclic_svg.contains("marker-end=\"url(#arrow-cycle)\""));
    }

    #[test]
    fn stage_file_format_edge_connects_external_table_to_format_transitively() {
        let mut snap = related_snapshot();
        // Remove the direct EXT -> PARQUET_FMT edge and instead attach PARQUET_FMT to stage RAW.
        snap.relations.retain(|rel| {
            !matches!(rel, CatalogRelation::UsesFileFormat { object, .. } if object.name == "EXT")
        });
        snap.relations.push(CatalogRelation::StageUsesFileFormat {
            stage: analytics("RAW"),
            file_format: analytics("PARQUET_FMT"),
        });

        let graph = CatalogGraph::from_snapshot(&snap);
        let ext_node = object_key("demo", "ANALYTICS", "PUBLIC", "EXT");
        let schema = schema_key("demo", "ANALYTICS", "PUBLIC");
        let stage_node = format!("{schema}/stage:RAW");
        let fmt_node = format!("{schema}/file_format:PARQUET_FMT");

        let upstream = graph.lineage(&ext_node, LineageDirection::Upstream);
        assert_eq!(
            upstream,
            vec![
                LineageStep {
                    node: stage_node.clone(),
                    depth: 1,
                    via: CatalogEdgeKind::UsesStage,
                    from: ext_node,
                },
                LineageStep {
                    node: fmt_node,
                    depth: 2,
                    via: CatalogEdgeKind::UsesFileFormat,
                    from: stage_node,
                },
            ]
        );
    }
}
