//! Offline catalog, dataset, export, and receipt surfaces, built directly on the
//! library crates (`franken-snowflake-catalog`, `-graph`, `-export`, `-cache`)
//! instead of hand-rolled copies. Everything here works with no credentials:
//! it reads the local store that `catalog scan` populates and the built-in
//! operator catalog. The live build reuses the same renderers after a scan.

mod current_inventory;
pub use current_inventory::current_catalog_snapshot;

use franken_snowflake_cache::{CacheError, CatalogSnapshotRecord};
use franken_snowflake_catalog::diff::CatalogDiff;
use franken_snowflake_catalog::model::{
    CatalogRelation, CatalogSnapshot, ColumnCatalogEntry, DatasetManifest, DtypeClass, FieldRole,
    ObjectRef,
};
use franken_snowflake_catalog::operator::{
    OperatorArity, OperatorCatalogEntry, built_in_operator_catalog, describe_operator_json_schema,
};
use franken_snowflake_catalog::overlay::{
    ManifestOverlay, OverlayResolver, apply_dataset_overlay, parse_overlay,
};
use franken_snowflake_catalog::planner::{quote_identifier, quote_qualified_object};
use franken_snowflake_catalog::search::{
    DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT, SearchHit, dataset_search_document, search_snapshot,
    search_words,
};
use franken_snowflake_core::error::SnowflakeErrorCode;
use franken_snowflake_core::exit::ExitCode as CoreExitCode;
use franken_snowflake_export::{
    CopyCompression, CopyIntoOptions, CopyIntoPlan, CopySource, ExportFormat,
    LOCAL_BACKENDS_ENABLED,
};
use franken_snowflake_graph::{
    CatalogGraph, CatalogNodeKind, LineageDirection, dataset_key, graph_from_snapshot,
};

use crate::local_store::{self, Store};
use crate::{
    Body, GraphOutput, Json, Outcome, OutputFormat, base_envelope, did_you_mean, error_info,
    json_array, json_object, json_object_owned, json_string, option_json, string_array,
    success_with_profile,
};

/// Envelope `data_source` label for payloads served from the local store.
/// Distinct from `live` (a scan just ran) and `empty` (nothing to return) so an
/// agent can tell cached metadata from a fresh scan.
pub const DATA_SOURCE_CACHE: &str = "cache";

/// Cap on profiled columns per `dataset profile` statement so one pushdown
/// query stays bounded on wide tables.
pub const PROFILE_COLUMN_CAP: usize = 50;

// ---------------------------------------------------------------------------
// catalog relates / lineage / cycles (reality-check bead oj0.34)
// ---------------------------------------------------------------------------

/// A graph question answered offline from the newest local catalog snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphQuery {
    /// What relates to `object` within `depth` hops, in either direction.
    Relates {
        /// Node key, dataset id, or qualified name (`DB.SCHEMA.OBJECT[.COLUMN]`).
        object: String,
        /// `--depth` as given (1..=6, default 2).
        depth: Option<String>,
    },
    /// Dependency lineage of `object`: `up` is what it reads or references
    /// (view sources, referenced tables, stages, file formats), transitively;
    /// down is what reads or references it (views, datasets, referencing
    /// tables). Containment is not lineage.
    Lineage {
        /// Node key, dataset id, or qualified name.
        object: String,
        /// `--up` (upstream) rather than `--down` (downstream).
        up: bool,
    },
    /// Dependency cycles in the graph.
    Cycles,
}

impl GraphQuery {
    /// The command id of this verb.
    #[must_use]
    pub const fn command_id(&self) -> &'static str {
        match self {
            Self::Relates { .. } => "catalog.relates",
            Self::Lineage { .. } => "catalog.lineage",
            Self::Cycles => "catalog.cycles",
        }
    }

    const fn contract_id(&self) -> &'static str {
        match self {
            Self::Relates { .. } => "fsnow.catalog.relates.v1",
            Self::Lineage { .. } => "fsnow.catalog.lineage.v1",
            Self::Cycles => "fsnow.catalog.cycles.v1",
        }
    }
}

const DEFAULT_RELATES_DEPTH: usize = 2;
const MAX_RELATES_DEPTH: usize = 6;

/// The current inventory for a scope, or the typed "scan first" / store error.
fn latest_snapshot(
    format: OutputFormat,
    command_id: &'static str,
    contract_id: &'static str,
    request_id: &str,
    profile: &str,
    database: Option<&str>,
    schema: Option<&str>,
) -> Result<(CatalogSnapshot, CatalogSnapshotRecord), Outcome> {
    let store = local_store::open_store().map_err(|error| {
        store_error(
            format,
            command_id,
            contract_id,
            request_id.to_owned(),
            Some(profile.to_owned()),
            &error,
        )
    })?;
    let (snapshot, record) = match current_catalog_snapshot(&store, profile, database, schema) {
        Ok(Some(current)) => current,
        Ok(None) => {
            let scan = format!(
                "franken-snowflake catalog scan {profile} --database {} --schema {} --json",
                database.unwrap_or("<db>"),
                schema.unwrap_or("<schema>")
            );
            return Err(typed_error(
                format,
                command_id,
                contract_id,
                request_id.to_owned(),
                Some(profile.to_owned()),
                SnowflakeErrorCode::MetadataError,
                format!(
                    "no catalog snapshot for profile `{profile}` (database={}, schema={}) in the local store; run a catalog scan first",
                    database.unwrap_or("*"),
                    schema.unwrap_or("*")
                ),
                vec![json_string("local store")],
                vec![scan.clone()],
                vec![scan],
                vec![],
            ));
        }
        Err(error) => {
            return Err(dataset_lookup_error_outcome(
                format,
                command_id,
                contract_id,
                request_id.to_owned(),
                error,
            ));
        }
    };
    Ok((snapshot, record))
}

#[derive(Debug, PartialEq, Eq)]
enum GraphNodeLookupError {
    Unknown(Vec<String>),
    Ambiguous(Vec<String>),
}

/// Resolve an exact node key, dataset id, or exact qualified display name.
/// Case-insensitive shorthand must identify one node. Display names can also
/// collide across object types or quoted names containing dots; use node keys
/// to disambiguate those identities instead of selecting the first match.
fn resolve_graph_node(graph: &CatalogGraph, object: &str) -> Result<String, GraphNodeLookupError> {
    if graph.nodes.contains_key(object) {
        return Ok(object.to_owned());
    }
    let dataset = dataset_key(object);
    if graph.nodes.contains_key(&dataset) {
        return Ok(dataset);
    }
    let mut matches: Vec<_> = graph
        .nodes
        .values()
        .filter(|node| node.qualified_name.as_deref() == Some(object))
        .collect();
    if matches.is_empty() {
        matches = graph
            .nodes
            .values()
            .filter(|node| {
                node.qualified_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(object))
            })
            .collect();
    }
    // A discovered dataset and its backing object share a display name.
    // Qualified-name lookup selects the object; dataset ids remain explicit.
    if matches
        .iter()
        .any(|node| node.kind != CatalogNodeKind::Dataset)
    {
        matches.retain(|node| node.kind != CatalogNodeKind::Dataset);
    }
    match matches.as_slice() {
        [node] => return Ok(node.key.clone()),
        [] => {}
        _ => {
            return Err(GraphNodeLookupError::Ambiguous(
                matches.iter().map(|node| node.key.clone()).collect(),
            ));
        }
    }
    let names: Vec<&str> = graph
        .nodes
        .values()
        .filter_map(|node| node.qualified_name.as_deref())
        .collect();
    let last = object.rsplit('.').next().unwrap_or(object);
    let mut suggestions = did_you_mean(object, &names);
    for name in &names {
        let name_last = name.rsplit('.').next().unwrap_or(name);
        if name_last.eq_ignore_ascii_case(last) && !suggestions.iter().any(|s| s == name) {
            suggestions.push((*name).to_owned());
        }
    }
    suggestions.sort();
    suggestions.truncate(5);
    Err(GraphNodeLookupError::Unknown(suggestions))
}

fn graph_node_json(graph: &CatalogGraph, key: &str) -> Json {
    match graph.nodes.get(key) {
        Some(node) => json_object(vec![
            ("key", json_string(node.key.clone())),
            ("kind", json_string(node.kind.as_str())),
            ("label", json_string(node.label.clone())),
            ("qualified_name", option_json(node.qualified_name.clone())),
        ]),
        None => json_object(vec![("key", json_string(key.to_owned()))]),
    }
}

/// `catalog relates|lineage|cycles`: answer a graph question offline from the
/// current local inventory. An empty answer is a success with an empty list; an
/// unknown object is FSNOW-7002 with suggestions, never an empty success.
pub fn catalog_graph_query_outcome(
    format: OutputFormat,
    request_id: String,
    query: GraphQuery,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
) -> Outcome {
    let command_id = query.command_id();
    let contract_id = query.contract_id();
    let (snapshot, record) = match latest_snapshot(
        format,
        command_id,
        contract_id,
        &request_id,
        &profile,
        database.as_deref(),
        schema.as_deref(),
    ) {
        Ok(found) => found,
        Err(outcome) => return outcome,
    };
    let graph = graph_from_snapshot(&snapshot);
    let lookup_error = |object: &str, error: GraphNodeLookupError| {
        let graph_command = format!(
            "franken-snowflake catalog graph {} --json",
            crate::shell_argument(&profile)
        );
        let (message, suggestions, repairs) = match error {
            GraphNodeLookupError::Unknown(suggestions) => (
                format!(
                    "`{object}` is not in the catalog snapshot of profile `{profile}`; use a node key, a dataset id, or DB.SCHEMA.OBJECT[.COLUMN]"
                ),
                suggestions,
                vec![format!(
                    "franken-snowflake catalog scan {} --database <db> --schema <schema> --json",
                    crate::shell_argument(&profile)
                )],
            ),
            GraphNodeLookupError::Ambiguous(keys) => {
                let repairs = keys
                    .iter()
                    .take(5)
                    .map(|key| {
                        let mut command = format!(
                            "franken-snowflake {} {} {}",
                            command_id.replace('.', " "),
                            crate::shell_argument(&profile),
                            crate::shell_argument(key)
                        );
                        match &query {
                            GraphQuery::Relates {
                                depth: Some(depth), ..
                            } => {
                                command.push_str(&format!(
                                    " --depth {}",
                                    crate::shell_argument(depth)
                                ));
                            }
                            GraphQuery::Lineage { up, .. } => {
                                command.push_str(if *up { " --up" } else { " --down" });
                            }
                            _ => {}
                        }
                        for (flag, value) in [("--database", &database), ("--schema", &schema)] {
                            if let Some(value) = value {
                                command
                                    .push_str(&format!(" {flag} {}", crate::shell_argument(value)));
                            }
                        }
                        command.push_str(" --json");
                        command
                    })
                    .collect();
                (
                    format!(
                        "`{object}` names multiple catalog nodes in profile `{profile}`; use an exact node key from did_you_mean to select the intended object"
                    ),
                    keys,
                    repairs,
                )
            }
        };
        typed_error(
            format,
            command_id,
            contract_id,
            request_id.clone(),
            Some(profile.clone()),
            SnowflakeErrorCode::MetadataError,
            message,
            vec![json_string("local store")],
            vec![graph_command],
            repairs,
            suggestions,
        )
    };
    let data: Vec<(&'static str, Json)> = match &query {
        GraphQuery::Relates { object, depth } => {
            let depth = match depth.as_deref().map(str::parse::<usize>) {
                None => DEFAULT_RELATES_DEPTH,
                Some(Ok(depth)) if (1..=MAX_RELATES_DEPTH).contains(&depth) => depth,
                Some(_) => {
                    return typed_error(
                        format,
                        command_id,
                        contract_id,
                        request_id,
                        Some(profile),
                        SnowflakeErrorCode::UsageError,
                        format!("--depth must be 1..={MAX_RELATES_DEPTH}"),
                        vec![],
                        vec![],
                        vec![format!(
                            "franken-snowflake catalog relates <profile> {object} --depth 2 --json"
                        )],
                        vec![],
                    );
                }
            };
            let key = match resolve_graph_node(&graph, object) {
                Ok(key) => key,
                Err(error) => return lookup_error(object, error),
            };
            let related: Vec<Json> = graph
                .what_relates_to(&key, depth)
                .into_iter()
                .map(|entry| {
                    let mut fields = vec![("node", graph_node_json(&graph, &entry.node))];
                    fields.extend([
                        (
                            "depth",
                            Json::Number(i64::try_from(entry.depth).unwrap_or(i64::MAX)),
                        ),
                        ("incoming", Json::Bool(entry.incoming)),
                        ("outgoing", Json::Bool(entry.outgoing)),
                    ]);
                    json_object(fields)
                })
                .collect();
            vec![
                ("object", graph_node_json(&graph, &key)),
                (
                    "depth",
                    Json::Number(i64::try_from(depth).unwrap_or(i64::MAX)),
                ),
                (
                    "count",
                    Json::Number(i64::try_from(related.len()).unwrap_or(i64::MAX)),
                ),
                ("related", json_array(related)),
            ]
        }
        GraphQuery::Lineage { object, up } => {
            let key = match resolve_graph_node(&graph, object) {
                Ok(key) => key,
                Err(error) => return lookup_error(object, error),
            };
            let direction = if *up {
                LineageDirection::Upstream
            } else {
                LineageDirection::Downstream
            };
            let nodes: Vec<Json> = graph
                .lineage(&key, direction)
                .into_iter()
                .map(|step| {
                    json_object(vec![
                        ("node", graph_node_json(&graph, &step.node)),
                        (
                            "depth",
                            Json::Number(i64::try_from(step.depth).unwrap_or(i64::MAX)),
                        ),
                        ("via", json_string(step.via.as_str())),
                        ("from", json_string(step.from)),
                    ])
                })
                .collect();
            vec![
                ("object", graph_node_json(&graph, &key)),
                ("direction", json_string(if *up { "up" } else { "down" })),
                (
                    "count",
                    Json::Number(i64::try_from(nodes.len()).unwrap_or(i64::MAX)),
                ),
                ("nodes", json_array(nodes)),
            ]
        }
        GraphQuery::Cycles => {
            let cycles: Vec<Json> = graph
                .cycles()
                .iter()
                .map(|cycle| {
                    json_array(
                        cycle
                            .iter()
                            .map(|node| graph_node_json(&graph, node))
                            .collect(),
                    )
                })
                .collect();
            vec![
                (
                    "count",
                    Json::Number(i64::try_from(cycles.len()).unwrap_or(i64::MAX)),
                ),
                ("cycles", json_array(cycles)),
            ]
        }
    };
    let mut fields = vec![
        ("profile_id", json_string(profile.clone())),
        ("database", option_json(database)),
        ("schema", option_json(schema)),
        ("snapshot", snapshot_meta_json(&record, "local_store")),
        (
            "source_snapshot_ids",
            string_array(snapshot.source_snapshot_ids.clone()),
        ),
        (
            "catalog_gaps",
            json_array(snapshot.gaps.iter().map(Json::from_value).collect()),
        ),
        (
            "edge_kinds",
            string_array(
                graph
                    .edges
                    .iter()
                    .map(|edge| edge.kind.as_str().to_owned())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            ),
        ),
    ];
    fields.extend(data);
    let mut envelope = base_envelope(
        true,
        "success",
        command_id,
        contract_id,
        request_id,
        json_object(fields),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    if !snapshot.relations_discovered {
        envelope.warnings.push(json_string(format!(
            "snapshot {} predates the relation pass: it has containment only (no view dependencies, keys, stages or tags); rescan with `franken-snowflake catalog scan {profile} --database <db> --schema <schema> --json`",
            snapshot.provenance.snapshot_id
        )));
    }
    envelope.profile_id = Some(profile.clone());
    envelope.safe_next_commands = vec![
        format!("franken-snowflake catalog graph {profile} --mermaid"),
        "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
    ];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// `catalog search <profile> <query>`: rank the current inventory's datasets by
/// the query's words in their names, columns, comments, and tags
/// (reality-check bead oj0.36). Offline; nothing matching is an empty success.
pub fn catalog_search_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    query: String,
    limit: Option<String>,
    database: Option<String>,
    schema: Option<String>,
) -> Outcome {
    const COMMAND: &str = "catalog.search";
    const CONTRACT: &str = "fsnow.catalog.search.v1";
    let usage = |message: String| {
        typed_error(
            format,
            COMMAND,
            CONTRACT,
            request_id.clone(),
            Some(profile.clone()),
            SnowflakeErrorCode::UsageError,
            message,
            vec![],
            vec![],
            vec![format!(
                "franken-snowflake catalog search {profile} \"customer email\" --limit 10 --json"
            )],
            vec![],
        )
    };
    let limit = match limit.as_deref().map(str::parse::<usize>) {
        None => DEFAULT_SEARCH_LIMIT,
        Some(Ok(limit)) if (1..=MAX_SEARCH_LIMIT).contains(&limit) => limit,
        Some(_) => return usage(format!("--limit must be 1..={MAX_SEARCH_LIMIT}")),
    };
    if search_words(&query).is_empty() {
        return usage("the search query has no words (letters or digits)".to_owned());
    }
    let (snapshot, record) = match latest_snapshot(
        format,
        COMMAND,
        CONTRACT,
        &request_id,
        &profile,
        database.as_deref(),
        schema.as_deref(),
    ) {
        Ok(found) => found,
        Err(outcome) => return outcome,
    };
    #[cfg(feature = "frankensearch")]
    let search = catalog_search_with_index(
        &snapshot,
        &query,
        limit,
        sync_and_query_catalog_frankensearch_index(&profile, &snapshot, &query, limit),
    );
    #[cfg(not(feature = "frankensearch"))]
    let search = keyword_catalog_search(&snapshot, &query, limit, None);
    let top = search
        .hits
        .first()
        .map(|hit| hit.details.dataset_id.clone());
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("profile_id", json_string(profile.clone())),
            ("database", option_json(database)),
            ("schema", option_json(schema)),
            ("query", json_string(query)),
            ("search_engine", json_string(search.engine)),
            ("ranked_by", json_string(search.ranked_by)),
            ("snapshot", snapshot_meta_json(&record, "local_store")),
            (
                "source_snapshot_ids",
                string_array(snapshot.source_snapshot_ids.clone()),
            ),
            (
                "catalog_gaps",
                json_array(snapshot.gaps.iter().map(Json::from_value).collect()),
            ),
            ("count", Json::Number(search.hits.len() as i64)),
            (
                "hits",
                json_array(search.hits.iter().map(Json::from_value).collect()),
            ),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    if let Some(warning) = search.warning {
        envelope.warnings.push(json_string(warning));
    }
    envelope.profile_id = Some(profile.clone());
    envelope.safe_next_commands = match top {
        Some(dataset_id) => vec![
            format!("franken-snowflake dataset inspect {dataset_id} --json"),
            format!("franken-snowflake catalog lineage {profile} {dataset_id} --up --json"),
        ],
        None => vec![format!(
            "franken-snowflake catalog scan {profile} --database <db> --schema <schema> --json"
        )],
    };
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// Keep the original keyword score and match explanations in the v1 contract;
/// indexed results expose their actual ordering separately as lexical_score.
#[derive(serde::Serialize)]
struct CatalogSearchHit {
    #[serde(flatten)]
    details: SearchHit,
    rank: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    lexical_score: Option<f32>,
    snippet: String,
}

struct CatalogSearchResults {
    hits: Vec<CatalogSearchHit>,
    engine: &'static str,
    ranked_by: &'static str,
    warning: Option<String>,
}

fn keyword_catalog_search(
    snapshot: &CatalogSnapshot,
    query: &str,
    limit: usize,
    warning: Option<String>,
) -> CatalogSearchResults {
    let hits = search_snapshot(snapshot, query, limit)
        .into_iter()
        .enumerate()
        .map(|(rank, details)| CatalogSearchHit {
            snippet: catalog_hit_snippet(snapshot, &details, query),
            details,
            rank: rank + 1,
            lexical_score: None,
        })
        .collect();
    CatalogSearchResults {
        hits,
        engine: "keyword",
        ranked_by: "score",
        warning,
    }
}

fn catalog_hit_snippet(snapshot: &CatalogSnapshot, hit: &SearchHit, query: &str) -> String {
    let text = hit.matches.first().map_or_else(
        || {
            snapshot.dataset(&hit.dataset_id).map_or_else(
                || hit.qualified_name.clone(),
                |dataset| dataset_search_document(snapshot, dataset),
            )
        },
        |matched| matched.text.clone(),
    );
    const MAX_CHARS: usize = 240;
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<_> = text.chars().collect();
    if chars.len() <= MAX_CHARS {
        return text;
    }
    let lower: Vec<_> = chars
        .iter()
        .flat_map(|character| character.to_lowercase())
        .collect();
    let first = (lower.len() == chars.len())
        .then(|| {
            search_words(query)
                .iter()
                .filter_map(|word| {
                    let needle: Vec<_> = word.chars().collect();
                    lower
                        .windows(needle.len())
                        .position(|window| window == needle.as_slice())
                })
                .min()
        })
        .flatten();
    let start = first.map_or(0, |at| at.saturating_sub(MAX_CHARS / 4));
    let end = (start + MAX_CHARS).min(chars.len());
    let mut snippet = String::new();
    if start > 0 {
        snippet.push('…');
    }
    snippet.extend(&chars[start..end]);
    if end < chars.len() {
        snippet.push('…');
    }
    snippet
}

#[cfg(feature = "frankensearch")]
fn catalog_search_with_index(
    snapshot: &CatalogSnapshot,
    query: &str,
    limit: usize,
    indexed: Result<Vec<(String, f32)>, String>,
) -> CatalogSearchResults {
    let indexed = indexed.and_then(|mut hits| {
        let mut seen = std::collections::BTreeSet::new();
        for (id, score) in &hits {
            if snapshot.dataset(id).is_none() {
                return Err("index returned a dataset outside the current catalog scope".to_owned());
            }
            if !score.is_finite() || !seen.insert(id.clone()) {
                return Err("index returned an invalid score or duplicate dataset".to_owned());
            }
        }
        hits.sort_by(|left, right| {
            right
                .1
                .total_cmp(&left.1)
                .then_with(|| left.0.cmp(&right.0))
        });
        hits.truncate(limit.min(MAX_SEARCH_LIMIT));
        Ok(hits)
    });
    let indexed = match indexed {
        Ok(hits) => hits,
        Err(error) => {
            return keyword_catalog_search(
                snapshot,
                query,
                limit,
                Some(format!(
                    "Frankensearch catalog search is unavailable ({error}); results use keyword search over the current catalog inventory."
                )),
            );
        }
    };
    // Score only the bounded indexed candidates for explanations. Running the
    // keyword top-k over the whole inventory would omit lower-keyword-score
    // datasets that BM25 correctly ranked first.
    let candidates: std::collections::BTreeSet<_> =
        indexed.iter().map(|(id, _)| id.clone()).collect();
    let mut selected = snapshot.clone();
    selected
        .datasets
        .retain(|dataset| candidates.contains(&dataset.id));
    let mut details: std::collections::BTreeMap<_, _> =
        search_snapshot(&selected, query, MAX_SEARCH_LIMIT)
            .into_iter()
            .map(|hit| (hit.dataset_id.clone(), hit))
            .collect();
    let hits = indexed
        .into_iter()
        .enumerate()
        .filter_map(|(rank, (id, score))| {
            let dataset = snapshot.dataset(&id)?;
            let details = details.remove(&id).unwrap_or_else(|| SearchHit {
                dataset_id: id,
                qualified_name: format!(
                    "{}.{}.{}",
                    dataset.database, dataset.schema, dataset.object
                ),
                score: 0,
                matched_words: 0,
                matches: Vec::new(),
            });
            Some(CatalogSearchHit {
                snippet: catalog_hit_snippet(snapshot, &details, query),
                details,
                rank: rank + 1,
                lexical_score: Some(score),
            })
        })
        .collect();
    CatalogSearchResults {
        hits,
        engine: "frankensearch_lexical",
        ranked_by: "lexical_score",
        warning: None,
    }
}

#[cfg(feature = "frankensearch")]
#[derive(serde::Serialize, serde::Deserialize)]
struct CatalogIndexCurrent {
    snapshot_id: String,
    fingerprint: String,
    version_dir: String,
}

#[cfg(feature = "frankensearch")]
fn catalog_index_fingerprint(profile: &str, snapshot: &CatalogSnapshot) -> Result<String, String> {
    if snapshot
        .datasets
        .iter()
        .any(|dataset| dataset.profile != profile)
    {
        return Err("catalog snapshot contains a dataset from another profile".to_owned());
    }
    let identity = serde_json::to_vec(&("fsnow.catalog.index.v2", profile, snapshot))
        .map_err(|error| format!("catalog index identity: {error}"))?;
    Ok(franken_snowflake_cache::ContentAddress::blake3(&identity).digest_hex)
}

#[cfg(feature = "frankensearch")]
fn catalog_index_root(profile: &str, fingerprint: &str) -> Result<std::path::PathBuf, String> {
    let profile_key =
        franken_snowflake_cache::ContentAddress::blake3(profile.as_bytes()).digest_hex;
    local_store::data_dir()
        .map(|dir| {
            dir.join("catalog-indexes")
                .join(profile_key)
                .join(fingerprint)
        })
        .ok_or_else(|| "no data directory".to_owned())
}

#[cfg(feature = "frankensearch")]
fn current_catalog_index(
    root: &std::path::Path,
    snapshot_id: &str,
    fingerprint: &str,
) -> Option<std::path::PathBuf> {
    let current: CatalogIndexCurrent =
        serde_json::from_slice(&std::fs::read(root.join("current.json")).ok()?).ok()?;
    // The pointer is local input, not a path authority. A version must be one
    // UUID-named child of the exact profile + inventory content directory.
    let suffix = current.version_dir.strip_prefix("version-")?;
    if current.snapshot_id != snapshot_id
        || current.fingerprint != fingerprint
        || suffix.len() != 36
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return None;
    }
    let index = root.join(&current.version_dir).join("index");
    index.is_dir().then_some(index)
}

/// Search the exact current inventory with Frankensearch's BM25 lexical arm.
/// Index identity includes the complete scoped snapshot and exact profile;
/// changed metadata cannot reuse an index even when a snapshot id is reused.
/// A missing or broken version is rebuilt without modifying existing readers.
#[cfg(feature = "frankensearch")]
pub fn sync_and_query_catalog_frankensearch_index(
    profile: &str,
    snapshot: &CatalogSnapshot,
    query: &str,
    limit: usize,
) -> Result<Vec<(String, f32)>, String> {
    use franken_snowflake_core::guardrails::RightsClass as CoreRightsClass;
    use franken_snowflake_text_indexing::{TextChunk, TextSourceRef};

    let fingerprint = catalog_index_fingerprint(profile, snapshot)?;
    let root = catalog_index_root(profile, &fingerprint)?;
    let snapshot_id = &snapshot.provenance.snapshot_id;
    let limit = limit.min(MAX_SEARCH_LIMIT);
    let mut words = search_words(query);
    words.sort();
    words.dedup();
    if limit == 0 || words.is_empty() {
        return Ok(Vec::new());
    }
    // Catalog search accepts words, not backend query syntax. OR keeps partial
    // matches visible while BM25 rewards matching multiple terms.
    let lexical_query = words
        .iter()
        .map(|word| format!("\"{word}\""))
        .collect::<Vec<_>>()
        .join(" OR ");

    let mut chunks = Vec::with_capacity(snapshot.datasets.len());
    let mut handle_to_dataset = std::collections::BTreeMap::new();
    for (idx, dataset) in snapshot.datasets.iter().enumerate() {
        let doc_text = dataset_search_document(snapshot, dataset);
        if doc_text.trim().is_empty() {
            continue;
        }
        let source = TextSourceRef::StagedDocument {
            receipt_hash: None,
            dataset_id: Some(franken_snowflake_core::ids::DatasetId::new(
                dataset.id.clone(),
            )),
            stage_uri_redacted: format!("catalog://{snapshot_id}"),
            object_fingerprint: dataset.id.clone(),
        };
        let chunk = TextChunk::new(
            source,
            format!("{}.{}.{}", dataset.database, dataset.schema, dataset.object),
            u32::try_from(idx).map_err(|_| "catalog index has too many datasets".to_owned())?,
            doc_text,
            CoreRightsClass::Restricted,
        )
        .with_title(dataset.id.clone());
        if handle_to_dataset
            .insert(chunk.handle.as_str().to_owned(), dataset.id.clone())
            .is_some()
        {
            return Err("catalog index contains duplicate document handles".to_owned());
        }
        chunks.push(chunk);
    }

    if chunks.is_empty() {
        return Ok(Vec::new());
    }
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .map_err(|error| format!("runtime error: {error}"))?;
    let query_index = |index_dir: &std::path::Path| {
        runtime.block_on(async {
            let cx = asupersync::Cx::current().ok_or_else(|| "missing Cx".to_owned())?;
            let results =
                franken_snowflake_text_indexing::frankensearch_adapter::query_lexical_index(
                    &cx,
                    index_dir,
                    &lexical_query,
                    limit,
                )
                .await
                .map_err(|error| format!("catalog index query failed: {error}"))?;
            let mut seen = std::collections::BTreeSet::new();
            results
                .into_iter()
                .map(|result| {
                    let dataset_id =
                        handle_to_dataset
                            .get(result.doc_id.as_str())
                            .ok_or_else(|| {
                                "catalog index returned a document outside the current inventory"
                                    .to_owned()
                            })?;
                    if !result.score.is_finite() || !seen.insert(dataset_id.clone()) {
                        return Err(
                            "catalog index returned an invalid BM25 score or duplicate dataset"
                                .to_owned(),
                        );
                    }
                    Ok((dataset_id.clone(), result.score))
                })
                .collect::<Result<Vec<_>, String>>()
        })
    };
    if let Some(index_dir) = current_catalog_index(&root, snapshot_id, &fingerprint)
        && let Ok(hits) = query_index(&index_dir)
    {
        return Ok(hits);
    }

    // Build into a fresh immutable version. Parallel readers keep their index;
    // a failed build leaves the previous pointer untouched and is retried by a
    // future search. Only a successfully queried version becomes current.
    std::fs::create_dir_all(&root).map_err(|error| format!("catalog index directory: {error}"))?;
    let version_dir = format!("version-{}", local_store::random_id()?);
    let directory = root.join(&version_dir);
    std::fs::create_dir(&directory).map_err(|error| format!("catalog index version: {error}"))?;
    let index_dir = directory.join("index");
    runtime.block_on(async {
        let cx = asupersync::Cx::current().ok_or_else(|| "missing Cx".to_owned())?;
        franken_snowflake_text_indexing::frankensearch_adapter::build_hash_lexical_index(
            &cx, &index_dir, &chunks,
        )
        .await
        .map_err(|error| format!("catalog index build failed: {error}"))
    })?;
    let hits = query_index(&index_dir)?;
    let pointer = serde_json::to_vec(&CatalogIndexCurrent {
        snapshot_id: snapshot_id.clone(),
        fingerprint,
        version_dir: version_dir.clone(),
    })
    .map_err(|error| format!("catalog index pointer: {error}"))?;
    let staged = root.join(format!("current.{version_dir}.tmp"));
    std::fs::write(&staged, pointer).map_err(|error| format!("catalog index pointer: {error}"))?;
    std::fs::rename(&staged, root.join("current.json"))
        .map_err(|error| format!("catalog index publish: {error}"))?;
    Ok(hits)
}

// ---------------------------------------------------------------------------
// Shared error envelope
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn typed_error(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    code: SnowflakeErrorCode,
    message: String,
    evidence: Vec<Json>,
    safe_next_commands: Vec<String>,
    repair_commands: Vec<String>,
    did_you_mean_values: Vec<String>,
) -> Outcome {
    let mut envelope = base_envelope(
        false,
        "error",
        command_id,
        output_contract_id,
        request_id,
        json_object(vec![]),
    );
    envelope.profile_id = profile_id;
    envelope.error = Some(error_info(code, message, evidence));
    envelope.safe_next_commands = safe_next_commands;
    envelope.repair_commands = repair_commands;
    envelope.did_you_mean = did_you_mean_values;
    Outcome {
        status: code.exit_code(),
        body: Body::Envelope { envelope, format },
    }
}

pub(crate) fn store_error(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    error: &local_store::StoreError,
) -> Outcome {
    typed_error(
        format,
        command_id,
        output_contract_id,
        request_id,
        profile_id,
        SnowflakeErrorCode::CacheError,
        error.message(),
        vec![json_string("local store")],
        vec!["franken-snowflake doctor --json".to_string()],
        vec![format!(
            "export {}=<writable-dir>",
            franken_snowflake_cache::DATA_DIR_ENV
        )],
        vec![],
    )
}

fn cache_error(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    error: &CacheError,
) -> Outcome {
    typed_error(
        format,
        command_id,
        output_contract_id,
        request_id,
        profile_id,
        SnowflakeErrorCode::CacheError,
        error.to_string(),
        vec![json_string("local store")],
        vec!["franken-snowflake doctor --json".to_string()],
        vec![],
        vec![],
    )
}

#[allow(clippy::too_many_arguments)]
fn usage(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    profile_id: Option<String>,
    message: String,
    repair_commands: Vec<String>,
    did_you_mean_values: Vec<String>,
) -> Outcome {
    typed_error(
        format,
        command_id,
        output_contract_id,
        request_id,
        profile_id,
        SnowflakeErrorCode::UsageError,
        message,
        vec![],
        vec!["franken-snowflake capabilities --json".to_string()],
        repair_commands,
        did_you_mean_values,
    )
}

// ---------------------------------------------------------------------------
// dataset describe-operator
// ---------------------------------------------------------------------------

/// Friendly aliases an agent might type for a catalog operator id.
fn operator_alias(input: &str) -> &str {
    match input {
        "equals" | "eq_" | "=" | "==" => "eq",
        "not_equals" | "ne" | "!=" | "<>" => "neq",
        "<" => "lt",
        "<=" => "lte",
        ">" => "gt",
        ">=" => "gte",
        "in_list" | "one_of" => "in",
        "null" | "isnull" => "is_null",
        "not_null" | "isnotnull" => "is_not_null",
        "like" | "substring" => "contains",
        other => other,
    }
}

fn example_value(arity: OperatorArity) -> Option<Json> {
    match arity {
        OperatorArity::Exact { count: 0 } => None,
        OperatorArity::Exact { count: 1 } => Some(json_string("<value>")),
        OperatorArity::Exact { count } => Some(json_array(
            (1..=count)
                .map(|index| json_string(format!("<value_{index}>")))
                .collect(),
        )),
        OperatorArity::Variadic { .. } => Some(json_array(vec![
            json_string("<value_1>"),
            json_string("<value_2>"),
        ])),
    }
}

fn operator_summary_json(entry: &OperatorCatalogEntry) -> Json {
    json_object(vec![
        ("id", json_string(entry.id.clone())),
        ("arity", json_string(entry.arity.label())),
        (
            "accepted_dtype_classes",
            Json::from_value(&entry.accepted_dtype_classes),
        ),
    ])
}

/// `dataset describe-operator <operator> --jsonschema`: the real catalog entry
/// plus its JSON Schema 2020-12 projection and a copy-pasteable example.
pub fn describe_operator_outcome(
    format: OutputFormat,
    request_id: String,
    operator: String,
) -> Outcome {
    let catalog = built_in_operator_catalog();
    let wanted = operator_alias(&operator.trim().to_ascii_lowercase()).to_owned();
    let ids: Vec<&str> = catalog.iter().map(|entry| entry.id.as_str()).collect();
    let Some(entry) = catalog.iter().find(|entry| entry.id == wanted) else {
        return usage(
            format,
            "dataset.describe_operator",
            "fsnow.dataset.operator_schema.v1",
            request_id,
            None,
            format!(
                "Unknown operator `{operator}`. Known operators: {}.",
                ids.join(", ")
            ),
            vec!["franken-snowflake dataset describe-operator between --jsonschema".to_string()],
            did_you_mean(&wanted, &ids),
        );
    };

    let mut example = vec![
        ("column".to_string(), json_string("<column>")),
        ("op".to_string(), json_string(entry.id.clone())),
    ];
    if let Some(value) = example_value(entry.arity) {
        example.push(("value".to_string(), value));
    }
    let schema = describe_operator_json_schema(entry);
    success_with_profile(
        format,
        "dataset.describe_operator",
        "fsnow.dataset.operator_schema.v1",
        request_id,
        None,
        json_object(vec![
            ("operator", json_string(entry.id.clone())),
            ("requested_as", json_string(operator)),
            ("arity", Json::from_value(&entry.arity)),
            ("arity_label", json_string(entry.arity.label())),
            (
                "accepted_dtype_classes",
                Json::from_value(&entry.accepted_dtype_classes),
            ),
            (
                "output_dtype_rule",
                Json::from_value(&entry.output_dtype_rule),
            ),
            ("refusal_code", json_string(entry.refusal_code.clone())),
            (
                "json_schema_contract_id",
                json_string(entry.json_schema_contract_id.clone()),
            ),
            ("json_schema", Json::from_serde(schema)),
            ("example_predicate", json_object_owned(example)),
            (
                "all_operators",
                json_array(catalog.iter().map(operator_summary_json).collect()),
            ),
        ]),
        vec![],
        vec![
            "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
            "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                .to_string(),
        ],
    )
}

// ---------------------------------------------------------------------------
// Store lookups shared by dataset inspect / profile / graph
// ---------------------------------------------------------------------------

/// A dataset resolved from the local store: its manifest record, the parsed
/// manifest (with the manifest overlay applied), the snapshot it came from
/// (for columns and operators), and the overlay file that applied, if any.
pub struct StoredDataset {
    pub manifest: DatasetManifest,
    pub snapshot: CatalogSnapshot,
    pub snapshot_record: CatalogSnapshotRecord,
    pub overlay: Option<String>,
}

/// Why a dataset could not be resolved offline.
pub enum DatasetLookupError {
    Cache(CacheError),
    NotFound {
        dataset_id: String,
        known: Vec<String>,
    },
    Corrupt(String),
    Overlay(OverlayLoadError),
}

/// Env var naming the dataset manifest overlay file (reality-check bead
/// oj0.35); without it the overlay is `<data dir>/datasets.toml`, if present.
pub const MANIFEST_OVERLAY_ENV: &str = "FRANKEN_SNOWFLAKE_MANIFEST";

/// An overlay file that could not be read or applied.
pub struct OverlayLoadError {
    pub path: String,
    pub message: String,
    pub did_you_mean: Vec<String>,
}

/// A parsed overlay and the file it came from.
pub struct LoadedOverlay {
    pub path: String,
    pub overlay: ManifestOverlay,
}

#[cfg(test)]
thread_local! {
    /// Unit tests name their overlay here: the workspace forbids mutating the
    /// process environment in tests, and the per-process data dir is shared.
    pub static TEST_MANIFEST_OVERLAY: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Where the overlay is read from, and whether that place was named
/// explicitly (an explicit file that is missing is an error; the default one
/// is optional).
pub fn manifest_overlay_path() -> Option<(std::path::PathBuf, bool)> {
    #[cfg(test)]
    {
        TEST_MANIFEST_OVERLAY.with(|slot| slot.borrow().clone().map(|path| (path, true)))
    }
    #[cfg(not(test))]
    {
        match std::env::var_os(MANIFEST_OVERLAY_ENV).filter(|value| !value.is_empty()) {
            Some(path) => Some((std::path::PathBuf::from(path), true)),
            None => local_store::data_dir().map(|dir| (dir.join("datasets.toml"), false)),
        }
    }
}

/// Read and parse the overlay: `Ok(None)` when there is none.
///
/// # Errors
/// An unreadable explicit file, or an overlay that does not parse.
pub fn load_manifest_overlay() -> Result<Option<LoadedOverlay>, OverlayLoadError> {
    let Some((path, explicit)) = manifest_overlay_path() else {
        return Ok(None);
    };
    let shown = path.display().to_string();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(None);
        }
        Err(error) => {
            return Err(OverlayLoadError {
                path: shown,
                message: format!("the overlay file cannot be read: {error}"),
                did_you_mean: Vec::new(),
            });
        }
    };
    match parse_overlay(&text) {
        Ok(overlay) => Ok(Some(LoadedOverlay {
            path: shown,
            overlay,
        })),
        Err(error) => Err(OverlayLoadError {
            path: shown,
            message: error.message(),
            did_you_mean: error.did_you_mean(),
        }),
    }
}

/// Apply the overlay entry for `manifest`, if any; the overlay file's path
/// when one applied.
fn apply_manifest_overlay(
    store: &Store,
    manifest: &mut DatasetManifest,
) -> Result<Option<String>, DatasetLookupError> {
    let Some(loaded) = load_manifest_overlay().map_err(DatasetLookupError::Overlay)? else {
        return Ok(None);
    };
    apply_loaded_manifest_overlay(store, manifest, &loaded)
}

fn apply_loaded_manifest_overlay(
    store: &Store,
    manifest: &mut DatasetManifest,
    loaded: &LoadedOverlay,
) -> Result<Option<String>, DatasetLookupError> {
    let overlay_error = |error: franken_snowflake_catalog::overlay::OverlayError| {
        DatasetLookupError::Overlay(OverlayLoadError {
            path: loaded.path.clone(),
            message: error.message(),
            did_you_mean: error.did_you_mean(),
        })
    };
    let mut resolver = OverlayResolver::new(&loaded.overlay, &[]);
    if resolver.requires_catalog(manifest) {
        // Historical and object-limited snapshots do not prove that a
        // case-distinct sibling is absent. Use the composed current inventory,
        // and only load it for a selector that actually requires shorthand.
        let (inventory, _) =
            current_catalog_snapshot(store, &manifest.profile, None, None)?.ok_or_else(|| {
                DatasetLookupError::Corrupt(
                    "the current catalog is unavailable for resolving a dataset overlay; rescan the intended profile"
                        .to_owned(),
                )
            })?;
        resolver = OverlayResolver::new(&loaded.overlay, &inventory.datasets);
    }
    let Some(entry) = resolver.resolve(manifest).map_err(&overlay_error)? else {
        return Ok(None);
    };
    apply_dataset_overlay(manifest, entry).map_err(overlay_error)?;
    Ok(Some(loaded.path.clone()))
}

/// Resolve an exact dataset id from the current local catalog, then apply its
/// overlay. A discovered id is scoped to its profile; legacy unscoped ids
/// require a rescan before they can be used. Historical manifests remain in the
/// cache for receipts, but a newer covering scan can make an id unavailable.
pub fn load_dataset(store: &Store, dataset_id: &str) -> Result<StoredDataset, DatasetLookupError> {
    let mut stored = match load_current_dataset(store, dataset_id) {
        Err(DatasetLookupError::NotFound { dataset_id, .. }) => {
            return Err(DatasetLookupError::NotFound {
                dataset_id,
                known: known_dataset_ids(store),
            });
        }
        result => result?,
    };
    stored.overlay = apply_manifest_overlay(store, &mut stored.manifest)?;
    if stored.overlay.is_some()
        && let Some(entry) = stored
            .snapshot
            .datasets
            .iter_mut()
            .find(|dataset| dataset.id == stored.manifest.id)
    {
        *entry = stored.manifest.clone();
    }
    Ok(stored)
}

/// One snapshot payload, parsed at most once during a batch of lookups.
struct CachedCatalogSnapshot {
    record: CatalogSnapshotRecord,
    parsed: std::cell::OnceCell<Result<CatalogSnapshot, String>>,
    dataset_indices: std::cell::OnceCell<std::collections::BTreeMap<String, usize>>,
}

impl CachedCatalogSnapshot {
    fn snapshot(&self) -> Result<&CatalogSnapshot, DatasetLookupError> {
        match self.parsed.get_or_init(|| {
            serde_json::from_str(&self.record.payload.canonical).map_err(|error| error.to_string())
        }) {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => Err(DatasetLookupError::Corrupt(format!(
                "snapshot payload: {error}"
            ))),
        }
    }

    fn dataset(&self, id: &str) -> Result<Option<&DatasetManifest>, DatasetLookupError> {
        let snapshot = self.snapshot()?;
        let indices = self.dataset_indices.get_or_init(|| {
            let mut indices = std::collections::BTreeMap::new();
            for (index, dataset) in snapshot.datasets.iter().enumerate() {
                indices.entry(dataset.id.clone()).or_insert(index);
            }
            indices
        });
        Ok(indices.get(id).map(|index| &snapshot.datasets[*index]))
    }

    /// Establish source authority before applying any database/schema filter.
    /// An empty scan in another scope can still mark an account/user/role change.
    fn authority_fingerprint(&self, profile: &str) -> Result<&str, DatasetLookupError> {
        let snapshot = self.snapshot()?;
        if self.record.profile_id != profile
            || snapshot.provenance.snapshot_id != self.record.snapshot_id
            || snapshot.provenance.profile_fingerprint.is_empty()
            || snapshot.discovery_scope.as_ref().is_some_and(|scope| {
                scope.database != self.record.database_name
                    || scope.schema != self.record.schema_name
            })
        {
            return Err(DatasetLookupError::Corrupt(format!(
                "snapshot `{}` has inconsistent profile, authority or discovery scope; rescan the intended profile",
                self.record.snapshot_id
            )));
        }
        Ok(&snapshot.provenance.profile_fingerprint)
    }
}

/// Only the newest contiguous scans under one authority contribute current
/// facts. Globally order the profile's history before calling this helper.
/// Stopping at the first transition prevents A -> B -> A from reviving the
/// first A period. Historical snapshots remain available for explicit review.
fn current_authority_epoch_len(
    history: &[CachedCatalogSnapshot],
    profile: &str,
) -> Result<usize, DatasetLookupError> {
    let Some(newest) = history.first() else {
        return Ok(0);
    };
    let authority = newest.authority_fingerprint(profile)?;
    for (index, entry) in history.iter().enumerate().skip(1) {
        if entry.authority_fingerprint(profile)? != authority {
            return Ok(index);
        }
    }
    Ok(history.len())
}

struct CachedCatalogHistory {
    snapshots: Vec<CachedCatalogSnapshot>,
    authority_epoch_len: usize,
}

impl CachedCatalogHistory {
    fn load(store: &Store, profile: &str) -> Result<Self, DatasetLookupError> {
        let mut records = store
            .cache
            .catalog_snapshots(profile, None, None)
            .map_err(DatasetLookupError::Cache)?;
        records.retain(|record| record.source_kind != "catalog_inventory");
        records.sort_by(|left, right| {
            right
                .captured_at_ms
                .cmp(&left.captured_at_ms)
                .then_with(|| right.snapshot_id.cmp(&left.snapshot_id))
        });
        let snapshots: Vec<_> = records
            .into_iter()
            .map(|record| CachedCatalogSnapshot {
                record,
                parsed: std::cell::OnceCell::new(),
                dataset_indices: std::cell::OnceCell::new(),
            })
            .collect();
        let authority_epoch_len = current_authority_epoch_len(&snapshots, profile)?;
        Ok(Self {
            snapshots,
            authority_epoch_len,
        })
    }
}

/// Automatic drift compares one source; explicit catalog diff keeps its
/// historical comparison contract. Use a raw scan so the baseline snapshot id
/// still names a persisted artifact rather than an unpersisted composed view.
#[cfg(any(feature = "live", test))]
pub(crate) fn current_scan_for_drift(
    store: &Store,
    profile: &str,
    database: &str,
    schema: Option<&str>,
    authority: &str,
) -> Result<Option<CatalogSnapshot>, DatasetLookupError> {
    let history = CachedCatalogHistory::load(store, profile)?;
    let Some(newest) = history.snapshots.first() else {
        return Ok(None);
    };
    if newest.authority_fingerprint(profile)? != authority {
        return Ok(None);
    }
    history
        .snapshots
        .iter()
        .take(history.authority_epoch_len)
        .find(|entry| {
            entry.record.database_name.as_deref() == Some(database)
                && entry.record.schema_name.as_deref() == schema
        })
        .map(|entry| entry.snapshot().cloned())
        .transpose()
}

/// Borrow metadata while checking a batch of ids; only a caller that needs a
/// whole StoredDataset clones its snapshot.
struct ResolvedDataset<'a> {
    manifest: &'a DatasetManifest,
    snapshot: &'a CatalogSnapshot,
    snapshot_record: &'a CatalogSnapshotRecord,
}

/// A lookup batch loads each profile's snapshot history once. Suggestions and
/// overlay validation can contain thousands of ids: cloning and parsing a full
/// catalog payload for every id would amplify their memory and CPU cost.
struct DatasetResolver<'a> {
    store: &'a Store,
    histories: std::collections::BTreeMap<String, CachedCatalogHistory>,
}

impl<'a> DatasetResolver<'a> {
    fn new(store: &'a Store) -> Self {
        Self {
            store,
            histories: std::collections::BTreeMap::new(),
        }
    }

    fn resolve(&mut self, dataset_id: &str) -> Result<ResolvedDataset<'_>, DatasetLookupError> {
        let record = match self
            .store
            .cache
            .dataset_manifest(dataset_id)
            .map_err(DatasetLookupError::Cache)?
        {
            Some(record) => record,
            None => {
                return Err(DatasetLookupError::NotFound {
                    dataset_id: dataset_id.to_owned(),
                    known: Vec::new(),
                });
            }
        };
        let manifest: DatasetManifest = serde_json::from_str(&record.manifest.canonical)
            .map_err(|error| DatasetLookupError::Corrupt(format!("manifest payload: {error}")))?;
        if record.dataset_id != dataset_id
            || manifest.id != record.dataset_id
            || manifest.profile != record.profile_id
            || manifest.database != record.database_name
            || manifest.schema != record.schema_name
            || manifest.object != record.object_name
        {
            return Err(DatasetLookupError::Corrupt(format!(
                "dataset `{dataset_id}` has inconsistent profile or object identity in its cache record"
            )));
        }
        if franken_snowflake_catalog::discovery::is_legacy_dataset_id(
            dataset_id,
            &manifest.database,
            &manifest.schema,
            &manifest.object,
        ) {
            return Err(DatasetLookupError::Corrupt(format!(
                "dataset `{dataset_id}` uses a legacy id that is not bound to a profile; another profile's scan may have replaced it. Run `franken-snowflake catalog scan <intended-profile> --database <db> --schema <schema> --json` and use the new dataset id"
            )));
        }
        let snapshot_id = record
            .snapshot_id
            .as_deref()
            .ok_or_else(|| DatasetLookupError::Corrupt("manifest has no snapshot id".to_owned()))?;
        let history = match self.histories.entry(manifest.profile.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(CachedCatalogHistory::load(self.store, &manifest.profile)?)
            }
        };
        let epoch_len = history.authority_epoch_len;
        let history = &history.snapshots;
        let original_index = history
            .iter()
            .position(|entry| entry.record.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                DatasetLookupError::Corrupt(format!(
                    "catalog snapshot {snapshot_id} is missing from the recorded profile"
                ))
            })?;
        let original = &history[original_index];
        let snapshot_record = &original.record;
        let snapshot = original.snapshot()?;
        let snapshot_manifest = original.dataset(dataset_id)?.ok_or_else(|| {
            DatasetLookupError::Corrupt(format!(
                "dataset `{dataset_id}` is missing from its recorded catalog snapshot"
            ))
        })?;
        if snapshot_record.profile_id != manifest.profile
            || snapshot.provenance.snapshot_id != snapshot_id
            || manifest.provenance.snapshot_id != snapshot_id
            || snapshot.provenance.profile_fingerprint != manifest.provenance.profile_fingerprint
            || snapshot_manifest != &manifest
        {
            return Err(DatasetLookupError::Corrupt(format!(
                "dataset `{dataset_id}` does not match its recorded profile and catalog snapshot; rescan the intended profile before querying"
            )));
        }
        let previous_authority = original_index >= epoch_len;
        let stale_authority = || {
            DatasetLookupError::Corrupt(format!(
                "dataset `{dataset_id}` belongs to a previous catalog authority for profile `{}`; its account, user or role changed between scans. Rescan the intended database/schema before planning or executing this dataset",
                manifest.profile
            ))
        };
        // The manifest table is an upsert index, not a current-inventory proof:
        // persist_snapshot preserves manifests absent from a rescan.
        // Consult snapshots in their cache ordering, including database-wide
        // and schema scans. Other schemas/objects cannot retire this id, and
        // partial or legacy inventories cannot prove an object's absence.
        for entry in history.iter().take(epoch_len) {
            let newer_record = &entry.record;
            if (newer_record.captured_at_ms, &newer_record.snapshot_id)
                <= (snapshot_record.captured_at_ms, &snapshot_record.snapshot_id)
            {
                break;
            }
            if newer_record
                .database_name
                .as_deref()
                .is_some_and(|database| database != manifest.database)
                || newer_record
                    .schema_name
                    .as_deref()
                    .is_some_and(|schema| schema != manifest.schema)
            {
                continue;
            }
            let newer = entry.snapshot()?;
            if newer_record.profile_id != manifest.profile
                || newer.provenance.snapshot_id != newer_record.snapshot_id
                || newer.discovery_scope.as_ref().is_some_and(|scope| {
                    scope.database != newer_record.database_name
                        || scope.schema != newer_record.schema_name
                })
            {
                return Err(DatasetLookupError::Corrupt(format!(
                    "snapshot `{}` has inconsistent profile or discovery scope; rescan the intended profile before querying",
                    newer_record.snapshot_id
                )));
            }
            let complete_covering_scan = newer.discovery_scope.as_ref().is_some_and(|scope| {
                scope.tables_complete
                    && scope.database.as_deref() == Some(manifest.database.as_str())
                    && scope
                        .schema
                        .as_deref()
                        .is_none_or(|schema| schema == manifest.schema)
                    && scope
                        .object
                        .as_deref()
                        .is_none_or(|object| object == manifest.object)
            });
            let Some(current) = entry.dataset(dataset_id)? else {
                if complete_covering_scan {
                    if previous_authority {
                        return Err(stale_authority());
                    }
                    return Err(DatasetLookupError::NotFound {
                        dataset_id: dataset_id.to_owned(),
                        known: Vec::new(),
                    });
                }
                continue;
            };
            if current.profile != manifest.profile
                || current.database != manifest.database
                || current.schema != manifest.schema
                || current.object != manifest.object
                || current.provenance.snapshot_id != newer_record.snapshot_id
                || current.provenance.profile_fingerprint != newer.provenance.profile_fingerprint
            {
                return Err(DatasetLookupError::Corrupt(format!(
                    "dataset `{dataset_id}` changed identity in a newer catalog snapshot; rescan the intended profile before querying"
                )));
            }
            ensure_complete_dataset_columns(newer, current)?;
            // A newer scan can finish before every manifest upsert is flushed,
            // or an older upsert can win a persistence race. Resolve directly
            // from the newest snapshot in either case.
            return Ok(ResolvedDataset {
                manifest: current,
                snapshot: newer,
                snapshot_record: newer_record,
            });
        }
        if previous_authority {
            return Err(stale_authority());
        }
        ensure_complete_dataset_columns(snapshot, snapshot_manifest)?;
        Ok(ResolvedDataset {
            manifest: snapshot_manifest,
            snapshot,
            snapshot_record,
        })
    }
}

/// A partial schema must not silently replace complete metadata or make an
/// ambiguous axis appear unique. Legacy snapshots retain unknown completeness;
/// every new discovery run records an explicit result, including default-database
/// scans. Check only the selected snapshot so a later complete scan can repair it.
fn ensure_complete_dataset_columns(
    snapshot: &CatalogSnapshot,
    manifest: &DatasetManifest,
) -> Result<(), DatasetLookupError> {
    if snapshot
        .discovery_scope
        .as_ref()
        .is_some_and(|scope| scope.columns_complete == Some(false))
    {
        let rescan = format!(
            "franken-snowflake catalog scan {} --database {} --schema {} --json",
            crate::shell_argument(&manifest.profile),
            crate::shell_argument(&manifest.database),
            crate::shell_argument(&manifest.schema),
        );
        return Err(DatasetLookupError::Corrupt(format!(
            "dataset `{}` comes from snapshot `{}` with an incomplete column listing; rescan before planning or executing: {rescan}",
            manifest.id, snapshot.provenance.snapshot_id,
        )));
    }
    Ok(())
}

/// Resolve metadata without overlays or suggestions.
fn load_current_dataset(
    store: &Store,
    dataset_id: &str,
) -> Result<StoredDataset, DatasetLookupError> {
    let mut resolver = DatasetResolver::new(store);
    let resolved = resolver.resolve(dataset_id)?;
    Ok(StoredDataset {
        manifest: resolved.manifest.clone(),
        snapshot: resolved.snapshot.clone(),
        snapshot_record: resolved.snapshot_record.clone(),
        overlay: None,
    })
}

/// Only currently available dataset ids (for `did_you_mean` and not-found
/// messages), excluding manifests retained solely as historical metadata.
fn known_dataset_ids(store: &Store) -> Vec<String> {
    let mut resolver = DatasetResolver::new(store);
    store
        .cache
        .dataset_ids()
        .unwrap_or_default()
        .into_iter()
        .filter(|id| resolver.resolve(id).is_ok())
        .collect()
}

/// A dataset manifest overlay that does not parse or does not fit its
/// dataset: a usage error naming the file, never a silent fallback to the
/// inferred roles.
fn overlay_error_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    error: OverlayLoadError,
) -> Outcome {
    typed_error(
        format,
        command_id,
        output_contract_id,
        request_id,
        None,
        SnowflakeErrorCode::UsageError,
        format!(
            "the dataset manifest overlay {} is invalid: {}",
            error.path, error.message
        ),
        vec![json_string(error.path.clone())],
        vec!["franken-snowflake dataset validate-manifest --json".to_string()],
        vec![
            format!("edit {} (or unset {MANIFEST_OVERLAY_ENV})", error.path),
            "franken-snowflake dataset validate-manifest --json".to_string(),
        ],
        error.did_you_mean,
    )
}

/// Keep every currently known object identity when checking overlay selectors.
/// An incomplete column listing may block querying a dataset, but must not
/// hide its identity and make a case-insensitive selector falsely unique.
fn overlay_validation_catalog(store: &Store) -> Result<Vec<DatasetManifest>, DatasetLookupError> {
    let mut profiles = std::collections::BTreeSet::new();
    for id in store
        .cache
        .dataset_ids()
        .map_err(DatasetLookupError::Cache)?
    {
        let record = store
            .cache
            .dataset_manifest(&id)
            .map_err(DatasetLookupError::Cache)?
            .ok_or_else(|| {
                DatasetLookupError::Corrupt(format!(
                    "dataset `{id}` is listed in the cache but its manifest is unavailable"
                ))
            })?;
        profiles.insert(record.profile_id);
    }
    let mut manifests = Vec::new();
    for profile in profiles {
        if let Some((inventory, _)) = current_catalog_snapshot(store, &profile, None, None)? {
            manifests.extend(inventory.datasets);
        }
    }
    Ok(manifests)
}

/// `dataset validate-manifest`: parse the overlay and check each entry
/// against the datasets in the local store (reality-check bead oj0.35). An
/// entry that matches no stored dataset is a warning (scan it first); a field
/// naming a column its dataset lacks is an error.
pub fn validate_manifest_outcome(format: OutputFormat, request_id: String) -> Outcome {
    const COMMAND: &str = "dataset.validate_manifest";
    const CONTRACT: &str = "fsnow.dataset.validate_manifest.v1";
    let located = manifest_overlay_path();
    let loaded = match load_manifest_overlay() {
        Ok(Some(loaded)) => loaded,
        Ok(None) => {
            let path = located.map(|(path, _)| path.display().to_string());
            let mut envelope = base_envelope(
                true,
                "success",
                COMMAND,
                CONTRACT,
                request_id,
                json_object(vec![
                    ("path", option_json(path.clone())),
                    ("present", Json::Bool(false)),
                    ("entries", json_array(Vec::new())),
                ]),
            );
            envelope.warnings = vec![json_string(format!(
                "no dataset manifest overlay: create {} or set {MANIFEST_OVERLAY_ENV}; discovery's inferred roles apply",
                path.unwrap_or_else(|| "<data dir>/datasets.toml".to_owned())
            ))];
            return Outcome {
                status: CoreExitCode::Success,
                body: Body::Envelope { envelope, format },
            };
        }
        Err(error) => {
            return overlay_error_outcome(format, COMMAND, CONTRACT, request_id, error);
        }
    };
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return store_error(format, COMMAND, CONTRACT, request_id, None, &error);
        }
    };
    let manifests = match overlay_validation_catalog(&store) {
        Ok(manifests) => manifests,
        Err(error) => {
            return dataset_lookup_error_outcome(format, COMMAND, CONTRACT, request_id, error);
        }
    };
    let resolver = OverlayResolver::new(&loaded.overlay, &manifests);
    let mut selected = Vec::new();
    for manifest in &manifests {
        match resolver.resolve(manifest) {
            Ok(Some(entry)) => selected.push((manifest, entry)),
            Ok(None) => {}
            Err(error) => {
                return overlay_error_outcome(
                    format,
                    COMMAND,
                    CONTRACT,
                    request_id,
                    OverlayLoadError {
                        path: loaded.path.clone(),
                        message: error.message(),
                        did_you_mean: error.did_you_mean(),
                    },
                );
            }
        }
    }
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for (index, entry) in loaded.overlay.datasets.iter().enumerate() {
        let target = entry.id.clone().unwrap_or_else(|| {
            format!(
                "{}.{}.{}",
                entry.database.as_deref().unwrap_or_default(),
                entry.schema.as_deref().unwrap_or_default(),
                entry.object.as_deref().unwrap_or_default()
            )
        });
        let mut matched = Vec::new();
        for (manifest, found) in &selected {
            if !std::ptr::eq(*found, entry) {
                continue;
            }
            let mut applied = (*manifest).clone();
            if let Err(error) = apply_dataset_overlay(&mut applied, entry) {
                return overlay_error_outcome(
                    format,
                    COMMAND,
                    CONTRACT,
                    request_id,
                    OverlayLoadError {
                        path: loaded.path.clone(),
                        message: format!("datasets[{index}]: {}", error.message()),
                        did_you_mean: error.did_you_mean(),
                    },
                );
            }
            matched.push(json_string(manifest.id.clone()));
        }
        if matched.is_empty() {
            warnings.push(json_string(format!(
                "datasets[{index}] ({target}) matches no dataset in the local store yet; run a catalog scan for it"
            )));
        }
        entries.push(json_object(vec![
            ("index", Json::Number(index as i64)),
            ("target", json_string(target)),
            ("fields", Json::Number(entry.fields.len() as i64)),
            ("matched", json_array(matched)),
        ]));
    }
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("path", json_string(loaded.path)),
            ("present", Json::Bool(true)),
            ("entry_count", Json::Number(entries.len() as i64)),
            ("entries", json_array(entries)),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.warnings = warnings;
    envelope.safe_next_commands =
        vec!["franken-snowflake dataset inspect <dataset-id> --json".to_string()];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

pub fn dataset_lookup_error_outcome(
    format: OutputFormat,
    command_id: &'static str,
    output_contract_id: &'static str,
    request_id: String,
    error: DatasetLookupError,
) -> Outcome {
    match error {
        DatasetLookupError::Cache(error) => cache_error(
            format,
            command_id,
            output_contract_id,
            request_id,
            None,
            &error,
        ),
        DatasetLookupError::Corrupt(detail) => typed_error(
            format,
            command_id,
            output_contract_id,
            request_id,
            None,
            SnowflakeErrorCode::MetadataError,
            format!("local catalog metadata is unreadable: {detail}"),
            vec![json_string("local store")],
            vec![
                "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                    .to_string(),
            ],
            vec!["franken-snowflake doctor --json".to_string()],
            vec![],
        ),
        DatasetLookupError::Overlay(error) => {
            overlay_error_outcome(format, command_id, output_contract_id, request_id, error)
        }
        DatasetLookupError::NotFound { dataset_id, known } => {
            let known_refs: Vec<&str> = known.iter().map(String::as_str).collect();
            let suggestions = did_you_mean(&dataset_id, &known_refs);
            typed_error(
                format,
                command_id,
                output_contract_id,
                request_id,
                None,
                SnowflakeErrorCode::MetadataError,
                format!(
                    "dataset `{dataset_id}` is not available in the current local catalog ({} known); run a catalog scan for its database/schema first",
                    known.len()
                ),
                vec![json_string("local store")],
                vec![
                    "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                        .to_string(),
                ],
                vec![
                    "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                        .to_string(),
                ],
                suggestions,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// dataset inspect
// ---------------------------------------------------------------------------

fn roles_json(manifest: &DatasetManifest) -> Json {
    let role_columns = |role: FieldRole| {
        string_array(
            manifest
                .fields
                .iter()
                .filter(|field| field.role == role)
                .map(|field| field.column.clone())
                .collect(),
        )
    };
    json_object(vec![
        ("entity_key", role_columns(FieldRole::EntityKey)),
        ("time_index", role_columns(FieldRole::TimeIndex)),
        ("known_at", role_columns(FieldRole::KnownAt)),
        ("feature", role_columns(FieldRole::Feature)),
        ("label", role_columns(FieldRole::Label)),
        ("metadata", role_columns(FieldRole::Metadata)),
    ])
}

fn snapshot_meta_json(record: &CatalogSnapshotRecord, served_from: &str) -> Json {
    json_object(vec![
        ("snapshot_id", json_string(record.snapshot_id.clone())),
        ("profile_id", json_string(record.profile_id.clone())),
        ("source_kind", json_string(record.source_kind.clone())),
        ("database", option_json(record.database_name.clone())),
        ("schema", option_json(record.schema_name.clone())),
        (
            "captured_at_ms",
            Json::Number(i64::try_from(record.captured_at_ms).unwrap_or(i64::MAX)),
        ),
        (
            "captured_at",
            json_string(local_store::rfc3339_utc(
                i64::try_from(record.captured_at_ms / 1000).unwrap_or(0),
            )),
        ),
        ("served_from", json_string(served_from)),
        (
            "payload_hash",
            json_string(record.payload.address.digest_hex.clone()),
        ),
    ])
}

/// `dataset inspect <dataset-id> --json`: manifest + column catalog + operator
/// catalog from the local store. Offline.
pub fn dataset_inspect_outcome(
    format: OutputFormat,
    request_id: String,
    dataset_id: String,
) -> Outcome {
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return store_error(
                format,
                "dataset.inspect",
                "fsnow.dataset.inspect.v1",
                request_id,
                None,
                &error,
            );
        }
    };
    let stored = match load_dataset(&store, &dataset_id) {
        Ok(stored) => stored,
        Err(error) => {
            return dataset_lookup_error_outcome(
                format,
                "dataset.inspect",
                "fsnow.dataset.inspect.v1",
                request_id,
                error,
            );
        }
    };
    let columns = stored.snapshot.columns_for_dataset(&stored.manifest.id);
    let profile = stored.manifest.profile.clone();
    let example_sql = format!(
        "select * from {} limit {}",
        quote_qualified_object(
            &stored.manifest.database,
            &stored.manifest.schema,
            &stored.manifest.object
        ),
        stored.manifest.default_limit
    );
    let mut envelope = base_envelope(
        true,
        "success",
        "dataset.inspect",
        "fsnow.dataset.inspect.v1",
        request_id,
        json_object(vec![
            ("dataset_id", json_string(stored.manifest.id.clone())),
            ("manifest", Json::from_value(&stored.manifest)),
            ("overlay", option_json(stored.overlay.clone())),
            ("roles", roles_json(&stored.manifest)),
            ("column_count", Json::Number(columns.len() as i64)),
            (
                "columns",
                json_array(columns.iter().map(Json::from_value).collect()),
            ),
            (
                "relations",
                object_relations_json(
                    &stored.snapshot,
                    &ObjectRef::new(
                        &stored.manifest.database,
                        &stored.manifest.schema,
                        &stored.manifest.object,
                    ),
                ),
            ),
            (
                "operators",
                json_array(
                    stored
                        .snapshot
                        .operators
                        .iter()
                        .map(operator_summary_json)
                        .collect(),
                ),
            ),
            (
                "snapshot",
                snapshot_meta_json(&stored.snapshot_record, "local_store"),
            ),
            (
                "store",
                json_object(vec![(
                    "data_dir",
                    json_string(store.dir.display().to_string()),
                )]),
            ),
            (
                "query_example",
                json_string(format!(
                    "franken-snowflake query run --profile {profile} --sql \"{example_sql}\" --json"
                )),
            ),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(profile.clone());
    envelope.safe_next_commands = vec![
        format!(
            "franken-snowflake dataset profile {} --json",
            stored.manifest.id
        ),
        format!("franken-snowflake query run --profile {profile} --sql \"{example_sql}\" --json"),
        "franken-snowflake dataset describe-operator between --jsonschema".to_string(),
    ];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// dataset profile (APPROX_* pushdown plan)
// ---------------------------------------------------------------------------

/// A pushdown profiling plan: one statement computing row count, approximate
/// distinct counts, null counts, and min/max per column, executed Snowflake-
/// side (never local statistics).
pub struct ProfilePlan {
    pub sql: String,
    pub dataset_id: String,
    pub profile: String,
    pub database: String,
    pub schema: String,
    pub object: String,
    pub profile_fingerprint: String,
    pub profiled_columns: Vec<String>,
    pub skipped_columns: Vec<String>,
    pub statement_timeout_seconds: u32,
}

/// Decode a bounded explicit selection before touching the store or the network.
pub(super) fn parse_profile_columns(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let columns: Vec<String> = serde_json::from_str(raw)
        .map_err(|err| format!("--columns requires a JSON array of catalog column names: {err}"))?;
    if columns.is_empty()
        || columns.len() > PROFILE_COLUMN_CAP
        || columns.iter().any(String::is_empty)
    {
        return Err(format!(
            "--columns requires 1..={PROFILE_COLUMN_CAP} nonempty catalog column names"
        ));
    }
    Ok(columns)
}

fn profile_columns<'a>(
    columns: &[&'a ColumnCatalogEntry],
    requested: &[String],
) -> Result<Vec<&'a ColumnCatalogEntry>, (String, Vec<String>)> {
    if requested.is_empty() {
        return Ok(columns.to_vec());
    }
    let mut seen = std::collections::BTreeSet::new();
    requested
        .iter()
        .map(|name| {
            let column =
                franken_snowflake_catalog::predicate::resolve_column(name, columns.iter().copied())
                    .map_err(|error| (error.message, error.did_you_mean))?;
            if !seen.insert(&column.column) {
                return Err((
                    format!("--columns repeats catalog column {:?}", column.column),
                    vec![],
                ));
            }
            Ok(column)
        })
        .collect()
}

/// Build the profiling statement for a dataset. Columns beyond
/// [`PROFILE_COLUMN_CAP`] are skipped (reported), and semi-structured or
/// unknown-typed columns get null/distinct counts only.
pub fn build_profile_plan(
    manifest: &DatasetManifest,
    columns: &[&ColumnCatalogEntry],
) -> ProfilePlan {
    let mut select = vec!["COUNT(*) AS \"ROW_COUNT\"".to_string()];
    let mut profiled = Vec::new();
    let mut skipped = Vec::new();
    for column in columns {
        if profiled.len() >= PROFILE_COLUMN_CAP {
            skipped.push(column.column.clone());
            continue;
        }
        let ident = quote_identifier(&column.column);
        let alias = |suffix: &str| quote_identifier(&format!("{}__{suffix}", column.column));
        select.push(format!(
            "APPROX_COUNT_DISTINCT({ident}) AS {}",
            alias("approx_distinct")
        ));
        select.push(format!(
            "COUNT(*) - COUNT({ident}) AS {}",
            alias("null_count")
        ));
        if matches!(
            column.dtype_class,
            DtypeClass::Number
                | DtypeClass::Date
                | DtypeClass::Time
                | DtypeClass::Timestamp
                | DtypeClass::String
                | DtypeClass::Boolean
        ) {
            select.push(format!("MIN({ident}) AS {}", alias("min")));
            select.push(format!("MAX({ident}) AS {}", alias("max")));
        }
        profiled.push(column.column.clone());
    }
    let sql = format!(
        "SELECT {} FROM {}",
        select.join(", "),
        quote_qualified_object(&manifest.database, &manifest.schema, &manifest.object)
    );
    ProfilePlan {
        sql,
        dataset_id: manifest.id.clone(),
        profile: manifest.profile.clone(),
        database: manifest.database.clone(),
        schema: manifest.schema.clone(),
        object: manifest.object.clone(),
        profile_fingerprint: manifest.provenance.profile_fingerprint.clone(),
        profiled_columns: profiled,
        skipped_columns: skipped,
        statement_timeout_seconds: 60,
    }
}

/// The `data` payload describing a profile plan (shared by the plan-only and
/// executed forms).
pub fn profile_plan_json(plan: &ProfilePlan, executed: bool) -> Vec<(&'static str, Json)> {
    vec![
        ("dataset_id", json_string(plan.dataset_id.clone())),
        ("profile_id", json_string(plan.profile.clone())),
        (
            "profile_fingerprint",
            json_string(plan.profile_fingerprint.clone()),
        ),
        (
            "object",
            json_string(quote_qualified_object(
                &plan.database,
                &plan.schema,
                &plan.object,
            )),
        ),
        ("pushdown", Json::Bool(true)),
        ("local_stats_computation", Json::Bool(false)),
        ("executed", Json::Bool(executed)),
        ("sql", json_string(plan.sql.clone())),
        (
            "statement_timeout_seconds",
            Json::Number(i64::from(plan.statement_timeout_seconds)),
        ),
        (
            "profiled_columns",
            string_array(plan.profiled_columns.clone()),
        ),
        (
            "skipped_columns",
            string_array(plan.skipped_columns.clone()),
        ),
        (
            "column_cap",
            Json::Number(i64::try_from(PROFILE_COLUMN_CAP).unwrap_or(i64::MAX)),
        ),
    ]
}

/// Resolve the dataset and build its profiling plan, or the typed error.
pub fn resolve_profile_plan(
    format: OutputFormat,
    request_id: &str,
    dataset_id: &str,
    requested: &[String],
) -> Result<ProfilePlan, Outcome> {
    let store = local_store::open_store().map_err(|error| {
        store_error(
            format,
            "dataset.profile",
            "fsnow.dataset.profile.v1",
            request_id.to_owned(),
            None,
            &error,
        )
    })?;
    let stored = load_dataset(&store, dataset_id).map_err(|error| {
        dataset_lookup_error_outcome(
            format,
            "dataset.profile",
            "fsnow.dataset.profile.v1",
            request_id.to_owned(),
            error,
        )
    })?;
    let columns = stored.snapshot.columns_for_dataset(&stored.manifest.id);
    let columns = profile_columns(&columns, requested).map_err(|(message, suggestions)| {
        typed_error(
            format,
            "dataset.profile",
            "fsnow.dataset.profile.v1",
            request_id.to_owned(),
            Some(stored.manifest.profile.clone()),
            SnowflakeErrorCode::UsageError,
            message,
            vec![],
            vec![format!(
                "franken-snowflake dataset inspect {} --json",
                crate::shell_argument(dataset_id)
            )],
            vec![],
            suggestions,
        )
    })?;
    Ok(build_profile_plan(&stored.manifest, &columns))
}

/// `dataset profile <dataset-id> --json` without execution: the pushdown plan.
pub fn dataset_profile_plan_outcome(
    format: OutputFormat,
    request_id: String,
    dataset_id: String,
    requested: &[String],
    execute_requested_but_unavailable: bool,
) -> Outcome {
    let plan = match resolve_profile_plan(format, &request_id, &dataset_id, requested) {
        Ok(plan) => plan,
        Err(outcome) => return outcome,
    };
    let profile = plan.profile.clone();
    let mut data = profile_plan_json(&plan, false);
    data.push(("will_submit", Json::Bool(false)));
    let mut warnings = Vec::new();
    if execute_requested_but_unavailable {
        warnings.push(json_string(
            "--execute was requested but this build has no live transport; returning the plan only (rebuild with --features live)",
        ));
    }
    if !plan.skipped_columns.is_empty() {
        warnings.push(json_string(format!(
            "{} columns beyond the {PROFILE_COLUMN_CAP}-column cap were skipped",
            plan.skipped_columns.len()
        )));
    }
    let mut envelope = base_envelope(
        true,
        "success",
        "dataset.profile",
        "fsnow.dataset.profile.v1",
        request_id,
        json_object(data),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(profile.clone());
    envelope.warnings = warnings;
    let selection = if requested.is_empty() {
        String::new()
    } else {
        format!(
            " --columns {}",
            crate::shell_argument(&serde_json::json!(&plan.profiled_columns).to_string())
        )
    };
    envelope.safe_next_commands = vec![
        format!(
            "franken-snowflake dataset profile {}{selection} --execute --json",
            crate::shell_argument(&dataset_id)
        ),
        format!(
            "franken-snowflake query run --profile {} --sql {} --json",
            crate::shell_argument(&profile),
            crate::shell_argument(&plan.sql)
        ),
    ];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// catalog scan summary + catalog graph rendering (shared with the live path)
// ---------------------------------------------------------------------------

/// The relation pass as it concerns one object: its primary key, the
/// relations naming it, and the tags set on it or its columns.
fn object_relations_json(snapshot: &CatalogSnapshot, object: &ObjectRef) -> Json {
    let names = |relation: &CatalogRelation| match relation {
        CatalogRelation::ViewDependsOn { view, source, .. } => view == object || source == object,
        CatalogRelation::ForeignKey { from, to, .. } => from == object || to == object,
        CatalogRelation::UsesStage { object: user, .. }
        | CatalogRelation::UsesFileFormat { object: user, .. } => user == object,
        CatalogRelation::StageUsesFileFormat { stage, file_format } => {
            stage == object || file_format == object
        }
    };
    json_object(vec![
        ("discovered", Json::Bool(snapshot.relations_discovered)),
        (
            "primary_key",
            snapshot
                .primary_key(object)
                .map_or(Json::Null, |key| string_array(key.columns.clone())),
        ),
        (
            "foreign_key_inventory_complete",
            Json::Bool(snapshot.foreign_key_inventory_complete),
        ),
        (
            "foreign_keys",
            json_array(
                snapshot
                    .foreign_keys
                    .iter()
                    .filter(|key| &key.from == object || &key.to == object)
                    .map(Json::from_value)
                    .collect(),
            ),
        ),
        (
            "relations",
            json_array(
                snapshot
                    .relations
                    .iter()
                    .filter(|relation| names(relation))
                    .map(Json::from_value)
                    .collect(),
            ),
        ),
        (
            "tags",
            json_array(
                snapshot
                    .tags
                    .iter()
                    .filter(|tag| &tag.object == object)
                    .map(Json::from_value)
                    .collect(),
            ),
        ),
    ])
}

/// Counts of the relation pass plus every gap it left, for the scan envelope.
#[cfg(feature = "live")]
fn relations_summary_json(snapshot: &CatalogSnapshot) -> Json {
    let count = |kind: &str| {
        snapshot
            .relations
            .iter()
            .filter(|relation| match relation {
                CatalogRelation::ViewDependsOn { .. } => kind == "view_depends_on",
                CatalogRelation::ForeignKey { .. } => kind == "foreign_key",
                CatalogRelation::UsesStage { .. } => kind == "uses_stage",
                CatalogRelation::UsesFileFormat { .. }
                | CatalogRelation::StageUsesFileFormat { .. } => kind == "uses_file_format",
            })
            .count() as i64
    };
    json_object(vec![
        ("discovered", Json::Bool(snapshot.relations_discovered)),
        ("view_depends_on", Json::Number(count("view_depends_on"))),
        ("foreign_key", Json::Number(count("foreign_key"))),
        (
            "foreign_key_column_mapping_count",
            Json::Number(snapshot.foreign_keys.len() as i64),
        ),
        (
            "foreign_key_inventory_complete",
            Json::Bool(snapshot.foreign_key_inventory_complete),
        ),
        ("uses_stage", Json::Number(count("uses_stage"))),
        ("uses_file_format", Json::Number(count("uses_file_format"))),
        (
            "primary_key_count",
            Json::Number(snapshot.primary_keys.len() as i64),
        ),
        ("stage_count", Json::Number(snapshot.stages.len() as i64)),
        (
            "file_format_count",
            Json::Number(snapshot.file_formats.len() as i64),
        ),
        ("tag_count", Json::Number(snapshot.tags.len() as i64)),
        (
            "gaps",
            json_array(snapshot.gaps.iter().map(Json::from_value).collect()),
        ),
    ])
}

/// Deterministic summary of a snapshot for the `catalog scan` envelope.
#[cfg(feature = "live")]
pub fn snapshot_summary_json(snapshot: &CatalogSnapshot) -> Vec<(&'static str, Json)> {
    let datasets = snapshot
        .datasets
        .iter()
        .map(|dataset| {
            let column_count = snapshot
                .columns
                .iter()
                .filter(|column| column.dataset_id == dataset.id)
                .count();
            json_object(vec![
                ("dataset_id", json_string(dataset.id.clone())),
                ("database", json_string(dataset.database.clone())),
                ("schema", json_string(dataset.schema.clone())),
                ("object", json_string(dataset.object.clone())),
                ("kind", Json::from_value(&dataset.kind)),
                (
                    "approx_row_count",
                    dataset.approx_row_count.map_or(Json::Null, |value| {
                        Json::Number(i64::try_from(value).unwrap_or(i64::MAX))
                    }),
                ),
                (
                    "bytes",
                    dataset.bytes.map_or(Json::Null, |value| {
                        Json::Number(i64::try_from(value).unwrap_or(i64::MAX))
                    }),
                ),
                ("column_count", Json::Number(column_count as i64)),
                ("roles", roles_json(dataset)),
                ("description", option_json(dataset.description.clone())),
                (
                    "primary_key",
                    snapshot
                        .primary_key(&ObjectRef::new(
                            &dataset.database,
                            &dataset.schema,
                            &dataset.object,
                        ))
                        .map_or(Json::Null, |key| string_array(key.columns.clone())),
                ),
            ])
        })
        .collect();
    vec![
        (
            "schema_version",
            json_string(snapshot.schema_version.clone()),
        ),
        (
            "snapshot_id",
            json_string(snapshot.provenance.snapshot_id.clone()),
        ),
        (
            "discovered_at",
            json_string(snapshot.provenance.discovered_at.clone()),
        ),
        (
            "dataset_count",
            Json::Number(snapshot.datasets.len() as i64),
        ),
        ("column_count", Json::Number(snapshot.columns.len() as i64)),
        (
            "operator_count",
            Json::Number(snapshot.operators.len() as i64),
        ),
        ("relations", relations_summary_json(snapshot)),
        ("datasets", json_array(datasets)),
    ]
}

/// Render a snapshot as the requested `catalog graph` output. `served_from` is
/// `live_scan` or `local_store`; `data_source` is the envelope label to stamp.
#[allow(clippy::too_many_arguments)]
pub fn render_graph_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    snapshot: &CatalogSnapshot,
    snapshot_record: &CatalogSnapshotRecord,
    served_from: &str,
    data_source: &'static str,
    graph_output: GraphOutput,
) -> Outcome {
    let graph = graph_from_snapshot(snapshot);
    match graph_output {
        GraphOutput::Mermaid => Outcome {
            status: CoreExitCode::Success,
            body: Body::Raw {
                data: graph.to_mermaid(),
            },
        },
        GraphOutput::Svg => Outcome {
            status: CoreExitCode::Success,
            body: Body::Raw {
                data: graph.to_svg(),
            },
        },
        GraphOutput::Json | GraphOutput::Toon => {
            let out_format = if matches!(graph_output, GraphOutput::Toon) {
                OutputFormat::Toon
            } else {
                format
            };
            let nodes = graph
                .nodes
                .values()
                .map(|node| {
                    json_object(vec![
                        ("key", json_string(node.key.clone())),
                        ("kind", json_string(node.kind.as_str())),
                        ("label", json_string(node.label.clone())),
                        ("qualified_name", option_json(node.qualified_name.clone())),
                    ])
                })
                .collect();
            let edges = graph
                .edges
                .iter()
                .map(|edge| {
                    json_object(vec![
                        ("source", json_string(edge.source.clone())),
                        ("target", json_string(edge.target.clone())),
                        ("kind", json_string(edge.kind.as_str())),
                        ("detail", option_json(edge.detail.clone())),
                    ])
                })
                .collect();
            let cycles = graph.cycles();
            let mut envelope = base_envelope(
                true,
                "success",
                "catalog.graph",
                "fsnow.catalog.graph.v1",
                request_id,
                json_object(vec![
                    ("profile_id", json_string(profile.clone())),
                    ("database", option_json(database)),
                    ("schema", option_json(schema)),
                    ("snapshot", snapshot_meta_json(snapshot_record, served_from)),
                    (
                        "source_snapshot_ids",
                        string_array(snapshot.source_snapshot_ids.clone()),
                    ),
                    (
                        "catalog_gaps",
                        json_array(snapshot.gaps.iter().map(Json::from_value).collect()),
                    ),
                    ("node_count", Json::Number(graph.node_count() as i64)),
                    ("edge_count", Json::Number(graph.edge_count() as i64)),
                    ("cycle_count", Json::Number(cycles.len() as i64)),
                    ("nodes", json_array(nodes)),
                    ("edges", json_array(edges)),
                    ("mermaid", json_string(graph.to_mermaid())),
                ]),
            );
            envelope.data_source = data_source;
            envelope.profile_id = Some(profile);
            envelope.safe_next_commands = vec![
                "franken-snowflake catalog scan <profile> --database <db> --schema <schema> --json"
                    .to_string(),
                "franken-snowflake dataset inspect <dataset-id> --json".to_string(),
            ];
            if served_from == "local_store" {
                envelope.warnings = vec![json_string(
                    "rendered from the current local catalog inventory; run `catalog scan` to refresh a scope",
                )];
            }
            Outcome {
                status: CoreExitCode::Success,
                body: Body::Envelope {
                    envelope,
                    format: out_format,
                },
            }
        }
    }
}

/// `catalog graph` from the local store: render the current inventory across
/// scanned scopes, or a typed "scan first" error.
#[cfg(not(feature = "live"))]
pub fn catalog_graph_from_store_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    graph_output: GraphOutput,
) -> Outcome {
    let (snapshot, record) = match latest_snapshot(
        format,
        "catalog.graph",
        "fsnow.catalog.graph.v1",
        &request_id,
        &profile,
        database.as_deref(),
        schema.as_deref(),
    ) {
        Ok(current) => current,
        Err(outcome) => return outcome,
    };
    render_graph_outcome(
        format,
        request_id,
        profile,
        database,
        schema,
        &snapshot,
        &record,
        "local_store",
        DATA_SOURCE_CACHE,
        graph_output,
    )
}

/// `catalog diff` from the local store: compare two catalog snapshots or audit
/// schema drift across historical scans.
#[allow(clippy::too_many_arguments)]
pub fn catalog_diff_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: Option<String>,
    schema: Option<String>,
    base_snapshot_id: Option<String>,
    target_snapshot_id: Option<String>,
) -> Outcome {
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return store_error(
                format,
                "catalog.diff",
                "fsnow.catalog.diff.v1",
                request_id,
                Some(profile),
                &error,
            );
        }
    };

    // 1. Resolve target snapshot record.
    let target_record = match &target_snapshot_id {
        Some(id) => match store.cache.catalog_snapshot(id) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                return typed_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile.clone()),
                    SnowflakeErrorCode::MetadataError,
                    format!("Target catalog snapshot `{id}` was not found in the local store."),
                    vec![json_string("local store")],
                    vec![format!(
                        "franken-snowflake catalog scan {profile} --database {} --schema {} --json",
                        database.as_deref().unwrap_or("<db>"),
                        schema.as_deref().unwrap_or("<schema>")
                    )],
                    vec![],
                    vec![],
                );
            }
            Err(error) => {
                return cache_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile),
                    &error,
                );
            }
        },
        None => match store.cache.latest_catalog_snapshot(
            &profile,
            database.as_deref(),
            schema.as_deref(),
        ) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                let scan = format!(
                    "franken-snowflake catalog scan {profile} --database {} --schema {} --json",
                    database.as_deref().unwrap_or("<db>"),
                    schema.as_deref().unwrap_or("<schema>")
                );
                return typed_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile.clone()),
                    SnowflakeErrorCode::MetadataError,
                    format!(
                        "no catalog snapshot for profile `{profile}` (database={}, schema={}) in the local store; run a catalog scan first",
                        database.as_deref().unwrap_or("*"),
                        schema.as_deref().unwrap_or("*")
                    ),
                    vec![json_string("local store")],
                    vec![scan.clone()],
                    vec![scan],
                    vec![],
                );
            }
            Err(error) => {
                return cache_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile),
                    &error,
                );
            }
        },
    };

    // 2. Resolve base snapshot record.
    let base_record = match &base_snapshot_id {
        Some(id) => match store.cache.catalog_snapshot(id) {
            Ok(Some(rec)) => Some(rec),
            Ok(None) => {
                return typed_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile.clone()),
                    SnowflakeErrorCode::MetadataError,
                    format!("Base catalog snapshot `{id}` was not found in the local store."),
                    vec![json_string("local store")],
                    vec![],
                    vec![],
                    vec![],
                );
            }
            Err(error) => {
                return cache_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile),
                    &error,
                );
            }
        },
        None => {
            // Find the snapshot immediately preceding target in this scope.
            let db_scope = database
                .as_deref()
                .or(target_record.database_name.as_deref());
            let sch_scope = schema.as_deref().or(target_record.schema_name.as_deref());
            match store.cache.catalog_snapshots(&profile, db_scope, sch_scope) {
                Ok(snapshots) => snapshots.into_iter().find(|s| {
                    s.snapshot_id != target_record.snapshot_id
                        && (s.captured_at_ms < target_record.captured_at_ms
                            || (s.captured_at_ms == target_record.captured_at_ms
                                && s.snapshot_id < target_record.snapshot_id))
                }),
                Err(error) => {
                    return cache_error(
                        format,
                        "catalog.diff",
                        "fsnow.catalog.diff.v1",
                        request_id,
                        Some(profile),
                        &error,
                    );
                }
            }
        }
    };

    // 3. Deserialize snapshots and compute diff.
    let target_snapshot: CatalogSnapshot =
        match serde_json::from_str(&target_record.payload.canonical) {
            Ok(s) => s,
            Err(error) => {
                return typed_error(
                    format,
                    "catalog.diff",
                    "fsnow.catalog.diff.v1",
                    request_id,
                    Some(profile),
                    SnowflakeErrorCode::MetadataError,
                    format!(
                        "Failed to parse target snapshot `{}`: {error}",
                        target_record.snapshot_id
                    ),
                    vec![json_string("catalog snapshot")],
                    vec![],
                    vec![],
                    vec![],
                );
            }
        };

    let diff = match &base_record {
        Some(base_rec) => {
            let base_snapshot: CatalogSnapshot =
                match serde_json::from_str(&base_rec.payload.canonical) {
                    Ok(s) => s,
                    Err(error) => {
                        return typed_error(
                            format,
                            "catalog.diff",
                            "fsnow.catalog.diff.v1",
                            request_id,
                            Some(profile),
                            SnowflakeErrorCode::MetadataError,
                            format!(
                                "Failed to parse base snapshot `{}`: {error}",
                                base_rec.snapshot_id
                            ),
                            vec![json_string("catalog snapshot")],
                            vec![],
                            vec![],
                            vec![],
                        );
                    }
                };
            target_snapshot.diff_from(&base_snapshot)
        }
        None => CatalogDiff::initial_scan(&target_snapshot),
    };

    // 4. Build envelope.
    let mut warnings = Vec::new();
    if diff.is_breaking() {
        warnings.push(json_string(format!(
            "breaking schema drift detected: {}",
            diff.summary_text()
        )));
    }

    let mut safe_next_commands = vec![format!(
        "franken-snowflake catalog graph {profile} --database {} --mermaid",
        target_record.database_name.as_deref().unwrap_or("<db>")
    )];
    if let Some(first_ds) = target_snapshot.datasets.first() {
        safe_next_commands.push(format!(
            "franken-snowflake dataset inspect {} --json",
            first_ds.id
        ));
    }

    let mut envelope = base_envelope(
        true,
        "success",
        "catalog.diff",
        "fsnow.catalog.diff.v1",
        request_id,
        json_object(vec![
            ("diff", Json::from_value(&diff)),
            (
                "target_snapshot_id",
                json_string(diff.target_snapshot_id.clone()),
            ),
            (
                "base_snapshot_id",
                option_json(diff.base_snapshot_id.clone()),
            ),
            ("has_changes", Json::Bool(diff.has_changes())),
            ("is_breaking", Json::Bool(diff.is_breaking())),
            ("summary_text", json_string(diff.summary_text())),
            (
                "store",
                json_object(vec![(
                    "data_dir",
                    json_string(store.dir.display().to_string()),
                )]),
            ),
        ]),
    );
    envelope.profile_id = Some(profile);
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.warnings = warnings;
    envelope.safe_next_commands = safe_next_commands;

    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// export plan (COPY INTO <location>)
// ---------------------------------------------------------------------------

/// Parsed `export plan` flags.
#[derive(Debug, Default)]
pub struct ExportPlanSpec {
    pub profile: Option<String>,
    pub sql: Option<String>,
    pub query_id: Option<String>,
    /// Local exports may use the same semantic dataset source as query run.
    pub dataset: Option<crate::dataset_mode::DatasetQuerySpec>,
    pub location: Option<String>,
    pub format: Option<String>,
    pub compression: Option<String>,
    pub header: Option<String>,
    pub overwrite: bool,
    pub single: bool,
    pub max_file_size: Option<String>,
    /// `export run --max-rows` (reality-check bead E5). Read by the live
    /// transport only.
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub max_rows: Option<String>,
    /// `export run --progress`: NDJSON progress on stderr (bead E5).
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub progress: bool,
}

const EXPORT_PLAN_EXAMPLE: &str = "franken-snowflake export plan --profile <profile> --sql \"select * from events\" --location @my_stage/exports/run_001 --format csv --json";

/// `export plan`: build a deterministic, content-addressed `COPY INTO <stage>`
/// plan through the export crate and hand it to `query write` for execution.
pub fn export_plan_outcome(
    format: OutputFormat,
    request_id: String,
    spec: ExportPlanSpec,
) -> Outcome {
    let usage_err = |message: String| {
        usage(
            format,
            "export.plan",
            "fsnow.export.plan.v1",
            request_id.clone(),
            spec.profile.clone(),
            message,
            vec![EXPORT_PLAN_EXAMPLE.to_string()],
            vec![],
        )
    };
    let Some(location) = spec.location.clone() else {
        return usage_err(
            "Missing --location for `export plan` (a Snowflake stage path such as @my_stage/exports/run_001)."
                .to_string(),
        );
    };
    let source = match (spec.sql.clone(), spec.query_id.clone()) {
        (Some(sql), None) => CopySource::Query { sql },
        (None, Some(query_id)) => CopySource::ResultScan { query_id },
        (None, None) => {
            return usage_err(
                "Provide exactly one source: --sql <select> or --query-id <snowflake-query-id> (RESULT_SCAN)."
                    .to_string(),
            );
        }
        (Some(_), Some(_)) => {
            return usage_err("Choose either --sql or --query-id, not both.".to_string());
        }
    };
    let export_format = match spec
        .format
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("csv") => ExportFormat::Csv,
        Some("jsonl") | Some("json") => ExportFormat::Jsonl,
        Some("parquet") => ExportFormat::Parquet,
        Some(other) => {
            return usage_err(format!(
                "Unknown --format `{other}`; use csv, jsonl, or parquet."
            ));
        }
    };
    let compression = match spec
        .compression
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("none") => CopyCompression::None,
        Some("gzip") => CopyCompression::Gzip,
        Some("snappy") => CopyCompression::Snappy,
        Some(other) => {
            return usage_err(format!(
                "Unknown --compression `{other}`; use none, gzip, or snappy."
            ));
        }
    };
    let header = match spec
        .header
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("true") => true,
        Some("false") => false,
        Some(other) => {
            return usage_err(format!("--header must be true or false (got `{other}`)."));
        }
    };
    let max_file_size = match spec.max_file_size.as_deref() {
        None => CopyIntoOptions::default().max_file_size,
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) if value > 0 => Some(value),
            _ => {
                return usage_err(format!(
                    "--max-file-size must be a positive byte count (got `{raw}`)."
                ));
            }
        },
    };
    let options = CopyIntoOptions {
        format: export_format,
        compression,
        header,
        overwrite: spec.overwrite,
        single: spec.single,
        max_file_size,
    };
    let mut plan = CopyIntoPlan::new(location, source).with_options(options);
    if let Some(profile) = &spec.profile {
        plan = plan.with_profile_ref_redacted(profile.clone());
    }
    let sql = match plan.to_sql() {
        Ok(sql) => sql,
        Err(error) => return usage_err(format!("export plan refused: {error}")),
    };
    let plan_hash = match plan.plan_hash() {
        Ok(hash) => hash,
        Err(error) => return usage_err(format!("export plan refused: {error}")),
    };
    let receipt = match plan.plan_receipt(local_store::now_unix_ms()) {
        Ok(receipt) => receipt,
        Err(error) => return usage_err(format!("export plan refused: {error}")),
    };
    let profile_label = spec
        .profile
        .clone()
        .unwrap_or_else(|| "<profile>".to_string());
    let write_command = format!(
        "franken-snowflake query write --profile {} --sql {} --json",
        crate::shell_argument(&profile_label),
        crate::sql_for_command(&sql)
    );
    let env_prefix = crate::profile_env_prefix(&profile_label);
    let mut envelope = base_envelope(
        true,
        "success",
        "export.plan",
        "fsnow.export.plan.v1",
        request_id,
        json_object(vec![
            (
                "plan_contract_id",
                json_string(franken_snowflake_export::COPY_INTO_PLAN_CONTRACT_ID),
            ),
            ("plan_sql", json_string(sql)),
            ("plan_hash", json_string(plan_hash)),
            ("location", json_string(plan.location.clone())),
            ("source", Json::from_value(&plan.source)),
            ("options", Json::from_value(&plan.options)),
            ("receipt", Json::from_value(&receipt)),
            ("execution_enabled", Json::Bool(false)),
            ("will_submit", Json::Bool(false)),
            (
                "execute_with",
                json_object(vec![
                    ("command", json_string(write_command.clone())),
                    ("statement_kind", json_string("copy_into_location")),
                    ("safety_class", json_string("external_file")),
                    (
                        "requires",
                        string_array(vec![
                            format!("{env_prefix}_WRITE_ENABLED=true"),
                            "a binary built with --features live".to_string(),
                            "the profile's credential handles".to_string(),
                        ]),
                    ),
                ]),
            ),
            (
                "local_export",
                json_object(vec![
                    ("backends_enabled", Json::Bool(LOCAL_BACKENDS_ENABLED)),
                    (
                        "command",
                        json_string(
                            "franken-snowflake export run --profile <profile> --sql <select> --format csv --out <path> --json",
                        ),
                    ),
                ]),
            ),
        ]),
    );
    envelope.profile_id = spec.profile.clone();
    envelope.safe_next_commands = vec![
        write_command.replace(" --json", " --dry-run --json"),
        write_command,
    ];
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

// ---------------------------------------------------------------------------
// receipt show
// ---------------------------------------------------------------------------

/// Recover a lost statement handle from the local ledger. The state in each
/// entry was recorded at receipt creation; use query status for its current state.
pub(crate) fn receipt_list_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    command_id: Option<String>,
    statement_handle: Option<String>,
    limit: u8,
) -> Outcome {
    const ID: &str = "receipt.list";
    const CONTRACT: &str = "fsnow.receipt.list.v1";
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => return store_error(format, ID, CONTRACT, request_id, Some(profile), &error),
    };
    let receipts = match store.cache.matching_receipts(
        &profile,
        command_id.as_deref(),
        statement_handle.as_deref(),
        limit,
    ) {
        Ok(receipts) => receipts,
        Err(error) => return cache_error(format, ID, CONTRACT, request_id, Some(profile), &error),
    };
    let mut envelope = base_envelope(
        true,
        "success",
        ID,
        CONTRACT,
        request_id,
        json_object(vec![
            ("receipts", Json::from_value(&receipts)),
            ("command_id_filter", option_json(command_id)),
            ("statement_handle_filter", option_json(statement_handle)),
            ("limit", Json::Number(i64::from(limit))),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(profile);
    if let Some(first) = receipts.first() {
        envelope.safe_next_commands.push(format!(
            "franken-snowflake receipt show {} --json",
            crate::shell_argument(&first.receipt_id)
        ));
    }
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// `receipt show <hash>`: the content-addressed receipt, its partition evidence,
/// and the audit events that reference it, from the local store.
pub(super) fn receipt_show_outcome(
    format: OutputFormat,
    request_id: String,
    selector: crate::ReceiptSelector,
) -> Outcome {
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return store_error(
                format,
                "receipt.show",
                "fsnow.receipt.show.v1",
                request_id,
                None,
                &error,
            );
        }
    };
    let receipt_id = match selector {
        crate::ReceiptSelector::Hash(hash) => {
            let hash = hash.trim();
            hash.strip_prefix("blake3:")
                .unwrap_or(hash)
                .to_ascii_lowercase()
        }
        crate::ReceiptSelector::Trace(trace_id) => {
            let ids = match store.cache.receipt_ids_for_trace(&trace_id) {
                Ok(ids) => ids,
                Err(error) => {
                    return cache_error(
                        format,
                        "receipt.show",
                        "fsnow.receipt.show.v1",
                        request_id,
                        None,
                        &error,
                    );
                }
            };
            let [id] = ids.as_slice() else {
                let message = if ids.is_empty() {
                    "No retained receipt matches that trace id."
                } else {
                    "Several receipts share that trace id. Select one by its receipt hash."
                };
                return typed_error(
                    format,
                    "receipt.show",
                    "fsnow.receipt.show.v1",
                    request_id,
                    None,
                    SnowflakeErrorCode::MetadataError,
                    message.to_owned(),
                    vec![json_object(vec![
                        ("trace_id", json_string(trace_id)),
                        ("receipt_ids", Json::from_value(&ids)),
                    ])],
                    ids.iter()
                        .map(|id| {
                            format!(
                                "franken-snowflake receipt show {} --json",
                                crate::shell_argument(id)
                            )
                        })
                        .collect(),
                    vec![],
                    vec![],
                );
            };
            id.clone()
        }
    };
    let record = match store.cache.query_receipt(&receipt_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return typed_error(
                format,
                "receipt.show",
                "fsnow.receipt.show.v1",
                request_id,
                None,
                SnowflakeErrorCode::MetadataError,
                format!(
                    "receipt `{receipt_id}` is not in the local store at {}",
                    store.dir.display()
                ),
                vec![json_string("local store")],
                vec![
                    "franken-snowflake query run --profile <profile> --sql <sql> --json"
                        .to_string(),
                ],
                vec!["franken-snowflake doctor --json".to_string()],
                vec![],
            );
        }
        Err(error) => {
            return cache_error(
                format,
                "receipt.show",
                "fsnow.receipt.show.v1",
                request_id,
                None,
                &error,
            );
        }
    };
    let receipt_body = serde_json::from_str::<serde_json::Value>(&record.receipt.canonical)
        .map_or_else(
            |_| json_string(record.receipt.canonical.clone()),
            Json::from_serde,
        );
    let evidence_error = |error: &franken_snowflake_cache::CacheError| {
        cache_error(
            format,
            "receipt.show",
            "fsnow.receipt.show.v1",
            request_id.clone(),
            Some(record.profile_id.clone()),
            error,
        )
    };
    let partitions = match store.cache.partitions_for_receipt(&record.receipt_id) {
        Ok(items) => items,
        Err(error) => return evidence_error(&error),
    };
    let exports = match store.cache.exports_for_receipt(&record.receipt_id) {
        Ok(items) => items,
        Err(error) => return evidence_error(&error),
    };
    let events = match store.cache.audit_events() {
        Ok(items) => items,
        Err(error) => return evidence_error(&error),
    };
    let audit_events: Vec<Json> = events
        .into_iter()
        .filter(|event| event.receipt_id.as_deref() == Some(record.receipt_id.as_str()))
        .map(|event| Json::from_value(&event))
        .collect();
    let mut envelope = base_envelope(
        true,
        "success",
        "receipt.show",
        "fsnow.receipt.show.v1",
        request_id,
        json_object(vec![
            ("receipt_id", json_string(record.receipt_id.clone())),
            ("plan_id", json_string(record.plan_id.clone())),
            ("profile_id", json_string(record.profile_id.clone())),
            ("command_id", json_string(record.command_id.clone())),
            ("trace_id", json_string(record.trace_id.clone())),
            ("outcome_kind", json_string(record.outcome_kind.clone())),
            ("receipt_state", json_string(record.receipt_state.clone())),
            (
                "statement_handle",
                option_json(record.statement_handle.clone()),
            ),
            (
                "snowflake_query_id",
                option_json(record.snowflake_query_id.clone()),
            ),
            ("sql_api_request_id", option_json(record.request_id.clone())),
            (
                "row_count",
                record.row_count.map_or(Json::Null, |value| {
                    Json::Number(i64::try_from(value).unwrap_or(i64::MAX))
                }),
            ),
            (
                "created_at_ms",
                Json::Number(i64::try_from(record.created_at_ms).unwrap_or(i64::MAX)),
            ),
            (
                "created_at",
                json_string(local_store::rfc3339_utc(
                    i64::try_from(record.created_at_ms / 1000).unwrap_or(0),
                )),
            ),
            ("content_address", Json::from_value(&record.receipt.address)),
            ("receipt", receipt_body),
            (
                "partitions",
                json_array(partitions.iter().map(Json::from_value).collect()),
            ),
            (
                "exports",
                json_array(exports.iter().map(Json::from_value).collect()),
            ),
            ("audit_events", json_array(audit_events)),
            (
                "store",
                json_object(vec![(
                    "data_dir",
                    json_string(store.dir.display().to_string()),
                )]),
            ),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(record.profile_id.clone());
    envelope.receipt_hash = Some(record.receipt_id.clone());
    envelope.statement_handle = record.statement_handle.clone();
    envelope.query_id = record.snowflake_query_id.clone();
    if record.is_successful_result_scan_candidate() {
        envelope.safe_next_commands = vec![format!(
            "franken-snowflake receipt refetch {} --json",
            crate::shell_argument(&record.receipt_id)
        )];
    } else if let Some(handle) = record
        .statement_handle
        .as_deref()
        .filter(|handle| crate::query_options::validate_statement_handle(handle).is_ok())
    {
        envelope.safe_next_commands = vec![format!(
            "franken-snowflake query status {} --profile {} --json",
            crate::shell_argument(handle),
            crate::shell_argument(&record.profile_id)
        )];
    } else {
        envelope.safe_next_commands = vec![format!(
            "franken-snowflake receipt list --profile {} --json",
            crate::shell_argument(&record.profile_id)
        )];
    }
    Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

#[cfg(test)]
mod dataset_identity_tests {
    use super::*;
    use franken_snowflake_cache::{ContentAddress, InMemoryCache};
    use franken_snowflake_catalog::discovery::{CatalogDiscoveryInput, persist_snapshot};
    use franken_snowflake_catalog::model::{
        CatalogDiscoveryScope, DataSourceClass, DatasetKind, DiscoveryGap, DiscoveryGapKind,
        Provenance, ProvenanceSource, RightsClass,
    };

    fn memory_store() -> Store {
        Store {
            cache: Box::new(InMemoryCache::new()),
            backend: local_store::StoreBackend::File,
            skipped_lines: 0,
            dir: std::path::PathBuf::new(),
        }
    }

    fn fixture_snapshot(profile: &str, dataset_id: &str) -> CatalogSnapshot {
        let provenance = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: format!("snapshot-{profile}"),
            discovered_at: "2026-11-28T00:00:00Z".to_owned(),
            profile_fingerprint: format!("profile:{profile}"),
            object_fingerprint: "snowflake-object:DB.PUBLIC.EVENTS".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: "dataset-identity-test".to_owned(),
            redactions_applied: Vec::new(),
        };
        let mut snapshot = CatalogSnapshot::empty(provenance.clone());
        snapshot.datasets.push(DatasetManifest {
            id: dataset_id.to_owned(),
            profile: profile.to_owned(),
            database: "DB".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 1_000,
            max_rows_without_export: 50_000,
            approx_row_count: None,
            bytes: None,
            description: None,
            provenance,
            fields: Vec::new(),
        });
        snapshot
    }

    #[test]
    fn targeted_profiles_include_late_columns_and_preserve_exact_names() -> Result<(), String> {
        let snap = fixture_snapshot("demo", "wide");
        let manifest = &snap.datasets[0];
        let mut columns = (0..=PROFILE_COLUMN_CAP)
            .map(|i| ColumnCatalogEntry {
                dataset_id: manifest.id.clone(),
                database: manifest.database.clone(),
                schema: manifest.schema.clone(),
                object: manifest.object.clone(),
                column: format!("C{i}"),
                ordinal: (i + 1) as u32,
                snowflake_type: "NUMBER".into(),
                dtype_class: DtypeClass::Number,
                nullable: true,
                precision: None,
                scale: None,
                length: None,
                aliases: vec![],
                comment: None,
                tags: vec![],
                provenance: None,
            })
            .collect::<Vec<_>>();
        columns[PROFILE_COLUMN_CAP].column = r#"Net, "USD""#.into();
        let refs: Vec<_> = columns.iter().collect();
        let default = build_profile_plan(manifest, &refs);
        assert_eq!(default.skipped_columns, [r#"Net, "USD""#]);
        let names = parse_profile_columns(Some(r#"["Net, \"USD\"","c2"]"#))?;
        let chosen = profile_columns(&refs, &names).map_err(|(message, _)| message)?;
        let plan = build_profile_plan(manifest, &chosen);
        assert_eq!(plan.profiled_columns, [r#"Net, "USD""#, "C2"]);
        assert!(plan.skipped_columns.is_empty());
        assert!(plan.sql.contains(r#"COUNT(*) - COUNT("Net, ""USD""")"#));
        assert!(!plan.sql.contains(r#""C0""#));
        assert!(profile_columns(&refs, &["C1".into(), "c1".into()]).is_err());
        assert!(profile_columns(&refs, &["unknown".into()]).is_err());
        Ok(())
    }

    #[test]
    fn explicit_profile_selection_cannot_be_empty_or_exceed_the_cap() {
        for value in ["[]", "[1]", r#"[""]"#, "NULL"] {
            assert!(parse_profile_columns(Some(value)).is_err());
        }
        let too_many = serde_json::json!(vec!["X"; PROFILE_COLUMN_CAP + 1]).to_string();
        assert!(parse_profile_columns(Some(&too_many)).is_err());
        assert_eq!(parse_profile_columns(None), Ok(Vec::new()));
    }

    fn persist_fixture(
        store: &Store,
        snapshot: &CatalogSnapshot,
        snapshot_profile: &str,
    ) -> Result<(), String> {
        let input = CatalogDiscoveryInput {
            profile_id: snapshot_profile.to_owned(),
            profile_fingerprint: snapshot.provenance.profile_fingerprint.clone(),
            database: Some("DB".to_owned()),
            schema: Some("PUBLIC".to_owned()),
            object: None,
            snapshot_id: snapshot.provenance.snapshot_id.clone(),
            discovered_at: snapshot.provenance.discovered_at.clone(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".to_owned(),
            trace_id: "dataset-identity-test".to_owned(),
            redactions_applied: Vec::new(),
        };
        persist_snapshot(&*store.cache, &input, snapshot, 1).map_err(|error| error.to_string())
    }

    const CURRENT_DATASET: &str = "current-events";

    fn scan_scope(schema: Option<&str>, object: Option<&str>) -> CatalogDiscoveryScope {
        CatalogDiscoveryScope {
            database: Some("DB".to_owned()),
            schema: schema.map(str::to_owned),
            object: object.map(str::to_owned),
            tables_complete: true,
            columns_complete: Some(true),
        }
    }

    fn inventory(
        profile: &str,
        snapshot_id: &str,
        scope: Option<CatalogDiscoveryScope>,
        present: bool,
    ) -> (CatalogDiscoveryInput, CatalogSnapshot) {
        let mut snapshot = fixture_snapshot(profile, CURRENT_DATASET);
        let input = CatalogDiscoveryInput {
            profile_id: profile.to_owned(),
            profile_fingerprint: snapshot.provenance.profile_fingerprint.clone(),
            database: scope
                .as_ref()
                .map_or_else(|| Some("DB".to_owned()), |scope| scope.database.clone()),
            schema: scope
                .as_ref()
                .map_or_else(|| Some("PUBLIC".to_owned()), |scope| scope.schema.clone()),
            object: scope.as_ref().and_then(|scope| scope.object.clone()),
            snapshot_id: snapshot_id.to_owned(),
            discovered_at: snapshot.provenance.discovered_at.clone(),
            data_source: DataSourceClass::Fixture,
            command_id: "catalog.scan".to_owned(),
            trace_id: "dataset-freshness-test".to_owned(),
            redactions_applied: Vec::new(),
        };
        snapshot.provenance = input.provenance();
        snapshot.discovery_scope = scope;
        for manifest in &mut snapshot.datasets {
            manifest.provenance = snapshot.provenance.clone();
        }
        if !present {
            snapshot.datasets.clear();
        }
        (input, snapshot)
    }

    fn persist_inventory(
        store: &Store,
        profile: &str,
        snapshot_id: &str,
        captured_at_ms: u64,
        scope: Option<CatalogDiscoveryScope>,
        present: bool,
    ) -> Result<(), String> {
        let (input, snapshot) = inventory(profile, snapshot_id, scope, present);
        persist_snapshot(&*store.cache, &input, &snapshot, captured_at_ms)
            .map_err(|error| error.to_string())
    }

    fn graph_cli(
        profile: &str,
        verb: &str,
        object: &str,
        options: &[&str],
    ) -> Result<(i32, serde_json::Value), String> {
        let mut args = vec![
            "catalog".to_owned(),
            verb.to_owned(),
            profile.to_owned(),
            object.to_owned(),
        ];
        args.extend(options.iter().map(|option| (*option).to_owned()));
        args.push("--json".to_owned());
        let output = crate::execute_cli_contract(args);
        let envelope = serde_json::from_str(&output.stdout).map_err(|error| error.to_string())?;
        Ok((output.exit_code, envelope))
    }

    #[test]
    fn catalog_graph_queries_preserve_exact_case_and_refuse_ambiguous_shorthand()
    -> Result<(), String> {
        let profile = "graph-exact-case-profile";
        let store = local_store::open_store().map_err(|error| error.message())?;
        let (input, mut snapshot) = inventory(
            profile,
            "graph-exact-case-snapshot",
            Some(scan_scope(Some("PUBLIC"), None)),
            true,
        );
        snapshot.datasets[0].id = "graph-upper-events".to_owned();
        let mut lower = snapshot.datasets[0].clone();
        lower.id = "graph-lower-events".to_owned();
        lower.object = "Events".to_owned();
        snapshot.datasets.push(lower);
        snapshot.relations_discovered = true;
        for (object, source) in [("EVENTS", "UPPER_SOURCE"), ("Events", "LOWER_SOURCE")] {
            snapshot.relations.push(CatalogRelation::ForeignKey {
                from: ObjectRef::new("DB", "PUBLIC", object),
                to: ObjectRef::new("DB", "PUBLIC", source),
                constraint: format!("{object}_FK"),
            });
        }
        persist_snapshot(&*store.cache, &input, &snapshot, 1).map_err(|error| error.to_string())?;
        let upper_key = franken_snowflake_graph::object_key(profile, "DB", "PUBLIC", "EVENTS");
        let lower_key = franken_snowflake_graph::object_key(profile, "DB", "PUBLIC", "Events");

        for (name, key, source) in [
            ("DB.PUBLIC.EVENTS", &upper_key, "DB.PUBLIC.UPPER_SOURCE"),
            ("DB.PUBLIC.Events", &lower_key, "DB.PUBLIC.LOWER_SOURCE"),
        ] {
            let (status, envelope) = graph_cli(profile, "lineage", name, &["--up"])?;
            assert_eq!(status, 0, "{envelope}");
            assert_eq!(envelope["data"]["object"]["key"], key.as_str());
            assert_eq!(envelope["data"]["nodes"].as_array().map(Vec::len), Some(1));
            assert_eq!(
                envelope["data"]["nodes"][0]["node"]["qualified_name"],
                source
            );

            let (status, envelope) = graph_cli(profile, "relates", name, &["--depth", "1"])?;
            assert_eq!(status, 0, "{envelope}");
            assert_eq!(envelope["data"]["object"]["key"], key.as_str());
        }
        for (verb, options) in [("lineage", vec!["--up"]), ("relates", vec!["--depth", "1"])] {
            let (status, envelope) = graph_cli(profile, verb, "db.public.events", &options)?;
            assert_eq!(status, 7, "{envelope}");
            assert_eq!(envelope["ok"], false);
            assert!(
                envelope["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("multiple catalog nodes")),
                "{envelope}"
            );
            assert_eq!(
                envelope["did_you_mean"],
                serde_json::json!([upper_key, lower_key])
            );
            for key in [&upper_key, &lower_key] {
                assert!(
                    envelope["repair_commands"]
                        .as_array()
                        .is_some_and(|commands| commands.iter().any(|command| command
                            .as_str()
                            .is_some_and(|command| command.contains(key)))),
                    "the repair commands must use unambiguous node keys: {envelope}"
                );
                let (status, retried) = graph_cli(profile, verb, key, &options)?;
                assert_eq!(status, 0, "{retried}");
                assert_eq!(retried["data"]["object"]["key"], key.as_str());
            }
        }
        let (status, unique) = graph_cli(profile, "lineage", "db.public.upper_source", &["--up"])?;
        assert_eq!(status, 0, "{unique}");
        assert_eq!(
            unique["data"]["object"]["qualified_name"],
            "DB.PUBLIC.UPPER_SOURCE"
        );
        let (status, dataset) = graph_cli(profile, "lineage", "graph-lower-events", &["--up"])?;
        assert_eq!(status, 0, "{dataset}");
        assert_eq!(dataset["data"]["object"]["kind"], "dataset");
        Ok(())
    }

    #[test]
    fn catalog_graph_queries_require_node_keys_for_dotted_and_cross_kind_names()
    -> Result<(), String> {
        let profile = "graph-qualified-collision-profile";
        let store = local_store::open_store().map_err(|error| error.message())?;
        let (input, mut snapshot) = inventory(
            profile,
            "graph-qualified-collision-snapshot",
            Some(scan_scope(None, None)),
            true,
        );
        snapshot.datasets[0].id = "graph-dotted-schema".to_owned();
        snapshot.datasets[0].schema = "PUBLIC.DOT".to_owned();
        let mut dotted_object = snapshot.datasets[0].clone();
        dotted_object.id = "graph-dotted-object".to_owned();
        dotted_object.schema = "PUBLIC".to_owned();
        dotted_object.object = "DOT.EVENTS".to_owned();
        snapshot.datasets.push(dotted_object);
        snapshot
            .stages
            .push(franken_snowflake_catalog::model::StageEntry {
                stage: ObjectRef::new("DB", "PUBLIC", "DOT.EVENTS"),
                stage_type: None,
                url: None,
                region: None,
                comment: None,
            });
        persist_snapshot(&*store.cache, &input, &snapshot, 1).map_err(|error| error.to_string())?;

        let candidates = [
            (
                franken_snowflake_graph::object_key(profile, "DB", "PUBLIC.DOT", "EVENTS"),
                "object",
            ),
            (
                franken_snowflake_graph::object_key(profile, "DB", "PUBLIC", "DOT.EVENTS"),
                "object",
            ),
            (
                format!(
                    "{}/stage:DOT.EVENTS",
                    franken_snowflake_graph::schema_key(profile, "DB", "PUBLIC")
                ),
                "stage",
            ),
        ];
        let (status, ambiguous) = graph_cli(profile, "relates", "DB.PUBLIC.DOT.EVENTS", &[])?;
        assert_eq!(status, 7, "{ambiguous}");
        let suggestions = ambiguous["did_you_mean"]
            .as_array()
            .ok_or_else(|| "ambiguous graph lookup omitted exact node keys".to_owned())?;
        assert_eq!(suggestions.len(), candidates.len());
        for (key, kind) in &candidates {
            assert!(
                suggestions
                    .iter()
                    .any(|value| value.as_str() == Some(key.as_str()))
            );
            let (status, selected) = graph_cli(profile, "relates", key, &[])?;
            assert_eq!(status, 0, "{selected}");
            assert_eq!(selected["data"]["object"]["key"], key.as_str());
            assert_eq!(selected["data"]["object"]["kind"], *kind);
        }
        Ok(())
    }

    fn persist_authority_inventory(
        store: &Store,
        snapshot_id: &str,
        captured_at_ms: u64,
        authority: &str,
        scope: CatalogDiscoveryScope,
        present: bool,
    ) -> Result<(), String> {
        let (mut input, mut snapshot) = inventory("demo", snapshot_id, Some(scope), present);
        input.profile_fingerprint = authority.to_owned();
        snapshot.provenance = input.provenance();
        for manifest in &mut snapshot.datasets {
            manifest.provenance = snapshot.provenance.clone();
        }
        persist_snapshot(&*store.cache, &input, &snapshot, captured_at_ms)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn authority_changes_retire_datasets_even_after_empty_partial_or_disjoint_scans()
    -> Result<(), String> {
        let mut partial = scan_scope(Some("PUBLIC"), None);
        partial.tables_complete = false;
        partial.columns_complete = Some(false);
        let mut other_database = scan_scope(Some("PUBLIC"), None);
        other_database.database = Some("OTHER_DB".to_owned());
        for new_scope in [
            scan_scope(Some("PUBLIC"), None),
            partial,
            scan_scope(Some("OTHER_SCHEMA"), None),
            other_database,
        ] {
            let store = memory_store();
            persist_authority_inventory(
                &store,
                "original",
                1,
                "account-a-role-reader",
                scan_scope(Some("PUBLIC"), None),
                true,
            )?;
            persist_authority_inventory(
                &store,
                "reconfigured",
                2,
                "account-b-role-reader",
                new_scope,
                false,
            )?;
            let error = match load_dataset(&store, CURRENT_DATASET) {
                Ok(_) => return Err("a previous authority's dataset remained current".to_owned()),
                Err(error) => error,
            };
            assert!(matches!(&error, DatasetLookupError::Corrupt(detail)
                if detail.contains("previous catalog authority") && detail.contains("Rescan")));
            assert!(known_dataset_ids(&store).is_empty());
            let outcome = dataset_lookup_error_outcome(
                OutputFormat::Json,
                "dataset.inspect",
                "fsnow.dataset.inspect.v1",
                "authority-change".to_owned(),
                error,
            );
            assert_eq!(outcome.status.code(), 7);
            assert!(
                store
                    .cache
                    .catalog_snapshot("original")
                    .map_err(|error| error.to_string())?
                    .is_some(),
                "historical scans must remain available"
            );
            assert!(
                store
                    .cache
                    .dataset_manifest(CURRENT_DATASET)
                    .map_err(|error| error.to_string())?
                    .is_some(),
                "the historical manifest is preserved without authorizing a current query"
            );
        }
        Ok(())
    }

    #[test]
    fn returning_to_an_earlier_authority_requires_rediscovering_the_dataset() -> Result<(), String>
    {
        let store = memory_store();
        persist_authority_inventory(
            &store,
            "first-a",
            1,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        persist_authority_inventory(
            &store,
            "middle-b",
            2,
            "authority-b",
            scan_scope(Some("OTHER"), None),
            false,
        )?;
        persist_authority_inventory(
            &store,
            "current-a",
            3,
            "authority-a",
            scan_scope(Some("OTHER"), None),
            false,
        )?;
        assert!(matches!(load_dataset(&store, CURRENT_DATASET),
            Err(DatasetLookupError::Corrupt(detail)) if detail.contains("previous catalog authority")));
        assert!(known_dataset_ids(&store).is_empty());

        persist_authority_inventory(
            &store,
            "rediscovered-a",
            4,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        let current = load_dataset(&store, CURRENT_DATASET)
            .map_err(|_| "a fresh scan did not restore current dataset access".to_owned())?;
        assert_eq!(current.snapshot_record.snapshot_id, "rediscovered-a");
        assert_eq!(known_dataset_ids(&store), vec![CURRENT_DATASET]);
        Ok(())
    }

    #[test]
    fn current_authority_rediscovery_wins_over_a_late_previous_authority_upsert()
    -> Result<(), String> {
        let store = memory_store();
        persist_authority_inventory(
            &store,
            "old",
            1,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        persist_authority_inventory(
            &store,
            "current",
            2,
            "authority-b",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        // Simulate an older scan's manifest upsert completing after the newer
        // scan. Captured order, not the manifest index's last write, is truth.
        persist_authority_inventory(
            &store,
            "old",
            1,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        let current = load_dataset(&store, CURRENT_DATASET)
            .map_err(|_| "current authority's rediscovery was lost to an old upsert".to_owned())?;
        assert_eq!(current.snapshot_record.snapshot_id, "current");
        assert_eq!(
            current.manifest.provenance.profile_fingerprint,
            "authority-b"
        );
        Ok(())
    }

    #[test]
    fn automatic_drift_uses_only_the_current_authority_and_exact_scan_scope() -> Result<(), String>
    {
        let store = memory_store();
        let baseline = |database: &str, schema: Option<&str>, authority: &str| {
            current_scan_for_drift(&store, "demo", database, schema, authority)
                .map(|snapshot| snapshot.map(|snapshot| snapshot.provenance.snapshot_id))
                .map_err(|_| "drift baseline lookup failed".to_owned())
        };
        persist_authority_inventory(
            &store,
            "first-a",
            1,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        assert_eq!(
            baseline("DB", Some("PUBLIC"), "authority-a")?,
            Some("first-a".to_owned())
        );
        assert_eq!(baseline("DB", Some("PUBLIC"), "authority-b")?, None);
        assert_eq!(baseline("DB", None, "authority-a")?, None);
        assert_eq!(baseline("OTHER_DB", Some("PUBLIC"), "authority-a")?, None);

        persist_authority_inventory(
            &store,
            "middle-b",
            2,
            "authority-b",
            scan_scope(Some("OTHER"), None),
            false,
        )?;
        assert_eq!(baseline("DB", Some("PUBLIC"), "authority-a")?, None);
        assert_eq!(baseline("DB", Some("PUBLIC"), "authority-b")?, None);
        persist_authority_inventory(
            &store,
            "current-a",
            3,
            "authority-a",
            scan_scope(Some("OTHER"), None),
            false,
        )?;
        assert_eq!(baseline("DB", Some("PUBLIC"), "authority-a")?, None);
        assert_eq!(
            baseline("DB", Some("OTHER"), "authority-a")?,
            Some("current-a".to_owned())
        );

        persist_authority_inventory(
            &store,
            "rediscovered-a",
            4,
            "authority-a",
            scan_scope(Some("PUBLIC"), None),
            true,
        )?;
        persist_authority_inventory(
            &store,
            "database-a",
            5,
            "authority-a",
            scan_scope(None, None),
            false,
        )?;
        assert_eq!(
            baseline("DB", Some("PUBLIC"), "authority-a")?,
            Some("rediscovered-a".to_owned())
        );
        assert_eq!(
            baseline("DB", None, "authority-a")?,
            Some("database-a".to_owned())
        );
        assert_eq!(baseline("DB", Some("OTHER"), "authority-b")?, None);
        Ok(())
    }

    fn overlay_case_store() -> Result<Store, String> {
        let store = memory_store();
        let (input, upper) = inventory(
            "demo",
            "upper-scan",
            Some(scan_scope(Some("PUBLIC"), Some("EVENTS"))),
            true,
        );
        persist_snapshot(&*store.cache, &input, &upper, 1).map_err(|error| error.to_string())?;
        let (input, mut lower) = inventory(
            "demo",
            "lower-scan",
            Some(scan_scope(Some("PUBLIC"), Some("events"))),
            true,
        );
        lower.datasets[0].id = "case-events-lower".to_owned();
        lower.datasets[0].object = "events".to_owned();
        persist_snapshot(&*store.cache, &input, &lower, 2).map_err(|error| error.to_string())?;
        Ok(store)
    }

    fn mixed_case_overlay() -> Result<LoadedOverlay, String> {
        Ok(LoadedOverlay {
            path: "datasets.toml".to_owned(),
            overlay: parse_overlay(
                "[[datasets]]\ndatabase = \"DB\"\nschema = \"PUBLIC\"\nobject = \"Events\"\nrights_class = \"public\"\ndefault_limit = 7\nmax_rows_without_export = 70\n",
            )
            .map_err(|error| error.message())?,
        })
    }

    #[test]
    fn overlay_resolution_uses_current_inventory_across_independent_object_scans()
    -> Result<(), String> {
        let store = overlay_case_store()?;
        let mut loaded = mixed_case_overlay()?;
        let original = load_current_dataset(&store, CURRENT_DATASET)
            .map_err(|_| "original uppercase dataset is unavailable".to_owned())?
            .manifest;
        let mut manifest = original.clone();
        let error = apply_loaded_manifest_overlay(&store, &mut manifest, &loaded)
            .err()
            .ok_or_else(|| "a case-ambiguous overlay applied its policy".to_owned())?;
        assert!(matches!(&error, DatasetLookupError::Overlay(error)
            if error.message.contains("ambiguous")
                && error.did_you_mean == vec!["case-events-lower", CURRENT_DATASET]));
        assert_eq!(manifest, original, "no rights or limits change on refusal");
        let refusal = dataset_lookup_error_outcome(
            OutputFormat::Json,
            "dataset.inspect",
            "fsnow.dataset.inspect.v1",
            "overlay-ambiguity".to_owned(),
            error,
        );
        assert_eq!(refusal.status.code(), 2);

        loaded.overlay.datasets[0].object = Some("EVENTS".to_owned());
        assert_eq!(
            apply_loaded_manifest_overlay(&store, &mut manifest, &loaded)
                .map_err(|_| "exact selector did not recover".to_owned())?,
            Some("datasets.toml".to_owned())
        );
        assert_eq!(manifest.rights_class, RightsClass::Public);
        assert_eq!(manifest.default_limit, 7);
        assert_eq!(manifest.max_rows_without_export, 70);
        let mut sibling = load_current_dataset(&store, "case-events-lower")
            .map_err(|_| "lowercase sibling is unavailable".to_owned())?
            .manifest;
        let sibling_before = sibling.clone();
        assert!(
            apply_loaded_manifest_overlay(&store, &mut sibling, &loaded)
                .map_err(|_| "exact selector was not reserved to its target".to_owned())?
                .is_none()
        );
        assert_eq!(sibling, sibling_before);
        assert_eq!(
            load_current_dataset(&store, CURRENT_DATASET)
                .map_err(|_| "stored dataset is unavailable after overlay".to_owned())?
                .manifest,
            original,
            "read-time overlays never rewrite the persisted scan"
        );
        Ok(())
    }

    #[test]
    fn overlay_shorthand_ignores_a_case_sibling_retired_by_a_complete_scan() -> Result<(), String> {
        let store = overlay_case_store()?;
        let loaded = mixed_case_overlay()?;
        persist_inventory(
            &store,
            "demo",
            "removed-lower",
            3,
            Some(scan_scope(Some("PUBLIC"), Some("events"))),
            false,
        )?;
        let mut manifest = load_current_dataset(&store, CURRENT_DATASET)
            .map_err(|_| "current uppercase dataset is unavailable".to_owned())?
            .manifest;
        assert_eq!(
            apply_loaded_manifest_overlay(&store, &mut manifest, &loaded)
                .map_err(|_| "retired historical sibling still blocked shorthand".to_owned())?,
            Some("datasets.toml".to_owned())
        );
        assert_eq!(manifest.default_limit, 7);
        assert_eq!(manifest.rights_class, RightsClass::Public);
        assert!(
            store
                .cache
                .dataset_manifest("case-events-lower")
                .map_err(|error| error.to_string())?
                .is_some(),
            "the old manifest remains as history, but cannot affect current resolution"
        );
        Ok(())
    }

    #[test]
    fn exact_overlay_selectors_need_no_catalog_lookup() -> Result<(), String> {
        let store = memory_store();
        let mut loaded = mixed_case_overlay()?;
        let mut manifest = fixture_snapshot("demo", CURRENT_DATASET).datasets.remove(0);
        loaded.overlay.datasets[0].id = Some(CURRENT_DATASET.to_owned());
        assert!(
            apply_loaded_manifest_overlay(&store, &mut manifest, &loaded)
                .map_err(|_| "exact id unnecessarily required a current inventory".to_owned())?
                .is_some()
        );
        assert_eq!(manifest.default_limit, 7);
        Ok(())
    }

    #[test]
    fn overlay_validation_keeps_case_siblings_with_incomplete_columns() -> Result<(), String> {
        let store = overlay_case_store()?;
        let loaded = mixed_case_overlay()?;
        let mut scope = scan_scope(Some("PUBLIC"), Some("events"));
        scope.columns_complete = Some(false);
        let (input, mut incomplete) = inventory("demo", "incomplete-lower", Some(scope), true);
        incomplete.datasets[0].id = "case-events-lower".to_owned();
        incomplete.datasets[0].object = "events".to_owned();
        persist_snapshot(&*store.cache, &input, &incomplete, 3)
            .map_err(|error| error.to_string())?;
        assert!(matches!(
            load_current_dataset(&store, "case-events-lower"),
            Err(DatasetLookupError::Corrupt(_))
        ));
        let catalog = overlay_validation_catalog(&store)
            .map_err(|_| "validation inventory could not be composed".to_owned())?;
        assert_eq!(
            catalog.len(),
            2,
            "unqueryable objects still have identities"
        );
        let upper = catalog
            .iter()
            .find(|manifest| manifest.id == CURRENT_DATASET)
            .ok_or_else(|| "validation lost the uppercase dataset".to_owned())?;
        assert!(matches!(
            OverlayResolver::new(&loaded.overlay, &catalog).resolve(upper),
            Err(franken_snowflake_catalog::overlay::OverlayError::AmbiguousDataset { .. })
        ));
        Ok(())
    }

    #[test]
    fn removed_dataset_no_longer_resolves_or_appears_in_suggestions() -> Result<(), String> {
        let store = memory_store();
        let scope = Some(scan_scope(Some("PUBLIC"), None));
        persist_inventory(&store, "demo", "old", 1, scope.clone(), true)?;
        persist_inventory(&store, "demo", "new", 2, scope, false)?;
        assert!(
            store
                .cache
                .dataset_manifest(CURRENT_DATASET)
                .map_err(|error| error.to_string())?
                .is_some(),
            "historical metadata remains available for receipts"
        );
        let error = match load_dataset(&store, CURRENT_DATASET) {
            Ok(_) => return Err("removed dataset still resolved".to_owned()),
            Err(error) => error,
        };
        assert!(matches!(&error, DatasetLookupError::NotFound { known, .. } if known.is_empty()));
        assert!(known_dataset_ids(&store).is_empty());
        let outcome = dataset_lookup_error_outcome(
            OutputFormat::Json,
            "dataset.inspect",
            "fsnow.dataset.inspect.v1",
            "removed-dataset".to_owned(),
            error,
        );
        assert_eq!(outcome.status.code(), 7);
        Ok(())
    }

    #[test]
    fn database_and_schema_scans_supersede_each_other_only_where_they_overlap() -> Result<(), String>
    {
        for (old_scope, new_scope) in [
            (scan_scope(Some("PUBLIC"), None), scan_scope(None, None)),
            (scan_scope(None, None), scan_scope(Some("PUBLIC"), None)),
        ] {
            let store = memory_store();
            persist_inventory(&store, "demo", "old", 1, Some(old_scope), true)?;
            persist_inventory(&store, "demo", "new", 2, Some(new_scope), false)?;
            assert!(matches!(
                load_dataset(&store, CURRENT_DATASET),
                Err(DatasetLookupError::NotFound { .. })
            ));
        }
        Ok(())
    }

    #[test]
    fn other_profiles_and_exact_scopes_do_not_retire_a_dataset() -> Result<(), String> {
        let mut other_database = scan_scope(Some("PUBLIC"), None);
        other_database.database = Some("OTHER".to_owned());
        let mut session_database = scan_scope(Some("PUBLIC"), None);
        session_database.database = None;
        for (profile, scope) in [
            ("production", scan_scope(Some("PUBLIC"), None)),
            ("demo", other_database),
            ("demo", session_database),
            ("demo", scan_scope(Some("OTHER"), None)),
            ("demo", scan_scope(Some("public"), None)),
            ("demo", scan_scope(Some("PUBLIC"), Some("OTHER"))),
            // A quoted identifier named "*" is a particular object, not the
            // wildcard used by old human-readable provenance fingerprints.
            ("demo", scan_scope(Some("PUBLIC"), Some("*"))),
        ] {
            let store = memory_store();
            persist_inventory(
                &store,
                "demo",
                "old",
                1,
                Some(scan_scope(Some("PUBLIC"), None)),
                true,
            )?;
            persist_inventory(&store, profile, "new", 2, Some(scope), false)?;
            let loaded = load_dataset(&store, CURRENT_DATASET)
                .map_err(|_| "unrelated scan retired a dataset".to_owned())?;
            assert_eq!(loaded.snapshot_record.snapshot_id, "old");
        }
        Ok(())
    }

    #[test]
    fn incomplete_and_legacy_inventories_cannot_prove_a_dataset_disappeared() -> Result<(), String>
    {
        let mut partial = scan_scope(Some("PUBLIC"), None);
        partial.tables_complete = false;
        for scope in [None, Some(partial)] {
            let store = memory_store();
            persist_inventory(
                &store,
                "demo",
                "old",
                1,
                Some(scan_scope(Some("PUBLIC"), None)),
                true,
            )?;
            persist_inventory(&store, "demo", "new", 2, scope, false)?;
            assert!(
                load_dataset(&store, CURRENT_DATASET).is_ok(),
                "missing rows in an incomplete or legacy inventory prove nothing"
            );
        }
        Ok(())
    }

    #[test]
    fn partial_relation_discovery_still_preserves_complete_table_visibility() -> Result<(), String>
    {
        let store = memory_store();
        let scope = Some(scan_scope(Some("PUBLIC"), None));
        persist_inventory(&store, "demo", "old", 1, scope.clone(), true)?;
        let (input, mut snapshot) = inventory("demo", "new", scope, false);
        snapshot.gaps.push(DiscoveryGap {
            source: "primary_keys".to_owned(),
            kind: DiscoveryGapKind::Failed,
            detail: "role cannot inspect primary keys".to_owned(),
        });
        persist_snapshot(&*store.cache, &input, &snapshot, 2).map_err(|error| error.to_string())?;
        assert!(matches!(
            load_dataset(&store, CURRENT_DATASET),
            Err(DatasetLookupError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn newer_snapshot_metadata_wins_over_an_older_manifest_upsert() -> Result<(), String> {
        let store = memory_store();
        let scope = Some(scan_scope(Some("PUBLIC"), None));
        persist_inventory(&store, "demo", "old", 1, scope.clone(), true)?;
        let old_record = store
            .cache
            .dataset_manifest(CURRENT_DATASET)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "old manifest is missing".to_owned())?;
        let (input, mut snapshot) = inventory("demo", "new", scope, true);
        snapshot.datasets[0].default_limit = 42;
        persist_snapshot(&*store.cache, &input, &snapshot, 2).map_err(|error| error.to_string())?;
        store
            .cache
            .upsert_dataset_manifest(old_record)
            .map_err(|error| error.to_string())?;
        let loaded = load_dataset(&store, CURRENT_DATASET)
            .map_err(|_| "current dataset failed to resolve".to_owned())?;
        assert_eq!(loaded.snapshot_record.snapshot_id, "new");
        assert_eq!(loaded.manifest.default_limit, 42);
        Ok(())
    }

    #[test]
    fn later_persistence_of_an_older_scan_cannot_resurrect_a_removed_dataset() -> Result<(), String>
    {
        let store = memory_store();
        let scope = Some(scan_scope(Some("PUBLIC"), None));
        persist_inventory(&store, "demo", "new", 20, scope.clone(), false)?;
        persist_inventory(&store, "demo", "old", 10, scope, true)?;
        assert!(matches!(
            load_dataset(&store, CURRENT_DATASET),
            Err(DatasetLookupError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn equal_timestamp_snapshot_order_matches_the_cache_contract() -> Result<(), String> {
        let store = memory_store();
        let scope = Some(scan_scope(Some("PUBLIC"), None));
        persist_inventory(&store, "demo", "a", 10, scope.clone(), true)?;
        persist_inventory(&store, "demo", "z", 10, scope, false)?;
        assert!(matches!(
            load_dataset(&store, CURRENT_DATASET),
            Err(DatasetLookupError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn incomplete_columns_refuse_dataset_queries_including_default_database_scans()
    -> Result<(), String> {
        for default_database in [false, true] {
            let store = memory_store();
            let mut scope = scan_scope(Some("PUBLIC"), None);
            scope.columns_complete = Some(false);
            if default_database {
                scope.database = None;
            }
            persist_inventory(&store, "demo", "partial-columns", 1, Some(scope), true)?;
            let error = match load_dataset(&store, CURRENT_DATASET) {
                Ok(_) => return Err("incomplete column schema authorized a dataset".to_owned()),
                Err(error) => error,
            };
            assert!(matches!(&error, DatasetLookupError::Corrupt(detail)
                    if detail.contains("incomplete column listing")
                        && detail.contains("franken-snowflake catalog scan")));
            assert!(known_dataset_ids(&store).is_empty());
            let outcome = dataset_lookup_error_outcome(
                OutputFormat::Json,
                "dataset.inspect",
                "fsnow.dataset.inspect.v1",
                "incomplete-columns".to_owned(),
                error,
            );
            assert_eq!(outcome.status.code(), 7);
        }
        Ok(())
    }

    #[test]
    fn newest_column_completeness_wins_over_late_manifest_upserts() -> Result<(), String> {
        for latest_complete in [false, true] {
            let store = memory_store();
            let mut old_scope = scan_scope(Some("PUBLIC"), None);
            old_scope.columns_complete = Some(!latest_complete);
            persist_inventory(&store, "demo", "old", 1, Some(old_scope), true)?;
            let old_record = store
                .cache
                .dataset_manifest(CURRENT_DATASET)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "old manifest is missing".to_owned())?;
            let mut new_scope = scan_scope(Some("PUBLIC"), None);
            new_scope.columns_complete = Some(latest_complete);
            let (input, mut snapshot) = inventory("demo", "new", Some(new_scope), true);
            snapshot.datasets[0].default_limit = 42;
            persist_snapshot(&*store.cache, &input, &snapshot, 2)
                .map_err(|error| error.to_string())?;
            store
                .cache
                .upsert_dataset_manifest(old_record)
                .map_err(|error| error.to_string())?;
            let loaded = load_dataset(&store, CURRENT_DATASET);
            if latest_complete {
                let loaded = loaded.map_err(|_| {
                    "complete new columns failed to repair the old schema".to_owned()
                })?;
                assert_eq!(loaded.snapshot_record.snapshot_id, "new");
                assert_eq!(loaded.manifest.default_limit, 42);
            } else {
                assert!(matches!(loaded, Err(DatasetLookupError::Corrupt(detail))
                        if detail.contains("incomplete column listing")));
            }
        }
        Ok(())
    }

    #[test]
    fn incomplete_columns_do_not_weaken_complete_table_absence() -> Result<(), String> {
        let store = memory_store();
        let mut scope = scan_scope(Some("PUBLIC"), None);
        persist_inventory(&store, "demo", "old", 1, Some(scope.clone()), true)?;
        scope.columns_complete = Some(false);
        persist_inventory(&store, "demo", "new", 2, Some(scope), false)?;
        assert!(matches!(
            load_dataset(&store, CURRENT_DATASET),
            Err(DatasetLookupError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn unrelated_incomplete_columns_do_not_poison_current_dataset_metadata() -> Result<(), String> {
        for unrelated_object in [true, false] {
            let store = memory_store();
            persist_inventory(
                &store,
                "demo",
                "old",
                1,
                Some(scan_scope(Some("PUBLIC"), None)),
                true,
            )?;
            let mut scope = scan_scope(
                Some("PUBLIC"),
                if unrelated_object {
                    Some("OTHER")
                } else {
                    None
                },
            );
            scope.columns_complete = Some(false);
            scope.tables_complete = unrelated_object;
            persist_inventory(&store, "demo", "new", 2, Some(scope), false)?;
            let loaded = load_dataset(&store, CURRENT_DATASET).map_err(|_| {
                "unrelated or partial inventory poisoned current metadata".to_owned()
            })?;
            assert_eq!(loaded.snapshot_record.snapshot_id, "old");
        }
        Ok(())
    }

    #[test]
    fn legacy_unknown_column_completeness_remains_usable() -> Result<(), String> {
        let store = memory_store();
        let mut scope = scan_scope(Some("PUBLIC"), None);
        scope.columns_complete = None;
        persist_inventory(&store, "demo", "legacy", 1, Some(scope), true)?;
        assert!(load_dataset(&store, CURRENT_DATASET).is_ok());
        Ok(())
    }

    #[test]
    fn legacy_dataset_overwritten_by_another_profile_is_refused() -> Result<(), String> {
        // The old algorithm omitted the profile entirely. Simulate two scans
        // made by an older binary: the production manifest replaces development.
        let digest = ContentAddress::blake3(b"2:DB;6:PUBLIC;6:EVENTS;").digest_hex;
        let old_id = format!("db_public_events_b3_{digest}");
        let store = memory_store();
        persist_fixture(
            &store,
            &fixture_snapshot("development", &old_id),
            "development",
        )?;
        persist_fixture(
            &store,
            &fixture_snapshot("production", &old_id),
            "production",
        )?;
        let cached = store
            .cache
            .dataset_manifest(&old_id)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "missing legacy manifest".to_owned())?;
        assert_eq!(cached.profile_id, "production");

        let error = match load_dataset(&store, &old_id) {
            Ok(_) => return Err("legacy id silently switched to production".to_owned()),
            Err(error) => error,
        };
        assert!(
            matches!(&error, DatasetLookupError::Corrupt(detail) if detail.contains("legacy id"))
        );
        let outcome = dataset_lookup_error_outcome(
            OutputFormat::Json,
            "dataset.inspect",
            "fsnow.dataset.inspect.v1",
            "legacy-identity-test".to_owned(),
            error,
        );
        assert_eq!(outcome.status.code(), 7);
        let Body::Envelope { envelope, .. } = outcome.body else {
            return Err("expected the typed metadata error envelope".to_owned());
        };
        assert!(
            envelope
                .safe_next_commands
                .iter()
                .any(|command| command.contains("catalog scan"))
        );
        Ok(())
    }

    #[test]
    fn custom_dataset_ids_still_resolve_but_cache_profile_mismatches_do_not() -> Result<(), String>
    {
        let store = memory_store();
        let id = "db_public_events_b3_custom";
        persist_fixture(&store, &fixture_snapshot("development", id), "development")?;
        let loaded = load_dataset(&store, id)
            .map_err(|_| "consistent custom dataset id was refused".to_owned())?;
        assert_eq!(loaded.manifest.profile, "development");

        let mut record = store
            .cache
            .dataset_manifest(id)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "missing custom manifest".to_owned())?;
        record.profile_id = "production".to_owned();
        store
            .cache
            .upsert_dataset_manifest(record)
            .map_err(|error| error.to_string())?;
        assert!(matches!(
            load_dataset(&store, id),
            Err(DatasetLookupError::Corrupt(detail)) if detail.contains("cache record")
        ));
        Ok(())
    }

    #[test]
    fn dataset_cannot_resolve_through_another_profiles_snapshot() -> Result<(), String> {
        let store = memory_store();
        let id = "snapshot-profile-mismatch";
        persist_fixture(&store, &fixture_snapshot("development", id), "production")?;
        assert!(matches!(
            load_dataset(&store, id),
            Err(DatasetLookupError::Corrupt(detail)) if detail.contains("catalog snapshot")
        ));
        Ok(())
    }
}

#[cfg(test)]
mod catalog_search_tests {
    use super::*;
    use franken_snowflake_catalog::model::{
        DataSourceClass, DatasetKind, Provenance, ProvenanceSource, RightsClass,
    };

    fn snapshot_with_comment(profile: &str, snapshot_id: &str, comment: &str) -> CatalogSnapshot {
        let prov = Provenance {
            source: ProvenanceSource::Fixture,
            data_source: DataSourceClass::Fixture,
            snapshot_id: snapshot_id.to_owned(),
            discovered_at: "2026-10-14T00:00:00Z".to_owned(),
            profile_fingerprint: format!("profile:{profile}"),
            object_fingerprint: "snowflake-scope:DB.PUBLIC.*".to_owned(),
            command_id: "catalog.scan".to_owned(),
            trace_id: "trace".to_owned(),
            redactions_applied: Vec::new(),
        };
        let mut snap = CatalogSnapshot::empty(prov.clone());
        snap.datasets.push(DatasetManifest {
            id: "db_public_events".to_owned(),
            profile: profile.to_owned(),
            database: "DB".to_owned(),
            schema: "PUBLIC".to_owned(),
            object: "EVENTS".to_owned(),
            kind: DatasetKind::Table,
            rights_class: RightsClass::Restricted,
            default_limit: 1_000,
            max_rows_without_export: 50_000,
            approx_row_count: None,
            bytes: None,
            description: Some(comment.to_owned()),
            provenance: prov,
            fields: Vec::new(),
        });
        snap
    }

    #[cfg(feature = "frankensearch")]
    fn ranking_snapshot(profile: &str) -> CatalogSnapshot {
        let mut snapshot = snapshot_with_comment(profile, "ranking", &"padding ".repeat(200));
        snapshot.datasets[0].id = "named".to_owned();
        snapshot.datasets[0].object = "LEDGER".to_owned();
        let mut described = snapshot.datasets[0].clone();
        described.id = "described".to_owned();
        described.object = "EVENTS".to_owned();
        described.description = Some("daily ledger ledger ledger ledger".to_owned());
        snapshot.datasets.push(described);
        snapshot
    }

    #[test]
    fn keyword_search_keeps_matches_and_bounded_unicode_snippets() {
        let mut snapshot = snapshot_with_comment(
            "keyword",
            "keyword",
            &format!(
                "{} ledger reconciliation {}",
                "界".repeat(300),
                "尾".repeat(300)
            ),
        );
        snapshot.datasets[0].object = "EVENTS".to_owned();
        let search = keyword_catalog_search(&snapshot, "ledger", 5, None);
        assert_eq!(search.engine, "keyword");
        assert_eq!(search.ranked_by, "score");
        assert!(search.warning.is_none());
        assert_eq!(search.hits.len(), 1);
        let hit = &search.hits[0];
        assert_eq!(hit.rank, 1);
        assert!(hit.lexical_score.is_none());
        assert_eq!(
            hit.details.matches[0].field,
            franken_snowflake_catalog::search::SearchField::Description
        );
        assert!(hit.snippet.contains("ledger reconciliation"));
        assert!(hit.snippet.chars().count() <= 242);
        assert_eq!(hit.details.qualified_name, "DB.PUBLIC.EVENTS");
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn indexed_ranking_controls_top_k_and_retains_lower_keyword_matches()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut snapshot = ranking_snapshot("ranked");
        // The relevant lexical candidate falls outside the keyword top 100.
        for index in 0..MAX_SEARCH_LIMIT {
            let mut named = snapshot.datasets[0].clone();
            named.id = format!("named-{index:03}");
            snapshot.datasets.push(named);
        }
        assert!(
            search_snapshot(&snapshot, "ledger", MAX_SEARCH_LIMIT)
                .iter()
                .all(|hit| hit.dataset_id != "described")
        );
        let indexed = catalog_search_with_index(
            &snapshot,
            "ledger",
            1,
            Ok(vec![
                ("named".to_owned(), 1.0),
                ("described".to_owned(), 8.5),
            ]),
        );
        assert_eq!(indexed.engine, "frankensearch_lexical");
        assert_eq!(indexed.ranked_by, "lexical_score");
        assert!(indexed.warning.is_none());
        assert_eq!(indexed.hits.len(), 1);
        let hit = &indexed.hits[0];
        assert_eq!(hit.details.dataset_id, "described");
        assert_eq!(hit.lexical_score, Some(8.5));
        assert_eq!(hit.details.score, 40);
        assert_eq!(
            hit.details.matches[0].text,
            "daily ledger ledger ledger ledger"
        );
        assert_eq!(hit.snippet, "daily ledger ledger ledger ledger");
        let json = serde_json::to_value(hit)?;
        assert_eq!(json["dataset_id"], "described");
        assert_eq!(json["score"], 40);
        assert_eq!(json["lexical_score"], 8.5);
        assert_eq!(json["rank"], 1);

        let ties = catalog_search_with_index(
            &snapshot,
            "daily ledger",
            2,
            Ok(vec![
                ("named".to_owned(), 2.0),
                ("described".to_owned(), 2.0),
            ]),
        );
        assert_eq!(ties.hits[0].details.dataset_id, "described");
        assert_eq!(ties.hits[0].details.matched_words, 2);
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn bad_index_results_fall_back_without_leaking_unknown_datasets() {
        let snapshot = ranking_snapshot("fallback");
        for indexed in [
            Err("permission denied".to_owned()),
            Ok(vec![("another-profile-dataset".to_owned(), 100.0)]),
            Ok(vec![("named".to_owned(), f32::NAN)]),
            Ok(vec![("named".to_owned(), f32::INFINITY)]),
            Ok(vec![("named".to_owned(), 3.0), ("named".to_owned(), 1.0)]),
        ] {
            let search = catalog_search_with_index(&snapshot, "ledger", 1, indexed);
            assert_eq!(search.engine, "keyword");
            assert_eq!(search.ranked_by, "score");
            assert!(
                search
                    .warning
                    .as_deref()
                    .is_some_and(|warning| { warning.contains("results use keyword search") })
            );
            assert_eq!(search.hits.len(), 1);
            assert_eq!(search.hits[0].details.dataset_id, "named");
            assert!(search.hits[0].lexical_score.is_none());
        }
        // A valid empty lexical result is not an engine error or a reason to
        // return unrelated vector candidates.
        let empty = catalog_search_with_index(&snapshot, "zeppelin", 5, Ok(Vec::new()));
        assert_eq!(empty.engine, "frankensearch_lexical");
        assert!(empty.hits.is_empty());
        assert!(empty.warning.is_none());
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn catalog_index_identity_binds_exact_profile_scope_and_content()
    -> Result<(), Box<dyn std::error::Error>> {
        let first = ranking_snapshot("prod/a");
        let first_key = catalog_index_fingerprint("prod/a", &first)?;
        let mut changed = first.clone();
        changed.datasets[1].description = Some("different description".to_owned());
        assert_ne!(first_key, catalog_index_fingerprint("prod/a", &changed)?);
        let mut scoped = first.clone();
        scoped.datasets.truncate(1);
        assert_ne!(first_key, catalog_index_fingerprint("prod/a", &scoped)?);
        let mut quoted_schema = first.clone();
        quoted_schema.datasets[0].schema = "Public".to_owned();
        assert_ne!(
            first_key,
            catalog_index_fingerprint("prod/a", &quoted_schema)?
        );
        let other_profile = ranking_snapshot("prod_a");
        let other_key = catalog_index_fingerprint("prod_a", &other_profile)?;
        assert_ne!(
            catalog_index_root("prod/a", &first_key)?,
            catalog_index_root("prod_a", &other_key)?
        );
        assert!(catalog_index_fingerprint("prod_a", &first).is_err());
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn lexical_index_changes_ranking_and_preserves_multiple_term_matches()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = format!("catalog-ranking-{}", local_store::random_id()?);
        let snapshot = ranking_snapshot(&profile);
        assert_eq!(
            search_snapshot(&snapshot, "ledger", 1)[0].dataset_id,
            "named"
        );
        let indexed = sync_and_query_catalog_frankensearch_index(&profile, &snapshot, "ledger", 1)?;
        let results = catalog_search_with_index(&snapshot, "ledger", 1, Ok(indexed));
        assert_eq!(results.hits[0].details.dataset_id, "described");
        assert!(
            results.hits[0]
                .lexical_score
                .is_some_and(|score| score > 0.0)
        );

        let multiple =
            sync_and_query_catalog_frankensearch_index(&profile, &snapshot, "daily ledger", 10)?;
        assert_eq!(
            multiple.len(),
            2,
            "partial word matches remain discoverable"
        );
        assert_eq!(multiple[0].0, "described");
        let empty =
            sync_and_query_catalog_frankensearch_index(&profile, &snapshot, "zeppelin", 10)?;
        assert!(empty.is_empty());
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn frankensearch_catalog_index_rebuilds_on_superseded_or_changed_snapshot()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = format!("catalog-stale-{}", local_store::random_id()?);
        let snap1 = snapshot_with_comment(&profile, "snap-one", "daily ledger reconciliation");
        let hits1 = sync_and_query_catalog_frankensearch_index(&profile, &snap1, "ledger", 5)?;
        assert_eq!(hits1.len(), 1);
        assert_eq!(hits1[0].0, "db_public_events");

        for id in ["snap-one", "snap-two"] {
            let snap2 = snapshot_with_comment(&profile, id, "daily archive warehouse");
            let stale = sync_and_query_catalog_frankensearch_index(&profile, &snap2, "ledger", 5)?;
            assert!(stale.is_empty(), "superseded metadata answered: {stale:?}");
            let fresh = sync_and_query_catalog_frankensearch_index(&profile, &snap2, "archive", 5)?;
            assert_eq!(fresh.len(), 1);
            assert_eq!(fresh[0].0, "db_public_events");
        }
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn scoped_indexes_with_shared_snapshot_id_cannot_answer_for_each_other()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = format!("catalog-scopes-{}", local_store::random_id()?);
        let full = ranking_snapshot(&profile);
        let mut scoped = full.clone();
        scoped.datasets.truncate(1);
        let full_hits = sync_and_query_catalog_frankensearch_index(&profile, &full, "ledger", 10)?;
        assert_eq!(full_hits.len(), 2);
        let scoped_hits =
            sync_and_query_catalog_frankensearch_index(&profile, &scoped, "ledger", 10)?;
        assert_eq!(scoped_hits.len(), 1);
        assert_eq!(scoped_hits[0].0, "named");
        let reused = sync_and_query_catalog_frankensearch_index(&profile, &full, "ledger", 10)?;
        assert_eq!(reused, full_hits);
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn corrupt_index_rebuilds_a_new_version_without_removing_the_old_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let profile = format!("catalog-repair-{}", local_store::random_id()?);
        let snapshot = snapshot_with_comment(&profile, "repair", "ledger reconciliation");
        sync_and_query_catalog_frankensearch_index(&profile, &snapshot, "ledger", 5)?;
        let fingerprint = catalog_index_fingerprint(&profile, &snapshot)?;
        let root = catalog_index_root(&profile, &fingerprint)?;
        let old = current_catalog_index(&root, "repair", &fingerprint).ok_or("old index")?;
        std::fs::write(
            old.join("lexical").join("meta.json"),
            b"{broken index metadata",
        )?;
        let repaired =
            sync_and_query_catalog_frankensearch_index(&profile, &snapshot, "ledger", 5)?;
        assert_eq!(repaired.len(), 1);
        let current = current_catalog_index(&root, "repair", &fingerprint).ok_or("current")?;
        assert_ne!(current, old);
        assert!(old.is_dir(), "existing readers retain their version");
        Ok(())
    }

    #[cfg(feature = "frankensearch")]
    #[test]
    fn search_envelope_reports_keyword_fallback_when_index_directory_is_unavailable()
    -> Result<(), Box<dyn std::error::Error>> {
        use franken_snowflake_cache::{ContentAddress, VerifiedPayload};
        let profile = format!("catalog-warning-{}", local_store::random_id()?);
        let snapshot = snapshot_with_comment(&profile, "warning-snapshot", "ledger reconciliation");
        let canonical = serde_json::to_string(&snapshot)?;
        let store = local_store::open_store().map_err(|error| error.message())?;
        store.cache.insert_catalog_snapshot(CatalogSnapshotRecord {
            snapshot_id: snapshot.provenance.snapshot_id.clone(),
            profile_id: profile.clone(),
            source_kind: "information_schema".to_owned(),
            database_name: Some("DB".to_owned()),
            schema_name: Some("PUBLIC".to_owned()),
            captured_at_ms: 1,
            payload: VerifiedPayload {
                address: ContentAddress::blake3(canonical.as_bytes()),
                canonical,
            },
        })?;
        let root = local_store::data_dir()
            .ok_or("data dir")?
            .join("catalog-indexes");
        std::fs::create_dir_all(&root)?;
        // A file at this unique profile's index directory makes writes fail
        // without changing process-wide permissions or environment variables.
        std::fs::write(
            root.join(ContentAddress::blake3(profile.as_bytes()).digest_hex),
            b"not a directory",
        )?;
        let outcome = catalog_search_outcome(
            OutputFormat::Json,
            "fallback-envelope".to_owned(),
            profile,
            "ledger".to_owned(),
            None,
            Some("DB".to_owned()),
            Some("PUBLIC".to_owned()),
        );
        assert_eq!(outcome.status.code(), 0);
        let Body::Envelope { envelope, .. } = outcome.body else {
            return Err("expected search envelope".into());
        };
        let data: serde_json::Value = serde_json::from_str(&crate::render_json(&envelope.data))?;
        assert_eq!(data["search_engine"], "keyword");
        assert_eq!(data["ranked_by"], "score");
        assert_eq!(data["hits"][0]["qualified_name"], "DB.PUBLIC.EVENTS");
        assert!(
            envelope.warnings.iter().any(|warning| {
                crate::render_json(warning).contains("results use keyword search")
            })
        );
        Ok(())
    }
}
