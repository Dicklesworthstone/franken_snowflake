use franken_snowflake_catalog::model::{
    CatalogDiscoveryScope, CatalogRelation, CatalogSnapshot, ColumnCatalogEntry, DataSourceClass,
    DatasetKind, DatasetManifest, DiscoveryGap, DiscoveryGapKind, DtypeClass, ForeignKey,
    ForeignKeyColumnPair, ObjectRef, PrimaryKey, Provenance, ProvenanceSource, RightsClass,
};
use franken_snowflake_graph::{
    CatalogEdgeKind, CatalogGraph, CatalogNodeKind, LineageDirection, column_key, object_key,
};

fn owner() -> ObjectRef {
    ObjectRef::new("Sales.DB", "Mixed schema", "Orders \"West\"")
}

fn external_parent() -> ObjectRef {
    ObjectRef::new("Other.DB", "Public", "Customer/column:ID")
}

fn column(object: &ObjectRef, name: &str) -> String {
    column_key("demo", &object.database, &object.schema, &object.name, name)
}

fn object_key_for(object: &ObjectRef) -> String {
    object_key("demo", &object.database, &object.schema, &object.name)
}

fn fixture() -> CatalogSnapshot {
    let object = owner();
    let provenance = Provenance {
        source: ProvenanceSource::Fixture,
        data_source: DataSourceClass::Fixture,
        snapshot_id: "column-lineage-scan".to_owned(),
        discovered_at: "2026-12-14T00:00:00Z".to_owned(),
        profile_fingerprint: "column-lineage-authority".to_owned(),
        object_fingerprint: "column-lineage-source".to_owned(),
        command_id: "catalog.scan".to_owned(),
        trace_id: "column-lineage-trace".to_owned(),
        redactions_applied: vec!["profile_host".to_owned()],
    };
    let mut snapshot = CatalogSnapshot::empty(provenance.clone());
    snapshot.discovery_scope = Some(CatalogDiscoveryScope {
        database: Some(object.database.clone()),
        schema: Some(object.schema.clone()),
        object: None,
        tables_complete: true,
        columns_complete: Some(true),
    });
    snapshot.relations_discovered = true;
    snapshot.foreign_key_inventory_complete = true;
    snapshot.datasets.push(DatasetManifest {
        id: "orders".to_owned(),
        profile: "demo".to_owned(),
        database: object.database.clone(),
        schema: object.schema.clone(),
        object: object.name.clone(),
        kind: DatasetKind::Table,
        rights_class: RightsClass::Restricted,
        default_limit: 100,
        max_rows_without_export: 1_000,
        approx_row_count: None,
        bytes: None,
        description: None,
        provenance: provenance.clone(),
        fields: Vec::new(),
    });
    snapshot.columns = [
        "Tenant ID",
        "Customer/column:ID",
        "Alternate ID",
        "Unrelated",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, name)| ColumnCatalogEntry {
        dataset_id: "orders".to_owned(),
        database: object.database.clone(),
        schema: object.schema.clone(),
        object: object.name.clone(),
        column: name.to_owned(),
        ordinal: (index + 1) as u32,
        snowflake_type: "TEXT".to_owned(),
        dtype_class: DtypeClass::String,
        nullable: true,
        precision: None,
        scale: None,
        length: None,
        aliases: Vec::new(),
        comment: None,
        tags: Vec::new(),
        provenance: Some(provenance.clone()),
    })
    .collect();
    snapshot
}

fn mapping(from: ObjectRef, to: ObjectRef, constraint: &str, pairs: &[(&str, &str)]) -> ForeignKey {
    ForeignKey {
        from,
        to,
        constraint: constraint.to_owned(),
        columns: pairs
            .iter()
            .map(|(from, to)| ForeignKeyColumnPair {
                from_column: (*from).to_owned(),
                to_column: (*to).to_owned(),
            })
            .collect(),
        referenced_constraint: Some("PK_CUSTOMER".to_owned()),
    }
}

fn has_edge(graph: &CatalogGraph, from: &str, to: &str, kind: CatalogEdgeKind) -> bool {
    graph
        .edges
        .iter()
        .any(|edge| edge.source == from && edge.target == to && edge.kind == kind)
}

#[test]
fn composite_mappings_preserve_exact_external_columns_order_and_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let mut snapshot = fixture();
    let owner_provenance = snapshot.datasets[0].provenance.clone();
    // A composed inventory's latest envelope can describe a different scope.
    snapshot.provenance.snapshot_id = "later-other-scope".to_owned();
    snapshot.provenance.object_fingerprint = "later-scope-source".to_owned();
    snapshot.source_snapshot_ids = vec![
        owner_provenance.snapshot_id.clone(),
        snapshot.provenance.snapshot_id.clone(),
    ];
    let mut column_provenance = owner_provenance.clone();
    column_provenance.object_fingerprint = "known-column-provenance".to_owned();
    snapshot.columns[1].provenance = Some(column_provenance.clone());
    snapshot.relations.push(CatalogRelation::ForeignKey {
        from: owner(),
        to: external_parent(),
        constraint: "FK_CUSTOMER".to_owned(),
    });
    // Deliberately differs from column catalog and alphabetical order.
    snapshot.foreign_keys.push(mapping(
        owner(),
        external_parent(),
        "FK_CUSTOMER",
        &[("Customer/column:ID", "id"), ("Tenant ID", "ID")],
    ));

    let graph = CatalogGraph::from_snapshot(&snapshot);
    let first_source = column(&owner(), "Customer/column:ID");
    assert_eq!(graph.nodes[&first_source].provenance, column_provenance);
    for (source_name, target_name, detail) in [
        ("Customer/column:ID", "id", "FK_CUSTOMER [1/2]"),
        ("Tenant ID", "ID", "FK_CUSTOMER [2/2]"),
    ] {
        let source = column(&owner(), source_name);
        let target = column(&external_parent(), target_name);
        assert!(graph.edges.iter().any(|edge| {
            edge.source == source
                && edge.target == target
                && edge.kind == CatalogEdgeKind::ForeignKey
                && edge.detail.as_deref() == Some(detail)
                && edge.provenance == owner_provenance
                && edge.redactions_applied == owner_provenance.redactions_applied
        }));
        assert_eq!(graph.nodes[&target].kind, CatalogNodeKind::Column);
        assert_eq!(graph.nodes[&target].provenance, owner_provenance);
        assert!(has_edge(
            &graph,
            &object_key_for(&external_parent()),
            &target,
            CatalogEdgeKind::Contains,
        ));
    }
    assert_eq!(
        graph.nodes[&column(&external_parent(), "id")]
            .qualified_name
            .as_deref(),
        Some("Other.DB.Public.Customer/column:ID.id")
    );
    assert_ne!(
        column(&external_parent(), "id"),
        column(&external_parent(), "ID")
    );
    assert!(!graph.nodes.contains_key(&column_key(
        "demo",
        "OTHER.DB",
        "Public",
        "Customer/column:ID",
        "id",
    )));
    assert_eq!(
        graph.nodes[&object_key_for(&external_parent())].provenance,
        owner_provenance
    );
    // The duplicate table relationship collapses; both column positions remain.
    assert_eq!(
        graph
            .edges
            .iter()
            .filter(|edge| edge.kind == CatalogEdgeKind::ForeignKey)
            .count(),
        3
    );
    let mermaid = graph.to_mermaid();
    assert!(mermaid.contains("foreign_key FK_CUSTOMER &#91;1/2&#93;"));
    assert!(mermaid.contains("foreign_key FK_CUSTOMER &#91;2/2&#93;"));
    assert!(
        graph
            .to_svg()
            .contains("<title>foreign_key (FK_CUSTOMER [1/2])</title>")
    );
    let restored: CatalogGraph = serde_json::from_str(&serde_json::to_string(&graph)?)?;
    assert_eq!(
        restored.lineage(&first_source, LineageDirection::Upstream),
        graph.lineage(&first_source, LineageDirection::Upstream)
    );
    Ok(())
}

#[test]
fn parallel_constraints_between_the_same_tables_keep_each_ordered_mapping() {
    let mut snapshot = fixture();
    snapshot.foreign_keys = vec![
        mapping(
            owner(),
            external_parent(),
            "FK_CUSTOMER",
            &[("Customer/column:ID", "ID"), ("Tenant ID", "TENANT")],
        ),
        mapping(
            owner(),
            external_parent(),
            "FK_BILLING",
            &[("Customer/column:ID", "ID"), ("Alternate ID", "TENANT")],
        ),
    ];
    let graph = CatalogGraph::from_snapshot(&snapshot);
    let source = column(&owner(), "Customer/column:ID");
    let target = column(&external_parent(), "ID");
    let mut details = graph
        .edges
        .iter()
        .filter(|edge| {
            edge.source == source
                && edge.target == target
                && edge.kind == CatalogEdgeKind::ForeignKey
        })
        .filter_map(|edge| edge.detail.as_deref())
        .collect::<Vec<_>>();
    details.sort_unstable();
    assert_eq!(details, ["FK_BILLING [1/2]", "FK_CUSTOMER [1/2]"]);
    assert_eq!(
        graph
            .edges
            .iter()
            .filter(|edge| edge.kind == CatalogEdgeKind::ForeignKey)
            .count(),
        6
    );
    snapshot.foreign_keys.reverse();
    assert_eq!(
        CatalogGraph::from_snapshot(&snapshot).to_mermaid(),
        graph.to_mermaid()
    );
}

#[test]
fn partial_discovery_keeps_observed_pairs_and_legacy_relations_do_not_guess_columns() {
    let mut snapshot = fixture();
    snapshot.foreign_key_inventory_complete = false;
    snapshot.relations.push(CatalogRelation::ForeignKey {
        from: owner(),
        to: external_parent(),
        constraint: "FK_CUSTOMER".to_owned(),
    });
    snapshot.primary_keys.push(PrimaryKey {
        object: external_parent(),
        columns: vec!["ID".to_owned(), "TENANT".to_owned()],
        constraint: Some("PK_CUSTOMER".to_owned()),
    });
    let source = column(&owner(), "Customer/column:ID");
    let target = column(&external_parent(), "ID");
    let legacy = CatalogGraph::from_snapshot(&snapshot);
    assert!(has_edge(
        &legacy,
        &object_key_for(&owner()),
        &object_key_for(&external_parent()),
        CatalogEdgeKind::ForeignKey,
    ));
    assert!(!legacy.nodes.contains_key(&target));
    assert!(
        legacy
            .lineage(&source, LineageDirection::Upstream)
            .is_empty()
    );

    snapshot.foreign_keys.push(mapping(
        owner(),
        external_parent(),
        "FK_CUSTOMER",
        &[("Customer/column:ID", "ID")],
    ));
    snapshot.columns.clear();
    if let Some(scope) = &mut snapshot.discovery_scope {
        scope.columns_complete = Some(false);
    }
    snapshot.gaps.push(DiscoveryGap {
        source: "imported_keys".to_owned(),
        kind: DiscoveryGapKind::Truncated,
        detail: "Only the first observed constraint was available".to_owned(),
    });
    let partial = CatalogGraph::from_snapshot(&snapshot);
    assert!(has_edge(
        &partial,
        &source,
        &target,
        CatalogEdgeKind::ForeignKey
    ));
    assert!(!partial.nodes.contains_key(&column(&owner(), "Tenant ID")));
    assert!(
        !partial
            .nodes
            .contains_key(&column(&external_parent(), "TENANT"))
    );
    snapshot.foreign_key_inventory_complete = true;
    snapshot.gaps.clear();
    assert_eq!(CatalogGraph::from_snapshot(&snapshot), partial);
}

#[test]
fn column_lineage_traverses_mapping_chains_in_both_directions_without_containment() {
    let mut snapshot = fixture();
    let intermediate = ObjectRef::new("Sales.DB", "Mixed schema", "Entities");
    let mut dataset = snapshot.datasets[0].clone();
    dataset.id = "entities".to_owned();
    dataset.object = intermediate.name.clone();
    snapshot.datasets.push(dataset);
    snapshot.foreign_keys = vec![
        mapping(
            owner(),
            intermediate.clone(),
            "FK_EVENTS_ENTITY",
            &[("Customer/column:ID", "ID")],
        ),
        mapping(
            intermediate.clone(),
            external_parent(),
            "FK_ENTITY_CUSTOMER",
            &[("ID", "ID")],
        ),
    ];
    let graph = CatalogGraph::from_snapshot(&snapshot);
    let source = column(&owner(), "Customer/column:ID");
    let middle = column(&intermediate, "ID");
    let target = column(&external_parent(), "ID");
    let upstream = graph
        .lineage(&source, LineageDirection::Upstream)
        .into_iter()
        .map(|step| (step.node, step.depth, step.via, step.from))
        .collect::<Vec<_>>();
    assert_eq!(
        upstream,
        [
            (
                middle.clone(),
                1,
                CatalogEdgeKind::ForeignKey,
                source.clone()
            ),
            (
                target.clone(),
                2,
                CatalogEdgeKind::ForeignKey,
                middle.clone()
            ),
        ]
    );
    let downstream = graph
        .lineage(&target, LineageDirection::Downstream)
        .into_iter()
        .map(|step| (step.node, step.depth, step.via, step.from))
        .collect::<Vec<_>>();
    assert_eq!(
        downstream,
        [
            (
                middle.clone(),
                1,
                CatalogEdgeKind::ForeignKey,
                target.clone()
            ),
            (
                source.clone(),
                2,
                CatalogEdgeKind::ForeignKey,
                middle.clone()
            ),
        ]
    );
    assert!(
        graph
            .lineage(&source, LineageDirection::Downstream)
            .is_empty()
    );
    assert!(
        graph
            .lineage(&target, LineageDirection::Upstream)
            .is_empty()
    );
    assert!(graph.what_relates_to(&source, 1).iter().any(|related| {
        related.node == middle && related.depth == 1 && related.outgoing && !related.incoming
    }));
    assert!(has_edge(
        &graph,
        &object_key_for(&owner()),
        &object_key_for(&intermediate),
        CatalogEdgeKind::ForeignKey,
    ));
}

#[test]
fn mapping_without_a_declaring_dataset_uses_snapshot_provenance() {
    let mut snapshot = fixture();
    snapshot.datasets.clear();
    snapshot.columns.clear();
    snapshot.foreign_keys.push(mapping(
        owner(),
        external_parent(),
        "FK_CUSTOMER",
        &[("Customer/column:ID", "ID")],
    ));
    let graph = CatalogGraph::from_snapshot(&snapshot);
    let source = column_key(
        &snapshot.provenance.profile_fingerprint,
        &owner().database,
        &owner().schema,
        &owner().name,
        "Customer/column:ID",
    );
    assert_eq!(graph.nodes[&source].provenance, snapshot.provenance);
    assert!(graph.edges.iter().any(|edge| {
        edge.source == source
            && edge.kind == CatalogEdgeKind::ForeignKey
            && edge.provenance == snapshot.provenance
    }));
}
