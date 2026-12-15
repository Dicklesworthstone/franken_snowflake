//! Contextual COPY reaches the shared write executor with its real grant,
//! prepared request, durable confirmation, receipts and audit. Only the SQL API
//! exchange uses the existing script seam; no Snowflake account is exercised.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use super::test_support::{completed, install, set_catalog_target};
use super::*;
use crate::write_context::WriteContext;
use franken_snowflake_core::ids::RequestId;
use franken_snowflake_core::write_intent::{
    AppendOnlyAuditIntent, ConfirmationToken, StatementAllowlistEntry, WriteAuthorization,
    WriteIntentDecision, WriteIntentMode, WriteIntentPolicy, WriteIntentRequest,
    WriteStatementKind, evaluate_write_intent,
};
use franken_snowflake_export::CopyIntoPlan;
use serde_json::{Value, json};

const SOURCE_SQL: &str = "SELECT \"ID\", \"AMOUNT\" FROM \"SOURCE_DB\".\"SOURCE_SCHEMA\".\"EVENTS\" WHERE \"TENANT\" = ? AND \"AMOUNT\" > ? LIMIT 47";
const PRIVATE_TENANT: &str = "copy-tenant-private-8675309";
const PRIVATE_AMOUNT: &str = "9007199254740993";
const ACCOUNT: &str = "xy12345.us-east-1";
const USER: &str = "SVC_TEST";
const ROLE: &str = "COPY_SOURCE_READER";

struct CopyFixture {
    sql: String,
    bindings: BTreeMap<String, Binding>,
    context: WriteContext,
}

impl CopyFixture {
    fn new(profile: &str, pin_role: bool) -> Self {
        let bindings = BTreeMap::from([
            ("1".to_owned(), Binding::new("TEXT", PRIVATE_TENANT)),
            ("2".to_owned(), Binding::new("FIXED", PRIVATE_AMOUNT)),
        ]);
        let source_plan_id = format!(
            "plan:{}",
            local_store::blake3_hex(
                &json!(["copy-execution-fixture.v1", SOURCE_SQL, bindings]).to_string(),
            ),
        );
        let plan = CopyIntoPlan::new(
            "@DEST_DB.PUBLIC.OUTBOUND/events/",
            CopySource::Query {
                sql: SOURCE_SQL.to_owned(),
            },
        )
        .with_source_plan_id(source_plan_id.clone());
        let sql = plan.to_sql().expect("valid COPY fixture");
        let plan_hash = plan.plan_hash().expect("COPY identity");
        let session = SessionOverrides {
            database: Some("SOURCE_DB".to_owned()),
            schema: Some("SOURCE_SCHEMA".to_owned()),
            warehouse: Some("COPY_WH".to_owned()),
            role: pin_role.then(|| ROLE.to_owned()),
            statement_timeout: Some(45),
        };
        let conn = LiveConn::resolve(profile, &session).expect("scripted COPY connection");
        let context = WriteContext {
            session,
            query_tag_policy: Some(QueryTagPolicy::Fixed("semantic-copy-test".to_owned())),
            catalog_profile_fingerprint: Some(conn.catalog_profile_fingerprint()),
            confirmation_context: Some(plan_hash.clone()),
            receipt_context: Some(json!({
                "server_copy": true,
                "copy_plan_hash": plan_hash,
                "source_plan_id": source_plan_id,
                "location": plan.location,
                "format": plan.options.format,
                "source_context": {
                    "mode": "dataset",
                    "dataset_id": "source-events",
                    "plan_id": source_plan_id,
                    "profile_id": profile,
                    "bindings": {
                        "1": {"type": "TEXT", "value_redacted": true},
                        "2": {"type": "FIXED", "value_redacted": true},
                    },
                    "binding_count": 2,
                    "binding_values_included": false,
                    "guardrails": {
                        "source_row_limit": 47,
                        "result_row_cap": 1,
                        "row_cap_enforcement": "copy_response_metadata",
                        "result_byte_cap": 4096,
                        "result_byte_cap_scope": "copy_response_metadata",
                        "statement_timeout_seconds": 45,
                    },
                },
            })),
            progress: false,
            result_row_cap: Some(1),
            result_byte_cap: Some(4096),
            server_copy: true,
        };
        Self {
            sql,
            bindings,
            context,
        }
    }

    /// Mint the unforgeable grant through the actual core ladder, satisfying
    /// every default rung instead of disabling confirmation or audit policy.
    fn grant(&self, request_id: &str) -> WriteAuthorization {
        let kind = WriteStatementKind::CopyIntoStage;
        let id = RequestId::new(request_id);
        let mut intent = WriteIntentRequest::new(WriteIntentMode::PrepareExecution, &self.sql)
            .with_bindings(self.bindings.iter().map(|(position, binding)| {
                (
                    position.as_str(),
                    binding.value_type.as_str(),
                    binding.value.as_str(),
                )
            }));
        intent.dry_run = true;
        intent.allowlist_id = Some("scoped_copy_test".to_owned());
        intent.request_id = Some(id.clone());
        intent.confirmation_token = Some(ConfirmationToken::for_request(&id, kind));
        intent.audit_intent = Some(AppendOnlyAuditIntent::append_only("copy-test-audit"));
        let policy = WriteIntentPolicy::dry_run_only(vec![StatementAllowlistEntry::new(
            "scoped_copy_test",
            kind,
        )]);
        match evaluate_write_intent(&intent, &policy) {
            WriteIntentDecision::ExecutionAuthorized { grant } => grant,
            other => panic!("COPY grant refused: {other:?}"),
        }
    }

    fn write<'a>(
        &'a self,
        grant: &'a WriteAuthorization,
        request_id: &str,
        confirmed: bool,
    ) -> AuthorizedWrite<'a> {
        AuthorizedWrite {
            grant,
            sql: &self.sql,
            bindings: Some(self.bindings.clone()),
            statement_kind: "copy_into_stage",
            safety_class: "external_file",
            idempotency_request_id: request_id.to_owned(),
            confirmed_request_id: confirmed.then(|| request_id.to_owned()),
            database: None,
            schema: None,
        }
    }

    fn input(&self) -> crate::WriteInput<'_> {
        crate::WriteInput::with_bindings(
            &self.sql,
            self.bindings.iter().map(|(position, binding)| {
                (
                    position.as_str(),
                    binding.value_type.as_str(),
                    binding.value.as_str(),
                )
            }),
        )
        .with_context(self.context.confirmation_context.as_deref())
    }
}

fn metadata() -> CompletedStatement {
    completed(
        "01b2c3d4-0000-0000-0000-00000000cc81",
        &[
            ("FILE_NAME", "TEXT"),
            ("FILE_SIZE", "FIXED"),
            ("ROW_COUNT", "FIXED"),
        ],
        &[
            vec![Some("events/data_0.csv"), Some("400"), Some("16")],
            vec![Some("events/data_1.csv"), Some("800"), Some("31")],
        ],
    )
}

fn envelope(outcome: crate::Outcome) -> Value {
    let Body::Envelope { envelope, .. } = outcome.body else {
        panic!("expected COPY envelope");
    };
    serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope))).unwrap()
}

#[test]
fn contextual_copy_keeps_bindings_source_session_metadata_limits_and_write_evidence() {
    let profile = "contextual_copy_execution";
    let trace_id = "copy-context-execution";
    let script = install(
        profile,
        Some("WRONG_DEFAULT_DB"),
        Some("WRONG_DEFAULT_SCHEMA"),
        vec![Ok(metadata())],
    );
    // The semantic source explicitly selects its discovered role.
    set_catalog_target(ACCOUNT, USER, Some("PROFILE_DEFAULT_ROLE"));
    let fixture = CopyFixture::new(profile, true);
    let request_id = local_store::random_id().unwrap();
    let grant = fixture.grant(&request_id);
    let mut redirected = fixture.write(&grant, &request_id, false);
    redirected.bindings.as_mut().unwrap().insert(
        "1".to_owned(),
        Binding::new("TEXT", "a different tenant outside the authorized plan"),
    );
    let refused = envelope(run_write_outcome_with_context(
        OutputFormat::Json,
        "copy-context-rejected-binding".to_owned(),
        profile.to_owned(),
        &redirected,
        &fixture.context,
    ));
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(
        refused["error"]["code"],
        SnowflakeErrorCode::MutationRefused.stable_code()
    );
    assert!(script.submitted().is_empty());
    assert_eq!(script.remaining(), 1);
    let outcome = envelope(run_write_outcome_with_context(
        OutputFormat::Json,
        trace_id.to_owned(),
        profile.to_owned(),
        &fixture.write(&grant, &request_id, false),
        &fixture.context,
    ));
    assert_eq!(outcome["ok"], true, "{outcome}");
    assert_eq!(outcome["command_id"], "export.copy");
    assert_eq!(outcome["output_contract_id"], "fsnow.export.copy.v1");
    assert_eq!(outcome["data"]["sql_api_request_id"], request_id);
    assert_eq!(outcome["data"]["result_row_count"], 2);
    assert_eq!(outcome["data"]["returned_rows"], 1);
    assert_eq!(outcome["data"]["row_emit_cap"], 1);
    assert_eq!(outcome["data"]["truncated"], true);
    assert!(
        outcome["data"]["rows_affected"].is_null(),
        "file metadata is not an affected-row count"
    );
    assert_eq!(outcome["budget_consumed"]["result_byte_cap"], 4096);
    assert_eq!(outcome["budget_consumed"]["execution_timeout_ms"], 50_000);
    assert_eq!(script.request_ids(), vec![request_id.clone()]);
    assert_eq!(script.row_caps(), vec![Some(1)]);
    let requests = script.submitted();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].statement, fixture.sql);
    assert!(requests[0].statement.contains("LIMIT 47"));
    assert_eq!(requests[0].bindings.as_ref(), Some(&fixture.bindings));
    let wire = serde_json::to_value(&requests[0]).unwrap();
    assert_eq!(wire["database"], "SOURCE_DB");
    assert_eq!(wire["schema"], "SOURCE_SCHEMA");
    assert_eq!(wire["role"], ROLE);
    assert_eq!(wire["warehouse"], "COPY_WH");
    assert_eq!(wire["timeout"], 45);
    assert_eq!(wire["parameters"]["QUERY_TAG"], "semantic-copy-test");
    assert_eq!(wire["parameters"]["MULTI_STATEMENT_COUNT"], "1");
    assert_eq!(wire["bindings"]["1"]["value"], PRIVATE_TENANT);
    assert_eq!(wire["bindings"]["2"]["type"], "FIXED");
    assert_eq!(wire["bindings"]["2"]["value"], PRIVATE_AMOUNT);

    let hash = outcome["receipt_hash"].as_str().expect("COPY receipt");
    let store = local_store::open_store().unwrap();
    let record = store.cache.query_receipt(hash).unwrap().unwrap();
    record.receipt.verify("contextual_copy_test").unwrap();
    let body: Value = serde_json::from_str(&record.receipt.canonical).unwrap();
    assert_eq!(record.command_id, "export.copy");
    assert_eq!(record.request_id.as_deref(), Some(request_id.as_str()));
    assert_eq!(body["command_id"], "export.copy");
    assert_eq!(body["identity_basis"], "submitted_request.v1");
    assert_eq!(body["sql_api_request_id"], request_id);
    assert_eq!(
        body["extra"]["export_copy"],
        *fixture.context.receipt_context.as_ref().unwrap()
    );
    assert_eq!(body["session"]["database"], "SOURCE_DB");
    assert_eq!(body["session"]["schema"], "SOURCE_SCHEMA");
    assert_eq!(body["session"]["role"], ROLE);
    assert_eq!(body["session"]["warehouse"], "COPY_WH");
    assert_eq!(body["session"]["statement_timeout_seconds"], 45);
    assert_eq!(body["session"]["query_tag"], "semantic-copy-test");
    assert_eq!(body["result_completeness"]["row_emit_cap"], 1);
    assert_eq!(body["extra"]["result_byte_cap"], 4096);
    let plan = store.cache.query_plan(&record.plan_id).unwrap().unwrap();
    assert_eq!(plan.safety_class, "write");
    let shape: Value = serde_json::from_str(&plan.bindings_shape_json).unwrap();
    assert_eq!(
        shape,
        json!({
            "1": {"type": "TEXT", "value_redacted": true},
            "2": {"type": "FIXED", "value_redacted": true},
        })
    );
    let events = store.cache.audit_events().unwrap();
    let events: Vec<_> = events
        .iter()
        .filter(|event| event.trace_id == trace_id)
        .collect();
    assert_eq!(
        events.len(),
        2,
        "submission and completion have separate durable evidence"
    );
    assert!(events.iter().all(|event| event.command_id == "export.copy"));
    let submission = events
        .iter()
        .find(|event| event.event_kind == "write_submitted")
        .unwrap();
    let submitted: Value = serde_json::from_str(&submission.event_json).unwrap();
    assert_eq!(submitted["sql_api_request_id"], request_id);
    let executed = events
        .iter()
        .find(|event| event.event_kind == "write_executed")
        .unwrap();
    assert_eq!(executed.receipt_id.as_deref(), Some(hash));
    for private in [PRIVATE_TENANT, PRIVATE_AMOUNT] {
        assert!(!outcome.to_string().contains(private));
        assert!(!record.receipt.canonical.contains(private));
        assert!(!format!("{plan:?}").contains(private));
        assert!(
            events
                .iter()
                .all(|event| !event.event_json.contains(private))
        );
    }
    assert_eq!(script.remaining(), 0);
}

#[test]
fn contextual_copy_rejects_changed_catalog_authority_before_submitting() {
    let profile = "contextual_copy_authority";
    for (case, account, user, role) in [
        ("account", "another-account", USER, ROLE),
        ("user", ACCOUNT, "ANOTHER_USER", ROLE),
        ("role", ACCOUNT, USER, "ANOTHER_ROLE"),
    ] {
        let script = install(profile, None, None, vec![Ok(metadata())]);
        set_catalog_target(ACCOUNT, USER, Some(ROLE));
        // Leave role inherited so a profile change really changes the
        // submitting connection rather than being masked by an override.
        let fixture = CopyFixture::new(profile, false);
        let request_id = local_store::random_id().unwrap();
        let grant = fixture.grant(&request_id);
        set_catalog_target(account, user, Some(role));
        let trace_id = format!("copy-authority-{case}");
        let outcome = envelope(run_write_outcome_with_context(
            OutputFormat::Json,
            trace_id.clone(),
            profile.to_owned(),
            &fixture.write(&grant, &request_id, false),
            &fixture.context,
        ));
        assert_eq!(outcome["ok"], false, "{case}: {outcome}");
        assert_eq!(outcome["command_id"], "export.copy");
        assert_eq!(
            outcome["error"]["code"],
            SnowflakeErrorCode::MetadataError.stable_code()
        );
        assert!(
            script.submitted().is_empty(),
            "{case} must refuse before provider I/O"
        );
        assert!(script.request_ids().is_empty());
        assert_eq!(script.remaining(), 1);
        assert!(outcome["receipt_hash"].is_null());
        let store = local_store::open_store().unwrap();
        assert!(
            !store.cache.audit_events().unwrap().iter().any(|event| {
                event.trace_id == trace_id && event.event_kind == "write_submitted"
            })
        );
    }
}

#[test]
fn confirmed_copy_rechecks_context_and_target_and_consumes_only_after_success() {
    let profile = "contextual_copy_confirmation";
    let script = install(
        profile,
        None,
        None,
        vec![
            Err(SnowflakeError::new(
                SnowflakeErrorCode::UpstreamError,
                "scripted COPY response failure",
            )),
            Ok(metadata()),
        ],
    );
    set_catalog_target(ACCOUNT, USER, Some(ROLE));
    let fixture = CopyFixture::new(profile, true);
    let request_id = local_store::random_id().unwrap();
    let grant = fixture.grant(&request_id);
    let write = fixture.write(&grant, &request_id, true);
    let target = LiveConn::resolve(profile, &fixture.context.session)
        .unwrap()
        .confirmation_target();
    let store = local_store::open_store().unwrap();
    crate::record_issued_confirmation(
        &store,
        "copy-confirm-plan",
        profile,
        fixture.input(),
        WriteStatementKind::CopyIntoStage,
        &request_id,
        &target,
    )
    .unwrap();
    let token = format!("confirm:copy_into_stage:{request_id}");
    assert_eq!(
        crate::verify_confirmation(
            Some(&store),
            profile,
            fixture.input(),
            WriteStatementKind::CopyIntoStage,
            &token,
            &target,
        ),
        Ok(request_id.clone())
    );

    for field in ["context", "database", "schema", "warehouse"] {
        let mut changed = fixture.context.clone();
        match field {
            "context" => {
                changed.confirmation_context =
                    Some(local_store::blake3_hex("changed semantic plan"))
            }
            "database" => changed.session.database = Some("OTHER_SOURCE_DB".to_owned()),
            "schema" => changed.session.schema = Some("OTHER_SOURCE_SCHEMA".to_owned()),
            "warehouse" => changed.session.warehouse = Some("OTHER_COPY_WH".to_owned()),
            _ => unreachable!(),
        }
        let outcome = envelope(run_write_outcome_with_context(
            OutputFormat::Json,
            format!("copy-confirm-rejected-{field}"),
            profile.to_owned(),
            &write,
            &changed,
        ));
        assert_eq!(outcome["ok"], false, "{field}: {outcome}");
        assert_eq!(outcome["error"]["code"], "FSNOW-3008", "{field}: {outcome}");
        assert!(
            script.submitted().is_empty(),
            "{field} must refuse before provider I/O"
        );
        assert_eq!(script.remaining(), 2);
        let store = local_store::open_store().unwrap();
        assert_eq!(
            local_store::confirmation_consumed_by(&store, &request_id),
            None
        );
        assert!(!store.cache.audit_events().unwrap().iter().any(|event| {
            event.event_kind == "write_submitted" && event.event_json.contains(&request_id)
        }));
    }

    let failed = envelope(run_write_outcome_with_context(
        OutputFormat::Json,
        "copy-confirm-failed-provider".to_owned(),
        profile.to_owned(),
        &write,
        &fixture.context,
    ));
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["command_id"], "export.copy");
    assert_eq!(script.request_ids(), vec![request_id.clone()]);
    let store = local_store::open_store().unwrap();
    assert_eq!(
        local_store::confirmation_consumed_by(&store, &request_id),
        None
    );

    let succeeded = envelope(run_write_outcome_with_context(
        OutputFormat::Json,
        "copy-confirm-succeeded".to_owned(),
        profile.to_owned(),
        &write,
        &fixture.context,
    ));
    assert_eq!(succeeded["ok"], true, "{succeeded}");
    assert_eq!(
        script.request_ids(),
        vec![request_id.clone(), request_id.clone()]
    );
    let requests = script.submitted();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.statement, fixture.sql);
        assert_eq!(request.bindings.as_ref(), Some(&fixture.bindings));
    }
    let hash = succeeded["receipt_hash"].as_str().unwrap();
    let store = local_store::open_store().unwrap();
    assert_eq!(
        local_store::confirmation_consumed_by(&store, &request_id).as_deref(),
        Some(hash)
    );
    let replay = envelope(run_write_outcome_with_context(
        OutputFormat::Json,
        "copy-confirm-replayed".to_owned(),
        profile.to_owned(),
        &write,
        &fixture.context,
    ));
    assert_eq!(replay["ok"], false, "{replay}");
    assert_eq!(replay["error"]["code"], "FSNOW-3008");
    assert_eq!(script.submitted().len(), 2);
    assert_eq!(script.remaining(), 0);
    let store = local_store::open_store().unwrap();
    let events = store.cache.audit_events().unwrap();
    for private in [PRIVATE_TENANT, PRIVATE_AMOUNT] {
        assert!(!failed.to_string().contains(private));
        assert!(!succeeded.to_string().contains(private));
        assert!(!replay.to_string().contains(private));
        assert!(
            events
                .iter()
                .all(|event| !event.event_json.contains(private))
        );
    }
}
