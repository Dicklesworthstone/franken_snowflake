//! Authenticated SHOW navigation through the ordinary owned statement driver.

use franken_snowflake_catalog::navigation::CatalogListRequest;

use super::*;

/// Aggregate decompressed SQL API bytes, including SHOW metadata and comments.
const CATALOG_LIST_BYTE_CAP: u64 = 8 * 1024 * 1024;

pub(crate) fn catalog_list_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    listing: CatalogListRequest,
) -> crate::Outcome {
    let (command_id, contract_id) = crate::catalog_navigation::command_ids(listing.kind());
    let fail = |error: &SnowflakeError| {
        failure_outcome(
            format,
            command_id,
            contract_id,
            request_id.clone(),
            profile.clone(),
            error,
        )
    };
    // SHOW DATABASES / SHOW SCHEMAS need credentials and a role, but not a
    // warehouse. This relaxes only configuration admission: drive_request below
    // still owns the submitted statement and cancels it on abandonment.
    let mut conn = match LiveConn::resolve_for_catalog(&profile) {
        Ok(conn) => conn.tagged(command_id, &request_id),
        Err(error) => return fail(&error),
    };
    // The SHOW statement itself supplies its complete namespace. Stale default
    // database/schema/warehouse profile settings must not prevent navigation.
    conn.statement_timeout_seconds = conn.statement_timeout_seconds.clamp(1, 86_400);
    conn.warehouse.clear();
    conn.database = None;
    conn.schema = None;

    let mut request = listing.statement();
    apply_session(&conn, &mut request);
    request.warehouse = None;
    request.database = None;
    request.schema = None;
    let query_tag = prepared_query_tag(&request).map(str::to_owned);
    let sql = request.statement.clone();
    let execution = match drive_request(
        &conn,
        request,
        Some(listing.page_size() + 1),
        conn.result_byte_cap.min(CATALOG_LIST_BYTE_CAP),
        None,
        // SHOW metadata does not consume warehouse compute. In particular, a
        // profile credit cap must not trigger a hidden SHOW WAREHOUSES probe.
        None,
    ) {
        Ok(execution) => execution,
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                command_id,
                &conn,
                &request_id,
                &sql,
                &error,
            );
        }
    };
    let page = match listing.parse_page(&execution.completed) {
        Ok(page) => page,
        Err(error) => {
            return with_terminal_receipt(
                fail(&error),
                command_id,
                &conn,
                &request_id,
                &sql,
                &error,
            );
        }
    };
    let mut rows = into_request_rows(execution);
    rows.query_tag = query_tag;
    let (receipt_hash, warnings) = record_receipt(
        command_id,
        &conn,
        &request_id,
        &sql,
        &rows,
        "catalog_listed",
        serde_json::json!({
            "returned_count": page.entries.len(),
            "page_limit": listing.page_size(),
            "from": listing.from(),
            "has_more": page.has_more,
            "next_cursor": page.next_cursor,
            "warehouse_required": false,
        }),
    );
    let mut envelope = base_envelope(
        true,
        "success",
        command_id,
        contract_id,
        request_id,
        crate::catalog_navigation::page_data(&profile, &listing, &page),
    );
    stamp_live(&mut envelope, &profile, &rows, receipt_hash);
    envelope.warnings = warnings;
    envelope.safe_next_commands =
        crate::catalog_navigation::safe_next_commands(&profile, &listing, &page);
    crate::Outcome {
        status: CoreExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}
