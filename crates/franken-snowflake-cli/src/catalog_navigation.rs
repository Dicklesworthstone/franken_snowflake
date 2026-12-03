//! Database/schema navigation before a caller knows a catalog scan scope.

#[cfg(any(feature = "live", test))]
use franken_snowflake_catalog::navigation::{CatalogListEntry, CatalogListPage};
use franken_snowflake_catalog::navigation::{
    CatalogListKind, CatalogListRequest, DEFAULT_CATALOG_PAGE_SIZE, MAX_CATALOG_PAGE_SIZE,
};
use franken_snowflake_core::error::{SnowflakeError, SnowflakeErrorCode};

use crate::{
    Body, Json, Outcome, OutputFormat, base_envelope, error_info, json_object, json_string,
    shell_argument,
};

pub(crate) fn databases_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    limit: Option<String>,
    from: Option<String>,
) -> Outcome {
    listing_outcome(
        format,
        request_id,
        profile,
        CatalogListKind::Databases,
        limit,
        from,
    )
}

pub(crate) fn schemas_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    database: String,
    limit: Option<String>,
    from: Option<String>,
) -> Outcome {
    listing_outcome(
        format,
        request_id,
        profile,
        CatalogListKind::Schemas { database },
        limit,
        from,
    )
}

fn listing_outcome(
    format: OutputFormat,
    request_id: String,
    profile: String,
    kind: CatalogListKind,
    limit: Option<String>,
    from: Option<String>,
) -> Outcome {
    let (command_id, contract_id) = command_ids(&kind);
    let fail = |error: SnowflakeError| {
        let mut envelope = base_envelope(
            false,
            "error",
            command_id,
            contract_id,
            request_id.clone(),
            json_object(vec![("statements_submitted", Json::Number(0))]),
        );
        envelope.profile_id = Some(profile.clone());
        envelope.error = Some(error_info(
            error.code,
            error.message.clone(),
            vec![json_string("catalog navigation argument validation")],
        ));
        envelope.safe_next_commands = vec![format!(
            "franken-snowflake catalog databases {} --json",
            shell_argument(&profile)
        )];
        Outcome {
            status: error.exit_code(),
            body: Body::Envelope { envelope, format },
        }
    };
    if !crate::is_valid_profile_id(&profile) {
        return fail(SnowflakeError::new(
            SnowflakeErrorCode::UsageError,
            "profile id must be 1-128 ASCII letters, digits, dot, dash, or underscore",
        ));
    }
    let page_size = match limit {
        None => DEFAULT_CATALOG_PAGE_SIZE,
        Some(value) => match value.parse::<usize>() {
            Ok(value) if (1..=MAX_CATALOG_PAGE_SIZE).contains(&value) => value,
            _ => {
                return fail(SnowflakeError::new(
                    SnowflakeErrorCode::UsageError,
                    format!("--limit must be an integer from 1 to {MAX_CATALOG_PAGE_SIZE}"),
                ));
            }
        },
    };
    let listing = match CatalogListRequest::new(kind, page_size, from) {
        Ok(listing) => listing,
        Err(error) => return fail(error),
    };
    #[cfg(feature = "live")]
    {
        crate::live::catalog_list_outcome(format, request_id, profile, listing)
    }
    #[cfg(not(feature = "live"))]
    {
        let next = listing_command(&profile, &listing, listing.from());
        crate::live_transport_required_with_data(
            format,
            command_id,
            contract_id,
            request_id,
            Some(profile),
            Json::from_value(&serde_json::json!({
                "limit": listing.page_size(),
                "from": listing.from(),
                "database": match listing.kind() {
                    CatalogListKind::Databases => None,
                    CatalogListKind::Schemas { database } => Some(database),
                },
                "statements_submitted": 0,
                "requires": [
                    "live SQL API transport (build with --features live)",
                    "profile credential handles"
                ]
            })),
            vec![next],
        )
    }
}

pub(crate) fn command_ids(kind: &CatalogListKind) -> (&'static str, &'static str) {
    match kind {
        CatalogListKind::Databases => ("catalog.databases", "fsnow.catalog.databases.v1"),
        CatalogListKind::Schemas { .. } => ("catalog.schemas", "fsnow.catalog.schemas.v1"),
    }
}

pub(crate) fn listing_command(
    profile: &str,
    listing: &CatalogListRequest,
    from: Option<&str>,
) -> String {
    let mut command = match listing.kind() {
        CatalogListKind::Databases => {
            format!(
                "franken-snowflake catalog databases {}",
                shell_argument(profile)
            )
        }
        CatalogListKind::Schemas { database } => format!(
            "franken-snowflake catalog schemas {} {}",
            shell_argument(profile),
            name_option("--database", database)
        ),
    };
    command.push_str(&format!(" --limit {}", listing.page_size()));
    if let Some(cursor) = from {
        command.push_str(&format!(" {}", name_option("--from", cursor)));
    }
    command.push_str(" --json");
    command
}

// Inline values protect exact names that collide with CLI flags, including
// the global output selectors which are removed before ordinary flag parsing.
pub(crate) fn name_option(flag: &str, value: &str) -> String {
    let separator = if value.starts_with('-') { "=" } else { " " };
    format!("{flag}{separator}{}", shell_argument(value))
}

#[cfg(any(feature = "live", test))]
fn entry_command(profile: &str, entry: &CatalogListEntry) -> String {
    match &entry.database {
        None => format!(
            "franken-snowflake catalog schemas {} {} --json",
            shell_argument(profile),
            name_option("--database", &entry.name)
        ),
        Some(database) => format!(
            "franken-snowflake catalog scan {} {} {} --json",
            shell_argument(profile),
            name_option("--database", database),
            name_option("--schema", &entry.name)
        ),
    }
}

#[cfg(any(feature = "live", test))]
pub(crate) fn page_data(
    profile: &str,
    listing: &CatalogListRequest,
    page: &CatalogListPage,
) -> Json {
    let entries: Vec<_> = page
        .entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "name": entry.name,
                "database": entry.database,
                "comment": entry.comment,
                "kind": entry.kind,
                "next_command": entry_command(profile, entry),
            })
        })
        .collect();
    let (key, database) = match listing.kind() {
        CatalogListKind::Databases => ("databases", None),
        CatalogListKind::Schemas { database } => ("schemas", Some(database)),
    };
    let mut data = serde_json::json!({
        "profile_id": profile,
        "database": database,
        "returned_count": page.entries.len(),
        "page": {
            "limit": listing.page_size(),
            "from": listing.from(),
            "has_more": page.has_more,
            "next_cursor": page.next_cursor,
        },
        "next_page_command": page.next_cursor.as_deref()
            .map(|cursor| listing_command(profile, listing, Some(cursor))),
        "visibility": "authenticated_role",
        "warehouse_required": false,
    });
    data[key] = serde_json::Value::Array(entries);
    Json::from_serde(data)
}

#[cfg(any(feature = "live", test))]
pub(crate) fn safe_next_commands(
    profile: &str,
    listing: &CatalogListRequest,
    page: &CatalogListPage,
) -> Vec<String> {
    let mut commands = Vec::new();
    if let Some(cursor) = page.next_cursor.as_deref() {
        commands.push(listing_command(profile, listing, Some(cursor)));
    }
    // Every entry contains its own next command; keep the envelope hints short.
    commands.extend(
        page.entries
            .iter()
            .take(3)
            .map(|entry| entry_command(profile, entry)),
    );
    commands
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn flag_like_names_use_inline_values_in_next_commands() -> Result<(), Box<dyn std::error::Error>>
    {
        let listing = CatalogListRequest::new(
            CatalogListKind::Schemas {
                database: "--json".to_owned(),
            },
            1,
            Some("--toon".to_owned()),
        )?;
        assert_eq!(
            listing_command("demo", &listing, listing.from()),
            "franken-snowflake catalog schemas demo --database=--json --limit 1 --from=--toon --json"
        );
        let entry = CatalogListEntry {
            name: "-schema".to_owned(),
            database: Some("--json".to_owned()),
            comment: None,
            kind: None,
        };
        assert_eq!(
            entry_command("demo", &entry),
            "franken-snowflake catalog scan demo --database=--json --schema=-schema --json"
        );
        Ok(())
    }

    #[test]
    fn navigation_hints_preserve_exact_quoted_names_and_last_emitted_cursor()
    -> Result<(), Box<dyn std::error::Error>> {
        let listing = CatalogListRequest::new(
            CatalogListKind::Schemas {
                database: "Mixed \"DB\"".to_owned(),
            },
            1,
            None,
        )?;
        let entry = CatalogListEntry {
            name: "O'Brien Schema".to_owned(),
            database: Some("Mixed \"DB\"".to_owned()),
            comment: None,
            kind: None,
        };
        let page = CatalogListPage {
            entries: vec![entry],
            has_more: true,
            next_cursor: Some("O'Brien Schema".to_owned()),
        };
        let commands = safe_next_commands("demo", &listing, &page);
        assert_eq!(
            commands[0],
            "franken-snowflake catalog schemas demo --database 'Mixed \"DB\"' --limit 1 --from 'O'\\''Brien Schema' --json"
        );
        assert_eq!(
            commands[1],
            "franken-snowflake catalog scan demo --database 'Mixed \"DB\"' --schema 'O'\\''Brien Schema' --json"
        );
        match page_data("demo", &listing, &page) {
            Json::Object(fields) => assert!(fields.iter().any(|(key, _)| key == "schemas")),
            other => panic!("expected a page object: {other:?}"),
        }
        Ok(())
    }
}
