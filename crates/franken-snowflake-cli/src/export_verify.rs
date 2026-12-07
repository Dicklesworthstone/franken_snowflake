//! Offline verification of the encoded artifact named by a local export receipt.
mod file;

use crate::{
    Body, Command, Json, Outcome, OutputFormat, base_envelope, catalog_surface, json_object,
    json_string, local_store,
};
use file::Verification;
use franken_snowflake_cache::ExportKind;
use franken_snowflake_core::error::SnowflakeErrorCode;
use std::path::Path;

const ID: &str = "export.verify";
const CONTRACT: &str = "fsnow.export.verify.v1";

pub(super) fn parse(args: &[String], format: OutputFormat) -> Result<Command, Outcome> {
    let invalid = |message| crate::usage_error(format, ID, CONTRACT, message, vec![], vec![]);
    let Some(export_id) = args.get(2).filter(|id| {
        id.strip_prefix("fsnow-export-").is_some_and(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }) else {
        return Err(invalid(
            "Expected the export_receipt.export_id of a completed local export.",
        ));
    };
    let mut file = None;
    let mut sandbox_in = false;
    let mut trailing = args[3..].iter();
    while let Some(arg) = trailing.next() {
        if arg == "--sandbox-in" && !sandbox_in {
            sandbox_in = true;
        } else if arg == "--file" || arg.starts_with("--file=") {
            let value = arg
                .strip_prefix("--file=")
                .or_else(|| trailing.next().map(String::as_str));
            if file.is_some() || value.is_none_or(str::is_empty) {
                return Err(invalid("Pass exactly one --file <path>."));
            }
            file = value.map(str::to_owned);
        } else {
            return Err(invalid(
                "Expected one export ID, --file <path> and optional --sandbox-in.",
            ));
        }
    }
    let file = file.ok_or_else(|| invalid("Pass --file <path> for the artifact to verify."))?;
    Ok(Command::ExportVerify {
        export_id: export_id.clone(),
        file,
        sandbox_in,
    })
}

pub(super) fn outcome(
    format: OutputFormat,
    request_id: String,
    export_id: &str,
    file: &str,
    sandbox_in: bool,
) -> Outcome {
    let fail = |code, message: String| {
        catalog_surface::typed_error(
            format,
            ID,
            CONTRACT,
            request_id.clone(),
            None,
            code,
            message,
            vec![],
            vec![],
            vec![],
            vec![],
        )
    };
    let store = match local_store::open_store() {
        Ok(store) => store,
        Err(error) => {
            return catalog_surface::store_error(format, ID, CONTRACT, request_id, None, &error);
        }
    };
    let record = match store.cache.export(export_id) {
        Ok(Some(record)) if record.export_kind != ExportKind::CopyInto => record,
        Ok(Some(_)) => {
            return fail(
                SnowflakeErrorCode::UsageError,
                "A server-side COPY plan has no local artifact to verify.".into(),
            );
        }
        Ok(None) => {
            return fail(
                SnowflakeErrorCode::MetadataError,
                "This export ID is absent from the local ledger.".into(),
            );
        }
        Err(err) => return fail(SnowflakeErrorCode::CacheError, err.to_string()),
    };
    let expected = franken_snowflake_export::ContentAddress {
        algorithm: record.content_address.algorithm,
        digest_hex: record.content_address.digest_hex,
        byte_len: record.content_address.byte_len,
    };
    if expected.algorithm != "blake3"
        || export_id.strip_prefix("fsnow-export-") != Some(expected.digest_hex.as_str())
    {
        return fail(
            SnowflakeErrorCode::CacheError,
            "The export ledger's content address disagrees with its export ID.".into(),
        );
    }
    let result = match file::verify_file(
        Path::new(file),
        sandbox_in.then_some(store.dir.as_path()),
        &expected,
    ) {
        Ok(result) => result,
        Err(err) => {
            return fail(
                SnowflakeErrorCode::UsageError,
                format!("Cannot read the local export file: {err}"),
            );
        }
    };
    let verified = result == Verification::Match;
    let mut envelope = base_envelope(
        verified,
        if verified { "success" } else { "error" },
        ID,
        CONTRACT,
        request_id,
        json_object(vec![
            ("verified", Json::Bool(verified)),
            ("export_id", json_string(export_id.to_owned())),
            ("expected_content_address", Json::from_value(&expected)),
        ]),
    );
    envelope.data_source = catalog_surface::DATA_SOURCE_CACHE;
    let status = if verified {
        crate::CoreExitCode::Success
    } else {
        let code = SnowflakeErrorCode::MetadataError;
        let reason = if result == Verification::LengthMismatch {
            "byte length"
        } else {
            "BLAKE3 digest"
        };
        envelope.error = Some(crate::error_info(
            code,
            format!("File {reason} differs from the recorded export."),
            vec![],
        ));
        code.exit_code()
    };
    Outcome {
        status,
        body: Body::Envelope { envelope, format },
    }
}
