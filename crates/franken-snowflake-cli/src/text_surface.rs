//! `text index`, `text search`, and `text fetch`: Frankensearch hash + lexical
//! indexes over the text columns of a query result, each document tied back
//! to the statement's receipt. Behind `--features frankensearch` (hash and
//! lexical tiers only: no model, no download); `text index` also needs `live`.
//! Search returns bounded snippets and stable document handles. Fetch reads
//! the full stored document offline, subject to an explicit character bound,
//! without opening the search engine, resolving credentials, or submitting SQL.
//!
//! Layout under `<data_dir>/text-indexes/<name>/`:
//! - `<version>/manifest.json`: provenance and counts;
//! - `<version>/documents.jsonl`: the indexed chunks (handle, row, column, id,
//!   text), which map a hit back to its cell;
//! - `<version>/index/`: the Frankensearch index;
//! - `current.json`: the version `text search` reads. A rebuild writes a new
//!   version and replaces the pointer by write-then-rename; older versions stay
//!   on disk. `text fetch --version` can address one explicitly; neither search
//!   nor an unversioned fetch falls back to a superseded version.

#[cfg(feature = "frankensearch")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "frankensearch")]
use std::collections::BTreeMap;
#[cfg(feature = "frankensearch")]
use std::io::{BufRead, BufReader, Read};
#[cfg(feature = "frankensearch")]
use std::path::{Path, PathBuf};

#[cfg(feature = "frankensearch")]
use franken_snowflake_core::error::SnowflakeErrorCode;
#[cfg(feature = "frankensearch")]
use franken_snowflake_text_indexing::TextChunk;

#[cfg(feature = "frankensearch")]
use crate::catalog_surface::{DATA_SOURCE_CACHE, typed_error};
#[cfg(feature = "frankensearch")]
use crate::{Body, Json, base_envelope, json_array, json_object, json_string, option_json};
use crate::{Outcome, OutputFormat};

/// `manifest.json` schema.
#[cfg(feature = "frankensearch")]
pub const TEXT_INDEX_SCHEMA: &str = "fsnow.text_index.v1";
/// Hits `text search` returns by default.
#[cfg(feature = "frankensearch")]
pub const DEFAULT_TEXT_SEARCH_LIMIT: usize = 10;
/// Most hits one `text search` returns.
#[cfg(feature = "frankensearch")]
pub const MAX_TEXT_SEARCH_LIMIT: usize = 100;
/// The retrieval engine recorded in each manifest.
#[cfg(all(feature = "frankensearch", any(feature = "live", test)))]
pub const TEXT_INDEX_ENGINE: &str = "frankensearch 0.6 hash + lexical (Tantivy BM25)";
#[cfg(feature = "frankensearch")]
const SNIPPET_CHARS: usize = 240;

/// Default bound for full-document retrieval, measured in Unicode characters.
#[cfg(feature = "frankensearch")]
pub const DEFAULT_TEXT_FETCH_MAX_CHARS: usize = 65_536;
/// Largest explicit full-document output bound.
#[cfg(feature = "frankensearch")]
pub const MAX_TEXT_FETCH_MAX_CHARS: usize = 1_000_000;

/// The parsed `text index` request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TextIndexSpec {
    pub profile: Option<String>,
    pub sql: Option<String>,
    pub columns: Vec<String>,
    pub id_column: Option<String>,
    pub name: Option<String>,
    pub max_rows: Option<String>,
}

/// The parsed offline `text fetch <index> <handle>` request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TextFetchSpec {
    pub name: String,
    pub handle: String,
    pub version: Option<String>,
    pub max_chars: Option<String>,
}

/// What one index version holds and where its text came from.
#[cfg(feature = "frankensearch")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TextIndexManifest {
    pub schema: String,
    pub name: String,
    pub version: String,
    pub profile_id: String,
    pub receipt_hash: String,
    pub statement_handle: String,
    pub sql_preview_redacted: String,
    pub columns: Vec<String>,
    pub id_column: Option<String>,
    pub rows: u64,
    pub documents: u64,
    pub created_at_ms: u64,
    pub engine: String,
}

#[cfg(feature = "frankensearch")]
#[derive(Serialize, Deserialize)]
struct CurrentVersion {
    schema: String,
    version: String,
}

/// Index names are one path component: letters, digits, `_` and `-`, at most
/// 64, not starting with `-`.
///
/// # Errors
/// The rule the name broke.
#[cfg(feature = "frankensearch")]
pub fn validate_index_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "index name `{name}` must be 1-64 letters, digits, `_` or `-` (not starting with `-`)"
        ))
    }
}

/// The directory of index `name`.
#[cfg(feature = "frankensearch")]
fn index_root(name: &str) -> Result<PathBuf, String> {
    validate_index_name(name)?;
    crate::local_store::data_dir()
        .map(|dir| dir.join("text-indexes").join(name))
        .ok_or_else(|| "no data directory; set FRANKEN_SNOWFLAKE_DATA_DIR".to_owned())
}

/// Run one Frankensearch future on a fresh current-thread runtime.
#[cfg(feature = "frankensearch")]
fn block_on<T, F: std::future::Future<Output = T>>(
    work: impl FnOnce(asupersync::Cx) -> F,
) -> Result<T, String> {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .map_err(|error| format!("could not start the runtime: {error}"))?;
    runtime.block_on(async move {
        let cx =
            asupersync::Cx::current().ok_or_else(|| "the runtime installed no Cx".to_owned())?;
        Ok(work(cx).await)
    })
}

/// A built index version.
#[cfg(all(feature = "frankensearch", any(feature = "live", test)))]
#[derive(Debug)]
pub struct BuiltIndex {
    pub version: String,
    pub replaced_version: Option<String>,
    pub directory: PathBuf,
}

/// Write `chunks` as a new version of index `manifest.name` and make it the
/// one `text search` reads. The manifest's `version` is assigned here.
///
/// # Errors
/// A message naming the step that failed; the current version is untouched.
#[cfg(all(feature = "frankensearch", any(feature = "live", test)))]
pub fn build_index(
    mut manifest: TextIndexManifest,
    chunks: &[TextChunk],
) -> Result<BuiltIndex, String> {
    let root = index_root(&manifest.name)?;
    let short_receipt: String = manifest.receipt_hash.chars().take(12).collect();
    let base = format!("v{}-{short_receipt}", manifest.created_at_ms);
    let mut version = base.clone();
    let mut attempt = 1_u32;
    while root.join(&version).exists() {
        attempt += 1;
        version = format!("{base}-{attempt}");
    }
    let directory = root.join(&version);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("could not create {}: {error}", directory.display()))?;
    let mut documents = String::new();
    for chunk in chunks {
        let line = serde_json::to_string(chunk)
            .map_err(|error| format!("could not encode a document: {error}"))?;
        documents.push_str(&line);
        documents.push('\n');
    }
    write_file(&directory.join("documents.jsonl"), documents.as_bytes())?;
    if !chunks.is_empty() {
        let index_dir = directory.join("index");
        block_on(|cx| async move {
            franken_snowflake_text_indexing::frankensearch_adapter::build_hash_lexical_index(
                &cx, &index_dir, chunks,
            )
            .await
        })?
        .map_err(|error| format!("index build failed: {error}"))?;
    }
    manifest.version.clone_from(&version);
    manifest.documents = chunks.len() as u64;
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("could not encode the manifest: {error}"))?;
    write_file(&directory.join("manifest.json"), &bytes)?;
    let replaced_version = read_current(&root).ok();
    let pointer = serde_json::to_vec(&CurrentVersion {
        schema: TEXT_INDEX_SCHEMA.to_owned(),
        version: version.clone(),
    })
    .map_err(|error| format!("could not encode current.json: {error}"))?;
    let staged = root.join(format!("current.json.{version}.tmp"));
    write_file(&staged, &pointer)?;
    std::fs::rename(&staged, root.join("current.json"))
        .map_err(|error| format!("could not publish the new version: {error}"))?;
    Ok(BuiltIndex {
        version,
        replaced_version,
        directory,
    })
}

#[cfg(all(feature = "frankensearch", any(feature = "live", test)))]
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes)
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

#[cfg(feature = "frankensearch")]
fn read_current(root: &Path) -> Result<String, String> {
    let raw = std::fs::read(root.join("current.json")).map_err(|error| error.to_string())?;
    let current: CurrentVersion =
        serde_json::from_slice(&raw).map_err(|error| format!("current.json: {error}"))?;
    validate_index_name(&current.version)?;
    Ok(current.version)
}

/// One ranked hit, mapped back to its cell.
#[cfg(feature = "frankensearch")]
#[derive(Clone, Debug, Serialize)]
pub struct TextHit {
    pub rank: usize,
    pub score: f32,
    pub lexical_score: Option<f32>,
    pub handle: String,
    pub row: u32,
    pub column: String,
    pub id: Option<String>,
    pub snippet: String,
    pub rights_class: franken_snowflake_core::guardrails::RightsClass,
}

/// Why a search found nothing to search.
#[cfg(feature = "frankensearch")]
#[derive(Debug)]
pub enum SearchFailure {
    /// No index by this name (or no current version).
    Missing(String),
    /// The index is on disk but unreadable.
    Broken(String),
}

/// Search the current version of index `name`.
///
/// # Errors
/// [`SearchFailure::Missing`] without an index; [`SearchFailure::Broken`] when
/// its files or the engine fail.
#[cfg(feature = "frankensearch")]
pub fn search_index(
    name: &str,
    query: &str,
    limit: usize,
) -> Result<(TextIndexManifest, Vec<TextHit>), SearchFailure> {
    let root = index_root(name).map_err(SearchFailure::Missing)?;
    let version = read_current(&root)
        .map_err(|error| SearchFailure::Missing(format!("no text index `{name}` ({error})")))?;
    let directory = root.join(&version);
    let manifest: TextIndexManifest = std::fs::read(directory.join("manifest.json"))
        .map_err(|error| error.to_string())
        .and_then(|raw| serde_json::from_slice(&raw).map_err(|error| error.to_string()))
        .map_err(|error| SearchFailure::Broken(format!("manifest of `{name}`: {error}")))?;
    if manifest.documents == 0 {
        return Ok((manifest, Vec::new()));
    }
    let documents: BTreeMap<String, TextChunk> =
        std::fs::read_to_string(directory.join("documents.jsonl"))
            .map_err(|error| SearchFailure::Broken(format!("documents of `{name}`: {error}")))?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<TextChunk>(line)
                    .map(|chunk| (chunk.handle.as_str().to_owned(), chunk))
                    .map_err(|error| {
                        SearchFailure::Broken(format!("documents of `{name}`: {error}"))
                    })
            })
            .collect::<Result<_, _>>()?;
    let index_dir = directory.join("index");
    let owned_query = query.to_owned();
    let (results, _metrics) = block_on(|cx| async move {
        franken_snowflake_text_indexing::frankensearch_adapter::query_hash_lexical_index(
            &cx,
            &index_dir,
            &owned_query,
            limit,
        )
        .await
    })
    .map_err(SearchFailure::Broken)?
    .map_err(|error| SearchFailure::Broken(format!("search of `{name}` failed: {error}")))?;
    let words = query_words(query);
    let hits = results
        .iter()
        .filter_map(|result| {
            documents
                .get(result.doc_id.as_str())
                .map(|chunk| (result, chunk))
        })
        .enumerate()
        .map(|(rank, (result, chunk))| TextHit {
            rank,
            score: result.score,
            lexical_score: result.lexical_score,
            handle: chunk.handle.as_str().to_owned(),
            row: chunk.chunk_ordinal,
            column: chunk.column_or_path.clone(),
            id: chunk.title.clone(),
            snippet: snippet(&chunk.text, &words),
            rights_class: chunk.rights_class,
        })
        .collect();
    Ok((manifest, hits))
}

/// A typed failure to retrieve one stored document.
#[cfg(feature = "frankensearch")]
#[derive(Debug)]
pub enum TextFetchFailure {
    InvalidArgument(String),
    MissingIndex(String),
    MissingVersion(String),
    MissingDocument(String),
    ForeignDocument(String),
    Broken(String),
}

#[cfg(feature = "frankensearch")]
impl TextFetchFailure {
    fn into_parts(self) -> (SnowflakeErrorCode, &'static str, String) {
        match self {
            Self::InvalidArgument(message) => {
                (SnowflakeErrorCode::UsageError, "invalid_argument", message)
            }
            Self::MissingIndex(message) => {
                (SnowflakeErrorCode::MetadataError, "missing_index", message)
            }
            Self::MissingVersion(message) => (
                SnowflakeErrorCode::MetadataError,
                "missing_version",
                message,
            ),
            Self::MissingDocument(message) => (
                SnowflakeErrorCode::MetadataError,
                "missing_document",
                message,
            ),
            Self::ForeignDocument(message) => (
                SnowflakeErrorCode::MetadataError,
                "foreign_document",
                message,
            ),
            Self::Broken(message) => (SnowflakeErrorCode::CacheError, "corrupt_index", message),
        }
    }
}

#[cfg(feature = "frankensearch")]
fn validate_fetch_version(version: &str) -> Result<(), TextFetchFailure> {
    validate_index_name(version).map_err(|_| {
        TextFetchFailure::InvalidArgument(
            "--version must be one index-version name (1-64 letters, digits, `_` or `-`, not starting with `-`)".to_owned(),
        )
    })
}

/// Handles are opaque selectors, never paths. Validate the shape emitted by
/// `TextDocumentHandle`; exact source/column/ordinal membership is checked
/// against the chosen version and its stored document below.
#[cfg(feature = "frankensearch")]
fn validate_fetch_handle(handle: &str) -> Result<(), TextFetchFailure> {
    let parts: Vec<_> = handle.split(':').collect();
    let valid_component = |value: &str| {
        if value.is_empty() {
            return false;
        }
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                    || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                {
                    return false;
                }
            } else if !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'.' | b'_' | b'~') {
                return false;
            }
        }
        true
    };
    if parts.len() != 6
        || parts[0] != "fsnow-text"
        || parts[1] != "v1"
        || !matches!(parts[2], "query" | "stage")
        || !valid_component(parts[3])
        || !valid_component(parts[4])
        || parts[5].parse::<u32>().is_err()
        || !parts[5].bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(TextFetchFailure::InvalidArgument(
            "Pass the exact document handle returned by `text search`.".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "frankensearch")]
fn open_fetch_file(directory: &cap_std::fs::Dir, name: &str) -> std::io::Result<cap_std::fs::File> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = directory.open_with(name, &options)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a regular index file",
        ));
    }
    Ok(file)
}

/// Metadata is small and bounded independently of document text. Decode errors
/// deliberately omit their input: a malformed file can contain private text.
#[cfg(feature = "frankensearch")]
fn read_fetch_json<T: serde::de::DeserializeOwned>(
    file: cap_std::fs::File,
    description: &str,
) -> Result<T, TextFetchFailure> {
    const MAX_METADATA_BYTES: u64 = 1024 * 1024;
    let mut reader = BufReader::new(file.take(MAX_METADATA_BYTES + 1));
    let value = serde_json::from_reader(&mut reader).map_err(|_| {
        TextFetchFailure::Broken(format!("the {description} is not valid index metadata"))
    })?;
    if reader.get_ref().limit() == 0 {
        return Err(TextFetchFailure::Broken(format!(
            "the {description} exceeds the metadata size bound"
        )));
    }
    Ok(value)
}

/// Retrieve one exact chunk without loading the document ledger into memory or
/// invoking Frankensearch. An explicit version never consults `current.json`.
/// All paths below the configured data directory are opened without following
/// symlinks, including index/version directories and their metadata/ledger.
///
/// # Errors
/// Distinguishes invalid selectors, missing indexes/versions/documents,
/// handles from another source, and corrupt or unreadable local index files.
#[cfg(feature = "frankensearch")]
pub fn fetch_index_document(
    name: &str,
    handle: &str,
    version: Option<&str>,
) -> Result<(TextIndexManifest, TextChunk), TextFetchFailure> {
    use cap_fs_ext::DirExt;
    use franken_snowflake_text_indexing::TextSourceRef;

    validate_index_name(name).map_err(TextFetchFailure::InvalidArgument)?;
    validate_fetch_handle(handle)?;
    if let Some(version) = version {
        validate_fetch_version(version)?;
    }
    let data_dir = crate::local_store::data_dir().ok_or_else(|| {
        TextFetchFailure::Broken("no data directory; set FRANKEN_SNOWFLAKE_DATA_DIR".to_owned())
    })?;
    let root = cap_std::fs::Dir::open_ambient_dir(&data_dir, cap_std::ambient_authority())
        .and_then(|dir| dir.open_dir_nofollow("text-indexes"))
        .and_then(|dir| dir.open_dir_nofollow(name))
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                TextFetchFailure::MissingIndex(format!("no text index `{name}`"))
            } else {
                TextFetchFailure::Broken(format!(
                    "text index `{name}` cannot be opened safely: {error}"
                ))
            }
        })?;
    let version = match version {
        Some(version) => version.to_owned(),
        None => {
            let file = open_fetch_file(&root, "current.json").map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    TextFetchFailure::MissingIndex(format!(
                        "text index `{name}` has no current version"
                    ))
                } else {
                    TextFetchFailure::Broken(format!(
                        "the current version of text index `{name}` cannot be read safely: {error}"
                    ))
                }
            })?;
            let pointer: CurrentVersion = read_fetch_json(file, "current version pointer")?;
            if pointer.schema != TEXT_INDEX_SCHEMA
                || validate_fetch_version(&pointer.version).is_err()
            {
                return Err(TextFetchFailure::Broken(
                    "the current version pointer has an invalid schema or version name".to_owned(),
                ));
            }
            pointer.version
        }
    };
    let directory = root.open_dir_nofollow(&version).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            TextFetchFailure::MissingVersion(format!(
                "text index `{name}` has no version `{version}`"
            ))
        } else {
            TextFetchFailure::Broken(format!(
                "version `{version}` of text index `{name}` cannot be opened safely: {error}"
            ))
        }
    })?;
    let file = open_fetch_file(&directory, "manifest.json").map_err(|error| {
        TextFetchFailure::Broken(format!(
            "the selected index manifest cannot be read: {error}"
        ))
    })?;
    let manifest: TextIndexManifest = read_fetch_json(file, "selected index manifest")?;
    if manifest.schema != TEXT_INDEX_SCHEMA
        || manifest.name != name
        || manifest.version != version
        || manifest.receipt_hash.trim().is_empty()
        || manifest.profile_id.trim().is_empty()
    {
        return Err(TextFetchFailure::Broken(
            "the index manifest's schema, identity, or provenance disagrees with the selected version"
                .to_owned(),
        ));
    }

    let source = TextSourceRef::QueryResult {
        receipt_hash: franken_snowflake_core::ids::ReceiptHash::new(&manifest.receipt_hash),
        statement_handle: None,
        query_id: None,
        dataset_id: None,
        object_ref_redacted: None,
    };
    let mut components = handle.split(':');
    if components.nth(2) == Some("query")
        && components.next() != Some(source.stable_source_id().as_str())
    {
        return Err(TextFetchFailure::ForeignDocument(format!(
            "the document handle belongs to a different source than version `{version}` of text index `{name}`; select the version returned with the search hit"
        )));
    }

    let file = open_fetch_file(&directory, "documents.jsonl").map_err(|error| {
        TextFetchFailure::Broken(format!(
            "the selected document ledger cannot be read: {error}"
        ))
    })?;
    let byte_len = file
        .metadata()
        .map_err(|error| TextFetchFailure::Broken(format!("document ledger metadata: {error}")))?
        .len();
    // One extra byte detects a file growing during the read without following
    // a continuously appended ledger indefinitely. At most one line and the
    // requested document are retained, even when the index contains many docs.
    let mut reader = BufReader::new(file.take(byte_len.saturating_add(1)));
    let mut line = String::new();
    let mut read_bytes = 0_u64;
    let mut documents = 0_u64;
    let mut found = None;
    loop {
        line.clear();
        let read = reader.read_line(&mut line).map_err(|_| {
            TextFetchFailure::Broken("the document ledger could not be read as UTF-8".to_owned())
        })?;
        if read == 0 {
            break;
        }
        read_bytes = read_bytes.saturating_add(read as u64);
        if read_bytes > byte_len {
            return Err(TextFetchFailure::Broken(
                "the document ledger changed during retrieval".to_owned(),
            ));
        }
        if line.trim().is_empty() {
            continue;
        }
        documents = documents.saturating_add(1);
        let chunk: TextChunk = serde_json::from_str(&line).map_err(|_| {
            TextFetchFailure::Broken(format!(
                "document {documents} in the selected ledger is not valid index data"
            ))
        })?;
        if chunk.handle.as_str() == handle {
            if found.is_some() {
                return Err(TextFetchFailure::Broken(
                    "the selected version contains more than one document with this handle"
                        .to_owned(),
                ));
            }
            validate_fetched_chunk(&manifest, &chunk)?;
            found = Some(chunk);
        }
    }
    if read_bytes != byte_len || documents != manifest.documents {
        return Err(TextFetchFailure::Broken(
            "the document ledger is incomplete or disagrees with the manifest's document count"
                .to_owned(),
        ));
    }
    let chunk = found.ok_or_else(|| {
        TextFetchFailure::MissingDocument(format!(
            "the document handle is absent from version `{version}` of text index `{name}`"
        ))
    })?;
    Ok((manifest, chunk))
}

#[cfg(feature = "frankensearch")]
fn validate_fetched_chunk(
    manifest: &TextIndexManifest,
    chunk: &TextChunk,
) -> Result<(), TextFetchFailure> {
    use franken_snowflake_text_indexing::{TextDocumentHandle, TextSourceRef};

    let source_matches = match &chunk.source {
        TextSourceRef::QueryResult {
            receipt_hash,
            statement_handle,
            query_id,
            ..
        } => {
            receipt_hash.as_str() == manifest.receipt_hash
                && statement_handle
                    .as_ref()
                    .is_none_or(|handle| handle.as_str() == manifest.statement_handle)
                && query_id
                    .as_ref()
                    .is_none_or(|id| id.as_str() == manifest.statement_handle)
                && u64::from(chunk.chunk_ordinal) < manifest.rows
        }
        TextSourceRef::StagedDocument { receipt_hash, .. } => receipt_hash
            .as_ref()
            .is_none_or(|hash| hash.as_str() == manifest.receipt_hash),
    };
    let expected =
        TextDocumentHandle::from_source(&chunk.source, &chunk.column_or_path, chunk.chunk_ordinal);
    if chunk.validate().is_err()
        || expected != chunk.handle
        || !source_matches
        || !manifest.columns.contains(&chunk.column_or_path)
    {
        return Err(TextFetchFailure::Broken(
            "the stored document's handle, column, or source provenance disagrees with the selected index version"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Redact before clipping so a partial credential cannot evade the normal CLI
/// redactor. If clipping creates an unfinished secret-bearing literal, drop
/// that trailing fragment too so the shared final redaction pass is stable.
#[cfg(feature = "frankensearch")]
fn bounded_document_text(text: &str, max_chars: usize) -> (String, usize, bool) {
    use franken_snowflake_core::redact::redact;

    let safe = redact(text);
    let redacted = safe.as_ref() != text;
    let text_chars = safe.chars().count();
    let mut output = safe.into_owned();
    if let Some((at, _)) = output.char_indices().nth(max_chars) {
        output.truncate(at);
    }
    loop {
        let safe = redact(&output);
        if safe.as_ref() == output {
            break;
        }
        let common_chars = output
            .chars()
            .zip(safe.chars())
            .take_while(|(left, right)| left == right)
            .count();
        let at = output
            .char_indices()
            .nth(common_chars)
            .map_or(0, |(at, _)| at);
        output.truncate(at);
    }
    (output, text_chars, redacted)
}

/// `text fetch <index> <handle> [--version <version>] [--max-chars N]`.
/// Character counts describe the safely redacted text before and after the
/// output bound. A truncated prefix is explicit partial success (exit 0).
#[cfg(feature = "frankensearch")]
pub fn text_fetch_outcome(
    format: OutputFormat,
    request_id: String,
    spec: TextFetchSpec,
) -> Outcome {
    const COMMAND: &str = "text.fetch";
    const CONTRACT: &str = "fsnow.text.fetch.v1";
    let fail = |failure: TextFetchFailure| {
        let (code, reason, message) = failure.into_parts();
        let next = if validate_index_name(&spec.name).is_ok() {
            vec![format!(
                "franken-snowflake text search {} '<words>' --json",
                crate::shell_argument(&spec.name),
            )]
        } else {
            vec![]
        };
        let mut outcome = typed_error(
            format,
            COMMAND,
            CONTRACT,
            request_id.clone(),
            None,
            code,
            message,
            vec![],
            next,
            vec![],
            vec![],
        );
        if let Body::Envelope { envelope, .. } = &mut outcome.body {
            envelope.data_source = DATA_SOURCE_CACHE;
            envelope.data = json_object(vec![
                ("index", json_string(spec.name.clone())),
                ("requested_version", option_json(spec.version.clone())),
                ("reason", json_string(reason)),
            ]);
        }
        outcome
    };
    let max_chars = match spec.max_chars.as_deref().map(str::parse::<usize>) {
        None => DEFAULT_TEXT_FETCH_MAX_CHARS,
        Some(Ok(limit)) if (1..=MAX_TEXT_FETCH_MAX_CHARS).contains(&limit) => limit,
        Some(_) => {
            return fail(TextFetchFailure::InvalidArgument(format!(
                "--max-chars must be 1..={MAX_TEXT_FETCH_MAX_CHARS}"
            )));
        }
    };
    let (manifest, chunk) =
        match fetch_index_document(&spec.name, &spec.handle, spec.version.as_deref()) {
            Ok(found) => found,
            Err(error) => return fail(error),
        };
    let (text, text_chars, redacted) = bounded_document_text(&chunk.text, max_chars);
    let returned_chars = text.chars().count();
    let truncated = returned_chars < text_chars;
    let mut envelope = base_envelope(
        true,
        if truncated {
            "partial_success"
        } else {
            "success"
        },
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("index", json_string(spec.name.clone())),
            ("version", json_string(manifest.version.clone())),
            ("source", manifest_json(&manifest)),
            ("text_chars", Json::from_value(&text_chars)),
            ("returned_chars", Json::from_value(&returned_chars)),
            ("max_chars", Json::from_value(&max_chars)),
            ("truncated", Json::Bool(truncated)),
            ("text_redacted", Json::Bool(redacted)),
            (
                "document",
                json_object(vec![
                    ("handle", json_string(chunk.handle.as_str())),
                    ("row", Json::Number(i64::from(chunk.chunk_ordinal))),
                    ("column", json_string(chunk.column_or_path)),
                    ("id", option_json(chunk.title)),
                    ("text", json_string(text)),
                    ("source", Json::from_value(&chunk.source)),
                    ("rights_class", Json::from_value(&chunk.rights_class)),
                    (
                        "sensitivity_tags",
                        Json::from_value(&chunk.sensitivity_tags),
                    ),
                ]),
            ),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(manifest.profile_id.clone());
    envelope.receipt_hash = Some(manifest.receipt_hash.clone());
    envelope.statement_handle =
        (!manifest.statement_handle.is_empty()).then(|| manifest.statement_handle.clone());
    envelope.query_id = envelope.statement_handle.clone();
    if redacted {
        envelope
            .redactions_applied
            .push(crate::CLI_REDACTION_MARKER.to_owned());
    }
    envelope.safe_next_commands = vec![format!(
        "franken-snowflake receipt show {} --json",
        crate::shell_argument(&manifest.receipt_hash),
    )];
    if truncated {
        envelope.warnings.push(json_string(format!(
            "returned {returned_chars} of {text_chars} text characters; use --max-chars up to {MAX_TEXT_FETCH_MAX_CHARS} to retrieve a longer prefix of this exact version"
        )));
        if max_chars < MAX_TEXT_FETCH_MAX_CHARS {
            envelope.safe_next_commands.insert(
                0,
                format!(
                    "franken-snowflake text fetch {} {} --version {} --max-chars {} --json",
                    crate::shell_argument(&spec.name),
                    crate::shell_argument(&spec.handle),
                    crate::shell_argument(&manifest.version),
                    text_chars.min(MAX_TEXT_FETCH_MAX_CHARS),
                ),
            );
        }
    }
    Outcome {
        status: franken_snowflake_core::exit::ExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// Offline full-document retrieval requires the same optional text feature as
/// search, but does not require the `live` feature or account credentials.
#[cfg(not(feature = "frankensearch"))]
pub fn text_fetch_outcome(
    format: OutputFormat,
    request_id: String,
    spec: TextFetchSpec,
) -> Outcome {
    feature_off_outcome(
        format,
        request_id,
        "text.fetch",
        "fsnow.text.fetch.v1",
        Some(spec.name),
    )
}

/// The lower-case words of a query.
#[cfg(feature = "frankensearch")]
fn query_words(query: &str) -> Vec<String> {
    query
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// At most [`SNIPPET_CHARS`] characters of `text`, starting a little before
/// the first query word it contains.
#[cfg(feature = "frankensearch")]
fn snippet(text: &str, words: &[String]) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= SNIPPET_CHARS {
        return text.to_owned();
    }
    let lower: Vec<char> = chars.iter().flat_map(|c| c.to_lowercase()).collect();
    // Lower-casing can change the length (a few scripts); then start at 0.
    let first = if lower.len() == chars.len() {
        words
            .iter()
            .filter_map(|word| {
                let needle: Vec<char> = word.chars().collect();
                lower
                    .windows(needle.len().max(1))
                    .position(|window| window == needle.as_slice())
            })
            .min()
    } else {
        None
    };
    let start = first.map_or(0, |at| at.saturating_sub(SNIPPET_CHARS / 4));
    let end = (start + SNIPPET_CHARS).min(chars.len());
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push('…');
    }
    out
}

/// `text search <name> <query> [--limit n]`: offline, over the current version.
#[cfg(feature = "frankensearch")]
pub fn text_search_outcome(
    format: OutputFormat,
    request_id: String,
    name: String,
    query: String,
    limit: Option<String>,
) -> Outcome {
    const COMMAND: &str = "text.search";
    const CONTRACT: &str = "fsnow.text.search.v1";
    let fail = |code: SnowflakeErrorCode, message: String, next: Vec<String>| {
        typed_error(
            format,
            COMMAND,
            CONTRACT,
            request_id.clone(),
            None,
            code,
            message,
            vec![json_string(format!("index={name}"))],
            next,
            vec![],
            vec![],
        )
    };
    let limit = match limit.as_deref().map(str::parse::<usize>) {
        None => DEFAULT_TEXT_SEARCH_LIMIT,
        Some(Ok(limit)) if (1..=MAX_TEXT_SEARCH_LIMIT).contains(&limit) => limit,
        Some(_) => {
            return fail(
                SnowflakeErrorCode::UsageError,
                format!("--limit must be 1..={MAX_TEXT_SEARCH_LIMIT}"),
                vec![],
            );
        }
    };
    if let Err(message) = validate_index_name(&name) {
        return fail(SnowflakeErrorCode::UsageError, message, vec![]);
    }
    if query_words(&query).is_empty() {
        return fail(
            SnowflakeErrorCode::UsageError,
            "the search query has no words (letters or digits)".to_owned(),
            vec![],
        );
    }
    let (manifest, hits) = match search_index(&name, &query, limit) {
        Ok(found) => found,
        Err(SearchFailure::Missing(message)) => {
            return fail(
                SnowflakeErrorCode::MetadataError,
                message,
                vec![format!(
                    "franken-snowflake text index --profile <profile> --sql <select> --column <COL> --name {name} --json"
                )],
            );
        }
        Err(SearchFailure::Broken(message)) => {
            return fail(
                SnowflakeErrorCode::CacheError,
                message,
                vec![format!(
                    "franken-snowflake text index --profile <profile> --sql <select> --column <COL> --name {name} --json"
                )],
            );
        }
    };
    let mut envelope = base_envelope(
        true,
        "success",
        COMMAND,
        CONTRACT,
        request_id,
        json_object(vec![
            ("index", json_string(name)),
            ("query", json_string(query)),
            ("count", Json::Number(hits.len() as i64)),
            (
                "hits",
                json_array(hits.iter().map(Json::from_value).collect()),
            ),
            ("source", manifest_json(&manifest)),
        ]),
    );
    envelope.data_source = DATA_SOURCE_CACHE;
    envelope.profile_id = Some(manifest.profile_id.clone());
    envelope.safe_next_commands = vec![format!(
        "franken-snowflake receipt show {} --json",
        manifest.receipt_hash
    )];
    if let Some(hit) = hits.first() {
        envelope.safe_next_commands.insert(
            0,
            format!(
                "franken-snowflake text fetch {} {} --version {} --json",
                crate::shell_argument(&manifest.name),
                crate::shell_argument(&hit.handle),
                crate::shell_argument(&manifest.version),
            ),
        );
    }
    Outcome {
        status: franken_snowflake_core::exit::ExitCode::Success,
        body: Body::Envelope { envelope, format },
    }
}

/// The manifest fields an envelope carries (provenance and counts).
#[cfg(feature = "frankensearch")]
pub fn manifest_json(manifest: &TextIndexManifest) -> Json {
    json_object(vec![
        ("version", json_string(manifest.version.clone())),
        ("profile_id", json_string(manifest.profile_id.clone())),
        ("receipt_hash", json_string(manifest.receipt_hash.clone())),
        (
            "statement_handle",
            json_string(manifest.statement_handle.clone()),
        ),
        (
            "sql_preview_redacted",
            json_string(manifest.sql_preview_redacted.clone()),
        ),
        (
            "columns",
            json_array(manifest.columns.iter().cloned().map(json_string).collect()),
        ),
        ("id_column", option_json(manifest.id_column.clone())),
        (
            "rows",
            Json::Number(i64::try_from(manifest.rows).unwrap_or(i64::MAX)),
        ),
        (
            "documents",
            Json::Number(i64::try_from(manifest.documents).unwrap_or(i64::MAX)),
        ),
        (
            "created_at_ms",
            Json::Number(i64::try_from(manifest.created_at_ms).unwrap_or(i64::MAX)),
        ),
        ("engine", json_string(manifest.engine.clone())),
    ])
}

/// Text commands in a build without `frankensearch`.
#[cfg(not(feature = "frankensearch"))]
pub fn feature_off_outcome(
    format: OutputFormat,
    request_id: String,
    command_id: &'static str,
    contract_id: &'static str,
    name: Option<String>,
) -> Outcome {
    crate::feature_disabled(
        format,
        command_id,
        contract_id,
        request_id,
        name,
        franken_snowflake_core::error::SnowflakeErrorCode::UsageError,
        "Text indexing is feature-gated and not linked in this build; rebuild with `--features frankensearch` (and `live` for `text index`).",
        vec!["franken-snowflake capabilities --json".to_string()],
    )
}

#[cfg(all(test, feature = "frankensearch"))]
mod tests {
    use super::*;
    use franken_snowflake_core::guardrails::RightsClass;
    use franken_snowflake_core::ids::ReceiptHash;
    use franken_snowflake_text_indexing::{TextSourceRef, chunks_from_rows};

    fn manifest(name: &str, receipt: &str) -> TextIndexManifest {
        TextIndexManifest {
            schema: TEXT_INDEX_SCHEMA.to_owned(),
            name: name.to_owned(),
            version: String::new(),
            profile_id: "p".to_owned(),
            receipt_hash: receipt.to_owned(),
            statement_handle: "h".to_owned(),
            sql_preview_redacted: "SELECT ...".to_owned(),
            columns: vec!["BODY".to_owned()],
            id_column: Some("ID".to_owned()),
            rows: 2,
            documents: 0,
            created_at_ms: 1_700_000_000_000,
            engine: TEXT_INDEX_ENGINE.to_owned(),
        }
    }

    fn chunks(receipt: &str, rows: &[(&str, &str)]) -> Vec<TextChunk> {
        let source = TextSourceRef::QueryResult {
            receipt_hash: ReceiptHash::new(receipt),
            statement_handle: None,
            query_id: None,
            dataset_id: None,
            object_ref_redacted: None,
        };
        let rows: Vec<Vec<Option<String>>> = rows
            .iter()
            .map(|(id, body)| vec![Some((*id).to_owned()), Some((*body).to_owned())])
            .collect();
        chunks_from_rows(
            &source,
            &[(1, "BODY".to_owned())],
            Some(0),
            &rows,
            RightsClass::Restricted,
        )
    }

    /// A name no earlier run left behind (unit tests share one per-process
    /// data directory, see `local_store::data_dir`).
    fn fresh(label: &str) -> String {
        format!("{label}-{}", crate::local_store::now_unix_ms())
    }

    /// A rebuild replaces what search reads: the old version's text no longer
    /// answers, the new one does, and the top hit maps back to its row and id.
    #[test]
    fn search_reads_only_the_current_version() {
        let name = fresh("rebuild");
        let first = chunks(
            "receipt-one",
            &[
                ("A1", "refund policy for annual plans"),
                ("A2", "warehouse sizing memo"),
            ],
        );
        let built = build_index(manifest(&name, "receipt-one"), &first).expect("build 1");
        assert_eq!(built.replaced_version, None);
        assert!(built.directory.ends_with(&built.version));
        assert!(built.directory.join("manifest.json").is_file());
        let (source, hits) = search_index(&name, "refund", 5).expect("search 1");
        assert_eq!(source.receipt_hash, "receipt-one");
        assert_eq!(hits[0].id.as_deref(), Some("A1"));
        assert_eq!((hits[0].row, hits[0].column.as_str()), (0, "BODY"));

        let second = chunks("receipt-two", &[("B7", "quarterly churn analysis")]);
        let rebuilt = build_index(manifest(&name, "receipt-two"), &second).expect("build 2");
        assert_eq!(
            rebuilt.replaced_version.as_deref(),
            Some(built.version.as_str())
        );
        let (source, stale) = search_index(&name, "refund", 5).expect("search 2");
        assert_eq!(source.receipt_hash, "receipt-two");
        assert!(stale.is_empty(), "a superseded version answered: {stale:?}");
        let (_, current) = search_index(&name, "churn", 5).expect("search 3");
        assert_eq!(current[0].id.as_deref(), Some("B7"));
    }

    /// No index is `Missing`; an index with no text is an empty success.
    #[test]
    fn missing_and_empty_indexes() {
        assert!(matches!(
            search_index(&fresh("absent"), "anything", 5),
            Err(SearchFailure::Missing(_))
        ));
        let blank = fresh("blank");
        build_index(manifest(&blank, "receipt-three"), &[]).expect("empty build");
        let (source, hits) = search_index(&blank, "anything", 5).expect("empty search");
        assert_eq!(source.documents, 0);
        assert!(hits.is_empty());
    }

    #[test]
    fn names_are_one_path_component() {
        for good in ["notes", "a-b_c", "X9"] {
            assert!(validate_index_name(good).is_ok(), "{good}");
        }
        for bad in ["", "../x", "a/b", "-x", "dot.name", &"n".repeat(65)] {
            assert!(validate_index_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn snippets_center_on_the_first_query_word() {
        let long = format!("{} needle {}", "hay ".repeat(100), "straw ".repeat(100));
        let cut = snippet(&long, &["needle".to_owned()]);
        assert!(cut.contains("needle"), "{cut}");
        assert!(cut.starts_with('…') && cut.ends_with('…'), "{cut}");
        assert!(cut.chars().count() <= SNIPPET_CHARS + 2);
        assert_eq!(snippet("short text", &["x".to_owned()]), "short text");
    }

    fn fetch_name(label: &str) -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "fetch-{label}-{}-{}",
            crate::local_store::now_unix_ms(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Write the published on-disk contract directly. Fetch must work without
    /// constructing a search engine, a runtime, a cache DB, or a connection.
    fn publish_fetch_fixture(
        name: &str,
        version: &str,
        receipt: &str,
        documents: &[TextChunk],
    ) -> TextIndexManifest {
        let mut meta = manifest(name, receipt);
        meta.version = version.to_owned();
        meta.documents = documents.len() as u64;
        meta.rows = documents
            .iter()
            .map(|chunk| u64::from(chunk.chunk_ordinal) + 1)
            .max()
            .unwrap_or(0);
        let root = index_root(name).expect("fixture root");
        let directory = root.join(version);
        std::fs::create_dir_all(&directory).expect("fixture directory");
        let ledger: String = documents
            .iter()
            .map(|chunk| format!("{}\n", serde_json::to_string(chunk).expect("document JSON")))
            .collect();
        std::fs::write(directory.join("documents.jsonl"), ledger).expect("fixture ledger");
        std::fs::write(
            directory.join("manifest.json"),
            serde_json::to_vec(&meta).expect("manifest JSON"),
        )
        .expect("fixture manifest");
        std::fs::write(
            root.join("current.json"),
            serde_json::to_vec(&CurrentVersion {
                schema: TEXT_INDEX_SCHEMA.to_owned(),
                version: version.to_owned(),
            })
            .expect("pointer JSON"),
        )
        .expect("fixture pointer");
        meta
    }

    fn fetched_json(
        spec: TextFetchSpec,
    ) -> (franken_snowflake_core::exit::ExitCode, serde_json::Value) {
        let outcome = crate::sanitize_outcome(text_fetch_outcome(
            OutputFormat::Json,
            "fetch-test".to_owned(),
            spec,
        ));
        let Body::Envelope { envelope, .. } = outcome.body else {
            panic!("text fetch must return an envelope");
        };
        (
            outcome.status,
            serde_json::from_str(&crate::render_json(&crate::envelope_json(&envelope)))
                .expect("fetch envelope JSON"),
        )
    }

    fn fetch_spec(name: &str, chunk: &TextChunk) -> TextFetchSpec {
        TextFetchSpec {
            name: name.to_owned(),
            handle: chunk.handle.as_str().to_owned(),
            version: None,
            max_chars: None,
        }
    }

    #[test]
    fn text_fetch_cli_contract_reads_seeded_documents_and_respects_versions_and_bounds() {
        let name = fetch_name("cli");
        let archived = chunks("receipt-cli-old", &[("A1", "archived full document")]);
        let current = chunks("receipt-cli-new", &[("N1", "ab🦀é中終")]);
        publish_fetch_fixture(&name, "v1", "receipt-cli-old", &archived);
        publish_fetch_fixture(&name, "v2", "receipt-cli-new", &current);
        let invoke = |handle: &str, flags: &[&str]| {
            let mut args = vec![
                "text".to_owned(),
                "fetch".to_owned(),
                name.clone(),
                handle.to_owned(),
                "--json".to_owned(),
            ];
            args.extend(flags.iter().map(|flag| (*flag).to_owned()));
            let output = crate::execute_cli_contract(args);
            let body: serde_json::Value =
                serde_json::from_str(&output.stdout).expect("CLI fetch JSON");
            (output, body)
        };

        let (output, body) = invoke(current[0].handle.as_str(), &["--max-chars", "4"]);
        assert_eq!(output.exit_code, 0, "{}", output.stdout);
        assert!(output.stderr.is_none());
        assert_eq!(body["ok"], true);
        assert_eq!(body["command_id"], "text.fetch");
        assert_eq!(body["output_contract_id"], "fsnow.text.fetch.v1");
        assert_eq!(body["data_source"], DATA_SOURCE_CACHE);
        assert_eq!(body["outcome_kind"], "partial_success");
        assert_eq!(body["receipt_hash"], "receipt-cli-new");
        assert_eq!(body["data"]["index"], name);
        assert_eq!(body["data"]["version"], "v2");
        assert_eq!(
            body["data"]["document"]["handle"],
            current[0].handle.as_str()
        );
        assert_eq!(body["data"]["document"]["id"], "N1");
        assert_eq!(body["data"]["document"]["text"], "ab🦀é");
        assert_eq!(body["data"]["text_chars"], 6);
        assert_eq!(body["data"]["returned_chars"], 4);
        assert_eq!(body["data"]["truncated"], true);

        let (output, body) = invoke(archived[0].handle.as_str(), &["--version", "v1"]);
        assert_eq!(output.exit_code, 0, "{}", output.stdout);
        assert!(output.stderr.is_none());
        assert_eq!(body["outcome_kind"], "success");
        assert_eq!(body["data"]["version"], "v1");
        assert_eq!(body["receipt_hash"], "receipt-cli-old");
        assert_eq!(body["data"]["document"]["text"], "archived full document");
        assert_eq!(body["data"]["max_chars"], DEFAULT_TEXT_FETCH_MAX_CHARS);
        assert_eq!(body["data"]["truncated"], false);

        let (output, body) = invoke(archived[0].handle.as_str(), &[]);
        assert_ne!(output.exit_code, 0);
        assert!(output.stderr.is_some());
        assert_eq!(body["ok"], false);
        assert_eq!(body["data"]["reason"], "foreign_document");
        assert_eq!(body["error"]["code"], "FSNOW-7002");

        let (output, body) = invoke(current[0].handle.as_str(), &["--max-chars", "0"]);
        assert_ne!(output.exit_code, 0);
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"]["code"], "FSNOW-1002");
    }

    #[test]
    fn text_fetch_returns_full_text_and_exact_stored_provenance_offline() {
        use franken_snowflake_core::ids::{DatasetId, QueryId, StatementHandle};

        let name = fetch_name("full");
        let text = format!(
            "{}last paragraph beyond the snippet",
            "long note 🦀. ".repeat(40)
        );
        let mut documents = chunks("fetch-receipt", &[("note-1", &text)]);
        documents[0].source = TextSourceRef::QueryResult {
            receipt_hash: ReceiptHash::new("fetch-receipt"),
            statement_handle: Some(StatementHandle::new("h")),
            query_id: Some(QueryId::new("h")),
            dataset_id: Some(DatasetId::new("notes-dataset")),
            object_ref_redacted: Some("DB.PUBLIC.NOTES".to_owned()),
        };
        documents[0].sensitivity_tags = vec!["support".to_owned(), "private".to_owned()];
        let meta = publish_fetch_fixture(&name, "v1", "fetch-receipt", &documents);
        let (loaded, document) = fetch_index_document(&name, documents[0].handle.as_str(), None)
            .expect("offline document lookup");
        assert_eq!(loaded, meta);
        assert_eq!(document, documents[0]);
        assert!(document.text.chars().count() > SNIPPET_CHARS);

        let (status, body) = fetched_json(fetch_spec(&name, &documents[0]));
        assert_eq!(status, franken_snowflake_core::exit::ExitCode::Success);
        assert_eq!(body["ok"], true);
        assert_eq!(body["command_id"], "text.fetch");
        assert_eq!(body["output_contract_id"], "fsnow.text.fetch.v1");
        assert_eq!(body["data_source"], DATA_SOURCE_CACHE);
        assert_eq!(body["receipt_hash"], "fetch-receipt");
        assert_eq!(body["statement_handle"], "h");
        assert_eq!(body["data"]["version"], "v1");
        assert_eq!(body["data"]["document"]["text"], text);
        assert_eq!(body["data"]["document"]["row"], 0);
        assert_eq!(body["data"]["document"]["column"], "BODY");
        assert_eq!(body["data"]["document"]["id"], "note-1");
        assert_eq!(body["data"]["document"]["rights_class"], "restricted");
        assert_eq!(
            body["data"]["document"]["source"],
            serde_json::to_value(&documents[0].source).expect("source JSON")
        );
        assert_eq!(
            body["data"]["document"]["sensitivity_tags"],
            serde_json::json!(["support", "private"])
        );
        assert_eq!(body["data"]["truncated"], false);
        assert_eq!(body["data"]["text_redacted"], false);
        assert_eq!(body["data"]["text_chars"], text.chars().count());
        assert_eq!(body["data"]["returned_chars"], text.chars().count());
        assert_eq!(body["data"]["source"]["receipt_hash"], "fetch-receipt");
    }

    #[test]
    fn text_fetch_current_and_explicit_versions_never_fall_back() {
        let name = fetch_name("versions");
        let old = chunks("receipt-old", &[("old", "archived document")]);
        let new = chunks("receipt-new", &[("new", "current document")]);
        publish_fetch_fixture(&name, "v1", "receipt-old", &old);
        publish_fetch_fixture(&name, "v2", "receipt-new", &new);
        let (source, document) =
            fetch_index_document(&name, new[0].handle.as_str(), None).expect("current document");
        assert_eq!(source.version, "v2");
        assert_eq!(document.text, "current document");
        assert!(matches!(
            fetch_index_document(&name, old[0].handle.as_str(), None),
            Err(TextFetchFailure::ForeignDocument(_))
        ));
        let (source, document) = fetch_index_document(&name, old[0].handle.as_str(), Some("v1"))
            .expect("explicit archived version");
        assert_eq!(source.version, "v1");
        assert_eq!(document.text, "archived document");
        // Explicit immutable references work independently of the moving pointer.
        std::fs::write(
            index_root(&name).unwrap().join("current.json"),
            "invalid pointer",
        )
        .expect("corrupt current pointer");
        assert!(fetch_index_document(&name, old[0].handle.as_str(), Some("v1")).is_ok());
        assert!(matches!(
            fetch_index_document(&name, new[0].handle.as_str(), None),
            Err(TextFetchFailure::Broken(_))
        ));
    }

    #[test]
    fn text_fetch_bounds_unicode_and_reports_partial_success_truthfully() {
        let name = fetch_name("unicode");
        let text = "ab🦀é中終";
        let documents = chunks("receipt-unicode", &[("U1", text)]);
        publish_fetch_fixture(&name, "v1", "receipt-unicode", &documents);
        let mut spec = fetch_spec(&name, &documents[0]);
        spec.max_chars = Some("4".to_owned());
        let (status, body) = fetched_json(spec.clone());
        assert_eq!(status, franken_snowflake_core::exit::ExitCode::Success);
        assert_eq!(body["ok"], true);
        assert_eq!(body["outcome_kind"], "partial_success");
        assert_eq!(body["data"]["document"]["text"], "ab🦀é");
        assert_eq!(body["data"]["text_chars"], 6);
        assert_eq!(body["data"]["returned_chars"], 4);
        assert_eq!(body["data"]["max_chars"], 4);
        assert_eq!(body["data"]["truncated"], true);
        let next = body["safe_next_commands"][0].as_str().unwrap();
        assert!(next.contains("text fetch") && next.contains("--version v1"));
        assert!(next.contains("--max-chars 6"));
        spec.max_chars = Some("6".to_owned());
        let (_, body) = fetched_json(spec);
        assert_eq!(body["outcome_kind"], "success");
        assert_eq!(body["data"]["document"]["text"], text);
        assert_eq!(body["data"]["truncated"], false);
    }

    #[test]
    fn text_fetch_redacts_before_clipping_and_keeps_final_counts_stable() {
        use franken_snowflake_core::redact::redact;

        const CANARY: &str = "sfpat_textFetchCanary01234567890123456789";
        let original = format!("intro PASSWORD = '{CANARY}' tail");
        for bound in 1..=original.chars().count() {
            let (text, full_chars, redacted) = bounded_document_text(&original, bound);
            assert!(redacted);
            assert_eq!(full_chars, redact(&original).chars().count());
            assert!(text.chars().count() <= bound);
            assert_eq!(redact(&text).as_ref(), text);
            assert!(!text.contains(CANARY));
        }
        let name = fetch_name("redacted");
        let documents = chunks("receipt-redacted", &[("R1", &original)]);
        publish_fetch_fixture(&name, "v1", "receipt-redacted", &documents);
        let (_, body) = fetched_json(fetch_spec(&name, &documents[0]));
        let text = body["data"]["document"]["text"].as_str().unwrap();
        assert_eq!(text, redact(&original).as_ref());
        assert_eq!(body["data"]["returned_chars"], text.chars().count());
        assert_eq!(body["data"]["text_redacted"], true);
        assert!(!body["redactions_applied"].as_array().unwrap().is_empty());
        assert!(!body.to_string().contains(CANARY));
    }

    #[test]
    fn text_fetch_reports_missing_foreign_and_invalid_selectors_with_typed_reasons() {
        let name = fetch_name("errors");
        let documents = chunks("receipt-errors", &[("E1", "stored text")]);
        publish_fetch_fixture(&name, "v1", "receipt-errors", &documents);
        let base = fetch_spec(&name, &documents[0]);
        let foreign = chunks("other-receipt", &[("F1", "foreign")]);
        let missing = chunks("receipt-errors", &[("0", "zero"), ("1", "one")]);
        let cases = [
            (
                TextFetchSpec {
                    name: fetch_name("absent"),
                    ..base.clone()
                },
                "missing_index",
                "FSNOW-7002",
            ),
            (
                TextFetchSpec {
                    version: Some("no-such-version".to_owned()),
                    ..base.clone()
                },
                "missing_version",
                "FSNOW-7002",
            ),
            (
                TextFetchSpec {
                    handle: foreign[0].handle.as_str().to_owned(),
                    ..base.clone()
                },
                "foreign_document",
                "FSNOW-7002",
            ),
            (
                TextFetchSpec {
                    handle: missing[1].handle.as_str().to_owned(),
                    ..base.clone()
                },
                "missing_document",
                "FSNOW-7002",
            ),
            (
                TextFetchSpec {
                    handle: "not-a-handle".to_owned(),
                    ..base.clone()
                },
                "invalid_argument",
                "FSNOW-1002",
            ),
            (
                TextFetchSpec {
                    name: "../other-index".to_owned(),
                    ..base.clone()
                },
                "invalid_argument",
                "FSNOW-1002",
            ),
        ];
        for (spec, reason, code) in cases {
            let (_, body) = fetched_json(spec);
            assert_eq!(body["ok"], false, "{body}");
            assert_eq!(body["data"]["reason"], reason, "{body}");
            assert_eq!(body["error"]["code"], code, "{body}");
        }
        for version in ["", "../v1", "a/b", r"a\b", "/absolute", "-bad"] {
            let (_, body) = fetched_json(TextFetchSpec {
                version: Some(version.to_owned()),
                ..base.clone()
            });
            assert_eq!(body["error"]["code"], "FSNOW-1002", "{version}: {body}");
        }
        for bound in ["", "0", "-1", "1000001", "many", "184467440737095516160"] {
            let (_, body) = fetched_json(TextFetchSpec {
                max_chars: Some(bound.to_owned()),
                ..base.clone()
            });
            assert_eq!(body["error"]["code"], "FSNOW-1002", "{bound}: {body}");
        }
    }

    #[test]
    fn text_fetch_refuses_corrupt_provenance_duplicate_handles_and_incomplete_ledgers() {
        for scenario in ["source", "column", "duplicate", "tail", "count", "manifest"] {
            let name = fetch_name(scenario);
            let documents = chunks("receipt-integrity", &[("I1", "stored text")]);
            let mut meta = publish_fetch_fixture(&name, "v1", "receipt-integrity", &documents);
            let directory = index_root(&name).unwrap().join("v1");
            let mut stored = documents[0].clone();
            match scenario {
                "source" => {
                    if let TextSourceRef::QueryResult { receipt_hash, .. } = &mut stored.source {
                        *receipt_hash = ReceiptHash::new("different-source");
                    }
                }
                "column" => stored.column_or_path = "OTHER".to_owned(),
                "duplicate" => meta.documents = 2,
                "count" => meta.documents = 2,
                "manifest" => meta.name = "a-different-index".to_owned(),
                _ => {}
            }
            let mut ledger = format!("{}\n", serde_json::to_string(&stored).unwrap());
            if scenario == "duplicate" {
                ledger.push_str(&ledger.clone());
            } else if scenario == "tail" {
                ledger.push_str("not-json-private-document-text\n");
            }
            std::fs::write(directory.join("documents.jsonl"), ledger).unwrap();
            std::fs::write(
                directory.join("manifest.json"),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
            let (_, body) = fetched_json(fetch_spec(&name, &documents[0]));
            assert_eq!(body["error"]["code"], "FSNOW-7001", "{scenario}: {body}");
            assert_eq!(
                body["data"]["reason"], "corrupt_index",
                "{scenario}: {body}"
            );
            assert!(!body.to_string().contains("not-json-private-document-text"));
        }
    }

    #[test]
    fn text_fetch_finds_late_documents_without_an_engine_or_index_directory() {
        let name = fetch_name("ledger");
        let rows: Vec<(String, String)> = (0..1500)
            .map(|row| {
                (
                    format!("row-{row}"),
                    format!("document {row}: {}", "text ".repeat(20)),
                )
            })
            .collect();
        let borrowed: Vec<(&str, &str)> = rows
            .iter()
            .map(|(id, text)| (id.as_str(), text.as_str()))
            .collect();
        let documents = chunks("receipt-ledger", &borrowed);
        publish_fetch_fixture(&name, "v1", "receipt-ledger", &documents);
        assert!(!index_root(&name).unwrap().join("v1/index").exists());
        let (_, last) = fetch_index_document(&name, documents[1499].handle.as_str(), None)
            .expect("document near end of the ledger");
        assert_eq!(last, documents[1499]);
    }

    #[cfg(unix)]
    #[test]
    fn text_fetch_never_follows_index_version_or_ledger_symlinks() {
        for component in [
            "index",
            "version",
            "current.json",
            "manifest.json",
            "documents.jsonl",
        ] {
            let name = fetch_name("links");
            let documents = chunks("receipt-links", &[("L1", "linked document")]);
            publish_fetch_fixture(&name, "v1", "receipt-links", &documents);
            let root = index_root(&name).unwrap();
            let path = match component {
                "index" => root.clone(),
                "version" => root.join("v1"),
                "current.json" => root.join(component),
                _ => root.join("v1").join(component),
            };
            let renamed = path.with_file_name(format!(
                "{}-real",
                path.file_name().unwrap().to_string_lossy(),
            ));
            std::fs::rename(&path, &renamed).expect("retain real fixture");
            std::os::unix::fs::symlink(&renamed, &path).expect("linked fixture");
            assert!(
                matches!(
                    fetch_index_document(&name, documents[0].handle.as_str(), None),
                    Err(TextFetchFailure::Broken(_))
                ),
                "followed {component} link"
            );
        }
    }
}

#[cfg(all(test, not(feature = "frankensearch")))]
mod fetch_feature_off_tests {
    use super::*;

    #[test]
    fn text_fetch_without_feature_is_a_typed_offline_refusal() {
        let outcome = text_fetch_outcome(
            OutputFormat::Json,
            "fetch-disabled".to_owned(),
            TextFetchSpec {
                name: "notes".to_owned(),
                handle: "fsnow-text:v1:query:receipt%3ar:BODY:0".to_owned(),
                ..TextFetchSpec::default()
            },
        );
        let crate::Body::Envelope { envelope, .. } = outcome.body else {
            panic!("text fetch must return an envelope");
        };
        assert!(!envelope.ok);
        assert_eq!(envelope.command_id, "text.fetch");
        assert_eq!(envelope.output_contract_id, "fsnow.text.fetch.v1");
        assert!(
            envelope
                .error
                .unwrap()
                .message
                .contains("--features frankensearch")
        );
    }
}
