//! Snowflake SQL API workload identity authentication from provider-issued tokens.
//!
//! The normal profile path uses DocumentedWifAuth and sends
//! `WIF.<PROVIDER>.<token>` directly to Snowflake. It never exchanges the assertion.
//! Official protocol: https://docs.snowflake.com/en/developer-guide/sql-api/authenticating
//! ("Using workload identity federation", consulted 2026-12-01).
//!
//! The earlier RFC 7523 experiment remains below for explicit experimental
//! callers. It is not Snowflake SQL API workload identity federation, and
//! AuthProfile refuses to resolve its legacy configuration.

use std::fmt;
use std::future::Future;
use std::io::Read;
use std::path::Path;

use asupersync::Cx;
use asupersync::http::{Client as AsupersyncHttpClient, Method};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use crate::redaction_policy::REDACTED;
use crate::{
    AuthError, AuthHeaders, AuthLane, CredentialLifetime, OAUTH_TOKEN_TYPE, SecretPresence,
    SecretResolver, SecretSourceKind, SecretValue, SnowflakeAuth, opaque_credential_handle,
};

/// RFC 7523 OAuth 2.0 grant type URI for JWT Bearer Token Exchange.
pub const RFC7523_JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Default OAuth scope requested for Snowflake SQL API sessions.
pub const DEFAULT_OIDC_SCOPE: &str = "session:role-any";

/// Default window before expiration (in seconds) to trigger token renewal.
pub const DEFAULT_PRE_EXPIRY_REFRESH_SECONDS: u64 = 60;

/// Default Snowflake OAuth token-request path.
pub const SNOWFLAKE_OAUTH_TOKEN_REQUEST_PATH: &str = "/oauth/token-request";

/// Trait defining the asynchronous HTTP exchange required for OIDC token grants.
pub trait OidcHttpExchange: Send + Sync {
    fn post_form(
        &self,
        cx: &Cx,
        url: &str,
        form_body: &str,
    ) -> impl Future<Output = Result<(u16, Vec<u8>), AuthError>> + Send;
}

impl OidcHttpExchange for AsupersyncHttpClient {
    async fn post_form(
        &self,
        cx: &Cx,
        url: &str,
        form_body: &str,
    ) -> Result<(u16, Vec<u8>), AuthError> {
        let headers = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ];
        let resp = self
            .request_builder(Method::Post, url)
            .headers(headers)
            .body(form_body.as_bytes().to_vec())
            .send(cx)
            .await
            .map_err(|err| AuthError::OidcTokenExchangeFailed {
                status_code: 0,
                reason: format!("network transport error contacting token endpoint `{url}`: {err}"),
            })?;
        Ok((resp.status, resp.body))
    }
}

/// Bound credential-file reads before allocating from an untrusted source.
const MAX_PROVIDER_ASSERTION_BYTES: usize = 64 * 1024;

/// A non-secret pointer to an OIDC token assertion. Serialized diagnostics and
/// formatting expose only opaque handles, including for projected token files.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OidcTokenSource {
    EnvVar { name: String },
    File { path: String },
    SecretProvider { handle: String },
}

impl OidcTokenSource {
    #[must_use]
    pub fn env_var(name: impl Into<String>) -> Self {
        Self::EnvVar { name: name.into() }
    }

    #[must_use]
    pub fn file(path: impl Into<String>) -> Self {
        Self::File { path: path.into() }
    }

    #[must_use]
    pub fn secret_provider(handle: impl Into<String>) -> Self {
        Self::SecretProvider {
            handle: handle.into(),
        }
    }

    pub(crate) fn validate_handle(&self) -> Result<(), AuthError> {
        let (kind, handle) = match self {
            Self::EnvVar { name } => ("environment variable", name),
            Self::File { path } => ("token file", path),
            Self::SecretProvider { handle } => ("secret provider", handle),
        };
        crate::validate_secret_source_handle(kind, handle)
    }

    #[must_use]
    pub fn credential_handle(&self) -> String {
        match self {
            Self::EnvVar { name } => opaque_credential_handle("env", name),
            Self::File { path } => opaque_credential_handle("file", path),
            Self::SecretProvider { handle } => opaque_credential_handle("provider", handle),
        }
    }

    pub fn probe_offline<R: SecretResolver>(
        &self,
        resolver: &R,
    ) -> (SecretSourceKind, SecretPresence) {
        match self {
            Self::EnvVar { name } => {
                let presence = if resolver.env_var_present(name) {
                    SecretPresence::Present
                } else {
                    SecretPresence::Missing
                };
                (SecretSourceKind::EnvVar, presence)
            }
            Self::File { path } => {
                let presence = if Path::new(path).is_file() {
                    SecretPresence::Present
                } else {
                    SecretPresence::Missing
                };
                (SecretSourceKind::File, presence)
            }
            Self::SecretProvider { .. } => (
                SecretSourceKind::SecretProvider,
                SecretPresence::UnknownExternal,
            ),
        }
    }

    pub fn resolve<R: SecretResolver>(&self, resolver: &R) -> Result<SecretValue, AuthError> {
        self.validate_handle()?;
        let resolved = match self {
            Self::EnvVar { name } => resolver
                .read_env_secret(name)
                .map_err(|error| self.opaque_resolver_error(error))?,
            Self::File { path } => {
                let io_error = |error: std::io::Error| AuthError::OidcAssertionIo {
                    path: self.credential_handle(),
                    reason: error.to_string(),
                };
                let metadata = std::fs::metadata(path).map_err(io_error)?;
                if !metadata.is_file() {
                    return Err(AuthError::OidcAssertionIo {
                        path: self.credential_handle(),
                        reason: "credential source is not a regular file".to_owned(),
                    });
                }
                let file = std::fs::File::open(path).map_err(io_error)?;
                let mut bytes = Vec::new();
                file.take(MAX_PROVIDER_ASSERTION_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(io_error)?;
                if bytes.len() > MAX_PROVIDER_ASSERTION_BYTES {
                    return Err(assertion_too_large());
                }
                let content =
                    String::from_utf8(bytes).map_err(|_| AuthError::OidcAssertionMalformed {
                        reason: "provider token file is not UTF-8".to_owned(),
                        remediation: "supply a file containing one provider-issued JWT".to_owned(),
                    })?;
                SecretValue::new(content.trim())?
            }
            Self::SecretProvider { handle } => resolver
                .read_provider_secret(handle)
                .map_err(|error| self.opaque_resolver_error(error))?,
        };
        if resolved.expose_secret().len() > MAX_PROVIDER_ASSERTION_BYTES {
            return Err(assertion_too_large());
        }
        Ok(resolved)
    }

    fn opaque_resolver_error(&self, error: AuthError) -> AuthError {
        match error {
            AuthError::MissingEnvVar { .. } => AuthError::MissingEnvVar {
                name: self.credential_handle(),
                next_command: "franken-snowflake profile validate <profile> --json".to_owned(),
            },
            AuthError::UnsupportedSecretProvider { .. } => AuthError::UnsupportedSecretProvider {
                handle: self.credential_handle(),
            },
            error => error,
        }
    }
}

fn assertion_too_large() -> AuthError {
    AuthError::OidcAssertionMalformed {
        reason: "provider token exceeds the 64 KiB credential limit".to_owned(),
        remediation: "supply one provider-issued JWT, not a credential bundle".to_owned(),
    }
}

impl Serialize for OidcTokenSource {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let kind = match self {
            Self::EnvVar { .. } => "env_var",
            Self::File { .. } => "file",
            Self::SecretProvider { .. } => "secret_provider",
        };
        let mut state = serializer.serialize_struct("OidcTokenSource", 2)?;
        state.serialize_field("kind", kind)?;
        state.serialize_field("credential_handle", &self.credential_handle())?;
        state.end()
    }
}

impl fmt::Debug for OidcTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokenSource")
            .field("credential_handle", &self.credential_handle())
            .finish()
    }
}

impl fmt::Display for OidcTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.credential_handle())
    }
}

/// Standard claims extracted from an OIDC assertion JWT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcAssertionClaims {
    pub exp: i64,
    pub iat: Option<i64>,
    pub iss: Option<String>,
    pub sub: Option<String>,
    pub aud: Option<String>,
}

/// Decodes and validates an OIDC JWT assertion client-side prior to network exchange.
///
/// Fail-closed checks:
/// 1. Verifies non-empty string.
/// 2. Verifies RFC 7519 structure (exactly 3 dot-separated segments).
/// 3. Decodes Base64URL payload and parses JSON claims.
/// 4. Validates required `exp` claim.
/// 5. Validates `exp > now_unix_seconds`. Expired assertions are rejected immediately
///    with `FSNOW-2004` (`AuthError::OidcAssertionExpired`) without issuing an HTTP request.
pub fn parse_and_validate_oidc_assertion(
    raw_jwt: &str,
    now_unix_seconds: i64,
) -> Result<OidcAssertionClaims, AuthError> {
    let trimmed = raw_jwt.trim();
    if trimmed.is_empty() {
        return Err(AuthError::EmptySecretValue);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::OidcAssertionMalformed {
            reason: format!("expected 3 dot-separated JWT segments, got {}", parts.len()),
            remediation: "ensure the credential source yields a standard RFC 7519 JWT assertion"
                .to_string(),
        });
    }

    let payload_bytes =
        decode_jwt_segment(parts[1]).map_err(|err| AuthError::OidcAssertionMalformed {
            reason: format!("failed to decode JWT payload base64url: {err}"),
            remediation: "ensure OIDC token payload is standard base64url encoded".to_string(),
        })?;

    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|err| {
        AuthError::OidcAssertionMalformed {
            reason: format!("failed to parse JWT payload JSON: {err}"),
            remediation: "ensure OIDC token payload is valid JSON".to_string(),
        }
    })?;

    let exp = payload.get("exp").and_then(|v| v.as_i64()).ok_or_else(|| {
        AuthError::OidcAssertionMalformed {
            reason: "missing required `exp` (expiration) timestamp claim in OIDC assertion"
                .to_string(),
            remediation: "ensure cloud STS / IdP issues a JWT with standard `exp` in Unix seconds"
                .to_string(),
        }
    })?;

    let iat = payload.get("iat").and_then(|v| v.as_i64());
    let iss = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let aud = payload.get("aud").and_then(|v| {
        if let Some(s) = v.as_str() {
            Some(s.to_string())
        } else if let Some(arr) = v.as_array() {
            arr.first()
                .and_then(|first| first.as_str())
                .map(str::to_string)
        } else {
            None
        }
    });

    if exp <= now_unix_seconds {
        return Err(AuthError::OidcAssertionExpired {
            expires_at_unix_seconds: exp,
            now_unix_seconds,
            remediation: "refresh the cloud STS or projected service account token assertion"
                .to_string(),
        });
    }

    Ok(OidcAssertionClaims {
        exp,
        iat,
        iss,
        sub,
        aud,
    })
}

fn decode_jwt_segment(segment: &str) -> Result<Vec<u8>, String> {
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(segment) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(segment) {
        return Ok(bytes);
    }
    let padded = match segment.len() % 4 {
        2 => format!("{segment}=="),
        3 => format!("{segment}="),
        _ => segment.to_string(),
    };
    URL_SAFE
        .decode(&padded)
        .or_else(|_| STANDARD.decode(&padded))
        .map_err(|e| e.to_string())
}

/// Format the RFC 7523 application/x-www-form-urlencoded POST body.
#[must_use]
pub fn format_rfc7523_form_body(
    assertion: &str,
    scope: Option<&str>,
    client_id: Option<&str>,
) -> String {
    let mut parts = Vec::with_capacity(4);
    parts.push(format!(
        "grant_type={}",
        url_encode(RFC7523_JWT_BEARER_GRANT_TYPE)
    ));
    parts.push(format!("assertion={}", url_encode(assertion)));
    let scope_val = scope.unwrap_or(DEFAULT_OIDC_SCOPE);
    parts.push(format!("scope={}", url_encode(scope_val)));
    if let Some(cid) = client_id.filter(|cid| !cid.trim().is_empty()) {
        parts.push(format!("client_id={}", url_encode(cid)));
    }
    parts.join("&")
}

fn url_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

/// An exchanged, short-lived Snowflake session token and lifetime metadata.
#[derive(Clone)]
pub struct SnowflakeSessionToken {
    session_token: SecretValue,
    token_type: String,
    issued_at_unix_seconds: i64,
    expires_at_unix_seconds: i64,
    scope: Option<String>,
}

impl SnowflakeSessionToken {
    pub fn new(
        token: impl Into<String>,
        token_type: impl Into<String>,
        issued_at_unix_seconds: i64,
        expires_at_unix_seconds: i64,
        scope: Option<String>,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            session_token: SecretValue::new(token)?,
            token_type: token_type.into(),
            issued_at_unix_seconds,
            expires_at_unix_seconds,
            scope,
        })
    }

    #[must_use]
    pub fn session_token_secret(&self) -> &SecretValue {
        &self.session_token
    }

    #[must_use]
    pub fn expose_token(&self) -> &str {
        self.session_token.expose_secret()
    }

    #[must_use]
    pub fn token_type(&self) -> &str {
        &self.token_type
    }

    #[must_use]
    pub fn issued_at_unix_seconds(&self) -> i64 {
        self.issued_at_unix_seconds
    }

    #[must_use]
    pub fn expires_at_unix_seconds(&self) -> i64 {
        self.expires_at_unix_seconds
    }

    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    #[must_use]
    pub fn is_expired(&self, now_unix_seconds: i64) -> bool {
        self.expires_at_unix_seconds <= now_unix_seconds
    }

    #[must_use]
    pub fn needs_refresh(&self, now_unix_seconds: i64, refresh_window_seconds: u64) -> bool {
        let remaining = self
            .expires_at_unix_seconds
            .saturating_sub(now_unix_seconds);
        remaining <= refresh_window_seconds as i64
    }
}

impl fmt::Debug for SnowflakeSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnowflakeSessionToken")
            .field("session_token", &REDACTED)
            .field("token_type", &self.token_type)
            .field("issued_at_unix_seconds", &self.issued_at_unix_seconds)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("scope", &self.scope)
            .finish()
    }
}

impl fmt::Display for SnowflakeSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SnowflakeSessionToken([REDACTED])")
    }
}

/// Parses the JSON response received from the Snowflake OAuth token-request endpoint.
pub fn parse_rfc7523_token_response(
    status_code: u16,
    body: &[u8],
    now_unix_seconds: i64,
) -> Result<SnowflakeSessionToken, AuthError> {
    if status_code != 200 {
        let err_msg = if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
            val.get("error_description")
                .or_else(|| val.get("error"))
                .or_else(|| val.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error")
                .to_string()
        } else {
            String::from_utf8_lossy(body).to_string()
        };
        return Err(AuthError::OidcTokenExchangeFailed {
            status_code,
            reason: format!("Snowflake token endpoint answered status {status_code}: {err_msg}"),
        });
    }

    let parsed: serde_json::Value =
        serde_json::from_slice(body).map_err(|err| AuthError::OidcTokenExchangeFailed {
            status_code,
            reason: format!("failed to parse token endpoint JSON response: {err}"),
        })?;

    let access_token_str = parsed
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AuthError::OidcTokenExchangeFailed {
            status_code,
            reason: "missing `access_token` in response body".to_string(),
        })?;

    let token_type = parsed
        .get("token_type")
        .and_then(|v| v.as_str())
        .unwrap_or("Bearer")
        .to_string();

    let expires_in = parsed
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);

    let scope = parsed
        .get("scope")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let expires_at_unix_seconds = now_unix_seconds.saturating_add(expires_in as i64);

    SnowflakeSessionToken::new(
        access_token_str,
        token_type,
        now_unix_seconds,
        expires_at_unix_seconds,
        scope,
    )
}

/// Workload Identity Federation Authenticator.
///
/// Holds configuration, token source pointers, and a cached Snowflake session token.
#[derive(Clone)]
pub struct WorkloadIdentityAuth {
    account: String,
    user: String,
    assertion_source: OidcTokenSource,
    endpoint_url: String,
    scope: String,
    client_id: Option<String>,
    refresh_before_expiry_seconds: u64,
    credential_handle: Option<String>,
    cached_session: Option<SnowflakeSessionToken>,
}

impl WorkloadIdentityAuth {
    pub fn new(
        account: impl Into<String>,
        user: impl Into<String>,
        token_source: OidcTokenSource,
        token_url: Option<String>,
        scope: Option<String>,
        client_id: Option<String>,
        refresh_before_expiry_seconds: Option<u64>,
    ) -> Result<Self, AuthError> {
        let account = account.into();
        let user = user.into();
        if account.trim().is_empty() {
            return Err(AuthError::EmptyAccount);
        }
        if user.trim().is_empty() {
            return Err(AuthError::EmptyUser);
        }
        let endpoint_url = token_url.unwrap_or_else(|| {
            let acct = account.trim();
            if acct.starts_with("http://") || acct.starts_with("https://") {
                format!("{acct}{SNOWFLAKE_OAUTH_TOKEN_REQUEST_PATH}")
            } else {
                format!("https://{acct}.snowflakecomputing.com{SNOWFLAKE_OAUTH_TOKEN_REQUEST_PATH}")
            }
        });
        // Never send the OIDC assertion over cleartext (reality-check bead C7a:
        // the token URL used to be accepted verbatim, including http://).
        if !endpoint_url
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("https://")
        {
            return Err(AuthError::OidcTokenExchangeFailed {
                status_code: 0,
                reason: "the OIDC token endpoint must use https; refusing to send the assertion over cleartext".to_owned(),
            });
        }
        let credential_handle = Some(token_source.credential_handle());
        Ok(Self {
            account,
            user,
            assertion_source: token_source,
            endpoint_url,
            scope: scope.unwrap_or_else(|| DEFAULT_OIDC_SCOPE.to_string()),
            client_id,
            refresh_before_expiry_seconds: refresh_before_expiry_seconds
                .unwrap_or(DEFAULT_PRE_EXPIRY_REFRESH_SECONDS),
            credential_handle,
            cached_session: None,
        })
    }

    #[must_use]
    pub fn with_cached_session_token(mut self, session_token: SnowflakeSessionToken) -> Self {
        self.cached_session = Some(session_token);
        self
    }

    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    #[must_use]
    pub fn token_source(&self) -> &OidcTokenSource {
        &self.assertion_source
    }

    #[must_use]
    pub fn token_url(&self) -> &str {
        &self.endpoint_url
    }

    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    #[must_use]
    pub fn refresh_before_expiry_seconds(&self) -> u64 {
        self.refresh_before_expiry_seconds
    }

    #[must_use]
    pub fn cached_session_token(&self) -> Option<&SnowflakeSessionToken> {
        self.cached_session.as_ref()
    }

    /// Perform token exchange using the given HTTP transport and resolver.
    pub async fn exchange_token_at<T: OidcHttpExchange, R: SecretResolver>(
        &mut self,
        cx: &Cx,
        transport: &T,
        resolver: &R,
        now_unix_seconds: i64,
    ) -> Result<&SnowflakeSessionToken, AuthError> {
        let raw_assertion = self.assertion_source.resolve(resolver)?;
        // Fail-closed pre-flight validation
        let _claims =
            parse_and_validate_oidc_assertion(raw_assertion.expose_secret(), now_unix_seconds)?;

        let form_body = format_rfc7523_form_body(
            raw_assertion.expose_secret(),
            Some(&self.scope),
            self.client_id.as_deref(),
        );

        let (status, body) = transport
            .post_form(cx, &self.endpoint_url, &form_body)
            .await?;
        let session_token = parse_rfc7523_token_response(status, &body, now_unix_seconds)?;
        self.cached_session = Some(session_token);
        Ok(self
            .cached_session
            .as_ref()
            .unwrap_or_else(|| unreachable!("cached_session was just set")))
    }

    /// Retrieve a valid session token, refreshing it automatically if expired or
    /// within the pre-expiry window.
    pub async fn token_for_poll_at<T: OidcHttpExchange, R: SecretResolver>(
        &mut self,
        cx: &Cx,
        transport: &T,
        resolver: &R,
        now_unix_seconds: i64,
    ) -> Result<&SnowflakeSessionToken, AuthError> {
        let needs_refresh = match &self.cached_session {
            None => true,
            Some(token) => {
                token.needs_refresh(now_unix_seconds, self.refresh_before_expiry_seconds)
            }
        };

        if needs_refresh {
            self.exchange_token_at(cx, transport, resolver, now_unix_seconds)
                .await
        } else {
            Ok(self
                .cached_session
                .as_ref()
                .unwrap_or_else(|| unreachable!("cached_session verified present")))
        }
    }
}

impl SnowflakeAuth for WorkloadIdentityAuth {
    fn lane(&self) -> AuthLane {
        AuthLane::WorkloadIdentityFederation
    }

    fn credential_handle(&self) -> Option<&str> {
        self.credential_handle.as_deref()
    }

    fn headers_at(&mut self, now_unix_seconds: i64) -> Result<AuthHeaders, AuthError> {
        let token =
            self.cached_session
                .as_ref()
                .ok_or_else(|| AuthError::OidcAssertionMalformed {
                    reason: "no active Snowflake session token; exchange required".to_string(),
                    remediation: "invoke token exchange before attempting SQL API queries"
                        .to_string(),
                })?;

        if token.is_expired(now_unix_seconds) {
            return Err(AuthError::OidcAssertionExpired {
                expires_at_unix_seconds: token.expires_at_unix_seconds,
                now_unix_seconds,
                remediation: "Snowflake session token has expired; token refresh required"
                    .to_string(),
            });
        }

        Ok(AuthHeaders::bearer(token.expose_token(), OAUTH_TOKEN_TYPE))
    }

    fn lifetime(&self) -> CredentialLifetime {
        match &self.cached_session {
            Some(token) => CredentialLifetime {
                lane: AuthLane::WorkloadIdentityFederation,
                issued_at_unix_seconds: Some(token.issued_at_unix_seconds),
                expires_at_unix_seconds: Some(token.expires_at_unix_seconds),
                expected_validity_seconds: Some(
                    token
                        .expires_at_unix_seconds
                        .saturating_sub(token.issued_at_unix_seconds)
                        .max(0) as u64,
                ),
                max_validity_seconds: Some(3600),
                refresh_before_expiry_seconds: Some(self.refresh_before_expiry_seconds),
            },
            None => CredentialLifetime {
                lane: AuthLane::WorkloadIdentityFederation,
                issued_at_unix_seconds: None,
                expires_at_unix_seconds: None,
                expected_validity_seconds: None,
                max_validity_seconds: Some(3600),
                refresh_before_expiry_seconds: Some(self.refresh_before_expiry_seconds),
            },
        }
    }

    fn on_unauthorized_mid_poll(&mut self, _now_unix_seconds: i64) -> crate::ReauthDecision {
        self.cached_session = None;
        crate::ReauthDecision::ReauthRequired {
            lane: AuthLane::WorkloadIdentityFederation,
            credential_handle: self.credential_handle.clone(),
            reason: "Snowflake returned 401 mid-poll; OIDC token re-exchange required".to_string(),
        }
    }
}

impl fmt::Debug for WorkloadIdentityAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadIdentityAuth")
            .field("account", &self.account)
            .field("user", &self.user)
            .field("assertion_source", &self.assertion_source)
            .field("endpoint_url", &self.endpoint_url)
            .field("scope", &self.scope)
            .field("client_id", &self.client_id)
            .field(
                "refresh_before_expiry_seconds",
                &self.refresh_before_expiry_seconds,
            )
            .field("credential_handle", &self.credential_handle)
            .field(
                "cached_session",
                &self.cached_session.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

impl fmt::Display for WorkloadIdentityAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WorkloadIdentityAuth(account={}, user={}, handle={})",
            self.account,
            self.user,
            self.credential_handle.as_deref().unwrap_or(REDACTED)
        )
    }
}

// ---------------------------------------------------------------------------
// Documented Snowflake SQL API Workload Identity Federation (`oj0.19`)
//
// Official Snowflake SQL API authentication reference:
// https://docs.snowflake.com/en/developer-guide/sql-api/authenticating
// ("Using workload identity federation", consulted 2026-12-01):
//
// - Header: `Authorization: Bearer WIF.{AWS|AZURE|GCP|OIDC}.{token}`
// - Header: `X-Snowflake-Authorization-Token-Type: WORKLOAD_IDENTITY_FEDERATION`
// - No `/oauth/token-request` token exchange occurs on the wire; the provider
//   token is sent directly with the `WIF.<PROVIDER>.` prefix.
// ---------------------------------------------------------------------------

/// Token-type header value for Snowflake SQL API Workload Identity Federation.
pub const WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE: &str = "WORKLOAD_IDENTITY_FEDERATION";

/// Default audience required by Snowflake for AWS STS and GCP ID tokens.
pub const SNOWFLAKE_WIF_AUDIENCE: &str = "snowflakecomputing.com";

/// Default Entra ID resource URI required by Snowflake for Azure Managed Identity tokens.
pub const AZURE_WIF_DEFAULT_RESOURCE: &str = "api://fd3f753b-eed3-462c-b6a7-a4b5bb650aad";

/// Cloud/identity provider subtype for Snowflake Workload Identity Federation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifProvider {
    Aws,
    Azure,
    Gcp,
    Oidc,
}

impl WifProvider {
    /// Wire prefix segment in `WIF.<PROVIDER>.<token>`.
    #[must_use]
    pub const fn as_wire_prefix(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Azure => "AZURE",
            Self::Gcp => "GCP",
            Self::Oidc => "OIDC",
        }
    }

    /// Documented audience or resource identifier expected for this provider.
    #[must_use]
    pub const fn expected_audience_or_resource(self) -> Option<&'static str> {
        match self {
            Self::Aws | Self::Gcp => Some(SNOWFLAKE_WIF_AUDIENCE),
            Self::Azure => Some(AZURE_WIF_DEFAULT_RESOURCE),
            Self::Oidc => None,
        }
    }

    /// Parse a provider name case-insensitively (`aws`, `azure`, `gcp`, `oidc`).
    pub fn parse(input: &str) -> Result<Self, AuthError> {
        match input.trim().to_ascii_lowercase().as_str() {
            "aws" => Ok(Self::Aws),
            "azure" => Ok(Self::Azure),
            "gcp" => Ok(Self::Gcp),
            "oidc" => Ok(Self::Oidc),
            _ => Err(AuthError::OidcAssertionMalformed {
                reason: "unsupported WIF provider; expected aws, azure, gcp, or oidc".to_owned(),
                remediation: "set <PREFIX>_WIF_PROVIDER to aws, azure, gcp, or oidc".to_string(),
            }),
        }
    }
}

impl fmt::Display for WifProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire_prefix())
    }
}

/// Format the documented Snowflake WIF bearer token (`WIF.{AWS|AZURE|GCP|OIDC}.{token}`).
pub fn format_wif_bearer_token(
    provider: WifProvider,
    raw_token: &str,
) -> Result<String, AuthError> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return Err(AuthError::EmptySecretValue);
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AuthError::OidcAssertionMalformed {
            reason: "workload identity token contains whitespace or control characters".to_string(),
            remediation: "ensure the provider attestation token is a single token string"
                .to_string(),
        });
    }
    Ok(format!("WIF.{}.{trimmed}", provider.as_wire_prefix()))
}

/// Construct the documented Snowflake SQL API headers for Workload Identity Federation:
/// - `Authorization: Bearer WIF.{AWS|AZURE|GCP|OIDC}.{token}`
/// - `X-Snowflake-Authorization-Token-Type: WORKLOAD_IDENTITY_FEDERATION`
pub fn build_wif_auth_headers(
    provider: WifProvider,
    raw_token: &str,
) -> Result<AuthHeaders, AuthError> {
    let formatted = format_wif_bearer_token(provider, raw_token)?;
    Ok(AuthHeaders::bearer(
        &formatted,
        WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE,
    ))
}

/// Stateful authentication with provider-issued JWT attestations. Snowflake
/// verifies the signature, issuer, audience, and service-user binding; the client
/// rejects malformed or expired credentials before deriving request headers.
/// Credential files and provider handles are re-read before expiry and once per
/// unauthorized callback. The SQL API driver owns the single-retry HTTP budget.
/// This path has no token exchange or other network operation.
#[derive(Clone)]
pub struct DocumentedWifAuth {
    provider: WifProvider,
    assertion_source: OidcTokenSource,
    refresh_before_expiry_seconds: u64,
    credential_handle: Option<String>,
    cached_credential: Option<SecretValue>,
    cached_issued_at_unix_seconds: Option<i64>,
    cached_expires_at_unix_seconds: Option<i64>,
    /// Use a successful 401 re-acquisition for the next request header without
    /// immediately repeating the pre-expiry source read.
    retry_credential_ready: bool,
}

impl DocumentedWifAuth {
    #[must_use]
    pub fn new(
        provider: WifProvider,
        assertion_source: OidcTokenSource,
        refresh_before_expiry_seconds: Option<u64>,
    ) -> Self {
        let credential_handle = Some(assertion_source.credential_handle());
        Self {
            provider,
            assertion_source,
            refresh_before_expiry_seconds: refresh_before_expiry_seconds
                .unwrap_or(DEFAULT_PRE_EXPIRY_REFRESH_SECONDS),
            credential_handle,
            cached_credential: None,
            cached_issued_at_unix_seconds: None,
            cached_expires_at_unix_seconds: None,
            retry_credential_ready: false,
        }
    }

    #[must_use]
    pub fn provider(&self) -> WifProvider {
        self.provider
    }

    #[must_use]
    pub fn assertion_source(&self) -> &OidcTokenSource {
        &self.assertion_source
    }

    #[must_use]
    pub fn refresh_before_expiry_seconds(&self) -> u64 {
        self.refresh_before_expiry_seconds
    }

    /// Resolve or refresh the provider token using `resolver` at `now_unix_seconds`
    /// and build the `WIF.<PROVIDER>.<token>` `AuthHeaders`.
    pub fn headers_with_resolver_at<R: SecretResolver>(
        &mut self,
        resolver: &R,
        now_unix_seconds: i64,
    ) -> Result<AuthHeaders, AuthError> {
        let retry_credential_ready = std::mem::take(&mut self.retry_credential_ready);
        if retry_credential_ready
            && let Some(exp) = self.cached_expires_at_unix_seconds
            && exp <= now_unix_seconds
        {
            self.cached_credential = None;
            self.cached_issued_at_unix_seconds = None;
            self.cached_expires_at_unix_seconds = None;
            return Err(AuthError::OidcAssertionExpired {
                expires_at_unix_seconds: exp,
                now_unix_seconds,
                remediation: "refresh the provider credential source before retrying".to_owned(),
            });
        }
        let should_refresh = match (&self.cached_credential, self.cached_expires_at_unix_seconds) {
            (None, _) | (Some(_), None) => true,
            (Some(_), Some(exp)) => {
                !retry_credential_ready
                    && exp.saturating_sub(now_unix_seconds)
                        <= i64::try_from(self.refresh_before_expiry_seconds).unwrap_or(i64::MAX)
            }
        };

        if should_refresh {
            self.force_reacquire_with_resolver_at(resolver, now_unix_seconds)?;
        }

        let Some(secret) = &self.cached_credential else {
            return Err(AuthError::EmptySecretValue);
        };
        build_wif_auth_headers(self.provider, secret.expose_secret())
    }

    /// Discard any cached provider token and acquire a fresh one from `assertion_source`.
    pub fn force_reacquire_with_resolver_at<R: SecretResolver>(
        &mut self,
        resolver: &R,
        now_unix_seconds: i64,
    ) -> Result<(), AuthError> {
        // An invalid replacement must never leave an old credential usable.
        self.retry_credential_ready = false;
        self.cached_credential = None;
        self.cached_issued_at_unix_seconds = None;
        self.cached_expires_at_unix_seconds = None;
        let resolved = self.assertion_source.resolve(resolver)?;
        let raw = resolved.expose_secret().trim();
        let claims = validate_provider_assertion(raw, now_unix_seconds)?;
        self.cached_issued_at_unix_seconds = claims.iat;
        self.cached_expires_at_unix_seconds = Some(claims.exp);
        self.cached_credential = Some(resolved);
        Ok(())
    }

    /// Make exactly one source read after a rejected request. Custom secret
    /// providers use this together with headers_with_resolver_at; the normal
    /// SnowflakeAuth implementation resolves process env and projected files.
    pub fn on_unauthorized_with_resolver_at<R: SecretResolver>(
        &mut self,
        resolver: &R,
        now_unix_seconds: i64,
    ) -> crate::ReauthDecision {
        match self.force_reacquire_with_resolver_at(resolver, now_unix_seconds) {
            Ok(()) => {
                self.retry_credential_ready = true;
                crate::ReauthDecision::ResignJwt {
                    reason: format!(
                        "workload identity ({}) returned 401 mid-poll; re-acquired provider token before retrying",
                        self.provider
                    ),
                }
            }
            Err(error) => crate::ReauthDecision::ReauthRequired {
                lane: AuthLane::WorkloadIdentityFederation,
                credential_handle: self.credential_handle.clone(),
                reason: format!(
                    "workload identity ({}) provider credential refresh failed ({}); refresh its credential source",
                    self.provider,
                    error.stable_code()
                ),
            },
        }
    }
}

/// Validate JWT shape and expiry without interpreting it as a trusted identity.
/// Snowflake remains responsible for cryptographic and identity verification.
fn validate_provider_assertion(
    raw: &str,
    now_unix_seconds: i64,
) -> Result<OidcAssertionClaims, AuthError> {
    let malformed = || AuthError::OidcAssertionMalformed {
        reason: "provider attestation must be a signed, three-part base64url JWT with valid claims"
            .to_owned(),
        remediation: "supply the provider-issued JWT, without a Bearer or WIF prefix".to_owned(),
    };
    let mut parts = raw.split('.');
    let header = parts.next().ok_or_else(malformed)?;
    let payload = parts.next().ok_or_else(malformed)?;
    let signature = parts.next().ok_or_else(malformed)?;
    if parts.next().is_some()
        || [header, payload, signature].iter().any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(malformed());
    }
    let header_bytes = URL_SAFE_NO_PAD.decode(header).map_err(|_| malformed())?;
    let header_value: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| malformed())?;
    let _algorithm = header_value
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .filter(|algorithm| !algorithm.is_empty() && !algorithm.eq_ignore_ascii_case("none"))
        .ok_or_else(malformed)?;
    if URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| malformed())?
        .is_empty()
    {
        return Err(malformed());
    }
    parse_and_validate_oidc_assertion(raw, now_unix_seconds).map_err(|error| match error {
        expired @ AuthError::OidcAssertionExpired { .. } => expired,
        _ => malformed(),
    })
}

impl SnowflakeAuth for DocumentedWifAuth {
    fn lane(&self) -> AuthLane {
        AuthLane::WorkloadIdentityFederation
    }

    fn credential_handle(&self) -> Option<&str> {
        self.credential_handle.as_deref()
    }

    fn headers_at(&mut self, now_unix_seconds: i64) -> Result<AuthHeaders, AuthError> {
        self.headers_with_resolver_at(&crate::ProcessSecretResolver, now_unix_seconds)
    }

    fn lifetime(&self) -> CredentialLifetime {
        let expected_validity_seconds = match (
            self.cached_issued_at_unix_seconds,
            self.cached_expires_at_unix_seconds,
        ) {
            (Some(iat), Some(exp)) => Some(exp.saturating_sub(iat).max(0) as u64),
            _ => None,
        };
        CredentialLifetime {
            lane: AuthLane::WorkloadIdentityFederation,
            issued_at_unix_seconds: self.cached_issued_at_unix_seconds,
            expires_at_unix_seconds: self.cached_expires_at_unix_seconds,
            expected_validity_seconds,
            // The one-hour key-pair JWT cap does not describe provider tokens.
            max_validity_seconds: None,
            refresh_before_expiry_seconds: Some(self.refresh_before_expiry_seconds),
        }
    }

    fn on_unauthorized_mid_poll(&mut self, now_unix_seconds: i64) -> crate::ReauthDecision {
        self.on_unauthorized_with_resolver_at(&crate::ProcessSecretResolver, now_unix_seconds)
    }
}

impl fmt::Debug for DocumentedWifAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentedWifAuth")
            .field("provider", &self.provider)
            .field("assertion_source", &self.assertion_source)
            .field(
                "refresh_before_expiry_seconds",
                &self.refresh_before_expiry_seconds,
            )
            .field("credential_handle", &self.credential_handle)
            .field("cached_credential", &REDACTED)
            .field("retry_credential_ready", &self.retry_credential_ready)
            .field(
                "cached_issued_at_unix_seconds",
                &self.cached_issued_at_unix_seconds,
            )
            .field(
                "cached_expires_at_unix_seconds",
                &self.cached_expires_at_unix_seconds,
            )
            .finish()
    }
}

impl fmt::Display for DocumentedWifAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DocumentedWifAuth(provider={}, handle={})",
            self.provider,
            self.credential_handle.as_deref().unwrap_or(REDACTED)
        )
    }
}
