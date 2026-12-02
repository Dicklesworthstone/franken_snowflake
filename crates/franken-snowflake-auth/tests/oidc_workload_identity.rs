#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use asupersync::Cx;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use franken_snowflake_auth::{
    AuthError, AuthLane, AuthMechanism, AuthProfile, DocumentedWifAuth, OidcHttpExchange,
    OidcTokenSource, ProcessSecretResolver, ReauthDecision, SecretPresence, SecretResolver,
    SecretSourceKind, SecretValue, SnowflakeAuth, WifProvider, WorkloadIdentityAuth,
    format_rfc7523_form_body, parse_and_validate_oidc_assertion, parse_rfc7523_token_response,
};

/// Mock HTTP exchanger for deterministic token exchange testing.
#[derive(Clone, Default)]
struct MockOidcHttpExchanger {
    pub call_count: Arc<AtomicUsize>,
    pub last_url: Arc<Mutex<Option<String>>>,
    pub last_form_body: Arc<Mutex<Option<String>>>,
    pub scripted_status: u16,
    pub scripted_body: String,
}

impl MockOidcHttpExchanger {
    fn new_success(access_token: &str, expires_in: u64) -> Self {
        let body = serde_json::json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": "session:role-any"
        })
        .to_string();
        Self {
            call_count: Arc::new(AtomicUsize::new(0)),
            last_url: Arc::new(Mutex::new(None)),
            last_form_body: Arc::new(Mutex::new(None)),
            scripted_status: 200,
            scripted_body: body,
        }
    }

    fn new_error(status: u16, error_code: &str, description: &str) -> Self {
        let body = serde_json::json!({
            "error": error_code,
            "error_description": description
        })
        .to_string();
        Self {
            call_count: Arc::new(AtomicUsize::new(0)),
            last_url: Arc::new(Mutex::new(None)),
            last_form_body: Arc::new(Mutex::new(None)),
            scripted_status: status,
            scripted_body: body,
        }
    }
}

impl OidcHttpExchange for MockOidcHttpExchanger {
    async fn post_form(
        &self,
        _cx: &Cx,
        url: &str,
        form_body: &str,
    ) -> Result<(u16, Vec<u8>), AuthError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut lock) = self.last_url.lock() {
            *lock = Some(url.to_string());
        }
        if let Ok(mut lock) = self.last_form_body.lock() {
            *lock = Some(form_body.to_string());
        }
        Ok((self.scripted_status, self.scripted_body.as_bytes().to_vec()))
    }
}

/// Helper to create a conforming unencrypted JWT assertion for testing.
fn create_test_jwt(exp: i64, iat: i64, iss: &str, sub: &str) -> String {
    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT"
    });
    let payload = serde_json::json!({
        "iss": iss,
        "sub": sub,
        "exp": exp,
        "iat": iat,
        "aud": "https://snowflake.example.com"
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let sig_b64 = "fake_signature_bytes_for_testing";

    format!("{header_b64}.{payload_b64}.{sig_b64}")
}

#[derive(Default)]
struct StaticSecretResolver {
    pub secret: Option<String>,
}

impl SecretResolver for StaticSecretResolver {
    fn env_var_present(&self, _name: &str) -> bool {
        self.secret.is_some()
    }

    fn read_env_secret(&self, name: &str) -> Result<SecretValue, AuthError> {
        match &self.secret {
            Some(v) => SecretValue::new(v.clone()),
            None => Err(AuthError::MissingEnvVar {
                name: name.to_string(),
                next_command: format!("export {name}=<value>"),
            }),
        }
    }

    fn read_provider_secret(&self, handle: &str) -> Result<SecretValue, AuthError> {
        Err(AuthError::UnsupportedSecretProvider {
            handle: handle.to_string(),
        })
    }
}

#[test]
fn test_token_exchange_request_formation() {
    let raw_jwt = create_test_jwt(
        1800000000,
        1700000000,
        "https://token.actions.githubusercontent.com",
        "repo:org/project:ref:refs/heads/main",
    );

    let form_body = format_rfc7523_form_body(
        &raw_jwt,
        Some("session:role-any"),
        Some("MY_INTEGRATION_CLIENT_ID"),
    );

    assert!(form_body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    assert!(form_body.contains(&format!("assertion={}", raw_jwt)));
    assert!(form_body.contains("scope=session%3Arole-any"));
    assert!(form_body.contains("client_id=MY_INTEGRATION_CLIENT_ID"));

    // Default scope when None
    let default_form = format_rfc7523_form_body(&raw_jwt, None, None);
    assert!(default_form.contains("scope=session%3Arole-any"));
    assert!(!default_form.contains("client_id"));
}

#[test]
fn test_expired_oidc_token_refusal() {
    let now = 1700000000;
    let expired_at = now - 120; // 2 minutes ago
    let expired_jwt = create_test_jwt(
        expired_at,
        now - 3600,
        "https://kubernetes.default.svc",
        "system:serviceaccount:analytics:snowflake-agent",
    );

    let result = parse_and_validate_oidc_assertion(&expired_jwt, now);
    match result {
        Err(AuthError::OidcAssertionExpired {
            expires_at_unix_seconds,
            now_unix_seconds,
            ..
        }) => {
            assert_eq!(expires_at_unix_seconds, expired_at);
            assert_eq!(now_unix_seconds, now);
        }
        other => panic!("expected OidcAssertionExpired, got {other:?}"),
    }

    // Verify stable error code
    let err = result.unwrap_err();
    assert_eq!(err.stable_code(), "FSNOW-2004");
    assert!(err.to_string().contains("FSNOW-2004"));
}

#[test]
fn test_malformed_oidc_assertion_refusal() {
    let now = 1700000000;

    // Not enough segments
    let two_parts = "header.payload";
    let res1 = parse_and_validate_oidc_assertion(two_parts, now);
    assert_eq!(res1.unwrap_err().stable_code(), "FSNOW-2003");

    // Invalid base64
    let bad_b64 = "header.not-valid-base-64-!@#$.sig";
    let res2 = parse_and_validate_oidc_assertion(bad_b64, now);
    assert_eq!(res2.unwrap_err().stable_code(), "FSNOW-2003");

    // Missing `exp` claim
    let header_b64 = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
    let payload_b64 = URL_SAFE_NO_PAD.encode(b"{\"sub\":\"no_exp\"}");
    let no_exp = format!("{header_b64}.{payload_b64}.sig");
    let res3 = parse_and_validate_oidc_assertion(&no_exp, now);
    assert_eq!(res3.unwrap_err().stable_code(), "FSNOW-2003");

    // Empty string
    let empty_res = parse_and_validate_oidc_assertion("  ", now);
    assert_eq!(empty_res.unwrap_err().stable_code(), "FSNOW-2003");
}

#[test]
fn test_valid_oidc_assertion_claims_parsed() {
    let now = 1700000000;
    let exp = now + 3600;
    let iat = now;
    let iss = "https://accounts.google.com";
    let sub = "service-account-12345";
    let jwt = create_test_jwt(exp, iat, iss, sub);

    let claims = parse_and_validate_oidc_assertion(&jwt, now).expect("validation failed");
    assert_eq!(claims.exp, exp);
    assert_eq!(claims.iat, Some(iat));
    assert_eq!(claims.iss.as_deref(), Some(iss));
    assert_eq!(claims.sub.as_deref(), Some(sub));
}

#[test]
fn test_mock_token_exchange_and_caching() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime build failed");

    runtime.block_on(async {
        let cx = asupersync::Cx::current().expect("ambient cx required");
        let now = 1700000000;
        let test_jwt = create_test_jwt(now + 3600, now, "https://issuer.example.com", "sub1");
        let resolver = StaticSecretResolver {
            secret: Some(test_jwt),
        };

        let mock_transport = MockOidcHttpExchanger::new_success("test_sf_session_token_xyz", 3600);

        let mut auth = WorkloadIdentityAuth::new(
            "myaccount",
            "myuser",
            OidcTokenSource::env_var("MY_OIDC_TOKEN"),
            Some("https://mock.snowflakecomputing.com/oauth/token-request".to_string()),
            Some("session:role-any".to_string()),
            Some("CLIENT_123".to_string()),
            Some(60),
        )
        .expect("auth init failed");

        assert_eq!(auth.lane(), AuthLane::WorkloadIdentityFederation);
        assert_eq!(auth.account(), "myaccount");
        assert_eq!(auth.user(), "myuser");
        assert!(auth.cached_session_token().is_none());

        // First exchange: triggers network call
        let token = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now)
            .await
            .expect("token exchange failed");

        assert_eq!(mock_transport.call_count.load(Ordering::SeqCst), 1);
        assert_eq!(token.expose_token(), "test_sf_session_token_xyz");
        assert_eq!(token.expires_at_unix_seconds(), now + 3600);

        // Verify headers
        let headers = auth.headers_at(now).expect("headers failed");
        assert_eq!(headers.token_type_value(), "OAUTH");
        assert_eq!(
            headers.authorization_value(),
            "Bearer test_sf_session_token_xyz"
        );

        // Second exchange at now + 1000: token has 2600s remaining > 60s window.
        // MUST hit cache and NOT invoke HTTP exchange.
        let cached = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now + 1000)
            .await
            .expect("cached token fetch failed");

        assert_eq!(mock_transport.call_count.load(Ordering::SeqCst), 1); // STILL 1
        assert_eq!(cached.expose_token(), "test_sf_session_token_xyz");
    });
}

#[test]
fn test_mid_flight_token_refresh() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime build failed");

    runtime.block_on(async {
        let cx = asupersync::Cx::current().expect("ambient cx required");
        let now = 1700000000;
        let test_jwt = create_test_jwt(now + 7200, now, "https://issuer.example.com", "sub1");
        let resolver = StaticSecretResolver {
            secret: Some(test_jwt),
        };

        let mut mock_transport = MockOidcHttpExchanger::new_success("initial_session_token", 3600);

        let mut auth = WorkloadIdentityAuth::new(
            "myaccount",
            "myuser",
            OidcTokenSource::env_var("MY_OIDC_TOKEN"),
            Some("https://mock.snowflakecomputing.com/oauth/token-request".to_string()),
            None,
            None,
            Some(60), // 60s pre-expiry window
        )
        .expect("auth init failed");

        // Initial exchange at now
        let token = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now)
            .await
            .expect("token exchange failed");
        assert_eq!(token.expose_token(), "initial_session_token");
        assert_eq!(mock_transport.call_count.load(Ordering::SeqCst), 1);

        // At now + 3530s (70s before expiry of 3600s token): still outside 60s window
        let token2 = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now + 3530)
            .await
            .expect("token fetch failed");
        assert_eq!(token2.expose_token(), "initial_session_token");
        assert_eq!(mock_transport.call_count.load(Ordering::SeqCst), 1);

        // At now + 3550s (50s before expiry): inside 60s window! Triggers refresh!
        mock_transport.scripted_body = serde_json::json!({
            "access_token": "refreshed_session_token",
            "token_type": "Bearer",
            "expires_in": 3600
        })
        .to_string();

        let token3 = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now + 3550)
            .await
            .expect("token refresh failed");
        assert_eq!(token3.expose_token(), "refreshed_session_token");
        assert_eq!(mock_transport.call_count.load(Ordering::SeqCst), 2); // Incremented!

        // Headers now emit refreshed token
        let headers = auth.headers_at(now + 3550).expect("headers failed");
        assert_eq!(
            headers.authorization_value(),
            "Bearer refreshed_session_token"
        );
    });
}

#[test]
fn test_zero_secret_leaks_in_debug_and_logs() {
    let now = 1700000000;
    let canary_oidc = create_test_jwt(now + 3600, now, "https://sts.canary.example", "canary_user");
    let canary_session = "CANARY_SNOWFLAKE_SECRET_SESSION_TOKEN_123456789";

    let mut auth = WorkloadIdentityAuth::new(
        "canary_account",
        "canary_user",
        OidcTokenSource::env_var("CANARY_OIDC_ENV"),
        Some("https://canary_account.snowflakecomputing.com/oauth/token-request".to_string()),
        Some("session:role-any".to_string()),
        None,
        Some(60),
    )
    .expect("auth init failed");

    let session_token = franken_snowflake_auth::SnowflakeSessionToken::new(
        canary_session,
        "Bearer",
        now,
        now + 3600,
        Some("session:role-any".to_string()),
    )
    .expect("session token init failed");

    auth = auth.with_cached_session_token(session_token);

    // 1. Debug impl must never leak raw session token or OIDC assertion
    let debug_repr = format!("{auth:?}");
    assert!(
        !debug_repr.contains(canary_session),
        "Debug leaked session token!"
    );
    assert!(
        !debug_repr.contains(&canary_oidc),
        "Debug leaked OIDC assertion!"
    );
    assert!(debug_repr.contains("[REDACTED]"));

    // 2. Display impl must never leak
    let display_repr = format!("{auth}");
    assert!(
        !display_repr.contains(canary_session),
        "Display leaked session token!"
    );
    assert!(
        !display_repr.contains(&canary_oidc),
        "Display leaked OIDC assertion!"
    );

    // 3. Structured AuthLogLine must never leak
    let log_line = auth.log_line("token_exchanged", "successfully exchanged OIDC assertion");
    let json_log = serde_json::to_string(&log_line).expect("serialization failed");
    assert!(
        !json_log.contains(canary_session),
        "Log line leaked session token!"
    );
    assert!(
        !json_log.contains(&canary_oidc),
        "Log line leaked OIDC assertion!"
    );
    assert!(json_log.contains("\"lane\":\"workload_identity_federation\""));
}

#[test]
fn test_oidc_token_file_source() {
    let temp_dir = tempfile::tempdir().expect("tempdir failed");
    let token_file = temp_dir.path().join("sa_token.jwt");

    let now = 1700000000;
    let jwt_content = create_test_jwt(now + 3600, now, "https://k8s.local", "k8s_sa");
    std::fs::write(&token_file, &jwt_content).expect("write file failed");

    let source = OidcTokenSource::file(token_file.to_str().unwrap());
    assert!(source.credential_handle().starts_with("cred_file_"));
    assert!(
        !source
            .credential_handle()
            .contains(token_file.to_string_lossy().as_ref())
    );

    let resolver = ProcessSecretResolver;
    let secret = source.resolve(&resolver).expect("file resolution failed");
    assert_eq!(secret, SecretValue::new(jwt_content).unwrap());

    // Non-existent file
    let missing_source = OidcTokenSource::file("/nonexistent/path/to/token.jwt");
    let err = missing_source.resolve(&resolver).unwrap_err();
    assert_eq!(err.stable_code(), "FSNOW-2003");
}

#[test]
fn test_profile_validation_offline() {
    let profile = AuthProfile::documented_workload_identity(
        WifProvider::Oidc,
        OidcTokenSource::env_var("TEST_WIF_TOKEN"),
        None,
    );
    assert_eq!(profile.lane(), AuthLane::WorkloadIdentityFederation);

    let mut resolver = StaticSecretResolver::default();
    let statuses = profile.validate_offline(&resolver);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].presence, SecretPresence::Missing);

    resolver.secret = Some("present".to_string());
    let statuses2 = profile.validate_offline(&resolver);
    assert_eq!(statuses2.len(), 1);
    assert_eq!(statuses2[0].presence, SecretPresence::Present);
}

#[test]
fn test_token_response_parsing_error() {
    let now = 1700000000;
    let error_body = serde_json::json!({
        "error": "invalid_grant",
        "error_description": "The provided assertion has an invalid audience."
    })
    .to_string();

    let result = parse_rfc7523_token_response(400, error_body.as_bytes(), now);
    match result {
        Err(AuthError::OidcTokenExchangeFailed {
            status_code,
            reason,
        }) => {
            assert_eq!(status_code, 400);
            assert!(reason.contains("The provided assertion has an invalid audience"));
        }
        other => panic!("expected OidcTokenExchangeFailed, got {other:?}"),
    }
}

#[test]
fn test_token_exchange_http_error_handling() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime build failed");

    runtime.block_on(async {
        let cx = asupersync::Cx::current().expect("ambient cx required");
        let now = 1700000000;
        let test_jwt = create_test_jwt(now + 3600, now, "https://issuer.example.com", "sub1");
        let resolver = StaticSecretResolver {
            secret: Some(test_jwt),
        };

        let mock_transport = MockOidcHttpExchanger::new_error(
            401,
            "unauthorized_client",
            "Client not authorized for federated exchange",
        );

        let mut auth = WorkloadIdentityAuth::new(
            "test_account",
            "test_user",
            OidcTokenSource::env_var("TEST_OIDC"),
            Some("https://test_account.snowflakecomputing.com/oauth/token-request".to_string()),
            None,
            None,
            Some(60),
        )
        .expect("auth init failed");

        let err = auth
            .token_for_poll_at(&cx, &mock_transport, &resolver, now)
            .await
            .unwrap_err();

        match err {
            AuthError::OidcTokenExchangeFailed {
                status_code,
                reason,
            } => {
                assert_eq!(status_code, 401);
                assert!(reason.contains("Client not authorized"));
            }
            other => panic!("expected OidcTokenExchangeFailed, got {other:?}"),
        }
    });
}

/// Reality-check bead C7a: the token URL came from an env handle verbatim, so
/// the OIDC assertion could be sent over cleartext to any host.
#[test]
fn test_cleartext_token_endpoint_is_refused() {
    for url in [
        "http://evil.example/oauth/token-request",
        "ftp://x/y",
        "evil.example/token",
    ] {
        let result = WorkloadIdentityAuth::new(
            "myaccount",
            "myuser",
            OidcTokenSource::env_var("MY_OIDC_TOKEN"),
            Some(url.to_string()),
            None,
            None,
            None,
        );
        match result {
            Err(AuthError::OidcTokenExchangeFailed { reason, .. }) => {
                assert!(reason.contains("https"), "{url}: {reason}");
            }
            other => panic!("{url}: expected a refusal, got {:?}", other.map(|_| ())),
        }
    }
    // An http:// account (the default endpoint derives from it) is refused too.
    assert!(
        WorkloadIdentityAuth::new(
            "http://myaccount.snowflakecomputing.com",
            "myuser",
            OidcTokenSource::env_var("MY_OIDC_TOKEN"),
            None,
            None,
            None,
            None,
        )
        .is_err()
    );
    // The documented https default still constructs.
    assert!(
        WorkloadIdentityAuth::new(
            "myaccount",
            "myuser",
            OidcTokenSource::env_var("MY_OIDC_TOKEN"),
            None,
            None,
            None,
            None,
        )
        .is_ok()
    );
}

#[test]
fn documented_wif_header_goldens_for_all_four_providers() {
    use franken_snowflake_auth::{
        AZURE_WIF_DEFAULT_RESOURCE, DocumentedWifAuth, SNOWFLAKE_WIF_AUDIENCE,
        WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE, WifProvider, build_wif_auth_headers,
        redact_with_policy,
    };

    let cases = [
        (
            "aws",
            WifProvider::Aws,
            "AWS",
            Some(SNOWFLAKE_WIF_AUDIENCE),
            "aws_sts_token_abc",
        ),
        (
            "azure",
            WifProvider::Azure,
            "AZURE",
            Some(AZURE_WIF_DEFAULT_RESOURCE),
            "azure_msi_token_xyz",
        ),
        (
            "gcp",
            WifProvider::Gcp,
            "GCP",
            Some(SNOWFLAKE_WIF_AUDIENCE),
            "gcp_id_token_123",
        ),
        ("oidc", WifProvider::Oidc, "OIDC", None, "k8s_sa_token_789"),
    ];

    for (raw_name, expected_provider, wire_prefix, expected_aud, token) in cases {
        let parsed = WifProvider::parse(raw_name).expect("valid provider");
        assert_eq!(parsed, expected_provider);
        assert_eq!(parsed.as_wire_prefix(), wire_prefix);
        assert_eq!(parsed.expected_audience_or_resource(), expected_aud);

        let headers = build_wif_auth_headers(parsed, token).expect("valid WIF headers");
        assert_eq!(headers.authorization_header_name(), "Authorization");
        assert_eq!(
            headers.authorization_value(),
            format!("Bearer WIF.{wire_prefix}.{token}")
        );
        assert_eq!(
            headers.token_type_header_name(),
            "X-Snowflake-Authorization-Token-Type"
        );
        assert_eq!(
            headers.token_type_value(),
            WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE
        );

        // Secret redaction covers `WIF.<PROVIDER>.<token>` even for opaque non-JWT tokens.
        let diagnostic = format!("sent header {}", headers.authorization_value());
        let redacted = redact_with_policy(&diagnostic, &[]);
        assert!(
            !redacted.contains(token),
            "raw WIF token leaked in redacted string: {redacted}"
        );

        let mut auth = DocumentedWifAuth::new(
            parsed,
            OidcTokenSource::env_var("TEST_WIF_PROVIDER_TOKEN"),
            Some(60),
        );
        let provider_jwt = create_test_jwt(
            1_700_003_600,
            1_700_000_000,
            "https://provider.example.invalid",
            "workload",
        );
        let resolver = StaticSecretResolver {
            secret: Some(provider_jwt.clone()),
        };
        let derived = auth
            .headers_with_resolver_at(&resolver, 1_700_000_000)
            .expect("headers derived without token exchange");
        assert_eq!(
            derived.authorization_value(),
            format!("Bearer WIF.{wire_prefix}.{provider_jwt}")
        );
        assert_eq!(
            derived.token_type_value(),
            WORKLOAD_IDENTITY_FEDERATION_TOKEN_TYPE
        );
        let debug_text = format!("{auth:?}");
        assert!(!debug_text.contains(token));
        assert!(!debug_text.contains(&provider_jwt));
        assert!(debug_text.contains("[REDACTED]"));
    }
}

#[test]
fn documented_wif_refreshes_before_jwt_expiry_and_reacquires_on_401() {
    use franken_snowflake_auth::{DocumentedWifAuth, ReauthDecision, WifProvider};

    let now = 1_700_000_000;
    let first_jwt = create_test_jwt(now + 120, now, "https://sts.amazonaws.com", "role-a");
    let second_jwt = create_test_jwt(now + 600, now + 70, "https://sts.amazonaws.com", "role-a");

    let mut auth = DocumentedWifAuth::new(
        WifProvider::Aws,
        OidcTokenSource::env_var("AWS_WEB_IDENTITY_TOKEN"),
        Some(60),
    );
    let resolver_first = StaticSecretResolver {
        secret: Some(first_jwt.clone()),
    };
    let h1 = auth
        .headers_with_resolver_at(&resolver_first, now)
        .expect("initial WIF header");
    assert_eq!(
        h1.authorization_value(),
        format!("Bearer WIF.AWS.{first_jwt}")
    );

    // At now + 30 (90s remaining > 60s refresh window), cached token is kept even if resolver has second_jwt.
    let resolver_second = StaticSecretResolver {
        secret: Some(second_jwt.clone()),
    };
    let h_cached = auth
        .headers_with_resolver_at(&resolver_second, now + 30)
        .expect("cached WIF header");
    assert_eq!(
        h_cached.authorization_value(),
        format!("Bearer WIF.AWS.{first_jwt}")
    );

    // At now + 70 (50s remaining <= 60s refresh window), provider token is re-acquired automatically.
    let h_refreshed = auth
        .headers_with_resolver_at(&resolver_second, now + 70)
        .expect("refreshed WIF header");
    assert_eq!(
        h_refreshed.authorization_value(),
        format!("Bearer WIF.AWS.{second_jwt}")
    );

    // Simulate a 401 mid-poll when using a file-backed OIDC token source.
    let dir = tempfile::tempdir().expect("tempdir");
    let token_path = dir.path().join("projected-token");
    std::fs::write(&token_path, &first_jwt).expect("write first token");
    let profile = AuthProfile::documented_workload_identity(
        WifProvider::Oidc,
        OidcTokenSource::file(token_path.to_string_lossy().into_owned()),
        Some(60),
    );
    let mut file_auth = profile
        .resolve(&ProcessSecretResolver, "account", "user")
        .expect("normal profile resolves direct WIF");
    assert!(matches!(
        &file_auth,
        AuthMechanism::DocumentedWorkloadIdentity(_)
    ));
    let initial = file_auth.headers_at(now).expect("file token initial");
    assert_eq!(
        initial.authorization_value(),
        format!("Bearer WIF.OIDC.{first_jwt}")
    );

    // Normal AuthMechanism headers use ProcessSecretResolver and observe file
    // rotation before expiry without reinitializing the profile or runtime.
    std::fs::write(&token_path, &second_jwt).expect("write rotated token");
    assert_eq!(
        file_auth
            .headers_at(now + 30)
            .expect("still cached")
            .authorization_value(),
        format!("Bearer WIF.OIDC.{first_jwt}")
    );
    assert_eq!(
        file_auth
            .headers_at(now + 70)
            .expect("rotated before expiry")
            .authorization_value(),
        format!("Bearer WIF.OIDC.{second_jwt}")
    );

    // A 401 bypasses a still-valid cached token and reads the replacement once.
    let third_jwt = create_test_jwt(now + 900, now + 71, "https://issuer.invalid", "rotated");
    std::fs::write(&token_path, &third_jwt).expect("write replacement after rejection");
    let decision = file_auth.on_unauthorized_mid_poll(now + 71);
    assert!(
        matches!(decision, ReauthDecision::ResignJwt { .. }),
        "expected ResignJwt after 401 re-acquisition, got {decision:?}"
    );
    let after_401 = file_auth
        .headers_at(now + 71)
        .expect("file token after 401");
    assert_eq!(
        after_401.authorization_value(),
        format!("Bearer WIF.OIDC.{third_jwt}")
    );
    assert_eq!(
        file_auth.lifetime().expires_at_unix_seconds,
        Some(now + 900)
    );
    assert_eq!(file_auth.lifetime().max_validity_seconds, None);
}

struct CountingWifResolver {
    secret: std::cell::RefCell<String>,
    reads: AtomicUsize,
}

impl CountingWifResolver {
    fn new(secret: String) -> Self {
        Self {
            secret: std::cell::RefCell::new(secret),
            reads: AtomicUsize::new(0),
        }
    }

    fn read(&self) -> Result<SecretValue, AuthError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        SecretValue::new(self.secret.borrow().clone())
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl SecretResolver for CountingWifResolver {
    fn env_var_present(&self, _name: &str) -> bool {
        !self.secret.borrow().is_empty()
    }

    fn read_env_secret(&self, _name: &str) -> Result<SecretValue, AuthError> {
        self.read()
    }

    fn read_provider_secret(&self, _handle: &str) -> Result<SecretValue, AuthError> {
        self.read()
    }
}

#[test]
fn normal_profiles_resolve_documented_wif_for_every_provider_and_handle_kind() {
    let now = 1_800_000_000;
    let jwt = create_test_jwt(now + 600, now, "https://issuer.invalid", "identity-canary");
    for provider in [
        WifProvider::Aws,
        WifProvider::Azure,
        WifProvider::Gcp,
        WifProvider::Oidc,
    ] {
        for source in [
            OidcTokenSource::env_var("PRIVATE_WIF_SOURCE_NAME"),
            OidcTokenSource::secret_provider("vault://private/workload-identity"),
        ] {
            let resolver = CountingWifResolver::new(jwt.clone());
            let profile = AuthProfile::documented_workload_identity(provider, source, Some(60));
            assert_eq!(profile.lane(), AuthLane::WorkloadIdentityFederation);
            let statuses = profile.validate_offline(&resolver);
            assert_eq!(statuses.len(), 1);
            assert_eq!(
                resolver.read_count(),
                0,
                "offline validation does not read a token"
            );

            let mut mechanism = profile
                .resolve(&resolver, "account", "user")
                .expect("normal direct-token resolution");
            assert_eq!(
                resolver.read_count(),
                0,
                "resolve performs no token exchange"
            );
            let AuthMechanism::DocumentedWorkloadIdentity(auth) = &mut mechanism else {
                panic!("normal WIF profile resolved an experimental exchange mechanism");
            };
            let headers = auth
                .headers_with_resolver_at(&resolver, now)
                .expect("provider-issued token header");
            assert_eq!(resolver.read_count(), 1);
            assert_eq!(
                headers.authorization_value(),
                format!("Bearer WIF.{}.{jwt}", provider.as_wire_prefix())
            );
            assert_eq!(headers.token_type_value(), "WORKLOAD_IDENTITY_FEDERATION");
            let lifetime = mechanism.lifetime();
            assert_eq!(lifetime.issued_at_unix_seconds, Some(now));
            assert_eq!(lifetime.expires_at_unix_seconds, Some(now + 600));
            assert_eq!(lifetime.expected_validity_seconds, Some(600));
            assert_eq!(lifetime.max_validity_seconds, None);
            assert!(lifetime.doctor_warning_at(now + 550).is_some());

            let diagnostic = format!(
                "{profile:?} {mechanism:?} {} {}",
                serde_json::to_string(&profile).expect("safe profile serialization"),
                serde_json::to_string(&statuses).expect("safe source status")
            );
            for secret in [
                jwt.as_str(),
                "identity-canary",
                "PRIVATE_WIF_SOURCE_NAME",
                "vault://private/workload-identity",
            ] {
                assert!(
                    !diagnostic.contains(secret),
                    "credential diagnostic leaked protected material"
                );
            }
        }
    }
}

#[test]
fn legacy_workload_identity_profiles_refuse_without_reading_credentials() {
    let resolver = CountingWifResolver::new("this must never be read".to_owned());
    let profile = AuthProfile::WorkloadIdentityFederation {
        token_source: OidcTokenSource::env_var("LEGACY_OIDC_SOURCE"),
        token_url: Some("https://untrusted.invalid/token".to_owned()),
        scope: Some("legacy-scope".to_owned()),
        client_id: Some("legacy-client".to_owned()),
        refresh_before_expiry_seconds: Some(60),
    };
    let error = profile
        .resolve(&resolver, "account", "user")
        .expect_err("RFC 7523 must not be a normal Snowflake auth lane");
    assert_eq!(error, AuthError::WorkloadIdentityTokenExchangeUnsupported);
    assert_eq!(error.stable_code(), "FSNOW-2002");
    assert_eq!(resolver.read_count(), 0);
    assert!(!error.to_string().contains("untrusted.invalid"));
}

#[test]
fn documented_wif_offline_file_diagnostics_are_opaque_and_presence_only() {
    let directory = tempfile::tempdir().expect("token directory");
    let path = directory.path().join("private-projected-identity");
    std::fs::write(&path, b"not a JWT; offline validation must not decode this")
        .expect("write credential fixture");
    let source = OidcTokenSource::file(path.to_string_lossy().into_owned());
    let profile =
        AuthProfile::documented_workload_identity(WifProvider::Oidc, source.clone(), None);
    let resolver = CountingWifResolver::new("unused-secret".to_owned());
    let statuses = profile.validate_offline(&resolver);
    assert_eq!(statuses[0].source_kind, SecretSourceKind::File);
    assert_eq!(statuses[0].presence, SecretPresence::Present);
    assert!(statuses[0].credential_handle.starts_with("cred_file_"));
    assert_eq!(resolver.read_count(), 0);
    let diagnostic = format!(
        "{source} {source:?} {profile:?} {} {}",
        serde_json::to_string(&profile).expect("profile diagnostic"),
        serde_json::to_string(&statuses).expect("presence diagnostic")
    );
    assert!(!diagnostic.contains(path.to_string_lossy().as_ref()));
    assert!(!diagnostic.contains("not a JWT"));
    assert!(!diagnostic.contains("unused-secret"));

    let missing = OidcTokenSource::file(
        directory
            .path()
            .join("missing-identity")
            .to_string_lossy()
            .into_owned(),
    );
    let error = missing.resolve(&resolver).expect_err("missing file");
    let diagnostic = format!("{error} {error:?}");
    assert!(!diagnostic.contains("missing-identity"));
    assert!(diagnostic.contains("cred_file_"));

    let absent_env = OidcTokenSource::env_var("PRIVATE_MISSING_WIF_ENV");
    let error = absent_env
        .resolve(&StaticSecretResolver::default())
        .expect_err("missing env source");
    let diagnostic = format!("{error} {error:?}");
    assert!(!diagnostic.contains("PRIVATE_MISSING_WIF_ENV"));
    assert!(diagnostic.contains("cred_env_"));

    let provider = OidcTokenSource::secret_provider("vault://private/workload-identity");
    let error = provider
        .resolve(&ProcessSecretResolver)
        .expect_err("no external provider installed");
    let diagnostic = format!("{error} {error:?}");
    assert!(!diagnostic.contains("vault://private/workload-identity"));
    assert!(diagnostic.contains("cred_provider_"));
}

#[test]
fn documented_wif_refuses_malformed_or_expired_assertions_without_echoing_claims() {
    let now = 1_800_000_000;
    let valid = create_test_jwt(
        now + 600,
        now,
        "private-issuer-canary",
        "private-subject-canary",
    );
    let parts: Vec<&str> = valid.split('.').collect();
    let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let malformed_claims =
        URL_SAFE_NO_PAD.encode(br#"{"exp":"private-exp-canary","sub":"private-subject-canary"}"#);
    let cases = [
        ("not_a_jwt".to_owned(), "FSNOW-2003"),
        (format!("{}.{}", parts[0], parts[1]), "FSNOW-2003"),
        (format!(".{}.{}", parts[1], parts[2]), "FSNOW-2003"),
        (format!("{}..{}", parts[0], parts[2]), "FSNOW-2003"),
        (format!("{}.{}.", parts[0], parts[1]), "FSNOW-2003"),
        (format!("{}.{}.invalid!", parts[0], parts[1]), "FSNOW-2003"),
        (
            format!("{none_header}.{}.{}", parts[1], parts[2]),
            "FSNOW-2003",
        ),
        (
            format!("{}.{malformed_claims}.{}", parts[0], parts[2]),
            "FSNOW-2003",
        ),
        (format!("WIF.OIDC.{valid}"), "FSNOW-2003"),
        (format!("{valid}\r\nInjected: value"), "FSNOW-2003"),
        (
            create_test_jwt(
                now,
                now - 600,
                "private-issuer-canary",
                "private-subject-canary",
            ),
            "FSNOW-2004",
        ),
    ];
    for provider in [
        WifProvider::Aws,
        WifProvider::Azure,
        WifProvider::Gcp,
        WifProvider::Oidc,
    ] {
        for (assertion, code) in &cases {
            let resolver = CountingWifResolver::new(assertion.clone());
            let mut auth =
                DocumentedWifAuth::new(provider, OidcTokenSource::env_var("WIF_ASSERTION"), None);
            let error = auth
                .headers_with_resolver_at(&resolver, now)
                .expect_err("invalid assertion must not produce request headers");
            assert_eq!(error.stable_code(), *code);
            assert_eq!(resolver.read_count(), 1);
            assert_eq!(auth.lifetime().expires_at_unix_seconds, None);
            let diagnostic = format!("{error} {error:?} {auth:?}");
            for secret in [
                assertion.as_str(),
                "private-issuer-canary",
                "private-subject-canary",
                "private-exp-canary",
            ] {
                assert!(
                    !diagnostic.contains(secret),
                    "assertion leaked in a refusal"
                );
            }
        }
    }
}

#[test]
fn documented_wif_refresh_failure_clears_cache_and_each_401_reads_once() {
    let now = 1_800_000_000;
    let first = create_test_jwt(now + 600, now, "https://issuer.invalid", "first");
    let second = create_test_jwt(now + 900, now + 1, "https://issuer.invalid", "second");
    let resolver = CountingWifResolver::new(first.clone());
    let mut auth = DocumentedWifAuth::new(
        WifProvider::Oidc,
        OidcTokenSource::secret_provider("vault://workload"),
        Some(60),
    );
    auth.headers_with_resolver_at(&resolver, now)
        .expect("initial header");
    assert_eq!(resolver.read_count(), 1);
    *resolver.secret.borrow_mut() = second.clone();
    let decision = auth.on_unauthorized_with_resolver_at(&resolver, now + 1);
    assert!(matches!(decision, ReauthDecision::ResignJwt { .. }));
    assert_eq!(resolver.read_count(), 2, "one re-acquisition per callback");
    assert_eq!(
        auth.headers_with_resolver_at(&resolver, now + 1)
            .expect("replacement header")
            .authorization_value(),
        format!("Bearer WIF.OIDC.{second}")
    );
    assert_eq!(resolver.read_count(), 2, "replacement is cached");

    *resolver.secret.borrow_mut() = "private-invalid-replacement".to_owned();
    let decision = auth.on_unauthorized_with_resolver_at(&resolver, now + 2);
    assert!(matches!(decision, ReauthDecision::ReauthRequired { .. }));
    assert_eq!(
        resolver.read_count(),
        3,
        "failed refresh is not retried internally"
    );
    assert!(!format!("{decision:?}").contains("private-invalid-replacement"));
    assert_eq!(auth.lifetime().expires_at_unix_seconds, None);
    assert!(
        auth.headers_with_resolver_at(&resolver, now + 3).is_err(),
        "a rejected replacement must not restore the previously valid token"
    );
    assert_eq!(resolver.read_count(), 4);
}

#[test]
fn documented_wif_401_reuses_a_near_expiry_replacement_once_but_never_sends_it_expired() {
    let now = 1_800_000_000;
    let initial = create_test_jwt(now + 600, now, "https://issuer.invalid", "initial");
    let replacement = create_test_jwt(now + 30, now, "https://issuer.invalid", "near-expiry");
    let resolver = CountingWifResolver::new(initial);
    let mut auth = DocumentedWifAuth::new(
        WifProvider::Oidc,
        OidcTokenSource::secret_provider("vault://workload"),
        Some(60),
    );
    auth.headers_with_resolver_at(&resolver, now)
        .expect("initial credential");
    *resolver.secret.borrow_mut() = replacement.clone();

    assert!(matches!(
        auth.on_unauthorized_with_resolver_at(&resolver, now + 1),
        ReauthDecision::ResignJwt { .. }
    ));
    assert_eq!(resolver.read_count(), 2);
    assert_eq!(
        auth.headers_with_resolver_at(&resolver, now + 1)
            .expect("valid replacement for the HTTP retry")
            .authorization_value(),
        format!("Bearer WIF.OIDC.{replacement}")
    );
    assert_eq!(
        resolver.read_count(),
        2,
        "retry header does not re-read a near-expiry token"
    );

    auth.headers_with_resolver_at(&resolver, now + 2)
        .expect("next request retains ordinary pre-expiry refresh");
    assert_eq!(resolver.read_count(), 3);
    assert!(matches!(
        auth.on_unauthorized_with_resolver_at(&resolver, now + 29),
        ReauthDecision::ResignJwt { .. }
    ));
    assert_eq!(resolver.read_count(), 4);
    let error = auth
        .headers_with_resolver_at(&resolver, now + 30)
        .expect_err("an attestation that expired before the retry cannot be sent");
    assert_eq!(error.stable_code(), "FSNOW-2004");
    assert_eq!(
        resolver.read_count(),
        4,
        "one source read for the failed HTTP retry"
    );
    assert_eq!(auth.lifetime().expires_at_unix_seconds, None);
}

#[test]
fn documented_wif_large_refresh_window_cannot_wrap_and_disable_refresh() {
    let now = 1_800_000_000;
    let first = create_test_jwt(now + 120, now, "https://issuer.invalid", "first");
    let second = create_test_jwt(now + 600, now + 1, "https://issuer.invalid", "second");
    let resolver = CountingWifResolver::new(first);
    let mut auth = DocumentedWifAuth::new(
        WifProvider::Oidc,
        OidcTokenSource::env_var("WIF_ASSERTION"),
        Some(u64::MAX),
    );
    auth.headers_with_resolver_at(&resolver, now)
        .expect("initial header");
    *resolver.secret.borrow_mut() = second.clone();
    assert_eq!(
        auth.headers_with_resolver_at(&resolver, now + 1)
            .expect("refreshed header")
            .authorization_value(),
        format!("Bearer WIF.OIDC.{second}")
    );
    assert_eq!(resolver.read_count(), 2);
}

#[test]
fn documented_wif_source_bounds_and_misconfigured_handles_never_expose_tokens() {
    let directory = tempfile::tempdir().expect("token directory");
    let path = directory.path().join("oversized-token");
    std::fs::write(&path, vec![b'x'; 64 * 1024 + 1]).expect("oversized credential fixture");
    let source = OidcTokenSource::file(path.to_string_lossy().into_owned());
    let error = source
        .resolve(&ProcessSecretResolver)
        .expect_err("bounded source read");
    assert_eq!(error.stable_code(), "FSNOW-2003");
    assert!(!format!("{error:?}").contains(path.to_string_lossy().as_ref()));

    let now = 1_800_000_000;
    let token = create_test_jwt(now + 600, now, "https://issuer.invalid", "identity-canary");
    let source = OidcTokenSource::env_var(token.clone());
    let profile = AuthProfile::documented_workload_identity(WifProvider::Oidc, source, None);
    let resolver = CountingWifResolver::new("unread".to_owned());
    let error = profile
        .resolve(&resolver, "account", "user")
        .expect_err("a raw credential is not a source handle");
    assert_eq!(error.stable_code(), "FSNOW-2002");
    assert_eq!(resolver.read_count(), 0);
    let provider_error = WifProvider::parse(&token).expect_err("a token is not a provider name");
    let diagnostic = format!(
        "{error:?} {provider_error:?} {profile:?} {}",
        serde_json::to_string(&profile).expect("safe invalid-source diagnostic")
    );
    assert!(!diagnostic.contains(&token));
    assert!(!diagnostic.contains("identity-canary"));
}
