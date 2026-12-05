use async_trait::async_trait;
use base64::Engine as _;
use ferrum_edge::_test_support::{
    introspection_cached_window_status_for_test, request_credential_deadline_at,
};
use ferrum_edge::ConsumerIndex;
use ferrum_edge::config::PoolConfig;
use ferrum_edge::config::types::AuthMode;
use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, PluginResult, RequestContext, key_auth::KeyAuth,
    oauth2_introspection::Oauth2Introspection, priority,
};
use ferrum_edge::proxy::run_authentication_phase;
use futures_util::future::join_all;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::plugin_utils::{
    assert_continue, assert_no_effective_credential_deadline, assert_reject_body,
    context_with_materialized_raw_header, create_test_consumer,
};
use ferrum_edge::time_compat::UtcTimestamp;

struct InvalidSecondaryAuth;

#[test]
fn oauth2_custom_header_locations_are_registered_as_credentials() {
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"},
                "from_headers": [{"name": "X-Opaque-Token"}]
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    assert_eq!(plugin.request_headers_to_redact(), &["x-opaque-token"]);
}

#[test]
fn oauth2_marks_forwarded_custom_query_locations_for_opa_redaction() {
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"},
                "from_params": ["opaque_sso_token"],
                "forward_original_token": true
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.query_params.insert(
        "opaque_sso_token".to_string(),
        "forwarded-opaque-token".to_string(),
    );

    plugin.mark_query_credentials_for_redaction(&mut ctx);

    assert_eq!(
        ctx.metadata
            .get("auth.query_credential_param.opaque_sso_token")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.query_params.get("opaque_sso_token").map(String::as_str),
        Some("forwarded-opaque-token"),
        "OPA redaction markers must not change backend forwarding semantics"
    );
}

#[async_trait]
impl Plugin for InvalidSecondaryAuth {
    fn name(&self) -> &str {
        "invalid_secondary_auth"
    }

    fn is_auth_plugin(&self) -> bool {
        true
    }

    async fn authenticate(
        &self,
        _ctx: &mut RequestContext,
        _consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 401,
            body: r#"{"error":"Invalid secondary credential"}"#.to_string(),
            headers: HashMap::new(),
        }
    }
}

fn make_ctx(token: &str) -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    ctx
}

fn config(endpoint: &str) -> serde_json::Value {
    json!({
        "providers": [{
            "introspection_endpoint": endpoint,
            "client_auth": {"method": "none"}
        }]
    })
}

fn config_with_client_auth(endpoint: &str, method: &str) -> serde_json::Value {
    json!({
        "providers": [{
            "introspection_endpoint": endpoint,
            "client_auth": {
                "method": method,
                "client_id": "cid",
                "client_secret": "shhh",
                "private_key_pem": "not-a-real-pem"
            }
        }]
    })
}

fn discovery_config_with_client_auth(discovery_url: &str, method: &str) -> serde_json::Value {
    json!({
        "providers": [{
            "discovery_url": discovery_url,
            "client_auth": {
                "method": method,
                "client_id": "cid",
                "client_secret": "shhh"
            }
        }]
    })
}

fn assert_bearer_reject(result: PluginResult, status: u16, error: &str) {
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, status);
            let challenge = headers
                .iter()
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("www-authenticate")
                        .then_some(value.as_str())
                })
                .expect("Bearer rejection must include a challenge");
            assert_eq!(challenge, format!(r#"Bearer error="{error}""#));
        }
        other => panic!("expected rejection, got {other:?}"),
    }
}

fn assert_plain_reject(result: PluginResult, status: u16) {
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, status);
            assert!(
                headers
                    .keys()
                    .all(|name| !name.eq_ignore_ascii_case("www-authenticate"))
            );
        }
        other => panic!("expected rejection, got {other:?}"),
    }
}

#[test]
fn new_rejects_empty_providers() {
    assert!(
        Oauth2Introspection::new(&json!({"providers": []}), PluginHttpClient::default()).is_err()
    );
}

#[test]
fn new_rejects_unbounded_and_impossible_cache_budgets() {
    let endpoint = "http://127.0.0.1:8181/introspect";
    let million_entries = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "max_cache_entries": 1_000_000
            }]
        }),
        PluginHttpClient::default(),
    )
    .err()
    .expect("one million cache entries must exceed the hard maximum");
    assert!(million_entries.contains("max_cache_entries"));
    assert!(million_entries.contains("between 100 and 100000"));

    let impossible_total = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "max_cache_entries": 100_000,
                "max_cache_entry_bytes": 65_536,
                "max_cache_total_bytes": 1_048_576
            }]
        }),
        PluginHttpClient::default(),
    )
    .err()
    .expect("a total budget below the cache's minimum footprint must fail");
    assert!(impossible_total.contains("max_cache_total_bytes"));
    assert!(impossible_total.contains("must be at least"));
}

#[test]
fn new_rejects_credentialed_client_auth_for_remote_http_endpoint() {
    // The invalid private-key PEM is intentional: private_key_jwt must fail on
    // the plaintext remote endpoint before any secret material is parsed.
    for method in [
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
    ] {
        let err = Oauth2Introspection::new(
            &config_with_client_auth("http://idp.internal/introspect", method),
            PluginHttpClient::default(),
        )
        .err()
        .expect("remote http endpoint should reject credentialed auth");
        assert!(
            err.contains("requires an https"),
            "method {method} produced unexpected error: {err}"
        );
    }
}

#[test]
fn new_accepts_credentialed_client_auth_for_remote_https_endpoint() {
    for method in ["client_secret_basic", "client_secret_post"] {
        assert!(
            Oauth2Introspection::new(
                &config_with_client_auth("https://idp.internal/introspect", method),
                PluginHttpClient::default(),
            )
            .is_ok(),
            "method {method} should accept remote https endpoint"
        );
    }
}

/// Issue #7275: plugin config is never environment-expanded, so a
/// `client_secret` written as `${NAME}` would be sent to the provider verbatim
/// and every introspection would fail. Admission refuses it for both secret
/// methods, without echoing the value, and still admits ordinary secret text
/// that merely contains `${`.
#[test]
fn new_rejects_env_placeholder_client_secret() {
    for method in ["client_secret_basic", "client_secret_post"] {
        for secret in [
            "${INTROSPECTION_CLIENT_SECRET}",
            "prefix-${CLIENT_SECRET}-suffix",
        ] {
            let mut config = config_with_client_auth("https://idp.internal/introspect", method);
            config["providers"][0]["client_auth"]["client_secret"] = json!(secret);
            let err = match Oauth2Introspection::new(&config, PluginHttpClient::default()) {
                Ok(_) => {
                    panic!("method {method}: an env placeholder client_secret must be refused")
                }
                Err(err) => err,
            };
            assert_eq!(
                err,
                "oauth2_introspection: `provider[0].client_auth.client_secret` contains an \
                 unresolved `${NAME}` placeholder; plugin config values are literal",
                "method {method} produced an unexpected error"
            );
        }
    }
    for secret in ["literal-${-secret", "${9NOT_A_NAME}-secret"] {
        let mut config =
            config_with_client_auth("https://idp.internal/introspect", "client_secret_basic");
        config["providers"][0]["client_auth"]["client_secret"] = json!(secret);
        assert!(
            Oauth2Introspection::new(&config, PluginHttpClient::default()).is_ok(),
            "ordinary secret text containing `${{` must be admitted"
        );
    }
}

#[test]
fn new_accepts_credentialed_client_auth_for_loopback_http_endpoint() {
    for endpoint in [
        "http://127.0.0.1:9000/introspect",
        "http://127.42.0.9:9000/introspect",
        "http://[::1]:9000/introspect",
    ] {
        assert!(
            Oauth2Introspection::new(
                &config_with_client_auth(endpoint, "client_secret_basic"),
                PluginHttpClient::default(),
            )
            .is_ok(),
            "loopback http endpoint {endpoint} should be accepted"
        );
    }
}

#[test]
fn new_accepts_credentialed_client_auth_with_discovery_url_outside_tokio() {
    assert!(
        Oauth2Introspection::new(
            &discovery_config_with_client_auth(
                "https://issuer.example.com/.well-known/openid-configuration",
                "client_secret_basic",
            ),
            PluginHttpClient::default(),
        )
        .is_ok()
    );
}

#[test]
fn new_rejects_none_client_auth_for_remote_endpoint() {
    let err = match Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": "https://auth.example.com/introspect",
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("remote none auth should reject"),
        Err(err) => err,
    };
    assert!(err.contains("only allowed"));
}

/// URL-normalized loopback spellings (`127.1`, expanded `::1`) are IP literals
/// the parser turns into the address they connect to, so they stay admitted.
#[test]
fn new_accepts_normalized_loopback_ip_spellings_for_credentialed_client_auth() {
    for endpoint in [
        "http://127.1:9000/introspect",
        "http://[0:0:0:0:0:0:0:1]:9000/introspect",
    ] {
        assert!(
            Oauth2Introspection::new(
                &config_with_client_auth(endpoint, "client_secret_basic"),
                PluginHttpClient::default(),
            )
            .is_ok(),
            "{endpoint}"
        );
    }
}

/// Only a loopback IP literal exempts a credentialed `http://` endpoint (the
/// #6659 rule): DNS overrides and the resolver decide where a name connects,
/// so `localhost` and `*.localhost` must not carry a client secret, a signed
/// client assertion, or an unauthenticated introspection call in cleartext.
#[test]
fn new_rejects_cleartext_localhost_names_for_credentialed_and_none_client_auth() {
    for endpoint in [
        "http://localhost:9000/introspect",
        "http://LOCALHOST:9000/introspect",
        "http://api.localhost:9000/introspect",
    ] {
        for method in [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ] {
            let error = Oauth2Introspection::new(
                &config_with_client_auth(endpoint, method),
                PluginHttpClient::default(),
            )
            .err()
            .unwrap_or_else(|| panic!("{method} over {endpoint} must reject"));
            assert!(error.contains("requires an https"), "{error}");
        }
        let error = Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": endpoint,
                    "client_auth": {"method": "none"}
                }]
            }),
            PluginHttpClient::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("none over {endpoint} must reject"));
        assert!(error.contains("only allowed"), "{error}");
    }
}

#[test]
fn new_accepts_none_client_auth_for_loopback_ip_endpoint() {
    assert!(
        Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": "http://127.0.0.1:8080/introspect",
                    "client_auth": {"method": "none"}
                }]
            }),
            PluginHttpClient::default(),
        )
        .is_ok()
    );
}

#[test]
fn new_rejects_none_client_auth_for_local_mdns_endpoint() {
    assert!(
        Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": "http://idp.local/introspect",
                    "client_auth": {"method": "none"}
                }]
            }),
            PluginHttpClient::default(),
        )
        .is_err()
    );
}

#[tokio::test]
async fn active_token_sets_authenticated_identity_when_no_consumer_match() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "scope": "read:data"
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    assert_eq!(plugin.priority(), priority::OAUTH2_INTROSPECTION);
    // Keep token values distinct so each assertion exercises its intended path.
    let mut ctx = make_ctx("active-opaque-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("external-user"));
    assert_eq!(ctx.auth_method, Some("oauth2_introspection"));
}

#[tokio::test]
async fn active_token_with_a_far_future_exp_is_admitted_without_an_effective_deadline() {
    // Issue #5420: an introspection `exp` beyond what this platform's monotonic
    // `Instant` can express describes a valid long-lived grant. It must admit
    // with NO bound rather than with one that has already elapsed. On a
    // `timespec`-backed clock the same `exp` stays representable and publishes
    // an astronomically distant bound instead; both are admissions, and the
    // conversion's unbounded branch itself is proven at an injected clock in
    // `auth_flow_credential_deadline_tests`.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "exp": i64::MAX
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    let mut ctx = make_ctx("far-future-exp-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;

    assert_continue(result);
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("external-user"));
    assert_no_effective_credential_deadline(&ctx);
}

#[tokio::test]
async fn active_token_with_a_representable_exp_still_publishes_a_deadline() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "exp": 9_999_999_999u64
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    let mut ctx = make_ctx("bounded-exp-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;

    assert_continue(result);
    assert!(
        request_credential_deadline_at(&ctx).is_some(),
        "an ordinary introspection expiry must still bound the authenticated stream"
    );
}

#[tokio::test]
async fn active_token_with_blank_identity_does_not_authenticate_principal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "   \t"
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    let mut ctx = make_ctx("blank-identity-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;

    assert_continue(result);
    assert!(ctx.authenticated_identity.is_none());
    assert!(ctx.effective_identity().is_none());
    assert!(ctx.auth_method.is_none());
}

#[tokio::test]
async fn oauth_multi_auth_does_not_commit_blank_principal_side_effects() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "   ",
            "email": "untrusted@example.test"
        })))
        .mount(&server)
        .await;

    let oauth = Arc::new(
        Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": format!("{}/introspect", server.uri()),
                    "client_auth": {"method": "none"},
                    "forward_original_token": false,
                    "claim_headers": {"email": "X-Untrusted-Email"}
                }]
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    );
    let key_auth: Arc<dyn Plugin> =
        Arc::new(KeyAuth::new(&json!({"key_location": "header:X-API-Key"})).unwrap());
    let consumers = [create_test_consumer()];
    let consumer_index = ConsumerIndex::new(&consumers);
    let mut ctx = make_ctx("blank-principal-token");
    ctx.headers
        .insert("x-api-key".to_string(), "test-api-key".to_string());
    let oauth_plugin: Arc<dyn Plugin> = oauth.clone();

    let rejection = run_authentication_phase(
        AuthMode::Multi,
        &[oauth_plugin, key_auth],
        &mut ctx,
        &consumer_index,
    )
    .await;
    assert!(rejection.is_none(), "later key_auth must authenticate");
    assert_eq!(ctx.auth_method, Some("key_auth"));

    let mut headers = ctx.headers.clone();
    assert_continue(oauth.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer blank-principal-token")
    );
    assert!(!headers.contains_key("x-untrusted-email"));
}

#[tokio::test]
async fn inactive_token_rejects_with_401() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    let mut ctx = make_ctx("inactive-opaque-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_bearer_reject(result, 401, "invalid_token");
    assert_bearer_reject(
        plugin
            .authenticate(
                &mut make_ctx("inactive-opaque-token"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        401,
        "invalid_token",
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn separate_plugin_instances_do_not_share_policy_decisions() {
    // Each live policy owns its cache. A token accepted by a permissive instance
    // must be introspected again by a stricter instance sharing the endpoint.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "iss": "https://issuer-a.example",
            "aud": "audience-a"
        })))
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());

    // Permissive provider: no issuer/audience constraints -> accepts and caches.
    let permissive = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Stricter provider: same endpoint + client auth, but enforces a different
    // issuer/audience than the introspection response carries.
    let strict = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "issuer": "https://issuer-b.example",
                "audiences": ["audience-b"]
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let consumers = ConsumerIndex::new(&[]);

    // Permissive provider accepts and populates its positive cache.
    let mut ctx = make_ctx("shared-token");
    assert_continue(permissive.authenticate(&mut ctx, &consumers).await);

    // Stricter provider must re-validate issuer/audience instead of reusing the
    // permissive provider's cached claims, so it rejects with 401.
    let mut ctx = make_ctx("shared-token");
    assert_bearer_reject(
        strict.authenticate(&mut ctx, &consumers).await,
        401,
        "invalid_token",
    );
}

#[tokio::test]
async fn claims_to_headers_and_forward_original_false_strip_authorization() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "email": "user@example.com"
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "forward_original_token": false,
                "claim_headers": {"email": "X-User-Email"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = make_ctx("claims-opaque-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);

    let mut headers = HashMap::from([(
        "authorization".to_string(),
        "Bearer claims-opaque-token".to_string(),
    )]);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert!(!headers.contains_key("authorization"));
    assert_eq!(
        headers.get("x-user-email").map(String::as_str),
        Some("user@example.com")
    );
    assert_eq!(
        ctx.authenticated_identity_header.as_deref(),
        Some("external-user")
    );
}

/// With no display claim configured, a provider identity override also
/// selects the `X-Authenticated-Identity` value instead of the global default.
#[tokio::test]
async fn provider_identity_override_selects_the_default_display_claim() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "global-username",
            "sub": "provider-subject"
        })))
        .mount(&server)
        .await;

    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "consumer_identity_claim": "sub"
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = make_ctx("provider-identity-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert_eq!(
        ctx.authenticated_identity.as_deref(),
        Some("provider-subject")
    );
    assert_eq!(
        ctx.authenticated_identity_header.as_deref(),
        Some("provider-subject")
    );
}

#[tokio::test]
async fn principal_less_introspection_attempt_does_not_mutate_later_key_auth_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "principal": "   ",
            "display_name": "Header Without Principal",
            "email": "unaccepted@example.com"
        })))
        .mount(&server)
        .await;

    let introspection = Arc::new(
        Oauth2Introspection::new(
            &json!({"providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_params": ["access_token"],
                "forward_original_token": false,
                "consumer_identity_claim": "principal",
                "consumer_header_claim": "display_name",
                "claim_headers": {"email": "X-User-Email"}
            }]}),
            PluginHttpClient::default(),
        )
        .expect("valid introspection config"),
    );
    let key_auth = Arc::new(KeyAuth::new(&json!({})).expect("valid key auth config"));
    let auth_plugins: Vec<Arc<dyn Plugin>> = vec![introspection.clone(), key_auth];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.query_params
        .insert("access_token".to_string(), "opaque-token".to_string());
    ctx.headers
        .insert("x-api-key".to_string(), "test-api-key".to_string());

    assert!(
        run_authentication_phase(AuthMode::Multi, &auth_plugins, &mut ctx, &consumer_index,)
            .await
            .is_none()
    );
    assert_eq!(
        ctx.identified_consumer
            .as_ref()
            .map(|consumer| consumer.username.as_str()),
        Some("testuser")
    );
    assert_eq!(ctx.auth_method, Some("key_auth"));
    assert!(ctx.authenticated_identity.is_none());
    assert!(ctx.authenticated_identity_header.is_none());
    assert_eq!(
        ctx.query_params.get("access_token").map(String::as_str),
        Some("opaque-token")
    );
    assert!(
        !ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );
    assert!(
        !ctx.metadata
            .values()
            .any(|value| value == "unaccepted@example.com")
    );

    let mut headers = ctx.headers.clone();
    assert_continue(introspection.before_proxy(&mut ctx, &mut headers).await);
    assert!(!headers.contains_key("x-user-email"));
}

#[tokio::test]
async fn multi_provider_falls_through_to_provider_that_accepts_token() {
    // Two providers share the default Authorization-bearer token location (the
    // common multi-IdP setup). The first provider does not recognize the token
    // (active:false); the second does. Routing must try the second provider
    // instead of rejecting on the first provider's verdict.
    let provider_a = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
        .mount(&provider_a)
        .await;
    let provider_b = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "user-from-b"
        })))
        .mount(&provider_b)
        .await;

    let plugin = Oauth2Introspection::new(
        &json!({
            "allow_provider_fanout": true,
            "providers": [
                {
                    "introspection_endpoint": format!("{}/introspect", provider_a.uri()),
                    "client_auth": {"method": "none"}
                },
                {
                    "introspection_endpoint": format!("{}/introspect", provider_b.uri()),
                    "client_auth": {"method": "none"}
                }
            ]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = make_ctx("token-owned-by-provider-b");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("user-from-b"));
    assert_eq!(ctx.auth_method, Some("oauth2_introspection"));
}

#[tokio::test]
async fn query_param_token_marks_shared_strip_prefix_for_proxy() {
    // forward_original_token=false on a query-param token must mark the param for
    // stripping with the shared `auth.strip_query_param.` prefix the proxy honors.
    // oauth2 previously used a private prefix the proxy ignored, leaking the token
    // to the backend.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_params": ["access_token"],
                "forward_original_token": false
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.query_params
        .insert("access_token".to_string(), "qp-opaque-token".to_string());
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert!(
        ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );
    assert!(!ctx.query_params.contains_key("access_token"));
}

#[test]
fn new_rejects_unknown_fields_at_every_config_layer() {
    let configs = [
        json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1/introspect",
                "client_auth": {"method": "none"}
            }],
            "required_scope": ["read"]
        }),
        json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1/introspect",
                "client_auth": {"method": "none"},
                "audience": "api"
            }]
        }),
        json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1/introspect",
                "client_auth": {"method": "none", "client_secert": "typo"}
            }]
        }),
        json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1/introspect",
                "client_auth": {"method": "none"},
                "from_headers": [{"name": "x-token", "prefx": "Token "}]
            }]
        }),
    ];

    for config in configs {
        let error = Oauth2Introspection::new(&config, PluginHttpClient::default())
            .err()
            .expect("unknown config key must fail closed");
        assert!(
            error.contains("unknown configuration key"),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn new_bounds_provider_count_and_requires_explicit_shared_trust_for_fanout() {
    let provider = json!({
        "introspection_endpoint": "http://127.0.0.1/introspect",
        "client_auth": {"method": "none"}
    });
    assert!(
        Oauth2Introspection::new(
            &json!({"providers": vec![provider.clone(); 17]}),
            PluginHttpClient::default(),
        )
        .is_err()
    );
    let error = Oauth2Introspection::new(
        &json!({"providers": [provider.clone(), provider]}),
        PluginHttpClient::default(),
    )
    .err()
    .expect("ambiguous Authorization fanout must require explicit trust");
    assert!(error.contains("allow_provider_fanout"));

    let duplicate_location = json!({
        "introspection_endpoint": "http://127.0.0.1/introspect",
        "client_auth": {"method": "none"},
        "from_headers": [{"name": "x-tenant-token"}]
    });
    assert!(
        Oauth2Introspection::new(
            &json!({"providers": [duplicate_location.clone(), duplicate_location]}),
            PluginHttpClient::default(),
        )
        .is_err()
    );

    let implicit_authorization = json!({
        "introspection_endpoint": "http://127.0.0.1/introspect",
        "client_auth": {"method": "none"}
    });
    for from_headers in [
        json!([{"name": "Authorization", "prefix": "bEaReR "}]),
        json!([{"name": "Authorization"}]),
    ] {
        let explicit_authorization = json!({
            "introspection_endpoint": "http://127.0.0.1/introspect",
            "client_auth": {"method": "none"},
            "from_headers": from_headers
        });
        let error = Oauth2Introspection::new(
            &json!({"providers": [implicit_authorization.clone(), explicit_authorization]}),
            PluginHttpClient::default(),
        )
        .err()
        .expect("explicit and implicit Authorization bearer sources must conflict");
        assert!(error.contains("allow_provider_fanout"));
    }
}

#[tokio::test]
async fn authorization_scheme_is_case_insensitive_and_non_bearer_is_skipped() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();

    for (scheme, token) in [("BEARER", "uppercase-token"), ("bEaReR", "mixed-token")] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
        ctx.headers
            .insert("authorization".to_string(), format!("{scheme} {token}"));
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
    }

    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers.insert(
        "authorization".to_string(),
        "Basic not-a-bearer-token".to_string(),
    );
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn prefixless_authorization_location_skips_foreign_scheme() {
    let server = MockServer::start().await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_headers": [{"name": "Authorization"}]
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers.insert(
        "authorization".to_string(),
        "Basic dXNlcjpwYXNz".to_string(),
    );

    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn explicit_authorization_location_routes_case_insensitive_bearer_scheme() {
    let authorization_provider = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&authorization_provider)
        .await;
    let other_provider = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
        .mount(&other_provider)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [
                {
                    "introspection_endpoint": format!(
                        "{}/introspect",
                        authorization_provider.uri()
                    ),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "Authorization", "prefix": "Bearer "}]
                },
                {
                    "introspection_endpoint": format!("{}/introspect", other_provider.uri()),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "x-other-provider-token"}]
                }
            ]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers.insert(
        "authorization".to_string(),
        "bEaReR explicit-provider-token".to_string(),
    );
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(
        authorization_provider
            .received_requests()
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(other_provider.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn malformed_active_values_are_503_and_never_negative_cached() {
    let server = MockServer::start().await;
    let responses = Arc::new([
        json!({}),
        json!({"active": null}),
        json!({"active": "true"}),
        json!({"active": 1}),
        json!({"active": true, "username": "recovered"}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();

    for token in ["missing", "null", "string", "number"] {
        assert_plain_reject(
            plugin
                .authenticate(&mut make_ctx(token), &ConsumerIndex::new(&[]))
                .await,
            503,
        );
    }
    assert_continue(
        plugin
            .authenticate(&mut make_ctx("missing"), &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn provider_failures_are_503_without_bearer_challenges() {
    let cases = [
        ResponseTemplate::new(500),
        ResponseTemplate::new(200).set_body_raw("not-json", "application/json"),
        ResponseTemplate::new(200)
            .set_delay(Duration::from_millis(300))
            .set_body_json(json!({"active": true})),
    ];
    for (index, response) in cases.into_iter().enumerate() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/introspect"))
            .respond_with(response)
            .mount(&server)
            .await;
        let plugin = Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": format!("{}/introspect", server.uri()),
                    "client_auth": {"method": "none"},
                    "request_timeout_ms": 100
                }]
            }),
            PluginHttpClient::default(),
        )
        .unwrap();
        assert_plain_reject(
            plugin
                .authenticate(
                    &mut make_ctx(&format!("provider-failure-{index}")),
                    &ConsumerIndex::new(&[]),
                )
                .await,
            503,
        );
    }

    let plugin = Oauth2Introspection::new(
        &config("http://127.0.0.1:1/introspect"),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert_plain_reject(
        plugin
            .authenticate(&mut make_ctx("transport-failure"), &ConsumerIndex::new(&[]))
            .await,
        503,
    );
}

#[tokio::test]
async fn unavailable_provider_takes_precedence_over_inactive_fanout_result() {
    let inactive = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
        .mount(&inactive)
        .await;
    let unavailable = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&unavailable)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "allow_provider_fanout": true,
            "providers": [
                {
                    "introspection_endpoint": format!("{}/introspect", inactive.uri()),
                    "client_auth": {"method": "none"}
                },
                {
                    "introspection_endpoint": format!("{}/introspect", unavailable.uri()),
                    "client_auth": {"method": "none"}
                }
            ]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert_plain_reject(
        plugin
            .authenticate(
                &mut make_ctx("mixed-verdict-token"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        503,
    );
}

#[tokio::test]
async fn provider_unavailable_survives_later_multi_auth_401() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let oauth = Arc::new(
        Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": format!("{}/introspect", server.uri()),
                    "client_auth": {"method": "none"},
                    "forward_original_token": false,
                    "claim_headers": {"email": "X-Untrusted-Email"}
                }]
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    );
    let oauth_plugin: Arc<dyn Plugin> = oauth.clone();
    let invalid_secondary: Arc<dyn Plugin> = Arc::new(InvalidSecondaryAuth);
    let mut ctx = make_ctx("provider-outage-token");
    let rejection = run_authentication_phase(
        AuthMode::Multi,
        &[oauth_plugin, invalid_secondary],
        &mut ctx,
        &ConsumerIndex::new(&[]),
    )
    .await
    .expect("provider outage must fail closed");
    assert_eq!(rejection.0, 503);
    assert!(
        rejection
            .2
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("www-authenticate"))
    );
    let mut headers = ctx.headers.clone();
    assert_continue(oauth.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer provider-outage-token")
    );
    assert!(!headers.contains_key("x-untrusted-email"));
}

#[tokio::test]
async fn missing_credentials_advertise_bearer_in_single_and_multi_auth_modes() {
    for auth_mode in [AuthMode::Single, AuthMode::Multi] {
        let plugin: Arc<dyn Plugin> = Arc::new(
            Oauth2Introspection::new(
                &config("http://127.0.0.1/introspect"),
                PluginHttpClient::default(),
            )
            .unwrap(),
        );
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
        let rejection =
            run_authentication_phase(auth_mode, &[plugin], &mut ctx, &ConsumerIndex::new(&[]))
                .await
                .expect("missing authentication must reject");
        assert_eq!(rejection.0, 401);
        assert_eq!(
            rejection.2.iter().find_map(|(name, value)| {
                name.eq_ignore_ascii_case("www-authenticate")
                    .then_some(value.as_str())
            }),
            Some("Bearer")
        );
    }
}

#[tokio::test]
async fn client_secret_basic_uses_oauth_form_encoding_on_the_wire() {
    let cases = [
        ("cid", "shhh", "cid:shhh"),
        ("client:id", "s%cret", "client%3Aid:s%25cret"),
        ("space id", "snow ☃", "space+id:snow+%E2%98%83"),
        ("cli/ent", "a+b&c", "cli%2Fent:a%2Bb%26c"),
    ];
    for (index, (client_id, client_secret, encoded_credential)) in cases.into_iter().enumerate() {
        let server = MockServer::start().await;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(encoded_credential)
        );
        Mock::given(method("POST"))
            .and(path("/introspect"))
            .and(header("authorization", expected.as_str()))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let plugin = Oauth2Introspection::new(
            &json!({
                "providers": [{
                    "introspection_endpoint": format!("{}/introspect", server.uri()),
                    "client_auth": {
                        "method": "client_secret_basic",
                        "client_id": client_id,
                        "client_secret": client_secret
                    }
                }]
            }),
            PluginHttpClient::default(),
        )
        .unwrap();
        assert_continue(
            plugin
                .authenticate(
                    &mut make_ctx(&format!("basic-encoding-{index}")),
                    &ConsumerIndex::new(&[]),
                )
                .await,
        );
    }
}

#[tokio::test]
async fn sender_constrained_and_unsupported_token_types_fail_closed() {
    let server = MockServer::start().await;
    let responses = Arc::new([
        json!({"active": true, "cnf": {"jkt": "thumbprint"}}),
        json!({"active": true, "token_type": "DPoP"}),
        json!({"active": true, "token_type": 7}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();

    for token in ["cnf-token", "dpop-token"] {
        assert_bearer_reject(
            plugin
                .authenticate(&mut make_ctx(token), &ConsumerIndex::new(&[]))
                .await,
            401,
            "invalid_token",
        );
    }
    assert_plain_reject(
        plugin
            .authenticate(
                &mut make_ctx("malformed-token-type"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        503,
    );
}

#[tokio::test]
async fn authorization_fallback_strips_the_actual_source_for_query_only_provider() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_params": ["access_token"],
                "forward_original_token": false
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = make_ctx("authorization-fallback-token");
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    let mut headers = ctx.headers.clone();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("authorization"))
    );
}

#[tokio::test]
async fn accepted_token_is_stripped_from_every_duplicate_location() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_headers": [
                    {"name": "x-access-token"},
                    {"name": "x-unrelated-token"}
                ],
                "from_params": ["access_token"],
                "forward_original_token": false
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = make_ctx("duplicate-token");
    ctx.headers
        .insert("x-access-token".to_string(), "duplicate-token".to_string());
    ctx.headers.insert(
        "x-unrelated-token".to_string(),
        "different-token".to_string(),
    );
    ctx.query_params
        .insert("access_token".to_string(), "duplicate-token".to_string());
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );

    let mut headers = ctx.headers.clone();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        headers
            .keys()
            .all(|name| !name.eq_ignore_ascii_case("authorization"))
    );
    assert!(!headers.contains_key("x-access-token"));
    assert_eq!(
        headers.get("x-unrelated-token").map(String::as_str),
        Some("different-token")
    );
    assert!(!ctx.query_params.contains_key("access_token"));
    assert!(
        ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );
}

#[tokio::test]
async fn duplicate_authorization_token_stripping_uses_shared_bearer_syntax() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "from_params": ["access_token"],
                "forward_original_token": false
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    for authorization in ["Bearer\tduplicate-token", "Bearer  duplicate-token"] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
        ctx.headers
            .insert("authorization".to_string(), authorization.to_string());
        ctx.query_params
            .insert("access_token".to_string(), "duplicate-token".to_string());
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );

        let mut headers = ctx.headers.clone();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            headers
                .keys()
                .all(|name| !name.eq_ignore_ascii_case("authorization"))
        );
    }
}

#[tokio::test]
async fn provider_specific_location_routes_without_disclosing_to_siblings() {
    let provider_a = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": true})))
        .mount(&provider_a)
        .await;
    let provider_b = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "b"})),
        )
        .mount(&provider_b)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [
                {
                    "introspection_endpoint": format!("{}/introspect", provider_a.uri()),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "x-provider-a-token"}]
                },
                {
                    "introspection_endpoint": format!("{}/introspect", provider_b.uri()),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "x-provider-b-token"}]
                }
            ]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers.insert(
        "x-provider-b-token".to_string(),
        "provider-b-only".to_string(),
    );
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert!(provider_a.received_requests().await.unwrap().is_empty());
    assert_eq!(provider_b.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn duplicate_provider_hints_do_not_fan_out_without_shared_trust() {
    let provider_a = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
        .mount(&provider_a)
        .await;
    let provider_b = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "b"})),
        )
        .mount(&provider_b)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [
                {
                    "introspection_endpoint": format!("{}/introspect", provider_a.uri()),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "x-provider-a-token"}]
                },
                {
                    "introspection_endpoint": format!("{}/introspect", provider_b.uri()),
                    "client_auth": {"method": "none"},
                    "from_headers": [{"name": "x-provider-b-token"}]
                }
            ]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.headers
        .insert("x-provider-a-token".to_string(), "shared-token".to_string());
    ctx.headers
        .insert("x-provider-b-token".to_string(), "shared-token".to_string());
    assert_bearer_reject(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
        401,
        "invalid_token",
    );
    assert_eq!(provider_a.received_requests().await.unwrap().len(), 1);
    assert!(provider_b.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn cache_policy_is_owned_by_each_live_plugin_instance() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let cached = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "positive_cache_ttl_secs": 3600
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let uncached = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "positive_cache_ttl_secs": 0
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert_continue(
        cached
            .authenticate(
                &mut make_ctx("cache-policy-token"),
                &ConsumerIndex::new(&[]),
            )
            .await,
    );
    assert_continue(
        uncached
            .authenticate(
                &mut make_ctx("cache-policy-token"),
                &ConsumerIndex::new(&[]),
            )
            .await,
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn cache_retains_only_normalized_authorization_material() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "normalized-user",
            "unrelated_provider_payload": "x".repeat(60 * 1024)
        })))
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "max_cache_entry_bytes": 256
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    for _ in 0..2 {
        let mut ctx = make_ctx("normalized-cache-token");
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some("normalized-user")
        );
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "unrelated response JSON must not consume the normalized entry budget"
    );
}

#[tokio::test]
async fn oversized_normalized_result_is_authorized_but_not_cached() {
    let server = MockServer::start().await;
    let asserted_header = "h".repeat(512);
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "uncached-user",
            "asserted": asserted_header.clone()
        })))
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "max_cache_entry_bytes": 256,
                "claim_headers": {"asserted": "x-introspected-assertion"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    for _ in 0..2 {
        let mut ctx = make_ctx("oversized-normalized-token");
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
        let mut headers = ctx.headers.clone();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(
            headers.get("x-introspected-assertion").map(String::as_str),
            Some(asserted_header.as_str())
        );
    }
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        2,
        "a valid oversized normalized result must work but must not be retained"
    );
}

#[tokio::test]
async fn oversized_tokens_and_provider_responses_fail_closed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!(r#"{{"active":true,"padding":"{}"}}"#, "x".repeat(70 * 1024)),
            "application/json",
        ))
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
    assert_bearer_reject(
        plugin
            .authenticate(
                &mut make_ctx(&"t".repeat(8 * 1024 + 1)),
                &ConsumerIndex::new(&[]),
            )
            .await,
        401,
        "invalid_request",
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    assert_plain_reject(
        plugin
            .authenticate(
                &mut make_ctx("oversized-response"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        503,
    );
}

#[tokio::test]
async fn identical_in_flight_tokens_are_coalesced_by_hash() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(100))
                .set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Arc::new(
        Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap(),
    );
    let results = join_all((0..12).map(|_| {
        let plugin = Arc::clone(&plugin);
        async move {
            plugin
                .authenticate(
                    &mut make_ctx("one-shared-in-flight-token"),
                    &ConsumerIndex::new(&[]),
                )
                .await
        }
    }))
    .await;
    for result in results {
        assert_continue(result);
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn unique_token_flood_is_bounded_with_503_backpressure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(200))
                .set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Arc::new(
        Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap(),
    );
    let results = join_all((0..48).map(|index| {
        let plugin = Arc::clone(&plugin);
        async move {
            plugin
                .authenticate(
                    &mut make_ctx(&format!("unique-flood-token-{index}")),
                    &ConsumerIndex::new(&[]),
                )
                .await
        }
    }))
    .await;
    let mut unavailable = 0usize;
    for result in results {
        match result {
            PluginResult::Continue => {}
            PluginResult::Reject {
                status_code: 503, ..
            } => unavailable += 1,
            other => panic!("unexpected flood result: {other:?}"),
        }
    }
    assert!(unavailable > 0);
    assert!(server.received_requests().await.unwrap().len() <= 32);
}

#[tokio::test]
async fn oversized_discovery_document_never_installs_its_endpoint() {
    let server = MockServer::start().await;
    let discovery_body = format!(
        r#"{{"introspection_endpoint":"{}/introspect","padding":"{}"}}"#,
        server.uri(),
        "x".repeat(140 * 1024)
    );
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(discovery_body, "application/json"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "discovery_url": format!("{}/.well-known/openid-configuration", server.uri()),
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    plugin.start_background_tasks().unwrap();
    wait_for_discovery_request(&server).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_plain_reject(
        plugin
            .authenticate(
                &mut make_ctx("oversized-discovery"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        503,
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count(),
        0
    );
}

async fn wait_for_discovery_request(server: &MockServer) {
    for _ in 0..40 {
        if !server.received_requests().await.unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("discovery worker did not issue its initial request");
}

#[tokio::test]
async fn retired_discovery_generation_is_cancelled_and_live_start_is_idempotent() {
    let retired_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&retired_server)
        .await;
    let retired = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "discovery_url": format!("{}/.well-known/openid-configuration", retired_server.uri()),
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    retired.start_background_tasks().unwrap();
    wait_for_discovery_request(&retired_server).await;
    drop(retired);

    let live_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&live_server)
        .await;
    let live = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "discovery_url": format!("{}/.well-known/openid-configuration", live_server.uri()),
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    live.start_background_tasks().unwrap();
    live.start_background_tasks().unwrap();
    wait_for_discovery_request(&live_server).await;
    tokio::time::sleep(Duration::from_millis(2200)).await;

    assert_eq!(retired_server.received_requests().await.unwrap().len(), 1);
    assert_eq!(live_server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn oauth2_non_materialized_authorization_rejects_invalid_not_missing() {
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"}
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx =
        context_with_materialized_raw_header("Authorization", "Bearer \u{3000}not-a-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_reject_body(result, r#"{"error":"Invalid Authorization header"}"#);
    assert!(ctx.authenticated_identity.is_none());
}

// ---------------------------------------------------------------------------
// private_key_jwt key/algorithm admission — issue #5015
// ---------------------------------------------------------------------------

fn private_key_jwt_config(alg: &str, private_key_pem: &str) -> serde_json::Value {
    json!({
        "providers": [{
            "introspection_endpoint": "https://idp.example.com/introspect",
            "client_auth": {
                "method": "private_key_jwt",
                "client_id": "ferrum-edge",
                "private_key_jwt_alg": alg,
                "private_key_pem": private_key_pem
            }
        }]
    })
}

fn generated_private_key_pem(params: &'static rcgen::SignatureAlgorithm) -> String {
    rcgen::KeyPair::generate_for(params)
        .expect("test key generated")
        .serialize_pem()
}

/// A P-384 PEM decodes as a valid EC key under `ES256` too, so PEM parsing
/// alone used to admit a provider that could never sign: every request then
/// returned `503` without ever contacting the IdP, on a configuration
/// `validate` had reported as good. Admission now proves the pair.
#[test]
fn oauth2_private_key_jwt_rejects_a_key_the_selected_algorithm_cannot_sign_with() {
    let p256 = generated_private_key_pem(&rcgen::PKCS_ECDSA_P256_SHA256);
    let p384 = generated_private_key_pem(&rcgen::PKCS_ECDSA_P384_SHA384);

    for (alg, pem, label) in [
        ("ES256", &p384, "ES256 with a P-384 key"),
        ("ES384", &p256, "ES384 with a P-256 key"),
    ] {
        let config = private_key_jwt_config(alg, pem);
        let Err(error) = Oauth2Introspection::new(&config, PluginHttpClient::default()) else {
            panic!("{label} must be rejected at admission");
        };
        assert!(
            error.contains("private_key_pem") && error.contains("private_key_jwt_alg"),
            "{label}: the error must name both fields, got: {error}"
        );
        // Exact introspection probe diagnostic (the OIDC relying party words
        // it differently on purpose; the shared probe returns a typed error).
        let expected = format!(
            "oauth2_introspection: `provider[0].client_auth.private_key_pem` cannot sign with private_key_jwt_alg=\"{alg}\" (key type, curve, or size mismatch)"
        );
        assert!(
            error.contains(&expected),
            "{label}: expected {expected:?}, got: {error}"
        );
        assert!(
            !error.contains("BEGIN"),
            "{label}: the error must not echo key material, got: {error}"
        );
    }
}

/// Introspection type-checks every `client_auth` field: a non-string (numeric
/// or `null`) `private_key_jwt_alg` / `private_key_jwt_kid` is refused with a
/// field-specific error, while omitting either selects the default (`RS256`,
/// no `kid`). `oidc_relying_party` refuses the same non-string values but
/// admits `null` as the default, as its own schema allows (issue #7069); only
/// the algorithm TABLE is shared.
#[test]
fn oauth2_private_key_jwt_rejects_non_string_alg_and_kid() {
    const RSA_PEM: &str = include_str!("../../fixtures/test_rsa_private.pem");

    for field in ["private_key_jwt_alg", "private_key_jwt_kid"] {
        for bad in [json!(123), json!(null)] {
            let mut config = private_key_jwt_config("RS256", RSA_PEM);
            config["providers"][0]["client_auth"][field] = bad.clone();
            let Err(error) = Oauth2Introspection::new(&config, PluginHttpClient::default()) else {
                panic!("{field}={bad} must be rejected at admission");
            };
            let expected =
                format!("oauth2_introspection: `provider[0].client_auth.{field}` must be a string");
            assert!(
                error.contains(&expected),
                "{field}={bad}: expected {expected:?}, got: {error}"
            );
        }
    }

    // Controls: omitted algorithm defaults to RS256 (the fixture is RSA), and
    // an omitted or string kid is admitted.
    let mut omitted_alg = private_key_jwt_config("RS256", RSA_PEM);
    let removed = omitted_alg["providers"][0]["client_auth"]
        .as_object_mut()
        .expect("client_auth object")
        .remove("private_key_jwt_alg");
    assert!(removed.is_some());
    assert!(
        Oauth2Introspection::new(&omitted_alg, PluginHttpClient::default()).is_ok(),
        "an omitted private_key_jwt_alg must default to RS256"
    );
    let mut string_kid = private_key_jwt_config("RS256", RSA_PEM);
    string_kid["providers"][0]["client_auth"]["private_key_jwt_kid"] = json!("kid-1");
    assert!(
        Oauth2Introspection::new(&string_kid, PluginHttpClient::default()).is_ok(),
        "a string private_key_jwt_kid must be admitted"
    );
    assert!(
        Oauth2Introspection::new(
            &private_key_jwt_config("RS256", RSA_PEM),
            PluginHttpClient::default()
        )
        .is_ok(),
        "an omitted private_key_jwt_kid must be admitted"
    );
}

/// The key decoder is shared with `oidc_relying_party`, but each plugin keeps
/// its own diagnostic grammar: introspection names the provider ordinal and
/// the full `client_auth` path for every key family.
#[test]
fn oauth2_private_key_jwt_decode_errors_keep_the_plugin_diagnostic_grammar() {
    for (alg, family) in [("RS256", "RSA"), ("ES256", "EC"), ("EdDSA", "EdDSA")] {
        let config = private_key_jwt_config(alg, "-----BEGIN PRIVATE KEY-----\nAAAA\n");
        let Err(error) = Oauth2Introspection::new(&config, PluginHttpClient::default()) else {
            panic!("{alg}: an unparseable PEM must be rejected");
        };
        let expected = format!(
            "oauth2_introspection: `provider[0].client_auth.private_key_pem` is invalid {family} PEM"
        );
        assert!(error.contains(&expected), "{alg}: got {error}");
        assert!(!error.contains("BEGIN"), "{alg}: no key material echoed");
    }
}

#[test]
fn oauth2_private_key_jwt_admits_every_matching_key_and_algorithm_pair() {
    let rsa = generated_private_key_pem(&rcgen::PKCS_RSA_SHA256);
    let p256 = generated_private_key_pem(&rcgen::PKCS_ECDSA_P256_SHA256);
    let p384 = generated_private_key_pem(&rcgen::PKCS_ECDSA_P384_SHA384);

    for (alg, pem, label) in [
        ("RS256", &rsa, "RS256 with an RSA key"),
        ("ES256", &p256, "ES256 with a P-256 key"),
        ("ES384", &p384, "ES384 with a P-384 key"),
    ] {
        let config = private_key_jwt_config(alg, pem);
        Oauth2Introspection::new(&config, PluginHttpClient::default())
            .unwrap_or_else(|error| panic!("{label} must be admitted, got: {error}"));
    }
}

/// The published schema types every `client_auth` key as a string. The
/// constructor now agrees even for a key the selected method never reads, so a
/// config cannot pass admission while every schema validator rejects it.
#[test]
fn oauth2_client_auth_rejects_a_wrong_typed_value_the_method_never_reads() {
    let config = json!({
        "providers": [{
            "introspection_endpoint": "http://127.0.0.1:8181/introspect",
            "client_auth": {"method": "none", "client_secret": 123}
        }]
    });
    let Err(error) = Oauth2Introspection::new(&config, PluginHttpClient::default()) else {
        panic!("a non-string client_secret must be rejected");
    };
    assert!(
        error.contains("client_auth.client_secret` must be a string"),
        "unexpected error: {error}"
    );
}

// ---------------------------------------------------------------------------
// Endpoint-credential redaction — advisory GHSA-4ghp-v85j-5hvq
// ---------------------------------------------------------------------------

const PATH_CANARY: &str = "oauth2-path-canary";
const QUERY_CANARY: &str = "oauth2-query-canary";

fn assert_endpoint_canaries_absent(logs: &str, context: &str) {
    for canary in [PATH_CANARY, QUERY_CANARY] {
        assert!(!logs.contains(canary), "{context} leaked {canary}: {logs}");
    }
}

/// A slow introspection call must not print the configured endpoint's path or
/// query: `introspection_endpoint` legitimately accepts both, operators embed
/// reusable credentials there, and the Admin API already redacts them.
#[tokio::test(flavor = "current_thread")]
async fn oauth2_slow_introspection_diagnostics_never_print_endpoint_credentials() {
    let (logs, guard) = super::plugin_utils::capture_logs();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{PATH_CANARY}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user"
        })))
        .mount(&server)
        .await;

    let base = server.uri();
    let endpoint = format!("{base}/{PATH_CANARY}?access_token={QUERY_CANARY}");
    // Threshold 0 makes every call "slow", so the diagnostic always fires.
    let client = PluginHttpClient::from_pool_config_with_threshold(&PoolConfig::default(), 0);
    let plugin = Oauth2Introspection::new(&config(&endpoint), client)
        .expect("a credential-bearing endpoint is admitted");

    let mut ctx = make_ctx("redaction-canary-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);

    drop(guard);
    let captured = logs.contents();
    assert!(
        captured.contains("Slow plugin HTTP call"),
        "the slow-call diagnostic must have been emitted: {captured}"
    );
    assert_endpoint_canaries_absent(&captured, "introspection diagnostics");
}

/// Discovery failures are reported through the retry worker's warning, so the
/// error they carry may not be a stringified transport error: `reqwest::Error`
/// prints the complete request URL through `Display`.
#[tokio::test(flavor = "current_thread")]
async fn oauth2_discovery_failure_diagnostics_never_print_endpoint_credentials() {
    let (logs, guard) = super::plugin_utils::capture_logs();

    // Bind then drop so the port is closed and discovery fails on connect.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let discovery_url = format!("http://{addr}/{PATH_CANARY}?api_key={QUERY_CANARY}");
    let config = json!({
        "providers": [{
            "discovery_url": discovery_url,
            "client_auth": {"method": "none"}
        }]
    });
    let plugin = Oauth2Introspection::new(&config, PluginHttpClient::default())
        .expect("a credential-bearing discovery URL is admitted");
    plugin
        .start_background_tasks()
        .expect("discovery tasks start");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !logs.contents().contains("OIDC discovery failed")
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(plugin);
    drop(guard);

    let captured = logs.contents();
    assert!(
        captured.contains("OIDC discovery failed"),
        "the discovery failure must have been reported: {captured}"
    );
    assert_endpoint_canaries_absent(&captured, "discovery diagnostics");
}

// ────────────────────────────────────────────────────────────────────
// Issue #5523: the returned validity window has two ends
// ────────────────────────────────────────────────────────────────────

/// RFC 7662 §2.2 defines `nbf` as the integer time before which the token MUST
/// NOT be accepted. A conforming authorization server already accounts for it
/// when it answers `active`, so a returned future `nbf` is a contradictory
/// response — enforced independently as defense in depth rather than
/// authenticating on `active` alone.
#[tokio::test]
async fn future_introspection_nbf_must_not_authenticate() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "nbf": now + 3600,
            "exp": now + 7200
        })))
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = make_ctx("future-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;

    assert_bearer_reject(result, 401, "invalid_token");
    assert!(ctx.authenticated_identity.is_none());
    assert!(ctx.identified_consumer.is_none());
}

/// An inverted window — the token's not-before is after its own expiry — is
/// rejected on the not-before end first (the `nbf` check runs before the expiry
/// check), and still never authenticates. Both ends map to the same bearer
/// `401`, so the body is what pins the ordering.
#[tokio::test]
async fn an_inverted_introspection_window_never_authenticates() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "external-user",
            "nbf": now + 3600,
            "exp": now - 1
        })))
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = make_ctx("inverted-window-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;

    let body = match &result {
        PluginResult::Reject { body, .. } => body.clone(),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(
        body, r#"{"error":"Token is not yet valid"}"#,
        "the not-before end must decide an inverted window, not the expiry end"
    );
    assert_bearer_reject(result, 401, "invalid_token");
    assert!(ctx.authenticated_identity.is_none());
}

/// An omitted `nbf` stays supported, and a past or exactly-current one still
/// authenticates: the check closes only the window that has not opened yet.
///
/// A JSON `null` is the same case. Many authorization servers serialize an
/// optional member they did not set rather than omitting it, so reading `null`
/// as malformed would turn a provider that authenticates today into a permanent
/// `503` — with no cache, and therefore a provider round trip per request.
#[tokio::test]
async fn absent_null_past_and_current_nbf_still_authenticate() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    let responses = Arc::new([
        json!({"active": true, "username": "no-nbf"}),
        json!({"active": true, "username": "null-nbf", "nbf": null}),
        json!({"active": true, "username": "past-nbf", "nbf": now - 3600}),
        json!({"active": true, "username": "current-nbf", "nbf": now}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    for (token, expected) in [
        ("absent-nbf", "no-nbf"),
        ("null-nbf", "null-nbf"),
        ("past-nbf", "past-nbf"),
        ("current-nbf", "current-nbf"),
    ] {
        let mut ctx = make_ctx(token);
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
        assert_eq!(ctx.authenticated_identity.as_deref(), Some(expected));
    }
}

/// Issue #6611: an authorization server that serializes unset `exp`,
/// `active_until` or `expires_in` as JSON `null` must authenticate exactly like
/// one that omits them, matching the long-standing `nbf: null` handling. These
/// responses used to fail every authentication with a 503.
#[tokio::test]
async fn null_expiry_members_authenticate_like_omitted_ones() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    let responses = Arc::new([
        json!({"active": true, "username": "null-exp", "exp": null}),
        json!({"active": true, "username": "null-active-until", "active_until": null}),
        json!({"active": true, "username": "null-expires-in", "expires_in": null}),
        json!({
            "active": true,
            "username": "all-null",
            "exp": null,
            "nbf": null,
            "active_until": null,
            "expires_in": null
        }),
        json!({"active": true, "username": "null-beside-bound", "exp": null, "active_until": now + 600}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    for (token, expected) in [
        ("null-exp", "null-exp"),
        ("null-active-until", "null-active-until"),
        ("null-expires-in", "null-expires-in"),
        ("all-null", "all-null"),
        ("null-beside-bound", "null-beside-bound"),
    ] {
        let mut ctx = make_ctx(token);
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
        assert_eq!(ctx.authenticated_identity.as_deref(), Some(expected));
    }
}

/// A null expiry member never hides an expired sibling bound.
#[tokio::test]
async fn null_expiry_member_does_not_mask_an_expired_sibling() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": "expired-sibling",
            "exp": null,
            "active_until": now - 1
        })))
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = make_ctx("expired-sibling-token");
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_bearer_reject(result, 401, "invalid_token");
    assert!(ctx.authenticated_identity.is_none());
}

/// A present but malformed `nbf` is a broken dependency response, classified
/// like malformed expiry data: a fixed plain `503`, never a bearer challenge
/// and never cached in either direction.
///
/// A JSON `null` is deliberately NOT in this set — it is read as an omitted
/// member and covered by `absent_null_past_and_current_nbf_still_authenticate`.
#[tokio::test]
async fn malformed_introspection_nbf_is_a_503_and_never_cached() {
    let server = MockServer::start().await;
    let responses = Arc::new([
        json!({"active": true, "username": "u", "nbf": "1700000000"}),
        json!({"active": true, "username": "u", "nbf": 1_700_000_000.5}),
        json!({"active": true, "username": "u", "nbf": true}),
        json!({"active": true, "username": "u", "nbf": [1_700_000_000]}),
        json!({"active": true, "username": "u", "nbf": {"iat": 1_700_000_000}}),
        json!({"active": true, "username": "recovered"}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &config(&format!("{}/introspect", server.uri())),
        PluginHttpClient::default(),
    )
    .unwrap();

    for token in ["string", "fraction", "boolean", "array", "object"] {
        assert_plain_reject(
            plugin
                .authenticate(&mut make_ctx(token), &ConsumerIndex::new(&[]))
                .await,
            503,
        );
    }
    // Nothing was cached for the malformed responses, so the same token
    // authenticates as soon as the provider answers correctly.
    let mut ctx = make_ctx("string");
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("recovered"));
    assert_eq!(calls.load(Ordering::SeqCst), 6);
}

/// A future `nbf` must not be negative-cached past its own boundary: the
/// rejection has to be re-derived from the provider, so the very same token
/// authenticates once its window opens. Positive caching is on, which is the
/// configuration that could otherwise pin either answer.
#[tokio::test]
async fn a_future_nbf_is_not_cached_and_authenticates_once_its_window_opens() {
    let server = MockServer::start().await;
    let now = UtcTimestamp::now().unix_timestamp();
    let responses = Arc::new([
        json!({"active": true, "username": "pending", "nbf": now + 3600}),
        json!({"active": true, "username": "pending", "nbf": now + 3600}),
        json!({"active": true, "username": "opened", "nbf": now - 1}),
    ]);
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let responses = Arc::clone(&responses);
            let calls = Arc::clone(&calls);
            move |_: &wiremock::Request| {
                let index = calls
                    .fetch_add(1, Ordering::SeqCst)
                    .min(responses.len() - 1);
                ResponseTemplate::new(200).set_body_json(responses[index].clone())
            }
        })
        .mount(&server)
        .await;
    let plugin = Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": format!("{}/introspect", server.uri()),
                "client_auth": {"method": "none"},
                "positive_cache_ttl_secs": 3600
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    for _ in 0..2 {
        assert_bearer_reject(
            plugin
                .authenticate(&mut make_ctx("not-yet-token"), &ConsumerIndex::new(&[]))
                .await,
            401,
            "invalid_token",
        );
    }
    let mut ctx = make_ctx("not-yet-token");
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("opened"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "every attempt must re-introspect; neither answer may be cached"
    );
}

/// The cached authorization carries BOTH ends of its window, and every hit
/// re-evaluates them against the current instant rather than trusting the
/// single evaluation made when the response arrived.
#[test]
fn a_cached_authorization_window_is_re_evaluated_at_use_time() {
    // Usable: no window, a window that is open, and an exactly-current `nbf`.
    assert_eq!(
        introspection_cached_window_status_for_test(None, None, 1_000),
        None
    );
    assert_eq!(
        introspection_cached_window_status_for_test(Some(1_001), Some(999), 1_000),
        None
    );
    assert_eq!(
        introspection_cached_window_status_for_test(Some(1_001), Some(1_000), 1_000),
        None,
        "a not-before that has just been reached admits the credential"
    );

    // Closed at the expiry end, inclusive of the exact boundary.
    assert_eq!(
        introspection_cached_window_status_for_test(Some(1_000), None, 1_000),
        Some(401)
    );
    assert_eq!(
        introspection_cached_window_status_for_test(Some(999), Some(1), 1_000),
        Some(401)
    );

    // Not yet open. A cached entry admitted earlier under a wall-clock that has
    // since moved backwards must stop authenticating, not keep its old verdict.
    assert_eq!(
        introspection_cached_window_status_for_test(Some(9_999), Some(1_001), 1_000),
        Some(401)
    );
    assert_eq!(
        introspection_cached_window_status_for_test(None, Some(1_001), 1_000),
        Some(401)
    );
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let canary = "'SECURITY_DIAGNOSTIC_CANARY\"`\n\\payload";
    let cases: &[(serde_json::Value, &[&str])] = &[
        (
            json!({"providers": [{(canary): true}]}),
            &["`provider[0]`", "unknown configuration key(s)"],
        ),
        (
            json!({"providers": [{
                "introspection_endpoint": "https://issuer.example.com/introspect",
                "max_cache_entries": 54321,
                "max_cache_entry_bytes": 16384,
                "max_cache_total_bytes": 1048576
            }]}),
            &[
                "`provider[0].max_cache_total_bytes`",
                "must be at least",
                "`max_cache_entries`",
                "`max_cache_entry_bytes`",
            ],
        ),
    ];

    for (config, expected) in cases {
        let error = ferrum_edge::plugins::validate_plugin_config("oauth2_introspection", config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for &fragment in *expected {
            assert!(
                rendered.contains(fragment),
                "missing {fragment:?}: {rendered}"
            );
        }
        for supplied in [
            "SECURITY_DIAGNOSTIC_CANARY",
            "security-diagnostic-canary",
            "8675309",
            "54321",
            "16384",
            "true",
        ] {
            assert!(
                !rendered.contains(supplied),
                "leaked {supplied:?}: {rendered}"
            );
        }
    }
}

async fn introspection_server_for(username: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active": true,
            "username": username,
            "sub": username
        })))
        .mount(&server)
        .await;
    server
}

fn introspection_plugin(config: serde_json::Value) -> Oauth2Introspection {
    Oauth2Introspection::new(&config, PluginHttpClient::default()).unwrap()
}

async fn introspected_realm(
    plugin: &Oauth2Introspection,
    token: &str,
) -> ferrum_edge::plugins::utils::auth_flow::ExternalIdentityRealm {
    let mut ctx = make_ctx(token);
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("alice"));
    ctx.authenticated_identity_realm()
        .expect("an introspected external identity carries its realm")
}

/// The same `username` vouched for by two introspection authorities, or read
/// from a different claim, is a different principal; one authority is one realm.
#[tokio::test]
async fn external_identity_realm_binds_the_introspection_authority_and_claim() {
    let first = introspection_server_for("alice").await;
    let second = introspection_server_for("alice").await;
    let first_endpoint = format!("{}/introspect", first.uri());
    let second_endpoint = format!("{}/introspect", second.uri());

    let plugin = introspection_plugin(config(&first_endpoint));
    let realm = introspected_realm(&plugin, "token-1").await;
    assert_eq!(realm.mechanism(), "oauth2_introspection");
    let plugin = introspection_plugin(config(&first_endpoint));
    let same = introspected_realm(&plugin, "token-2").await;
    assert_eq!(realm, same, "one introspection authority is one realm");

    let plugin = introspection_plugin(config(&second_endpoint));
    let other = introspected_realm(&plugin, "token-3").await;
    assert_ne!(realm, other, "a different authority is a different realm");

    let mut by_sub = config(&first_endpoint);
    by_sub["providers"][0]["consumer_identity_claim"] = json!("sub");
    let plugin = introspection_plugin(by_sub);
    let by_sub = introspected_realm(&plugin, "token-4").await;
    assert_ne!(
        realm, by_sub,
        "the identity claim path is part of the realm"
    );
}

/// The introspection call carries the request's gateway hop count
/// (`received + 1`) as exactly one `X-Ferrum-Hops` field line, so an
/// introspection endpoint that resolves back to the gateway is refused at the
/// proxy hop limit like a looping route (issue #6128). With the limit disabled
/// nothing is stamped.
#[tokio::test]
async fn introspection_call_carries_the_proxy_hop_count() {
    for (outbound_proxy_hops, expected) in [(Some(2), vec!["2"]), (None, Vec::new())] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "active": true,
                "username": "external-user"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let endpoint = format!("{}/introspect", server.uri());
        let plugin =
            Oauth2Introspection::new(&config(&endpoint), PluginHttpClient::default()).unwrap();
        let mut ctx = make_ctx("hop-count-token");
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );

        let received = server.received_requests().await.unwrap_or_default();
        assert_eq!(received.len(), 1);
        let hops: Vec<&str> = received[0]
            .headers
            .get_all("x-ferrum-hops")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(hops, expected, "hops={outbound_proxy_hops:?}");
    }
}

// ---------------------------------------------------------------------------
// Production-launch review fixes
// ---------------------------------------------------------------------------

/// The `token` form field of a recorded introspection request.
fn introspected_token(request: &wiremock::Request) -> String {
    url::form_urlencoded::parse(&request.body)
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .unwrap_or_default()
}

/// One form field of a recorded introspection request.
fn introspection_form_field(request: &wiremock::Request, field: &str) -> Option<String> {
    url::form_urlencoded::parse(&request.body)
        .find_map(|(key, value)| (key == field).then(|| value.into_owned()))
}

/// An introspection service answering for several issuers: the token prefix
/// selects the asserted `iss`, and every token asserts the same subject.
async fn multi_issuer_introspection_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(|request: &wiremock::Request| {
            let token = introspected_token(request);
            let mut body = json!({"active": true, "username": "alice", "sub": "42"});
            if token.starts_with("issuer-a") {
                body["iss"] = json!("https://issuer-a.example");
            } else if token.starts_with("issuer-b") {
                body["iss"] = json!("https://issuer-b.example");
            }
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    server
}

/// oauth2_introspection-SOL-1: a provider that pins no issuer must not collapse
/// equal subjects asserted for different issuers into one principal, on cache
/// misses and cache hits alike.
#[tokio::test]
async fn unpinned_provider_binds_the_response_issuer_into_the_identity_realm() {
    let server = multi_issuer_introspection_server().await;
    let endpoint = format!("{}/introspect", server.uri());

    let plugin = introspection_plugin(config(&endpoint));
    let a_cold = introspected_realm(&plugin, "issuer-a-1").await;
    let a_warm = introspected_realm(&plugin, "issuer-a-1").await;
    let a_other_token = introspected_realm(&plugin, "issuer-a-2").await;
    let b_cold = introspected_realm(&plugin, "issuer-b-1").await;
    let b_warm = introspected_realm(&plugin, "issuer-b-1").await;
    let without_iss = introspected_realm(&plugin, "no-iss-1").await;

    assert_eq!(a_cold, a_warm, "a cache hit commits the miss's realm");
    assert_eq!(a_cold, a_other_token, "one issuer is one realm");
    assert_eq!(b_cold, b_warm, "a cache hit commits the miss's realm");
    assert_ne!(
        a_cold, b_cold,
        "equal subjects from different issuers are different principals"
    );
    assert_ne!(a_cold, without_iss);
    assert_ne!(b_cold, without_iss);
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        4,
        "the warm lookups must be served from the positive cache"
    );

    // Pinned control: the configured issuer decides the realm and a
    // mismatched response issuer is still refused.
    let mut pinned = config(&endpoint);
    pinned["providers"][0]["issuer"] = json!("https://issuer-a.example");
    let plugin = introspection_plugin(pinned);
    let pinned_realm = introspected_realm(&plugin, "issuer-a-3").await;
    assert_ne!(pinned_realm, a_cold);
    assert_bearer_reject(
        plugin
            .authenticate(&mut make_ctx("issuer-b-2"), &ConsumerIndex::new(&[]))
            .await,
        401,
        "invalid_token",
    );
}

/// The decoded payload of the `client_assertion` a recorded request carried.
fn client_assertion_claims(request: &wiremock::Request) -> serde_json::Value {
    let assertion = introspection_form_field(request, "client_assertion")
        .expect("private_key_jwt sends a client assertion");
    let payload = assertion
        .split('.')
        .nth(1)
        .expect("the client assertion is a compact JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("the assertion payload is base64url");
    serde_json::from_slice(&bytes).expect("the assertion payload is JSON")
}

/// oauth2_introspection-SOL-2: pinning the response issuer no longer forces the
/// `private_key_jwt` assertion audience. The default is the introspection
/// endpoint, and `client_assertion_audience` selects another value, while the
/// pinned issuer keeps rejecting a mismatched response `iss`.
#[tokio::test]
async fn private_key_jwt_assertion_audience_is_independent_of_the_issuer_pin() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(|request: &wiremock::Request| {
            let issuer = if introspected_token(request).starts_with("wrong-issuer") {
                "https://other.example"
            } else {
                "https://issuer.example"
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "active": true,
                "username": "u",
                "iss": issuer
            }))
        })
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let pem = generated_private_key_pem(&rcgen::PKCS_ECDSA_P256_SHA256);
    let provider_config = |audience: Option<&str>| {
        let mut client_auth = json!({
            "method": "private_key_jwt",
            "client_id": "ferrum-edge",
            "private_key_jwt_alg": "ES256",
            "private_key_pem": pem
        });
        if let Some(audience) = audience {
            client_auth["client_assertion_audience"] = json!(audience);
        }
        json!({
            "providers": [{
                "introspection_endpoint": endpoint,
                "issuer": "https://issuer.example",
                "client_auth": client_auth
            }]
        })
    };

    let plugin = introspection_plugin(provider_config(None));
    assert_continue(
        plugin
            .authenticate(&mut make_ctx("default-audience"), &ConsumerIndex::new(&[]))
            .await,
    );
    assert_bearer_reject(
        plugin
            .authenticate(
                &mut make_ctx("wrong-issuer-default"),
                &ConsumerIndex::new(&[]),
            )
            .await,
        401,
        "invalid_token",
    );

    let plugin = introspection_plugin(provider_config(Some("  https://issuer.example  ")));
    assert_continue(
        plugin
            .authenticate(&mut make_ctx("explicit-audience"), &ConsumerIndex::new(&[]))
            .await,
    );

    let requests = server.received_requests().await.unwrap();
    let audience_for = |token: &str| {
        let request = requests
            .iter()
            .find(|request| introspected_token(request) == token)
            .unwrap_or_else(|| panic!("no introspection request for {token}"));
        let claims = client_assertion_claims(request);
        assert_eq!(claims["iss"], json!("ferrum-edge"));
        assert_eq!(claims["sub"], json!("ferrum-edge"));
        claims["aud"].clone()
    };
    assert_eq!(audience_for("default-audience"), json!(endpoint));
    assert_eq!(audience_for("wrong-issuer-default"), json!(endpoint));
    assert_eq!(
        audience_for("explicit-audience"),
        json!("https://issuer.example")
    );

    let mut blank = provider_config(None);
    blank["providers"][0]["client_auth"]["client_assertion_audience"] = json!("   ");
    let Err(error) = Oauth2Introspection::new(&blank, PluginHttpClient::default()) else {
        panic!("a blank client_assertion_audience must be rejected");
    };
    assert!(
        error.contains("client_assertion_audience"),
        "unexpected error: {error}"
    );
}

/// oauth2_introspection-CLAUDE-1: a JSON `null` `cnf` or `token_type` is an
/// omitted member, not a sender constraint or a malformed response.
#[tokio::test]
async fn null_cnf_and_token_type_read_as_omitted() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(|request: &wiremock::Request| {
            let body = match introspected_token(request).as_str() {
                "null-cnf" => json!({"active": true, "username": "u", "cnf": null}),
                "null-token-type" => {
                    json!({"active": true, "username": "u", "token_type": null})
                }
                _ => json!({
                    "active": true,
                    "username": "u",
                    "cnf": null,
                    "token_type": null
                }),
            };
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = introspection_plugin(config(&endpoint));
    for token in ["null-cnf", "null-token-type", "null-both"] {
        let mut ctx = make_ctx(token);
        assert_continue(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
        );
        assert_eq!(ctx.authenticated_identity.as_deref(), Some("u"), "{token}");
    }
}

/// oauth2_introspection-CLAUDE-3 (certificate-bound tokens): with
/// `accept_mtls_bound_tokens`, a `cnf."x5t#S256"` token is admitted only on a
/// connection presenting the bound certificate. The binding is re-verified on
/// every use, cache hits included, and before a cached scope verdict is
/// revealed; any other confirmation still fails closed.
#[tokio::test]
async fn certificate_bound_tokens_require_the_bound_client_certificate() {
    use ferrum_edge::plugins::utils::cert_hash::sha256_base64url_no_pad;

    let bound_cert = b"oauth2 introspection bound client certificate".to_vec();
    let other_cert = b"oauth2 introspection other client certificate".to_vec();
    let thumbprint = sha256_base64url_no_pad(&bound_cert);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with({
            let thumbprint = thumbprint.clone();
            move |request: &wiremock::Request| {
                let token = introspected_token(request);
                let cnf = if token.starts_with("multi-confirmation") {
                    json!({"x5t#S256": thumbprint, "jkt": "dpop-thumbprint"})
                } else if token.starts_with("dpop-bound") {
                    json!({"jkt": "dpop-thumbprint"})
                } else {
                    json!({"x5t#S256": thumbprint})
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "active": true,
                    "username": "alice",
                    "scope": "orders:read",
                    "cnf": cnf
                }))
            }
        })
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let mut accepting = config(&endpoint);
    accepting["providers"][0]["accept_mtls_bound_tokens"] = json!(true);
    let plugin = introspection_plugin(accepting.clone());

    let with_cert = |token: &str, cert: Option<&Vec<u8>>| {
        let mut ctx = make_ctx(token);
        ctx.tls_client_cert_der = cert.map(|der| Arc::new(der.clone()));
        ctx
    };
    let assert_binding_mismatch = |result: PluginResult| match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 401);
            assert_eq!(body, r#"{"error":"mTLS binding mismatch"}"#);
            assert_eq!(
                headers.get("www-authenticate").map(String::as_str),
                Some(r#"Bearer error="invalid_token""#)
            );
        }
        other => panic!("expected an mTLS binding rejection, got {other:?}"),
    };

    // Cold lookup without a certificate: introspected and cached, refused.
    assert_binding_mismatch(
        plugin
            .authenticate(&mut with_cert("bound", None), &ConsumerIndex::new(&[]))
            .await,
    );
    // Cache hits: a different certificate is refused, the bound one admitted.
    assert_binding_mismatch(
        plugin
            .authenticate(
                &mut with_cert("bound", Some(&other_cert)),
                &ConsumerIndex::new(&[]),
            )
            .await,
    );
    let mut ctx = with_cert("bound", Some(&bound_cert));
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("alice"));
    assert_binding_mismatch(
        plugin
            .authenticate(&mut with_cert("bound", None), &ConsumerIndex::new(&[]))
            .await,
    );
    assert_eq!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| introspected_token(request) == "bound")
            .count(),
        1,
        "every later use of the token is a cache hit that re-verifies the binding"
    );

    // A cached scope refusal is not revealed without the bound certificate.
    let mut scoped = accepting;
    scoped["providers"][0]["required_scopes"] = json!(["orders:write"]);
    let scoped_plugin = introspection_plugin(scoped);
    assert_binding_mismatch(
        scoped_plugin
            .authenticate(
                &mut with_cert("scoped-bound", None),
                &ConsumerIndex::new(&[]),
            )
            .await,
    );
    match scoped_plugin
        .authenticate(
            &mut with_cert("scoped-bound", Some(&bound_cert)),
            &ConsumerIndex::new(&[]),
        )
        .await
    {
        PluginResult::Reject {
            status_code: 403, ..
        } => {}
        other => panic!("the bound certificate reaches the scope check, got {other:?}"),
    }

    // Confirmations this plugin cannot verify still fail closed.
    for token in ["multi-confirmation", "dpop-bound"] {
        let result = plugin
            .authenticate(
                &mut with_cert(token, Some(&bound_cert)),
                &ConsumerIndex::new(&[]),
            )
            .await;
        assert_reject_body(
            result,
            r#"{"error":"Sender-constrained tokens are not supported"}"#,
        );
    }

    // Default posture: certificate-bound tokens are not accepted at all.
    let default_plugin = introspection_plugin(config(&endpoint));
    assert_reject_body(
        default_plugin
            .authenticate(
                &mut with_cert("default-bound", Some(&bound_cert)),
                &ConsumerIndex::new(&[]),
            )
            .await,
        r#"{"error":"Sender-constrained tokens are not supported"}"#,
    );
}

/// Drive `count` distinct uncached tokens through `plugin` concurrently and
/// return how many were refused with the backpressure `503`.
async fn unique_token_flood(
    plugin: &Arc<Oauth2Introspection>,
    prefix: &str,
    count: usize,
) -> usize {
    let results = join_all((0..count).map(|index| {
        let plugin = Arc::clone(plugin);
        let token = format!("{prefix}-{index}");
        async move {
            plugin
                .authenticate(&mut make_ctx(&token), &ConsumerIndex::new(&[]))
                .await
        }
    }))
    .await;
    let mut unavailable = 0usize;
    for result in results {
        match result {
            PluginResult::Continue => {}
            PluginResult::Reject {
                status_code: 503, ..
            } => unavailable += 1,
            other => panic!("unexpected flood result: {other:?}"),
        }
    }
    unavailable
}

async fn slow_introspection_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(300))
                .set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    server
}

/// oauth2_introspection-CLAUDE-2: the provider and plugin-level concurrency
/// limits are configurable, bounded, and enforced without queueing.
#[tokio::test]
async fn introspection_concurrency_limits_are_configurable_and_enforced() {
    // A raised provider limit admits more than the default 32 at once.
    let server = slow_introspection_server().await;
    let mut raised = config(&format!("{}/introspect", server.uri()));
    raised["providers"][0]["max_concurrent_introspections"] = json!(48);
    let plugin = Arc::new(introspection_plugin(raised));
    assert_eq!(unique_token_flood(&plugin, "raised-provider", 40).await, 0);
    assert_eq!(server.received_requests().await.unwrap().len(), 40);

    // A lowered provider limit refuses the excess with 503.
    let server = slow_introspection_server().await;
    let mut lowered = config(&format!("{}/introspect", server.uri()));
    lowered["providers"][0]["max_concurrent_introspections"] = json!(4);
    let plugin = Arc::new(introspection_plugin(lowered));
    assert!(unique_token_flood(&plugin, "lowered-provider", 12).await > 0);
    assert!(server.received_requests().await.unwrap().len() <= 4);

    // The plugin-level limit bounds every provider of the instance together.
    let server = slow_introspection_server().await;
    let mut instance = config(&format!("{}/introspect", server.uri()));
    instance["max_concurrent_introspections"] = json!(3);
    let plugin = Arc::new(introspection_plugin(instance));
    assert!(unique_token_flood(&plugin, "instance-limit", 12).await > 0);
    assert!(server.received_requests().await.unwrap().len() <= 3);

    // Both knobs are range-checked at admission.
    let endpoint = "http://127.0.0.1:8181/introspect";
    for (label, patch_provider, value) in [
        ("provider zero", true, json!(0)),
        ("provider above range", true, json!(1025)),
        ("provider wrong type", true, json!("32")),
        ("plugin zero", false, json!(0)),
        ("plugin above range", false, json!(1025)),
    ] {
        let mut invalid = config(endpoint);
        if patch_provider {
            invalid["providers"][0]["max_concurrent_introspections"] = value;
        } else {
            invalid["max_concurrent_introspections"] = value;
        }
        let Err(error) = Oauth2Introspection::new(&invalid, PluginHttpClient::default()) else {
            panic!("{label}: an out-of-range concurrency limit must be rejected");
        };
        assert!(
            error.contains("max_concurrent_introspections"),
            "{label}: unexpected error: {error}"
        );
    }
}

/// Deadlock bound for the discovery tests' waits. Elapsed time is never the
/// evidence of completion; each wait observes the outcome it needs.
const DISCOVERY_WAIT_BOUND: Duration = Duration::from_secs(20);

/// Authenticate one token repeatedly until discovery has resolved an endpoint.
/// An unresolved endpoint answers `503` without contacting any provider.
async fn authenticate_once_discovery_resolves(plugin: &Oauth2Introspection, token: &str) {
    let deadline = tokio::time::Instant::now() + DISCOVERY_WAIT_BOUND;
    loop {
        match plugin
            .authenticate(&mut make_ctx(token), &ConsumerIndex::new(&[]))
            .await
        {
            PluginResult::Continue => return,
            PluginResult::Reject {
                status_code: 503, ..
            } => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "discovery never resolved an introspection endpoint"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => panic!("unexpected result while discovery resolves: {other:?}"),
        }
    }
}

fn introspection_posts(requests: &[wiremock::Request], endpoint_path: &str) -> usize {
    requests
        .iter()
        .filter(|request| request.method.as_str() == "POST" && request.url.path() == endpoint_path)
        .count()
}

/// A discovery document that advertises `/introspect-a` until the test sets
/// `rotate`, then answers every later fetch with `rotated`. It records the
/// 1-based ordinal of the first fetch that received the rotated answer, so the
/// test can wait for the worker to finish processing exactly that fetch.
struct RotatingDiscovery {
    server: MockServer,
    rotate: Arc<AtomicBool>,
    first_rotated_fetch: Arc<AtomicUsize>,
}

async fn rotating_discovery_server(rotated: fn(&str) -> ResponseTemplate) -> RotatingDiscovery {
    let server = MockServer::start().await;
    let uri = server.uri();
    let rotate = Arc::new(AtomicBool::new(false));
    let first_rotated_fetch = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with({
            let rotate = Arc::clone(&rotate);
            let first_rotated_fetch = Arc::clone(&first_rotated_fetch);
            move |_: &wiremock::Request| {
                let ordinal = fetches.fetch_add(1, Ordering::SeqCst) + 1;
                if rotate.load(Ordering::SeqCst) {
                    // Only the first rotated fetch is recorded.
                    let _ = first_rotated_fetch.compare_exchange(
                        0,
                        ordinal,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                    rotated(&uri)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "introspection_endpoint": format!("{uri}/introspect-a")
                    }))
                }
            }
        })
        .mount(&server)
        .await;
    for endpoint_path in ["/introspect-a", "/introspect-b"] {
        Mock::given(method("POST"))
            .and(path(endpoint_path))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
            )
            .mount(&server)
            .await;
    }
    RotatingDiscovery {
        server,
        rotate,
        first_rotated_fetch,
    }
}

/// Release the rotated discovery answer and wait until the worker has fully
/// processed the first fetch that received it — published the new endpoint,
/// or handled the failure — using the plugin's completed-attempt counter.
/// The worker fetches sequentially, so fetch `n` is processed exactly when the
/// counter reaches `n`.
async fn rotate_and_wait_for_processed_refresh(
    discovery: &RotatingDiscovery,
    plugin: &Oauth2Introspection,
) {
    discovery.rotate.store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + DISCOVERY_WAIT_BOUND;
    loop {
        let rotated_fetch = discovery.first_rotated_fetch.load(Ordering::SeqCst) as u64;
        if rotated_fetch > 0 && plugin.completed_discovery_attempts()[0] >= rotated_fetch {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the discovery worker never processed a rotated refresh"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn refreshing_discovery_plugin(server: &MockServer) -> Oauth2Introspection {
    introspection_plugin(json!({
        "providers": [{
            "discovery_url": format!("{}/.well-known/openid-configuration", server.uri()),
            "discovery_refresh_interval_secs": 1,
            "client_auth": {"method": "none"}
        }]
    }))
}

/// oauth2_introspection-CLAUDE-5: discovery keeps refreshing after its first
/// resolution, so a moved endpoint is picked up without a rebuild.
#[tokio::test]
async fn discovery_refresh_moves_to_a_republished_endpoint() {
    let discovery = rotating_discovery_server(|uri| {
        ResponseTemplate::new(200).set_body_json(json!({
            "introspection_endpoint": format!("{uri}/introspect-b")
        }))
    })
    .await;
    let plugin = refreshing_discovery_plugin(&discovery.server);
    assert_eq!(plugin.completed_discovery_attempts(), vec![0]);
    plugin.start_background_tasks().unwrap();

    // Every fetch advertises A until rotation, so this lookup uses A.
    authenticate_once_discovery_resolves(&plugin, "before-refresh").await;
    rotate_and_wait_for_processed_refresh(&discovery, &plugin).await;
    assert_continue(
        plugin
            .authenticate(&mut make_ctx("after-refresh"), &ConsumerIndex::new(&[]))
            .await,
    );

    let requests = discovery.server.received_requests().await.unwrap();
    assert_eq!(introspection_posts(&requests, "/introspect-a"), 1);
    assert_eq!(introspection_posts(&requests, "/introspect-b"), 1);
}

/// oauth2_introspection-CLAUDE-5: a failed refresh keeps serving the last
/// known endpoint instead of dropping back to `503`.
#[tokio::test]
async fn failed_discovery_refresh_keeps_the_last_known_endpoint() {
    let discovery = rotating_discovery_server(|_| ResponseTemplate::new(503)).await;
    let plugin = refreshing_discovery_plugin(&discovery.server);
    plugin.start_background_tasks().unwrap();

    authenticate_once_discovery_resolves(&plugin, "before-failed-refresh").await;
    // Retention is asserted only after the failed refresh was processed.
    rotate_and_wait_for_processed_refresh(&discovery, &plugin).await;
    assert_continue(
        plugin
            .authenticate(
                &mut make_ctx("after-failed-refresh"),
                &ConsumerIndex::new(&[]),
            )
            .await,
    );

    let requests = discovery.server.received_requests().await.unwrap();
    assert_eq!(introspection_posts(&requests, "/introspect-a"), 2);
    assert_eq!(introspection_posts(&requests, "/introspect-b"), 0);
}

#[test]
fn discovery_refresh_interval_is_bounded_and_requires_discovery() {
    let discovery = |interval: serde_json::Value| {
        json!({
            "providers": [{
                "discovery_url": "http://127.0.0.1:8181/.well-known/openid-configuration",
                "discovery_refresh_interval_secs": interval,
                "client_auth": {"method": "none"}
            }]
        })
    };
    for valid in [json!(1), json!(900), json!(86_400)] {
        Oauth2Introspection::new(&discovery(valid.clone()), PluginHttpClient::default())
            .unwrap_or_else(|error| panic!("interval {valid} must be admitted: {error}"));
    }
    for invalid in [json!(0), json!(86_401), json!("900")] {
        assert!(
            Oauth2Introspection::new(&discovery(invalid.clone()), PluginHttpClient::default())
                .is_err(),
            "interval {invalid} must be rejected"
        );
    }
    let mut direct = config("http://127.0.0.1:8181/introspect");
    direct["providers"][0]["discovery_refresh_interval_secs"] = json!(900);
    let Err(error) = Oauth2Introspection::new(&direct, PluginHttpClient::default()) else {
        panic!("a refresh interval without discovery_url must be rejected");
    };
    assert!(
        error.contains("discovery_refresh_interval_secs"),
        "unexpected error: {error}"
    );
}

// ── Semicolon-aliased query tokens (issue #6579, GHSA-c259-vchc-3vgr) ──────
//
// The shared `token_extract` helpers give `oauth2_introspection` the same
// contract as `key_auth`: a `from_params` token that also rides behind a `;`
// sub-parameter is refused before any introspection call, marked for policy
// redaction, and (with `forward_original_token: false`) stripped even when
// another mechanism authenticates the request.

const AMBIGUOUS_QUERY_TOKEN_BODY: &str = r#"{"error":"Ambiguous token query parameter"}"#;

fn query_only_introspection(forward_original_token: bool) -> Oauth2Introspection {
    query_only_introspection_named("access_token", forward_original_token)
}

fn query_only_introspection_named(
    param: &str,
    forward_original_token: bool,
) -> Oauth2Introspection {
    // The endpoint is never dialed: every request below is decided before
    // introspection.
    Oauth2Introspection::new(
        &json!({
            "providers": [{
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"},
                "from_params": [param],
                "forward_original_token": forward_original_token
            }]
        }),
        PluginHttpClient::default(),
    )
    .unwrap()
}

fn ctx_with_raw_query(raw_query: &str) -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/test".into());
    ctx.set_raw_query_string(raw_query.to_string());
    ctx.materialize_query_params();
    ctx
}

#[tokio::test]
async fn semicolon_aliased_query_token_is_refused_in_single_auth() {
    let plugin = Arc::new(query_only_introspection(false));
    let auth_plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    for raw_query in [
        // Only the alias carries the token: it must not reach introspection.
        "carrier=;access_token=opaque-token",
        // An ordinary occurrence beside a different aliased value.
        "access_token=opaque-token&carrier=;access_token=other-token",
        // The `;` sits in the NAME, so Ferrum's name is `access_token;x`.
        "access_token;x=1&carrier=1",
        // Percent-encoded sub-pair name.
        "carrier=;access%5Ftoken=opaque-token",
    ] {
        let mut ctx = ctx_with_raw_query(raw_query);
        assert_reject_body(
            plugin.authenticate(&mut ctx, &consumer_index).await,
            AMBIGUOUS_QUERY_TOKEN_BODY,
        );
        assert!(ctx.identified_consumer.is_none(), "{raw_query}");
        assert!(ctx.authenticated_identity.is_none(), "{raw_query}");

        let mut ctx = ctx_with_raw_query(raw_query);
        let (status, _, _) =
            run_authentication_phase(AuthMode::Single, &auth_plugins, &mut ctx, &consumer_index)
                .await
                .expect("an ambiguous query token must be rejected");
        assert_eq!(status, 401, "{raw_query}");
        assert!(ctx.identified_consumer.is_none(), "{raw_query}");
    }
}

/// A repeated `&` `from_params` token is refused before any introspection
/// call, like a `;` alias: Ferrum's decoded map keeps the last occurrence,
/// while many backends read the first.
#[tokio::test]
async fn repeated_query_token_is_refused_in_single_auth() {
    let plugin = Arc::new(query_only_introspection(true));
    let auth_plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    for raw_query in [
        "access_token=garbage&access_token=opaque-token",
        "access_token=opaque-token&access_token=garbage",
        "access_token=opaque-token&keep=1&access%5Ftoken=opaque-token",
    ] {
        let mut ctx = ctx_with_raw_query(raw_query);
        assert_reject_body(
            plugin.authenticate(&mut ctx, &consumer_index).await,
            AMBIGUOUS_QUERY_TOKEN_BODY,
        );
        assert!(ctx.identified_consumer.is_none(), "{raw_query}");
        assert!(ctx.authenticated_identity.is_none(), "{raw_query}");

        let mut ctx = ctx_with_raw_query(raw_query);
        let (status, _, _) =
            run_authentication_phase(AuthMode::Single, &auth_plugins, &mut ctx, &consumer_index)
                .await
                .expect("a repeated query token must be rejected");
        assert_eq!(status, 401, "{raw_query}");
        assert!(ctx.identified_consumer.is_none(), "{raw_query}");
    }
}

/// Another mechanism wins a multi-auth chain before `oauth2_introspection`
/// runs while the query token rides only behind a `;`. Discovery runs for
/// every auth instance before the chain short-circuits, so the alias is
/// marked for policy redaction and, because the provider does not forward the
/// original token, removed from the forwarded query.
#[tokio::test]
async fn semicolon_aliased_query_token_is_hidden_when_another_mechanism_wins() {
    let introspection = Arc::new(query_only_introspection(false));
    let key_auth = Arc::new(KeyAuth::new(&json!({})).expect("valid key auth config"));
    let auth_plugins: Vec<Arc<dyn Plugin>> = vec![key_auth.clone(), introspection.clone()];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    let mut ctx = ctx_with_raw_query("carrier=;access_token=opaque-token&keep=1");
    ctx.headers
        .insert("x-api-key".to_string(), "test-api-key".to_string());
    assert!(!ctx.query_params.contains_key("access_token"));

    assert!(
        run_authentication_phase(AuthMode::Multi, &auth_plugins, &mut ctx, &consumer_index)
            .await
            .is_none()
    );
    assert_eq!(ctx.auth_method, Some("key_auth"));
    assert_eq!(
        ctx.metadata
            .get("auth.query_credential_param.access_token")
            .map(String::as_str),
        Some("true"),
        "the alias must be marked so delegated-policy payloads redact it"
    );
    assert_eq!(
        ctx.metadata
            .get("auth.strip_query_param.access_token")
            .map(String::as_str),
        Some("true")
    );

    let mut headers = ctx.headers.clone();
    assert_continue(key_auth.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(introspection.before_proxy(&mut ctx, &mut headers).await);
    let forwarded = ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx);
    assert_eq!(forwarded, "keep=1");
    assert!(!forwarded.contains("opaque-token"));
}

#[tokio::test]
async fn semicolon_aliased_query_token_respects_forward_original_token() {
    let plugin = query_only_introspection(true);
    let raw_query = "carrier=;access_token=opaque-token&keep=1";
    let mut ctx = ctx_with_raw_query(raw_query);
    plugin.mark_query_credentials_for_redaction(&mut ctx);
    // Policy redaction still applies; forwarding is the operator's choice.
    assert_eq!(
        ctx.metadata
            .get("auth.query_credential_param.access_token")
            .map(String::as_str),
        Some("true")
    );
    assert!(
        !ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );
    assert_eq!(
        ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx),
        raw_query
    );
}

/// A `;` alias at any configured query location is terminal for the
/// instance: a bearer token in another location (explicit `Authorization`,
/// the implicit `Authorization` fallback, or a provider with the opposite
/// forwarding setting) must not mask it, in either provider order. The
/// endpoint is unreachable, so reaching introspection would surface as `503`
/// rather than the ambiguous-format `401`.
#[tokio::test]
async fn semicolon_aliased_query_token_is_terminal_beside_a_valid_header_token() {
    let endpoint = "http://127.0.0.1:8181/introspect";
    let param_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "from_params": ["access_token"],
        "forward_original_token": true
    });
    let implicit_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "forward_original_token": false
    });
    let explicit_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "from_headers": [{"name": "Authorization"}],
        "forward_original_token": false
    });
    let configs = [
        json!({"providers": [{
            "introspection_endpoint": endpoint,
            "client_auth": {"method": "none"},
            "from_headers": [{"name": "Authorization"}],
            "from_params": ["access_token"]
        }]}),
        json!({"providers": [param_provider.clone()]}),
        json!({"providers": [param_provider.clone(), implicit_provider.clone()]}),
        json!({"providers": [implicit_provider, param_provider.clone()]}),
        json!({"providers": [param_provider.clone(), explicit_provider.clone()]}),
        json!({"providers": [explicit_provider, param_provider]}),
    ];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    for config in configs {
        let plugin =
            Arc::new(Oauth2Introspection::new(&config, PluginHttpClient::default()).unwrap());
        let auth_plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
        for raw_query in [
            "carrier=;access_token=opaque-token",
            "access_token;x=1&carrier=1",
        ] {
            let mut ctx = ctx_with_raw_query(raw_query);
            ctx.headers.insert(
                "authorization".to_string(),
                "Bearer opaque-token".to_string(),
            );
            assert_reject_body(
                plugin.authenticate(&mut ctx, &consumer_index).await,
                AMBIGUOUS_QUERY_TOKEN_BODY,
            );
            assert!(ctx.identified_consumer.is_none(), "{config} {raw_query}");
            assert!(ctx.authenticated_identity.is_none(), "{config} {raw_query}");

            let mut ctx = ctx_with_raw_query(raw_query);
            ctx.headers.insert(
                "authorization".to_string(),
                "Bearer opaque-token".to_string(),
            );
            let (status, _, _) = run_authentication_phase(
                AuthMode::Single,
                &auth_plugins,
                &mut ctx,
                &consumer_index,
            )
            .await
            .expect("an ambiguous query token must be rejected");
            assert_eq!(status, 401, "{config} {raw_query}");
            assert!(ctx.identified_consumer.is_none(), "{config} {raw_query}");
        }
    }
}

/// The accepted-token strip spans every provider's configured locations: a
/// header provider that hides its token also removes the same token from a
/// forwarding provider's query location, so the instance declares query
/// mutation whenever any provider hides and any provider reads the query.
#[tokio::test]
async fn accepted_token_strip_spans_another_providers_query_location() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "username": "u"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let plugin = Oauth2Introspection::new(
        &json!({"providers": [
            {
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "from_headers": [{"name": "x-opaque-token"}],
                "forward_original_token": false
            },
            {
                "introspection_endpoint": endpoint,
                "client_auth": {"method": "none"},
                "from_params": ["access_token"],
                "forward_original_token": true
            }
        ]}),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert!(plugin.modifies_request_query());

    let mut ctx = ctx_with_raw_query("access_token=shared-opaque-token&keep=1");
    ctx.headers.insert(
        "x-opaque-token".to_string(),
        "shared-opaque-token".to_string(),
    );
    assert_continue(
        plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await,
    );
    assert!(
        ctx.metadata
            .contains_key("auth.strip_query_param.access_token"),
        "the hiding provider strips the forwarding provider's query copy"
    );
    assert_eq!(
        ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx),
        "keep=1"
    );

    // Neither provider hides: no query mutation is declared.
    let forwarding = Oauth2Introspection::new(
        &json!({"providers": [
            {
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"},
                "from_headers": [{"name": "x-opaque-token"}]
            },
            {
                "introspection_endpoint": "http://127.0.0.1:8181/introspect",
                "client_auth": {"method": "none"},
                "from_params": ["access_token"]
            }
        ]}),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert!(!forwarding.modifies_request_query());
}

/// A repeated `&` pair at any configured query location is terminal for the
/// instance and is decided before introspection: a bearer token in another
/// location (explicit `Authorization`, the implicit fallback, or a provider
/// with the opposite forwarding setting) must not mask it, in either provider
/// order, and the provider never receives a request.
#[tokio::test]
async fn repeated_query_token_is_terminal_beside_a_header_token_without_introspecting() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"active": true, "sub": "header-user"})),
        )
        .mount(&server)
        .await;
    let endpoint = format!("{}/introspect", server.uri());
    let param_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "from_params": ["access_token"],
        "forward_original_token": true
    });
    let implicit_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "forward_original_token": false
    });
    let explicit_provider = json!({
        "introspection_endpoint": endpoint,
        "client_auth": {"method": "none"},
        "from_headers": [{"name": "Authorization"}],
        "forward_original_token": false
    });
    let configs = [
        json!({"providers": [{
            "introspection_endpoint": endpoint,
            "client_auth": {"method": "none"},
            "from_headers": [{"name": "Authorization"}],
            "from_params": ["access_token"]
        }]}),
        json!({"providers": [param_provider.clone(), implicit_provider.clone()]}),
        json!({"providers": [implicit_provider, param_provider.clone()]}),
        json!({"providers": [param_provider.clone(), explicit_provider.clone()]}),
        json!({"providers": [explicit_provider, param_provider]}),
    ];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    for config in configs {
        let plugin =
            Arc::new(Oauth2Introspection::new(&config, PluginHttpClient::default()).unwrap());
        let auth_plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
        for raw_query in [
            "access_token=garbage&access_token=opaque-token",
            "access_token=opaque-token&keep=1&access%5Ftoken=opaque-token",
        ] {
            let mut ctx = ctx_with_raw_query(raw_query);
            ctx.headers.insert(
                "authorization".to_string(),
                "Bearer opaque-token".to_string(),
            );
            assert_reject_body(
                plugin.authenticate(&mut ctx, &consumer_index).await,
                AMBIGUOUS_QUERY_TOKEN_BODY,
            );
            assert!(ctx.authenticated_identity.is_none(), "{config} {raw_query}");

            let mut ctx = ctx_with_raw_query(raw_query);
            ctx.headers.insert(
                "authorization".to_string(),
                "Bearer opaque-token".to_string(),
            );
            let (status, _, _) = run_authentication_phase(
                AuthMode::Single,
                &auth_plugins,
                &mut ctx,
                &consumer_index,
            )
            .await
            .expect("a repeated query token must be rejected");
            assert_eq!(status, 401, "{config} {raw_query}");
        }
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a repeated query token must be refused before any introspection call"
    );
}

/// The repeated-name discovery branch for a name Ferrum's decoded map does
/// not hold under the configured spelling: with either plugin order, another
/// mechanism wins without an introspection call, and every occurrence is
/// marked for redaction and stripped.
#[tokio::test]
async fn repeated_raw_spelled_query_token_is_hidden_in_either_plugin_order() {
    let introspection = Arc::new(query_only_introspection_named("tok%41", false));
    let key_auth = Arc::new(KeyAuth::new(&json!({})).expect("valid key auth config"));
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    for auth_plugins in [
        vec![
            key_auth.clone() as Arc<dyn Plugin>,
            introspection.clone() as Arc<dyn Plugin>,
        ],
        vec![
            introspection.clone() as Arc<dyn Plugin>,
            key_auth.clone() as Arc<dyn Plugin>,
        ],
    ] {
        let mut ctx = ctx_with_raw_query("tok%41=one&keep=1&tok%41=two");
        assert!(!ctx.query_params.contains_key("tok%41"));
        ctx.headers
            .insert("x-api-key".to_string(), "test-api-key".to_string());
        assert!(
            run_authentication_phase(AuthMode::Multi, &auth_plugins, &mut ctx, &consumer_index)
                .await
                .is_none()
        );
        assert_eq!(ctx.auth_method, Some("key_auth"));
        assert_eq!(
            ctx.metadata
                .get("auth.query_credential_param.tok%41")
                .map(String::as_str),
            Some("true")
        );
        let mut headers = ctx.headers.clone();
        for plugin in &auth_plugins {
            assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        }
        let forwarded = ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx);
        assert_eq!(forwarded, "keep=1");
    }
}

/// Another mechanism wins a multi-auth chain before `oauth2_introspection`
/// runs while the query token is repeated: discovery marks it for redaction
/// and, because the provider does not forward the original token, removes
/// every occurrence from the forwarded query.
#[tokio::test]
async fn repeated_query_token_is_hidden_when_another_mechanism_wins() {
    let introspection = Arc::new(query_only_introspection(false));
    let key_auth = Arc::new(KeyAuth::new(&json!({})).expect("valid key auth config"));
    let auth_plugins: Vec<Arc<dyn Plugin>> = vec![key_auth.clone(), introspection.clone()];
    let consumer_index = ConsumerIndex::new(&[create_test_consumer()]);
    let mut ctx = ctx_with_raw_query("access_token=one&keep=1&access_token=two");
    ctx.headers
        .insert("x-api-key".to_string(), "test-api-key".to_string());

    assert!(
        run_authentication_phase(AuthMode::Multi, &auth_plugins, &mut ctx, &consumer_index)
            .await
            .is_none()
    );
    assert_eq!(ctx.auth_method, Some("key_auth"));
    assert_eq!(
        ctx.metadata
            .get("auth.query_credential_param.access_token")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ctx.metadata
            .get("auth.strip_query_param.access_token")
            .map(String::as_str),
        Some("true")
    );
    let mut headers = ctx.headers.clone();
    assert_continue(key_auth.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(introspection.before_proxy(&mut ctx, &mut headers).await);
    let forwarded = ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx);
    assert_eq!(forwarded, "keep=1");
}
