//! The `jwks_auth` verified-token cache skips only the signature check of a
//! token the same provider already verified. These tests pin that it does skip
//! it, and what must still hold then: the same outcome, every invalidation (key
//! set, trust deadline, managed withdrawal, `exp`, `nbf`), provider and
//! generation isolation, the per-request checks, the bounds, and the off switch.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrum_edge::_test_support::request_credential_deadline_at;
use ferrum_edge::ConsumerIndex;
use ferrum_edge::config::EnvConfig;
use ferrum_edge::plugins::utils::cert_hash::sha256_base64url_no_pad;
use ferrum_edge::plugins::utils::introspection_cache::TokenKey;
use ferrum_edge::plugins::utils::jwks_cache::refresh_managed_jwks_stores;
use ferrum_edge::plugins::utils::jwks_store::{CachedJwk, JwksKeyStore};
use ferrum_edge::plugins::utils::jwt_verifier::verifications_on_this_thread_for_test;
use ferrum_edge::plugins::utils::verified_jwt_cache::{
    MAX_ENTRY_BYTES, MAX_TOKEN_BYTES, VerifiedTokens,
};
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext, jwks_auth::JwksAuth};
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::tls::managed::ManagedTlsRecord;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use super::jwks_auth_managed_source_tests::run_in_child_process;
use super::jwks_auth_support::{cache_test_lock, default_client, make_ctx};
use super::plugin_utils::{assert_continue, assert_reject};

const ISSUER: &str = "https://cache-idp.example.com";

/// One P-256 signing key: its public JWK and the matching encoder.
struct SigningKey {
    kid: String,
    jwk: Value,
    encoding: EncodingKey,
}

fn signing_key(kid: &str) -> SigningKey {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 key");
    let point = key_pair.public_key_raw();
    assert_eq!(point.len(), 65, "uncompressed P-256 point");
    SigningKey {
        kid: kid.to_string(),
        jwk: json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        }),
        encoding: EncodingKey::from_ec_pem(key_pair.serialize_pem().as_bytes())
            .expect("EC encoding key"),
    }
}

fn jwks_document(keys: &[&SigningKey]) -> Value {
    json!({ "keys": keys.iter().map(|key| key.jwk.clone()).collect::<Vec<_>>() })
}

fn now() -> i64 {
    UtcTimestamp::now().unix_timestamp()
}

/// Sign `claims`, adding `iss` and a one-hour `exp` where absent.
fn token(key: &SigningKey, claims: Value) -> String {
    let mut claims = claims;
    let members = claims.as_object_mut().expect("claims object");
    members.entry("iss").or_insert_with(|| json!(ISSUER));
    members.entry("exp").or_insert_with(|| json!(now() + 3600));
    sign_exact(key, &claims)
}

fn sign_exact(key: &SigningKey, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key.kid.clone());
    encode(&header, claims, &key.encoding).expect("sign token")
}

fn plugin(config: &Value) -> JwksAuth {
    JwksAuth::new(config, default_client()).expect("valid jwks_auth config")
}

fn inline_plugin(key: &SigningKey) -> JwksAuth {
    plugin(&json!({"providers": [{"issuer": ISSUER, "jwks": jwks_document(&[key])}]}))
}

fn request(bearer: &str) -> RequestContext {
    let mut ctx = make_ctx();
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {bearer}"));
    ctx
}

async fn authenticate_ctx(plugin: &JwksAuth, ctx: &mut RequestContext) -> PluginResult {
    plugin.authenticate(ctx, &ConsumerIndex::new(&[])).await
}

async fn authenticate(plugin: &JwksAuth, bearer: &str) -> PluginResult {
    authenticate_ctx(plugin, &mut request(bearer)).await
}

/// A token is retained from its second verification on, so a token that is used
/// once leaves nothing behind. A few more verifications are allowed for: the
/// table that recognizes it is shared with every other test.
async fn authenticate_until_cached(plugin: &JwksAuth, bearer: &str) {
    assert_continue(authenticate(plugin, bearer).await);
    assert_eq!(plugin.verified_token_cached_for_test(bearer), [false]);
    for _ in 0..5 {
        assert_continue(authenticate(plugin, bearer).await);
        if plugin.verified_token_cached_for_test(bearer) == [true] {
            return;
        }
    }
    panic!("the token was never cached");
}

/// A JWKS endpoint whose document a test can replace.
struct JwksEndpoint {
    server: wiremock::MockServer,
}

impl JwksEndpoint {
    async fn start(document: Value) -> Self {
        let endpoint = Self {
            server: wiremock::MockServer::start().await,
        };
        endpoint.publish(document).await;
        endpoint
    }

    async fn publish(&self, document: Value) {
        self.server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(document))
            .mount(&self.server)
            .await;
    }

    fn uri(&self) -> String {
        format!("{}/jwks", self.server.uri())
    }
}

/// A provider that reads its keys from `endpoint`, with the key set loaded.
async fn remote_plugin(endpoint: &JwksEndpoint) -> (JwksAuth, Arc<JwksKeyStore>) {
    let plugin = plugin(&json!({
        "providers": [{"issuer": ISSUER, "jwks_uri": endpoint.uri()}]
    }));
    plugin.warmup_jwks().await;
    let store = plugin
        .remote_jwks_stores_for_test()
        .pop()
        .expect("remote key store");
    (plugin, store)
}

/// A plugin as a published configuration generation runs it: its remote stores
/// are the process-wide ones, shared by every consumer of the same URI. The
/// caller holds the shared-store test lock.
fn live_plugin(config: &Value) -> JwksAuth {
    let plugin = plugin(config);
    plugin
        .start_background_tasks()
        .expect("runtime starts the shared store");
    plugin
}

/// Everything a request can observe of one `authenticate` call.
#[derive(Debug, PartialEq)]
struct Outcome {
    rejection: Option<(u16, String, BTreeMap<String, String>)>,
    identity: Option<String>,
    identity_header: Option<String>,
    auth_method: Option<&'static str>,
    has_realm: bool,
    metadata: BTreeMap<String, String>,
    mesh_claims: BTreeMap<String, String>,
}

async fn outcome(plugin: &JwksAuth, bearer: &str) -> (Outcome, RequestContext) {
    let mut ctx = request(bearer);
    let rejection = match authenticate_ctx(plugin, &mut ctx).await {
        PluginResult::Continue => None,
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => Some((status_code, body, headers.into_iter().collect())),
        other => panic!("unexpected result {other:?}"),
    };
    let outcome = Outcome {
        rejection,
        identity: ctx.authenticated_identity.clone(),
        identity_header: ctx.authenticated_identity_header.clone(),
        auth_method: ctx.auth_method,
        has_realm: ctx.authenticated_identity_realm().is_some(),
        metadata: ctx
            .metadata
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        mesh_claims: ctx
            .mesh_request_auth_claims
            .iter()
            .map(|(name, value)| (name.clone(), format!("{value:?}")))
            .collect(),
    };
    (outcome, ctx)
}

// ─── Same outcome ───────────────────────────────────────────────────────

/// The claims a hit hands to authorization, identity, header fan-out, and
/// mesh staging are the ones the miss verified, for accepted and for denied
/// tokens. The scope and role denials also prove those checks run on a hit.
#[tokio::test]
async fn a_hit_and_a_miss_produce_the_same_outcome() {
    let key = signing_key("k1");
    let config = json!({
        "providers": [{
            "issuer": ISSUER,
            "jwks": jwks_document(&[&key]),
            "audiences": ["orders"],
            "required_scopes": ["orders:read"],
            "required_roles": ["customer"],
            "role_claim": "realm_access.roles",
            "consumer_header_claim": "email"
        }],
        "claim_headers": {"sub": "x-jwt-sub", "groups": "x-jwt-groups"},
        "emit_mesh_request_principal_metadata": true
    });
    let base = json!({
        "sub": "alice",
        "aud": "orders",
        "scope": "openid orders:read",
        "realm_access": {"roles": ["customer", "admin"]}
    });
    let with = |extra: Value| {
        let mut claims = base.clone();
        for (name, value) in extra.as_object().expect("extra claims") {
            claims[name] = value.clone();
        }
        claims
    };
    for (name, claims, status) in [
        ("plain", base.clone(), None),
        (
            "array audience, array claims, separate header claim",
            with(json!({
                "aud": ["billing", "orders"],
                "groups": ["ops", "support"],
                "email": "alice@example.com"
            })),
            None,
        ),
        (
            "fractional numeric dates",
            with(json!({"exp": now() as f64 + 1800.5, "nbf": now() as f64 - 30.5})),
            None,
        ),
        ("no identity claim", with(json!({"sub": null})), None),
        ("missing scope", with(json!({"scope": "openid"})), Some(403)),
        (
            "missing role",
            with(json!({"realm_access": {"roles": ["guest"]}})),
            Some(403),
        ),
        (
            "over-long identity",
            with(json!({"sub": "s".repeat(600)})),
            Some(403),
        ),
    ] {
        let plugin = plugin(&config);
        let token = token(&key, claims);
        let (miss, miss_ctx) = outcome(&plugin, &token).await;
        assert_eq!(
            miss.rejection.as_ref().map(|rejection| rejection.0),
            status,
            "{name}: {miss:?}"
        );
        for _ in 0..5 {
            assert_eq!(miss, outcome(&plugin, &token).await.0, "{name}");
            if plugin.verified_token_cached_for_test(&token) == [true] {
                break;
            }
        }

        let verifications = verifications_on_this_thread_for_test();
        let (hit, hit_ctx) = outcome(&plugin, &token).await;
        assert_eq!(miss, hit, "{name}");
        assert_eq!(
            verifications_on_this_thread_for_test(),
            verifications,
            "{name}: a hit must not verify the token"
        );
        assert!(
            miss_ctx.authenticated_identity_realm() == hit_ctx.authenticated_identity_realm(),
            "{name}: the identity realm must not depend on the cache"
        );
        match (
            request_credential_deadline_at(&miss_ctx),
            request_credential_deadline_at(&hit_ctx),
        ) {
            (None, None) => {}
            (Some(miss), Some(hit)) => assert!(
                hit.max(miss) - hit.min(miss) <= Duration::from_secs(2),
                "{name}: credential deadline moved"
            ),
            _ => panic!("{name}: credential deadline must not depend on the cache"),
        }
    }
}

// ─── What is never cached ───────────────────────────────────────────────

/// Changing one byte of the signature makes a different token: it is verified
/// in full and refused although its header and payload equal a cached one, and
/// refusing it neither records it nor disturbs the genuine entry.
#[tokio::test]
async fn a_changed_signature_is_refused_beside_a_cached_token() {
    let key = signing_key("k1");
    let plugin = inline_plugin(&key);
    let genuine = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &genuine).await;

    let signature_start = genuine.rfind('.').expect("compact JWS") + 1;
    for offset in [0, 20, 50] {
        let at = signature_start + offset;
        let replacement = if genuine.as_bytes()[at] == b'A' {
            "B"
        } else {
            "A"
        };
        let mut forged = genuine.clone();
        forged.replace_range(at..=at, replacement);
        for _ in 0..3 {
            assert_reject(authenticate(&plugin, &forged).await, Some(401));
            assert_eq!(plugin.verified_token_cached_for_test(&forged), [false]);
        }
    }
    assert_eq!(plugin.verified_token_cached_for_test(&genuine), [true]);
    assert_continue(authenticate(&plugin, &genuine).await);
}

/// A token with no `exp` has no window to re-check, and a token the provider's
/// token-type policy refuses was never admitted.
#[tokio::test]
async fn tokens_without_exp_and_refused_token_types_are_not_cached() {
    let key = signing_key("k1");
    let plugin = plugin(&json!({"providers": [{
        "issuer": ISSUER,
        "jwks": jwks_document(&[&key]),
        "require_exp": false
    }]}));

    let unbounded = sign_exact(&key, &json!({"iss": ISSUER, "sub": "alice"}));
    let id_token = token(&key, json!({"sub": "alice", "at_hash": "abc"}));
    for _ in 0..3 {
        assert_continue(authenticate(&plugin, &unbounded).await);
        assert_eq!(plugin.verified_token_cached_for_test(&unbounded), [false]);
        assert_reject(authenticate(&plugin, &id_token).await, Some(401));
        assert_eq!(plugin.verified_token_cached_for_test(&id_token), [false]);
    }
}

#[tokio::test]
async fn the_off_switch_verifies_every_request() {
    let key = signing_key("k1");
    let mut config = json!({
        "providers": [{"issuer": ISSUER, "jwks": jwks_document(&[&key])}],
        "cache_verified_tokens": false
    });
    let off = plugin(&config);
    let token = token(&key, json!({"sub": "alice"}));
    for _ in 0..4 {
        let verifications = verifications_on_this_thread_for_test();
        assert_continue(authenticate(&off, &token).await);
        assert_eq!(verifications_on_this_thread_for_test(), verifications + 1);
        assert_eq!(off.verified_token_cached_for_test(&token), [false]);
    }

    config["cache_verified_tokens"] = json!("false");
    assert!(JwksAuth::new(&config, default_client()).is_err());
}

/// `FERRUM_JWKS_VERIFIED_TOKEN_CACHE_MAX_BYTES=0` turns the cache off for every
/// instance, also where the configuration asks for it. The limit is fixed once
/// per process, so this runs in a child process.
#[tokio::test]
async fn a_zero_process_limit_verifies_every_request() {
    const CHILD_ENV: &str = "FERRUM_TEST_VERIFIED_TOKEN_CACHE_LIMIT_CHILD";
    const TEST_NAME: &str = "unit::plugins::jwks_auth_verified_cache_tests::a_zero_process_limit_verifies_every_request";
    if std::env::var_os(CHILD_ENV).is_none() {
        run_in_child_process(TEST_NAME, &[(CHILD_ENV, "1".as_ref())]);
        return;
    }

    ferrum_edge::startup::initialize_gateway_buffer_budgets(&EnvConfig {
        jwks_verified_token_cache_max_bytes: 0,
        ..EnvConfig::default()
    });
    let key = signing_key("k1");
    let default = json!({"providers": [{"issuer": ISSUER, "jwks": jwks_document(&[&key])}]});
    let mut requested = default.clone();
    requested["cache_verified_tokens"] = json!(true);
    let token = token(&key, json!({"sub": "alice"}));
    for config in [default, requested] {
        let plugin = plugin(&config);
        for _ in 0..4 {
            assert_verifications(&plugin, &token, 1).await;
            assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
        }
    }
    // Not merely an empty cache: without one, no token is hashed and neither
    // the fingerprint table nor the sweep is used.
    assert!(VerifiedTokens::new(0).is_none());
}

// ─── Key set and trust ──────────────────────────────────────────────────

/// A verification that finishes after a refresh ran under a retired key set.
/// Recording it would displace what the current key set already verified.
#[tokio::test]
async fn a_verification_that_outlives_its_key_set_is_not_recorded() {
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    let record = plugin
        .verify_then_record_for_test(&token)
        .expect("the token verifies");
    let other = signing_key("k2");
    endpoint.publish(jwks_document(&[&key, &other])).await;
    store.fetch_keys().await.expect("refresh");
    assert_continue(authenticate(&plugin, &token).await);
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);
    record();
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);

    // Under the key set it ran with, the same step does record.
    endpoint.publish(jwks_document(&[&other, &key])).await;
    store.fetch_keys().await.expect("refresh");
    let record = plugin
        .verify_then_record_for_test(&token)
        .expect("the token verifies");
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
    record();
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);
}

/// The next request with `bearer` is accepted after `expected` full
/// verifications.
async fn assert_verifications(plugin: &JwksAuth, bearer: &str, expected: u64) {
    let before = verifications_on_this_thread_for_test();
    assert_continue(authenticate(plugin, bearer).await);
    assert_eq!(verifications_on_this_thread_for_test() - before, expected);
}

/// A refresh that reads the same document vouches for the same keys, so tokens
/// stay cached, whatever caused it. It is still a refresh: the trust deadline
/// moves and an earlier failure is forgotten.
#[tokio::test]
async fn a_refresh_with_the_same_document_keeps_a_cached_token() {
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let unknown = token(&signing_key("unknown"), json!({"sub": "mallory"}));
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    let deadline = store.expiry_deadline();
    store.fetch_keys().await.expect("refresh");
    assert!(store.expiry_deadline() > deadline, "trust must advance");
    assert_verifications(&plugin, &token, 0).await;

    // After a failed refresh, which keeps the key set and its document.
    endpoint.publish(json!({"keys": []})).await;
    store.fetch_keys().await.expect_err("empty key set");
    assert_eq!(store.health_snapshot().consecutive_failures, 1);
    endpoint.publish(jwks_document(&[&key])).await;
    store.fetch_keys().await.expect("refresh");
    let health = store.health_snapshot();
    assert_eq!(
        (health.last_failure, health.consecutive_failures),
        (None, 0)
    );
    assert_verifications(&plugin, &token, 0).await;

    // A refetch that any client can cause with an unknown `kid`.
    let refresh = store.start_background_refresh(Duration::from_secs(3_600));
    let before = store.refresh_completions();
    assert_reject(authenticate(&plugin, &unknown).await, Some(401));
    assert_eq!(store.kid_miss_refresh_requests(), 1);
    store.wait_for_refresh_completion_after(before).await;
    refresh.abort();
    assert_verifications(&plugin, &token, 0).await;
}

/// Only the document installed last counts. Going back to an earlier one is a
/// change like any other, and must bring back that document's keys.
#[tokio::test]
async fn returning_to_an_earlier_document_starts_over_with_its_keys() {
    let (first, second) = (signing_key("k1"), signing_key("k2"));
    let endpoint = JwksEndpoint::start(jwks_document(&[&first])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let first_token = token(&first, json!({"sub": "alice"}));
    let second_token = token(&second, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &first_token).await;

    endpoint.publish(jwks_document(&[&second])).await;
    store.fetch_keys().await.expect("refresh");
    assert_reject(authenticate(&plugin, &first_token).await, Some(401));
    authenticate_until_cached(&plugin, &second_token).await;

    endpoint.publish(jwks_document(&[&first])).await;
    store.fetch_keys().await.expect("refresh");
    assert_reject(authenticate(&plugin, &second_token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&first_token), [false]);
    assert_verifications(&plugin, &first_token, 1).await;
}

/// Another document is a new key set, so a cached token is verified again: it
/// survives when its key is kept, and is refused once the same `kid` names
/// another key or the key is gone.
#[tokio::test]
async fn a_replaced_or_removed_key_invalidates_a_cached_token() {
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    // One more key. One verification under the new key set restores the entry.
    endpoint
        .publish(jwks_document(&[&key, &signing_key("k2")]))
        .await;
    store.fetch_keys().await.expect("refresh");
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
    assert_verifications(&plugin, &token, 1).await;
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);

    // Another key under the same `kid`.
    let replacement = signing_key("k1");
    endpoint.publish(jwks_document(&[&replacement])).await;
    store.fetch_keys().await.expect("refresh");
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);

    // The original key back, then removed.
    endpoint.publish(jwks_document(&[&key])).await;
    store.fetch_keys().await.expect("refresh");
    assert_continue(authenticate(&plugin, &token).await);
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);
    endpoint
        .publish(jwks_document(&[&signing_key("other")]))
        .await;
    store.fetch_keys().await.expect("refresh");
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
}

/// A failed refresh keeps the last key set in bounded grace, so a hit may
/// continue; once that set is past its maximum stale age nothing is trusted,
/// cached or not, until a refresh confirms the document again.
#[tokio::test]
async fn an_expired_key_set_refuses_a_cached_token() {
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    endpoint.publish(json!({"keys": []})).await;
    store.fetch_keys().await.expect_err("empty key set");
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);
    assert_continue(authenticate(&plugin, &token).await);

    let max_stale = Duration::from_secs(600);
    store.configure_trust_policy(max_stale, max_stale);
    tokio::time::pause();
    tokio::time::advance(max_stale).await;
    tokio::time::resume();
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);

    endpoint.publish(jwks_document(&[&key])).await;
    store.fetch_keys().await.expect("refresh");
    assert_verifications(&plugin, &token, 0).await;
}

/// A managed record follows the same rule on every re-read. Withdrawing it
/// refuses its tokens at once, and restoring it, even unchanged, starts over.
#[tokio::test]
#[serial_test::serial(jwks_remote_global_cache)]
async fn a_withdrawn_managed_record_refuses_a_cached_token() {
    let _guard = cache_test_lock().lock().await;
    let store = ferrum_edge::tls::managed::global_store().expect("process managed store");
    let id = format!("verified-cache-{}", uuid::Uuid::new_v4().simple());
    let key = signing_key("managed");
    let upsert = || {
        store
            .upsert(
                ManagedTlsRecord::new_jwks(
                    id.clone(),
                    id.clone(),
                    None,
                    jwks_document(&[&key]).to_string(),
                ),
                true,
            )
            .expect("upsert managed JWKS")
    };
    upsert();

    let plugin = plugin(&json!({"providers": [{
        "issuer": ISSUER,
        "jwks_source": format!("managed://jwks/{id}#jwks")
    }]}));
    plugin
        .start_background_tasks()
        .expect("runtime starts the shared store");
    plugin.commit_background_tasks();
    plugin.warmup_jwks().await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    refresh_managed_jwks_stores().await;
    assert_verifications(&plugin, &token, 0).await;

    store.delete(&id).expect("delete record");
    refresh_managed_jwks_stores().await;
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);

    upsert();
    refresh_managed_jwks_stores().await;
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
    assert_verifications(&plugin, &token, 1).await;
    store.delete(&id).expect("delete record");
}

// ─── Time ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_cached_token_is_refused_once_it_expires() {
    let key = signing_key("k1");
    let plugin = inline_plugin(&key);
    let (token, expires_at) = loop {
        let expires_at = now() + 2;
        let token = token(&key, json!({"sub": "alice", "exp": expires_at}));
        authenticate(&plugin, &token).await;
        let result = authenticate(&plugin, &token).await;
        if plugin.verified_token_cached_for_test(&token) == [true] {
            assert_continue(result);
            break (token, expires_at);
        }
        assert!(now() > expires_at, "only a stalled runner may retry");
    };

    while now() <= expires_at {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
}

fn key_set(key: &SigningKey) -> Arc<HashMap<String, CachedJwk>> {
    JwksKeyStore::from_inline_jwks(&jwks_document(&[key]).to_string())
        .expect("inline JWKS")
        .trusted_keys()
        .expect("inline keys are trusted")
}

fn isolated(leeway: u64) -> VerifiedTokens {
    VerifiedTokens::isolated_for_test(leeway, 1024 * 1024, Duration::from_secs(900))
}

/// The boundary instants of `jsonwebtoken`: accepted while
/// `exp >= now - leeway` and `nbf <= now + leeway`, with a fraction never
/// widening the window. The clock is injected, so this also covers a wall
/// clock that steps back across `nbf`, or to within the leeway of the epoch,
/// where the verifier's unsigned arithmetic decides alone.
#[test]
fn a_hit_requires_the_time_window_with_the_verifier_leeway() {
    let keys = key_set(&signing_key("k1"));
    let key = TokenKey::from_token("token");
    for (leeway, claims, live, dead) in [
        (0, json!({"exp": 2_000}), vec![0, 1_999, 2_000], vec![2_001]),
        (
            30,
            json!({"exp": 2_000}),
            vec![30, 2_030],
            vec![0, 29, 2_031],
        ),
        (
            0,
            json!({"exp": 2_000, "nbf": 1_000}),
            vec![1_000, 2_000],
            vec![999, 2_001],
        ),
        (
            30,
            json!({"exp": 2_000, "nbf": 1_000}),
            vec![970, 2_030],
            vec![969, 2_031],
        ),
        (
            0,
            json!({"exp": 2_000.5, "nbf": 1_000.5}),
            vec![1_001, 2_000],
            vec![1_000, 2_001],
        ),
    ] {
        let cache = isolated(leeway);
        cache.insert(&key, &Arc::new(claims.clone()), &keys, 1_500);
        for now in live {
            assert!(
                cache.get(&key, &keys, now).is_some(),
                "{claims} leeway {leeway} at {now}"
            );
        }
        for now in dead {
            assert!(
                cache.get(&key, &keys, now).is_none(),
                "{claims} leeway {leeway} at {now}"
            );
        }
        // An unreadable clock is never inside a window.
        assert!(cache.get(&key, &keys, u64::MAX).is_none());
    }
}

/// Equal key sets are still different key sets: only the one that verified the
/// token vouches for it, and verifying again under the new one takes over.
#[test]
fn a_hit_requires_the_same_key_set_instance() {
    let signer = signing_key("k1");
    let (first, second) = (key_set(&signer), key_set(&signer));
    let key = TokenKey::from_token("token");
    let claims = Arc::new(json!({"exp": 2_000}));
    let cache = isolated(0);

    cache.insert(&key, &claims, &first, 1_000);
    assert!(cache.get(&key, &first, 1_000).is_some());
    assert!(cache.get(&key, &second, 1_000).is_none());

    cache.insert(&key, &claims, &second, 1_000);
    assert!(cache.get(&key, &second, 1_000).is_some());
    assert!(cache.get(&key, &first, 1_000).is_none());
}

#[test]
fn unusable_numeric_dates_are_not_cached() {
    let keys = key_set(&signing_key("k1"));
    let key = TokenKey::from_token("token");
    for claims in [
        json!({"sub": "alice"}),
        json!({"exp": null}),
        json!({"exp": "2000"}),
        json!({"exp": 1e300}),
        json!({"exp": 2_000, "nbf": null}),
        json!({"exp": 2_000, "nbf": "1000"}),
    ] {
        let cache = isolated(0);
        cache.insert(&key, &Arc::new(claims.clone()), &keys, 1_000);
        assert_eq!(cache.sweep_for_test(), 0, "{claims}");
    }
}

// ─── Providers ──────────────────────────────────────────────────────────

/// Two providers with different policy on one shared remote key set, so the key
/// set cannot tell them apart: the second one's cached answer never stands in
/// for the first one's refusal, and the first is still asked first.
#[tokio::test]
#[serial_test::serial(jwks_remote_global_cache)]
async fn providers_that_share_a_key_set_do_not_share_verified_tokens() {
    let _guard = cache_test_lock().lock().await;
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let plugin = live_plugin(&json!({"providers": [
        {
            "jwks_uri": endpoint.uri(),
            "required_claims": {"tier": "gold"},
            "consumer_identity_claim": "sub"
        },
        {"jwks_uri": endpoint.uri(), "consumer_identity_claim": "email"}
    ]}));
    plugin.warmup_jwks().await;
    let stores = plugin.remote_jwks_stores_for_test();
    assert!(stores.len() == 2 && Arc::ptr_eq(&stores[0], &stores[1]));

    let silver = token(
        &key,
        json!({"sub": "alice", "email": "alice@example.com", "tier": "silver"}),
    );
    let gold = token(
        &key,
        json!({"sub": "bob", "email": "bob@example.com", "tier": "gold"}),
    );
    for _ in 0..5 {
        let (silver_outcome, _) = outcome(&plugin, &silver).await;
        assert_eq!(
            silver_outcome.identity.as_deref(),
            Some("alice@example.com")
        );
        let (gold_outcome, _) = outcome(&plugin, &gold).await;
        assert_eq!(gold_outcome.identity.as_deref(), Some("bob"));
    }
    assert_eq!(
        plugin.verified_token_cached_for_test(&silver),
        [false, true]
    );
    assert_eq!(plugin.verified_token_cached_for_test(&gold), [true, false]);
}

/// A reload builds a new plugin instance on the same shared key set. What the
/// old policy verified says nothing about the new one.
#[tokio::test]
#[serial_test::serial(jwks_remote_global_cache)]
async fn a_reloaded_policy_does_not_reuse_verified_tokens() {
    let _guard = cache_test_lock().lock().await;
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let mut provider = json!({"issuer": ISSUER, "jwks_uri": endpoint.uri()});
    let before = live_plugin(&json!({"providers": [provider]}));
    before.warmup_jwks().await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&before, &token).await;

    let unchanged = live_plugin(&json!({"providers": [provider]}));
    provider["required_claims"] = json!({"tier": "gold"});
    let stricter = live_plugin(&json!({"providers": [provider]}));
    let stores = before.remote_jwks_stores_for_test();
    for reloaded in [&unchanged, &stricter] {
        let reloaded_stores = reloaded.remote_jwks_stores_for_test();
        assert!(Arc::ptr_eq(&stores[0], &reloaded_stores[0]));
        assert_eq!(reloaded.verified_token_cached_for_test(&token), [false]);
    }
    for _ in 0..3 {
        assert_reject(authenticate(&stricter, &token).await, Some(401));
        assert_eq!(stricter.verified_token_cached_for_test(&token), [false]);
    }
    // The key set never changed, so only the instance separated them.
    assert_eq!(before.verified_token_cached_for_test(&token), [true]);
}

/// An issuer-less provider may not vouch for a token from a realm that requires
/// a sender constraint, so it is never asked to verify one and caches none.
#[tokio::test]
async fn a_token_from_a_sender_constrained_realm_is_refused_and_not_cached() {
    let key = signing_key("k1");
    let jwks = jwks_document(&[&key]);
    let plugin = plugin(&json!({"providers": [
        {
            "issuer": ISSUER,
            "jwks": jwks,
            "audiences": ["orders"],
            "require_mtls_binding": true
        },
        {"jwks": jwks}
    ]}));
    let token = token(&key, json!({"sub": "alice"}));
    for _ in 0..5 {
        assert_reject(authenticate(&plugin, &token).await, Some(401));
    }
    assert_eq!(
        plugin.verified_token_cached_for_test(&token),
        [false, false]
    );
}

// ─── Sender constraint ──────────────────────────────────────────────────

/// RFC 8705: the certificate binding is a property of the connection, so a
/// cached token still needs the bound certificate on every request. (The DPoP
/// counterpart is `dpop_cached_token_still_needs_a_fresh_proof` in
/// `jwks_auth_tests`.)
#[tokio::test]
async fn a_cached_certificate_bound_token_still_needs_its_certificate() {
    let key = signing_key("k1");
    let plugin = plugin(&json!({"providers": [{
        "issuer": ISSUER,
        "jwks": jwks_document(&[&key]),
        "require_mtls_binding": true
    }]}));
    let certificate = b"bound client certificate".to_vec();
    let token = token(
        &key,
        json!({"sub": "alice", "cnf": {"x5t#S256": sha256_base64url_no_pad(&certificate)}}),
    );
    let present = |certificate: Option<&[u8]>| {
        let mut ctx = request(&token);
        ctx.tls_client_cert_der = certificate.map(|der| Arc::new(der.to_vec()));
        ctx
    };

    for _ in 0..5 {
        assert_continue(authenticate_ctx(&plugin, &mut present(Some(&certificate))).await);
    }
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);
    assert_reject(
        authenticate_ctx(&plugin, &mut present(None)).await,
        Some(401),
    );
    assert_reject(
        authenticate_ctx(&plugin, &mut present(Some(b"another certificate"))).await,
        Some(401),
    );
    assert_continue(authenticate_ctx(&plugin, &mut present(Some(&certificate))).await);
}

// ─── Bounds ─────────────────────────────────────────────────────────────

fn padded_claims(bytes: usize) -> Arc<Value> {
    Arc::new(json!({"exp": 2_000, "pad": "p".repeat(bytes)}))
}

/// Sweep until `done`: the cache frees memory in batches, and only once no
/// reader anywhere in the process can still see it.
fn sweep_until(cache: &VerifiedTokens, what: &str, done: impl Fn(u64) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !done(cache.sweep_for_test()) {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The byte bound counts claims, and an evicted entry gives its claims back.
#[test]
fn retained_claims_stay_inside_the_byte_bound() {
    let keys = key_set(&signing_key("k1"));
    let max_bytes = 1024 * 1024;
    let cache = VerifiedTokens::isolated_for_test(0, max_bytes, Duration::from_secs(900));
    let entry_bytes = MAX_ENTRY_BYTES - 2 * 1024;
    let mut retained = Vec::new();
    for serial in 0..100 {
        let claims = padded_claims(entry_bytes);
        let token = TokenKey::from_token(&format!("bounded-{serial}"));
        cache.insert(&token, &claims, &keys, 1_000);
        retained.push(Arc::downgrade(&claims));
    }
    sweep_until(&cache, "charges stay above the bound", |bytes| {
        bytes <= max_bytes
    });
    assert!(cache.sweep_for_test() > max_bytes / 2, "the bound is used");
    sweep_until(&cache, "evicted claims stay in memory", |_| {
        let live = retained.iter().filter(|claims| claims.strong_count() > 0);
        live.count() * entry_bytes <= max_bytes as usize
    });

    let cache = isolated(0);
    let oversized = TokenKey::from_token("oversized claims");
    cache.insert(&oversized, &padded_claims(MAX_ENTRY_BYTES), &keys, 1_000);
    assert_eq!(cache.sweep_for_test(), 0);
}

/// Claims leave memory at the token's expiry or at the retention limit,
/// whichever is first, although no request touches the cache again. Paused time
/// makes the periodic sweep run at once; the deadlines are in real time.
#[tokio::test(start_paused = true)]
async fn claims_are_released_at_their_deadline_without_further_use() {
    let keys = key_set(&signing_key("k1"));
    for (name, max_retention, expires_in) in [
        ("token expiry", Duration::from_secs(900), 1),
        (
            "retention limit",
            Duration::from_secs(1),
            i64::from(u32::MAX) * 1_000,
        ),
    ] {
        let cache = VerifiedTokens::isolated_for_test(0, 1024 * 1024, max_retention);
        let claims = Arc::new(json!({"exp": 1_000 + expires_in, "email": "alice@example.com"}));
        cache.insert(&TokenKey::from_token(name), &claims, &keys, 1_000);
        assert!(Arc::strong_count(&claims) > 1, "{name}: retained");
        let give_up = std::time::Instant::now() + Duration::from_secs(30);
        while Arc::strong_count(&claims) > 1 {
            assert!(std::time::Instant::now() < give_up, "{name}: never freed");
            std::thread::sleep(Duration::from_millis(100));
            tokio::time::sleep(Duration::from_secs(61)).await;
        }
    }
}

#[tokio::test]
async fn an_oversized_token_is_verified_but_not_cached() {
    let key = signing_key("k1");
    let plugin = inline_plugin(&key);
    let token = token(
        &key,
        json!({"sub": "alice", "pad": "p".repeat(MAX_TOKEN_BYTES)}),
    );
    for _ in 0..3 {
        assert_continue(authenticate(&plugin, &token).await);
        assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
    }
}
