//! The `jwks_auth` verified-token cache skips only the signature check of a
//! token the same provider already verified. These tests pin what must still
//! hold when it does: the same outcome, every invalidation (key set, trust
//! deadline, managed withdrawal, `exp`, `nbf`), provider isolation, the
//! per-request checks, and the bounds.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrum_edge::_test_support::request_credential_deadline_at;
use ferrum_edge::ConsumerIndex;
use ferrum_edge::plugins::utils::cert_hash::sha256_base64url_no_pad;
use ferrum_edge::plugins::utils::introspection_cache::TokenKey;
use ferrum_edge::plugins::utils::jwks_cache::refresh_managed_jwks_stores;
use ferrum_edge::plugins::utils::jwks_store::{CachedJwk, JwksKeyStore};
use ferrum_edge::plugins::utils::verified_jwt_cache::{
    GUARANTEED_BYTES, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_PROCESS_RETAINED_BYTES, MAX_RETAINED_BYTES,
    MAX_TOKEN_BYTES, VerifiedJwtCache,
};
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext, jwks_auth::JwksAuth};
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::tls::managed::ManagedTlsRecord;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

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

/// A token is retained from its second verification on: present it twice.
async fn authenticate_until_cached(plugin: &JwksAuth, bearer: &str) {
    for cached in [false, true] {
        assert_continue(authenticate(plugin, bearer).await);
        assert_eq!(plugin.verified_token_cached_for_test(bearer), [cached]);
    }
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
        assert_eq!(miss, outcome(&plugin, &token).await.0, "{name}");
        assert_eq!(
            plugin.verified_token_cached_for_test(&token),
            [true],
            "{name}"
        );

        let (hit, hit_ctx) = outcome(&plugin, &token).await;
        assert_eq!(miss, hit, "{name}");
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

// ─── Key set and trust ──────────────────────────────────────────────────

/// Every refresh installs a new key set, so a cached token is verified again:
/// it survives a refresh that keeps its key, and is refused once the same
/// `kid` names another key or the key is gone.
#[tokio::test]
async fn a_replaced_or_removed_key_invalidates_a_cached_token() {
    let key = signing_key("k1");
    let endpoint = JwksEndpoint::start(jwks_document(&[&key])).await;
    let (plugin, store) = remote_plugin(&endpoint).await;
    let token = token(&key, json!({"sub": "alice"}));
    authenticate_until_cached(&plugin, &token).await;

    // The same document again. One verification under the new key set restores
    // the entry.
    store.fetch_keys().await.expect("refresh");
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
    assert_continue(authenticate(&plugin, &token).await);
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
/// cached or not.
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

    store.configure_trust_policy(Duration::ZERO, Duration::ZERO);
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
}

#[tokio::test]
#[serial_test::serial(jwks_remote_global_cache)]
async fn a_withdrawn_managed_record_refuses_a_cached_token() {
    let _guard = cache_test_lock().lock().await;
    let store = ferrum_edge::tls::managed::global_store().expect("process managed store");
    let id = format!("verified-cache-{}", uuid::Uuid::new_v4().simple());
    let key = signing_key("managed");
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
        .expect("upsert managed JWKS");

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
    // The background task's own first read may still replace the key set once.
    for _ in 0..200 {
        assert_continue(authenticate(&plugin, &token).await);
        if plugin.verified_token_cached_for_test(&token) == [true] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(plugin.verified_token_cached_for_test(&token), [true]);

    store.delete(&id).expect("delete record");
    refresh_managed_jwks_stores().await;
    assert_reject(authenticate(&plugin, &token).await, Some(401));
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false]);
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

/// Record a verified token as its second verification would.
fn retain(
    cache: &VerifiedJwtCache,
    key: &TokenKey,
    claims: &Arc<Value>,
    keys: &Arc<HashMap<String, CachedJwk>>,
    now: u64,
) {
    for _ in 0..2 {
        cache.insert(key, claims, keys, now);
    }
}

/// The boundary instants of `jsonwebtoken`: accepted while
/// `exp >= now - leeway` and `nbf <= now + leeway`, with a fraction never
/// widening the window. The clock is injected, so this also covers a wall
/// clock that steps back across `nbf`.
#[test]
fn a_hit_requires_the_time_window_with_the_verifier_leeway() {
    let keys = key_set(&signing_key("k1"));
    let key = TokenKey::from_token("token");
    for (leeway, claims, live, dead) in [
        (0, json!({"exp": 2_000}), vec![0, 1_999, 2_000], vec![2_001]),
        (30, json!({"exp": 2_000}), vec![2_030], vec![2_031]),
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
        let cache = VerifiedJwtCache::new(4, leeway);
        retain(&cache, &key, &Arc::new(claims.clone()), &keys, 1_500);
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
    let cache = VerifiedJwtCache::new(4, 0);

    retain(&cache, &key, &claims, &first, 1_000);
    assert!(cache.get(&key, &first, 1_000).is_some());
    assert!(cache.get(&key, &second, 1_000).is_none());

    cache.insert(&key, &claims, &second, 1_000);
    assert!(cache.get(&key, &second, 1_000).is_some());
    assert!(cache.get(&key, &first, 1_000).is_none());
    assert_eq!(cache.entries_for_test(), 1);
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
        let cache = VerifiedJwtCache::new(4, 0);
        retain(&cache, &key, &Arc::new(claims.clone()), &keys, 1_000);
        assert_eq!(cache.entries_for_test(), 0, "{claims}");
    }
}

// ─── Providers ──────────────────────────────────────────────────────────

/// Two providers with one key set: the second one's cached answer never stands
/// in for the first one's refusal, and the first is still asked first.
#[tokio::test]
async fn providers_do_not_share_verified_tokens() {
    let key = signing_key("k1");
    let jwks = jwks_document(&[&key]);
    let plugin = plugin(&json!({"providers": [
        {"jwks": jwks, "required_claims": {"tier": "gold"}, "consumer_identity_claim": "sub"},
        {"jwks": jwks, "consumer_identity_claim": "email"}
    ]}));

    let silver = token(
        &key,
        json!({"sub": "alice", "email": "alice@example.com", "tier": "silver"}),
    );
    let gold = token(
        &key,
        json!({"sub": "bob", "email": "bob@example.com", "tier": "gold"}),
    );
    for _ in 0..3 {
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

    let other_instance = inline_plugin(&key);
    assert_eq!(
        other_instance.verified_token_cached_for_test(&gold),
        [false]
    );
}

/// An issuer-less provider still may not vouch for a token from a realm that
/// requires a sender constraint, although it verified that token before.
#[tokio::test]
async fn a_cached_token_from_a_sender_constrained_realm_stays_refused() {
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
    for _ in 0..3 {
        assert_reject(authenticate(&plugin, &token).await, Some(401));
    }
    assert_eq!(plugin.verified_token_cached_for_test(&token), [false, true]);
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

    for cached in [false, true] {
        assert_continue(authenticate_ctx(&plugin, &mut present(Some(&certificate))).await);
        assert_eq!(plugin.verified_token_cached_for_test(&token), [cached]);
    }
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

fn numbered_key(serial: usize) -> TokenKey {
    TokenKey::from_token(&format!("token-{serial}"))
}

fn claims_of(bytes: usize) -> Arc<Value> {
    Arc::new(json!({"exp": 2_000, "pad": "p".repeat(bytes)}))
}

/// Entry count, byte count, process byte count, and the per-provider floor.
/// One test, because the process budget is shared by every cache in the test
/// process.
#[test]
fn retention_stays_inside_every_bound() {
    let keys = key_set(&signing_key("k1"));
    let now = 1_000;

    // Many small entries stop at the entry bound; the newest are retained.
    let cache = VerifiedJwtCache::new(4, 0);
    let small = claims_of(8);
    for serial in 0..MAX_ENTRIES + 500 {
        retain(&cache, &numbered_key(serial), &small, &keys, now);
    }
    assert_eq!(cache.entries_for_test(), MAX_ENTRIES);
    assert!(cache.retained_bytes_for_test() <= MAX_RETAINED_BYTES);
    assert!(cache.get(&numbered_key(0), &keys, now).is_none());
    assert!(
        cache
            .get(&numbered_key(MAX_ENTRIES + 499), &keys, now)
            .is_some()
    );

    // A token in use survives a flood of tokens that are never seen again.
    let hot = MAX_ENTRIES + 100;
    for serial in 0..2 * MAX_ENTRIES {
        assert!(
            cache.get(&numbered_key(hot), &keys, now).is_some(),
            "evicted after {serial} one-time tokens"
        );
        retain(
            &cache,
            &numbered_key(1_000_000 + serial),
            &small,
            &keys,
            now,
        );
    }

    // Tokens of a replaced key set free their room at once.
    let rotated = key_set(&signing_key("k2"));
    let before = cache.entries_for_test();
    retain(
        &cache,
        &TokenKey::from_token("rotated"),
        &small,
        &rotated,
        now,
    );
    assert!(cache.entries_for_test() < before);
    drop(cache);

    // Large entries stop at the byte bound, and an oversized one is refused.
    let large = claims_of(MAX_ENTRY_BYTES - 2 * 1024);
    let cache = VerifiedJwtCache::new(4, 0);
    retain(
        &cache,
        &TokenKey::from_token("oversized"),
        &claims_of(MAX_ENTRY_BYTES),
        &keys,
        now,
    );
    assert_eq!(cache.entries_for_test(), 0);
    for serial in 0..2 * MAX_RETAINED_BYTES / MAX_ENTRY_BYTES {
        retain(&cache, &numbered_key(serial), &large, &keys, now);
    }
    assert!(cache.retained_bytes_for_test() <= MAX_RETAINED_BYTES);
    assert!(cache.retained_bytes_for_test() > MAX_RETAINED_BYTES - MAX_ENTRY_BYTES);

    // Many providers together stop at the process bound, each keeping its floor.
    let caches: Vec<VerifiedJwtCache> = (0..2 * MAX_PROCESS_RETAINED_BYTES / MAX_RETAINED_BYTES)
        .map(|_| VerifiedJwtCache::new(4, 0))
        .collect();
    let fill = |cache: &VerifiedJwtCache| {
        for serial in 0..MAX_RETAINED_BYTES / MAX_ENTRY_BYTES + 8 {
            retain(cache, &numbered_key(serial), &large, &keys, now);
        }
    };
    caches.iter().for_each(fill);
    let retained: usize = caches
        .iter()
        .map(VerifiedJwtCache::retained_bytes_for_test)
        .sum();
    assert!(retained <= MAX_PROCESS_RETAINED_BYTES + caches.len() * GUARANTEED_BYTES);
    for cache in &caches {
        assert!(cache.retained_bytes_for_test() > GUARANTEED_BYTES - MAX_ENTRY_BYTES);
    }

    // Dropping a generation returns its share. The margins leave room for what
    // other tests in this process retain and release meanwhile.
    let last = VerifiedJwtCache::new(4, 0);
    fill(&last);
    assert!(last.retained_bytes_for_test() < MAX_RETAINED_BYTES / 2);
    drop(caches);
    fill(&last);
    assert!(last.retained_bytes_for_test() > MAX_RETAINED_BYTES / 2);
}

/// Tokens that are used once leave nothing behind and displace nothing.
#[test]
fn a_token_is_retained_from_its_second_verification() {
    let keys = key_set(&signing_key("k1"));
    let cache = VerifiedJwtCache::new(4, 0);
    let claims = claims_of(8);
    let reused = TokenKey::from_token("reused");
    cache.insert(&reused, &claims, &keys, 1_000);
    assert!(cache.get(&reused, &keys, 1_000).is_none());
    cache.insert(&reused, &claims, &keys, 1_000);
    assert!(cache.get(&reused, &keys, 1_000).is_some());

    for serial in 0..2 * MAX_ENTRIES {
        cache.insert(&numbered_key(serial), &claims, &keys, 1_000);
    }
    assert_eq!(cache.entries_for_test(), 1);
    assert!(cache.get(&reused, &keys, 1_000).is_some());
}

#[test]
fn concurrent_inserts_and_lookups_keep_the_accounting_consistent() {
    let keys = key_set(&signing_key("k1"));
    let cache = VerifiedJwtCache::new(4, 0);
    let claims = claims_of(8);
    std::thread::scope(|scope| {
        for worker in 0..8 {
            let (cache, claims, keys) = (&cache, &claims, &keys);
            scope.spawn(move || {
                for serial in 0..2_000 {
                    let key = numbered_key(serial * (worker % 3 + 1));
                    if cache.get(&key, keys, 1_000).is_none() {
                        retain(cache, &key, claims, keys, 1_000);
                    }
                }
            });
        }
    });
    let entries = cache.entries_for_test();
    assert!(entries > 0 && entries <= MAX_ENTRIES);
    assert_eq!(cache.retained_bytes_for_test() % entries, 0);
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
