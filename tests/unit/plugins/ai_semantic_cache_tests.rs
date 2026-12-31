use super::plugin_utils::create_test_proxy;
use ferrum_edge::_test_support::{
    ai_semantic_cache_admit_sealed_redis_hit_for_test,
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test,
    ai_semantic_cache_cache_budget_used_for_test,
    ai_semantic_cache_clear_redis_quarantine_for_test,
    ai_semantic_cache_clear_vector_index_dirty_for_test, ai_semantic_cache_embedding,
    ai_semantic_cache_expire_all_entries_for_test,
    ai_semantic_cache_expire_redis_quarantine_for_test, ai_semantic_cache_force_cleanup_for_test,
    ai_semantic_cache_force_vector_rebuild_budget_failure_for_test,
    ai_semantic_cache_instance_id_for_test, ai_semantic_cache_keep_peer_copy_for_test,
    ai_semantic_cache_lookup_in_memory_for_test, ai_semantic_cache_maintenance_committed_for_test,
    ai_semantic_cache_maintenance_handle_count_for_test,
    ai_semantic_cache_maintenance_staged_for_test, ai_semantic_cache_notify_cleanup_for_test,
    ai_semantic_cache_peer_copies_for_test, ai_semantic_cache_peer_copy_for_test,
    ai_semantic_cache_redis_hit_verdict_for_test, ai_semantic_cache_redis_quarantine_cap_for_test,
    ai_semantic_cache_redis_quarantine_delete_failures_for_test,
    ai_semantic_cache_redis_quarantine_dial_permits_for_test,
    ai_semantic_cache_redis_quarantine_fingerprint_content_for_test,
    ai_semantic_cache_redis_quarantine_fingerprint_empty_for_test,
    ai_semantic_cache_redis_quarantine_fingerprint_oversized_for_test,
    ai_semantic_cache_redis_quarantine_is_suppressed_for_test,
    ai_semantic_cache_redis_quarantine_len_for_test,
    ai_semantic_cache_redis_quarantine_matches_active_for_test,
    ai_semantic_cache_redis_quarantine_suppressed_for_test,
    ai_semantic_cache_redis_quarantine_suppressions_for_test,
    ai_semantic_cache_redis_quarantine_try_claim_for_test,
    ai_semantic_cache_redis_quarantine_ttl_for_test,
    ai_semantic_cache_redis_value_sealed_ago_for_test, ai_semantic_cache_scope_key,
    ai_semantic_cache_set_singleflight_wait_override_for_test,
    ai_semantic_cache_set_store_post_admit_hook_for_test,
    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test,
    ai_semantic_cache_shift_peer_copies_for_test,
    ai_semantic_cache_size_accounting_snapshot_for_test,
    ai_semantic_cache_staging_metadata_key_for_test, ai_semantic_cache_sweep_peer_copies_for_test,
    ai_semantic_cache_vector_index_dirty_for_test,
    ai_semantic_cache_vector_snapshot_accounted_bytes_for_test,
    apply_buffered_request_body_normalization_before_before_proxy_for_test,
    rebuild_ai_semantic_cache_vector_index, set_ai_semantic_cache_embedding,
    set_ai_semantic_cache_scope_key, set_response_presentation_policy_digest_for_test,
};
use ferrum_edge::config::types::Consumer;
use ferrum_edge::config::{BackendAllowIps, PoolConfig};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::plugins::ai_semantic_cache::AiSemanticCache;
use ferrum_edge::plugins::compression::CompressionPlugin;
use ferrum_edge::plugins::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, RequestContext, priority,
};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

// Marker set by the proxy on `ctx.metadata` while the response-body hooks run
// over a synthetic 2xx plugin short-circuit body (mirrors
// `crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY`, which is `pub(crate)` and
// therefore not reachable from this external test crate).
const SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY: &str = "ferrum:synthetic_short_circuit";

// Marker `ai_federation` records once a provider returned response headers
// (mirrors the `pub(crate)` `EXTERNAL_OPERATION_COMPLETED_METADATA_KEY`).
const EXTERNAL_OPERATION_COMPLETED_METADATA_KEY: &str = "ferrum:external_operation_completed";

// Marker `ai_federation` records only when the provider's original response
// headers allowed shared-cache retention (mirrors the `pub(crate)`
// `ai_federation::PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY`).
const PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY: &str = "ferrum:provider_response_retainable";

/// Static response-presentation policy digest every test context carries, as
/// the protocol entry paths copy it from the request's plugin-cache view. A
/// context without one has an unprovable policy and bypasses the cache.
const TEST_PRESENTATION_POLICY_DIGEST: [u8; 32] = [0x5c; 32];

fn semantic_request_body() -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What embedding diagnostics are redacted?"}]
    })
}

fn semantic_endpoint_config(endpoint: String) -> serde_json::Value {
    json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": endpoint,
        "semantic_embedding_model": "test-embedding-model",
        "semantic_similarity_threshold": 0.95,
        "semantic_embedding_timeout_ms": 500
    })
}

struct SingleflightWaitOverrideGuard<'a> {
    plugin: &'a AiSemanticCache,
}

impl<'a> SingleflightWaitOverrideGuard<'a> {
    fn install(plugin: &'a AiSemanticCache, wait: Duration) -> Self {
        ai_semantic_cache_set_singleflight_wait_override_for_test(plugin, Some(wait));
        Self { plugin }
    }
}

impl Drop for SingleflightWaitOverrideGuard<'_> {
    fn drop(&mut self) {
        ai_semantic_cache_set_singleflight_wait_override_for_test(self.plugin, None);
    }
}

struct ConcurrencyTrackingEmbeddingResponder {
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    tracking_duration: Duration,
    response_delay: Duration,
}

impl Respond for ConcurrencyTrackingEmbeddingResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(active, Ordering::AcqRel);

        let active_counter = Arc::clone(&self.active);
        let tracking_duration = self.tracking_duration;
        tokio::spawn(async move {
            tokio::time::sleep(tracking_duration).await;
            active_counter.fetch_sub(1, Ordering::AcqRel);
        });

        ResponseTemplate::new(200)
            .set_delay(self.response_delay)
            .set_body_json(json!({
                "data": [{"embedding": [1.0, 0.0, 0.0]}]
            }))
    }
}

fn plugin_http_client_with_ip_policy(policy: BackendAllowIps) -> PluginHttpClient {
    let policy = ferrum_edge::config::BackendEgressPolicy::from_allow_ips(policy);
    let dns_cache = DnsCache::new(DnsConfig {
        backend_allow_ips: policy.clone(),
        ..DnsConfig::default()
    });

    PluginHttpClient::new(
        &PoolConfig::default(),
        dns_cache,
        1000,
        0,
        100,
        false,
        None,
        Arc::new(Vec::new()),
        ferrum_edge::config::types::DEFAULT_NAMESPACE,
        policy,
        Arc::new(Vec::new()),
        0,
    )
}

/// Build a synthetic Consumer for cross-consumer scoping tests. Only
/// `username` matters because that's what `effective_identity()` returns
/// when `identified_consumer` is set.
fn make_consumer(username: &str) -> Arc<Consumer> {
    Arc::new(Consumer {
        labels: Default::default(),
        id: format!("consumer-{}", username),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.to_string(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    })
}

/// Drive one cache lookup exactly the way the proxy does.
///
/// `ai_semantic_cache` looks up in `on_final_request_body_with_context` (the
/// final-request-body stage at priority 4057), **not** `before_proxy`, so the
/// key it derives describes the fully transformed request the provider would
/// receive. The body it inspects is the hook's `&[u8]` parameter — the
/// post-transform backend-visible bytes — so these tests keep staging the wire
/// body in `ctx.metadata["request_body"]` for convenience and hand the same
/// bytes to the hook. A test that needs the transformed body to differ from the
/// staged one passes it explicitly through [`drive_cache_lookup_with_body`].
async fn drive_cache_lookup(
    plugin: &AiSemanticCache,
    ctx: &mut RequestContext,
    headers: &HashMap<String, String>,
) -> PluginResult {
    let body = ctx
        .metadata
        .get("request_body")
        .cloned()
        .unwrap_or_default();
    // Match the production framed request view, including serialized length.
    let mut headers = headers.clone();
    headers
        .entry("content-length".to_string())
        .or_insert_with(|| body.len().to_string());
    drive_cache_lookup_with_body(plugin, ctx, &headers, body.as_bytes()).await
}

/// Lookup over an explicit final backend-visible body, independent of whatever
/// `ctx.metadata["request_body"]` holds. This is the shape a request-body
/// transform produces.
async fn drive_cache_lookup_with_body(
    plugin: &AiSemanticCache,
    ctx: &mut RequestContext,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> PluginResult {
    plugin
        .on_final_request_body_with_context(ctx, headers, body)
        .await
}

/// Drive a request through cache lookup and report whether the call
/// returned a cache HIT (`RejectBinary`) or a MISS (`Continue`).
async fn run_lookup_get_status(
    plugin: &AiSemanticCache,
    body_str: &str,
    consumer: Option<Arc<Consumer>>,
) -> bool {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    if let Some(c) = consumer {
        ctx.identified_consumer = Some(c);
    }
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    matches!(
        drive_cache_lookup(plugin, &mut ctx, &headers).await,
        PluginResult::RejectBinary { .. }
    )
}

async fn run_lookup(
    plugin: &AiSemanticCache,
    body_str: &str,
    consumer: Option<Arc<Consumer>>,
) -> (RequestContext, PluginResult) {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    if let Some(c) = consumer {
        ctx.identified_consumer = Some(c);
    }
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(plugin, &mut ctx, &headers).await;
    (ctx, result)
}

/// MISS+store helper: send a request through cache lookup (cache MISS) and
/// then write a synthetic response into the cache via `on_final_response_body`.
async fn store_response(
    plugin: &AiSemanticCache,
    body_str: &str,
    consumer: Option<Arc<Consumer>>,
    response_body: &[u8],
) {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    if let Some(c) = consumer {
        ctx.identified_consumer = Some(c);
    }
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = drive_cache_lookup(plugin, &mut ctx, &headers).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, response_body)
        .await;
    rebuild_ai_semantic_cache_vector_index(plugin).await;
}

const REDIS_INTEGRITY_KEY_FOR_TESTS: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn embedding_authorization_is_validated_without_disclosing_values() {
    for field in [
        "semantic_embedding_api_key",
        "semantic_embedding_auth_scheme",
    ] {
        for invalid in [
            "fixture\nvalue",
            "fixture\rvalue",
            "fixture\0value",
            "fixture\u{7f}value",
        ] {
            for enabled in [false, true] {
                let mut config = json!({
                    "semantic_similarity_enabled": enabled,
                    "semantic_embedding_endpoint": "https://embeddings.example/",
                    "semantic_embedding_api_key": "fixture-key"
                });
                config[field] = json!(invalid);
                let error = AiSemanticCache::new(&config, PluginHttpClient::default())
                    .err()
                    .expect("invalid authorization must fail admission");
                assert!(error.contains(field));
                assert!(!error.contains("fixture"));
            }
        }
    }
}

#[test]
fn semantic_cache_schema_matches_constructor_admission() {
    let spec: Value = serde_yaml::from_str(include_str!("../../../openapi.yaml")).unwrap();
    let validator = jsonschema::draft202012::options()
        .build(&spec["components"]["schemas"]["AiSemanticCacheConfig"])
        .unwrap();
    let assert_case = |config: Value, accepted: bool| {
        assert_eq!(validator.is_valid(&config), accepted, "schema: {config}");
        assert_eq!(
            AiSemanticCache::new(&config, PluginHttpClient::default()).is_ok(),
            accepted,
            "constructor: {config}"
        );
    };
    for (config, accepted) in [
        (json!({}), true),
        (json!({"semantic_similarity_enabled": true}), false),
        (json!({"sync_mode": "redis"}), false),
        (
            json!({"sync_mode": "Redis", "redis_url": "redis://localhost/0"}),
            false,
        ),
        (
            json!({
                "sync_mode": "REDIS",
                "redis_url": "redis://localhost/0",
                "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS
            }),
            true,
        ),
        (json!({"sync_mode": " LOCAL "}), false),
        (json!({"anonymous_caller_scope": null}), false),
        (json!({"anonymous_caller_scope": " Caller-Address "}), true),
        (
            json!({"anonymous_caller_scope": "\u{85}SHARED\u{85}"}),
            true,
        ),
        (json!({"cache_multimodal": " Include-Fingerprints "}), true),
        (json!({"semantic_embedding_provider": " OpenAI "}), true),
        (json!({"semantic_embedding_provider": "VERTEX-AI"}), true),
        (json!({"semantic_embedding_provider": " VoyageAI "}), true),
        (json!({"semantic_embedding_provider": "unknown"}), false),
        (json!({"semantic_embedding_output_dimension": 16384}), true),
        (json!({"semantic_embedding_output_dimension": 16385}), false),
        (json!({"semantic_vector_max_candidates": 1025}), false),
        (json!({"max_entry_size_bytes": 16777217}), false),
        (json!({"max_total_size_bytes": 1073741825}), false),
        (json!({"redis_local_copy_max_bytes": 0}), true),
        (json!({"redis_local_copy_max_bytes": 1073741824}), true),
        (json!({"redis_local_copy_max_bytes": 1073741825}), false),
        (json!({"redis_local_copy_max_bytes": 1048576.0}), true),
        (json!({"redis_local_copy_max_bytes": 1e6}), true),
        (json!({"redis_local_copy_max_bytes": 1048576.5}), false),
        (json!({"redis_local_copy_max_bytes": 1e300}), false),
        (json!({"redis_local_copy_max_bytes": -1}), false),
        (json!({"redis_local_copy_max_bytes": "1"}), false),
        (json!({"redis_local_copy_max_bytes": null}), false),
        (
            json!({"semantic_embedding_auth_header": "bad header"}),
            false,
        ),
        (json!({"semantic_embedding_auth_header": "x-key\n"}), false),
        (
            json!({"semantic_embedding_auth_header": "X-Embedding-Key"}),
            true,
        ),
        (json!({"semantic_embedding_auth_scheme": ""}), true),
        (json!({"semantic_embedding_auth_scheme": "Bearer\n"}), false),
        (json!({"semantic_embedding_api_key": "fixture\nkey"}), false),
        (json!({"semantic_similarity_threshold": 0}), false),
        (json!({"semantic_similarity_threshold": 1}), true),
        (json!({"semantic_similarity_threshold": 1.1}), false),
        (json!({"redis_key_prefix": ""}), false),
        (json!({"redis_pool_size": 129}), false),
        (json!({"semantic_embedding_endpoint": "not a URL"}), true),
    ] {
        assert_case(config, accepted);
    }
    for endpoint in [
        "https://embeddings.example/v1?key=fixture",
        "http://127.0.0.1:12345/embeddings",
    ] {
        assert_case(
            json!({"semantic_similarity_enabled": true, "semantic_embedding_endpoint": endpoint}),
            true,
        );
    }
    for endpoint in [
        "file:///embeddings",
        "https://user:pass@example.com/",
        "not a URL",
    ] {
        assert_case(
            json!({"semantic_similarity_enabled": true, "semantic_embedding_endpoint": endpoint}),
            false,
        );
    }
    for field in [
        "ttl_seconds",
        "max_entries",
        "max_entry_size_bytes",
        "max_total_size_bytes",
        "semantic_embedding_output_dimension",
        "semantic_vector_max_candidates",
        "semantic_embedding_timeout_ms",
        "redis_pool_size",
        "redis_connect_timeout_seconds",
        "redis_health_check_interval_seconds",
    ] {
        for value in [json!(0), json!(-1), Value::Null, json!("1")] {
            assert_case(json!({(field): value}), false);
        }
    }
    for field in [
        "semantic_embedding_provider",
        "semantic_embedding_endpoint",
        "semantic_embedding_model",
        "semantic_embedding_input_type",
        "semantic_embedding_api_key",
    ] {
        for value in [json!(""), json!(" \t\n"), Value::Null] {
            assert_case(json!({(field): value}), false);
        }
    }
    // The constructor owns the residual byte-count and cross-field checks.
    assert!(
        AiSemanticCache::new(
            &json!({"redis_integrity_key": "short"}),
            PluginHttpClient::default()
        )
        .is_err()
    );
    assert_case(json!({"redis_integrity_key": "é".repeat(16)}), true);
    assert!(
        AiSemanticCache::new(
            &json!({"max_entry_size_bytes": 1024, "max_total_size_bytes": 512}),
            PluginHttpClient::default()
        )
        .is_err()
    );
}

/// Issue #7665: a missing `redis_url` names this plugin, not a rate limiter.
#[test]
fn redis_sync_without_url_names_ai_semantic_cache() {
    let err = match AiSemanticCache::new(
        &json!({
            "sync_mode": "redis",
            "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
        }),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("sync_mode=redis without redis_url must be refused"),
        Err(err) => err,
    };
    assert_eq!(
        err,
        "ai_semantic_cache: `redis_url` is required when `sync_mode=redis`"
    );
}

#[test]
fn semantic_cache_schema_bounds_redis_database_selectors() {
    let spec: Value = serde_yaml::from_str(include_str!("../../../openapi.yaml")).unwrap();
    let schema = &spec["components"]["schemas"]["AiSemanticCacheConfig"]["properties"]["redis_url"];
    let validator = jsonschema::draft202012::options().build(schema).unwrap();
    for selector in ["", "/", "/0", "/12", "/2147483647"] {
        assert!(validator.is_valid(&json!(format!("redis://localhost{selector}"))));
    }
    for selector in [
        "/000001",
        "/+1/",
        "/-0",
        "/banana",
        "/1/2",
        "/-1",
        "/2147483648",
        "/99999999999",
        "/1#insecure",
    ] {
        assert!(!validator.is_valid(&json!(format!("redis://localhost{selector}"))));
    }
}

#[tokio::test]
async fn embedding_authorization_supports_raw_and_prefixed_values() {
    for (scheme, expected) in [("", "fixture-key"), ("Bearer", "Bearer fixture-key")] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embeddings"))
            .and(header("x-embedding-key", expected))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"embedding": [1.0, 0.0, 0.0]}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut config = semantic_config(&server);
        config["semantic_embedding_api_key"] = json!("fixture-key");
        config["semantic_embedding_auth_header"] = json!("x-embedding-key");
        config["semantic_embedding_auth_scheme"] = json!(scheme);
        let plugin = make_plugin(config);
        let (ctx, result) = run_lookup(&plugin, &semantic_request_body().to_string(), None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert!(ai_semantic_cache_embedding(&ctx, instance_id(&plugin)).is_some());
    }
}

#[tokio::test]
async fn mistral_reduced_dimension_uses_native_request_shape() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(|request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            body["output_dimension"] == 3
                && body.get("dimensions").is_none()
                && body["model"] == "codestral-embed"
                && body["input"].is_string()
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .expect(2)
        .mount(&server)
        .await;
    let mut config = semantic_config(&server);
    config["semantic_embedding_provider"] = json!("mistral");
    config["semantic_embedding_model"] = json!("codestral-embed");
    config["semantic_embedding_output_dimension"] = json!(3);
    let plugin = make_plugin(config);
    store_response(
        &plugin,
        r#"{"prompt":"Describe a garden"}"#,
        None,
        br#"{"ok":true}"#,
    )
    .await;
    let (ctx, result) = run_lookup(&plugin, r#"{"prompt":"Describe the garden"}"#, None).await;
    assert!(matches!(result, PluginResult::RejectBinary { .. }));
    assert_eq!(staged_match(&plugin, &ctx), Some("semantic"));
}

#[tokio::test]
async fn conversation_member_order_preserves_exact_and_semantic_identity() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(&server)
        .await;
    for (container, message) in [
        (
            "messages",
            json!({
                "content": "Hello", "role": "user", "name": "fixture", "tool_call_id": "tool-1"
            }),
        ),
        (
            "input",
            json!({"content": "Hello", "role": "user", "name": "fixture", "type": "message"}),
        ),
        (
            "contents",
            json!({"parts": [{"text": "Hello"}], "role": "user", "name": "fixture"}),
        ),
        (
            "chat_history",
            json!({"message": "Hello", "role": "USER", "name": "fixture"}),
        ),
    ] {
        let plugin = make_plugin(semantic_config(&server));
        let reversed: serde_json::Map<String, Value> = message
            .as_object()
            .unwrap()
            .iter()
            .rev()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        let first = json!({(container): [message]}).to_string();
        let second = json!({(container): [reversed]}).to_string();
        assert_ne!(first, second);
        let (mut first_ctx, _) = run_lookup(&plugin, &first, None).await;
        let (second_ctx, _) = run_lookup(&plugin, &second, None).await;
        assert!(has_staged_cache_key(&plugin, &first_ctx));
        assert_eq!(
            staged_cache_key_value(&plugin, &first_ctx),
            staged_cache_key_value(&plugin, &second_ctx)
        );
        let first_scope = ai_semantic_cache_scope_key(&first_ctx, instance_id(&plugin));
        assert!(first_scope.is_some());
        assert_eq!(
            first_scope,
            ai_semantic_cache_scope_key(&second_ctx, instance_id(&plugin))
        );
        let mut changed: Value = serde_json::from_str(&second).unwrap();
        changed[container][0]["name"] = json!("another-fixture");
        let (changed_ctx, _) = run_lookup(&plugin, &changed.to_string(), None).await;
        assert_ne!(
            staged_cache_key_value(&plugin, &first_ctx),
            staged_cache_key_value(&plugin, &changed_ctx)
        );
        assert_ne!(
            first_scope,
            ai_semantic_cache_scope_key(&changed_ctx, instance_id(&plugin))
        );
        let headers = HashMap::from([("content-type".into(), "application/json".into())]);
        plugin
            .on_final_response_body(&mut first_ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        assert!(run_lookup_get_status(&plugin, &second, None).await);
    }
}

#[tokio::test]
async fn provider_managed_contexts_bypass_lookup_and_staging() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let plugin = make_plugin(semantic_config(&server));
    for (field, base) in [
        ("conversation", json!({"input": "Hello"})),
        (
            "cachedContent",
            json!({"contents": [{"parts": [{"text": "Hello"}]}]}),
        ),
        (
            "cached_content",
            json!({"contents": [{"parts": [{"text": "Hello"}]}]}),
        ),
        (
            "conversation_id",
            json!({"model": "command-r", "message": "Hello"}),
        ),
    ] {
        for context in [
            json!("context-a"),
            json!("context-b"),
            json!({"id": "context-a"}),
            Value::Null,
        ] {
            let mut request = base.clone();
            request[field] = context;
            for _ in 0..2 {
                let (mut ctx, result) = run_lookup(&plugin, &request.to_string(), None).await;
                assert!(matches!(result, PluginResult::Continue));
                assert_eq!(staged_status(&plugin, &ctx), Some("BYPASS"));
                assert!(!has_staged_cache_key(&plugin, &ctx));
                assert!(ai_semantic_cache_scope_key(&ctx, instance_id(&plugin)).is_none());
                let headers = HashMap::from([("content-type".into(), "application/json".into())]);
                plugin
                    .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
                    .await;
            }
        }
    }
}

#[tokio::test]
async fn provider_instruction_and_extension_state_are_scoped() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(&server)
        .await;
    let plugin = make_plugin(semantic_config(&server));
    for (base, changed) in [
        (
            json!({
                "message": "Hello", "chat_history": [{"role": "SYSTEM", "message": "Use blue"}]
            }),
            json!({
                "message": "Hello", "chat_history": [{"role": "SYSTEM", "message": "Use green"}]
            }),
        ),
        (
            json!({"input": "Hello", "previous_response_id": "response-a"}),
            json!({"input": "Hello", "previous_response_id": "response-b"}),
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "Hello"}]}], "context_extension": {"revision": 1}
            }),
            json!({
                "contents": [{"parts": [{"text": "Hello"}]}], "context_extension": {"revision": 2}
            }),
        ),
    ] {
        let (base_ctx, _) = run_lookup(&plugin, &base.to_string(), None).await;
        let (same_ctx, _) = run_lookup(&plugin, &base.to_string(), None).await;
        let (changed_ctx, _) = run_lookup(&plugin, &changed.to_string(), None).await;
        let scope = ai_semantic_cache_scope_key(&base_ctx, instance_id(&plugin));
        assert!(scope.is_some());
        assert_eq!(
            scope,
            ai_semantic_cache_scope_key(&same_ctx, instance_id(&plugin))
        );
        assert_ne!(
            scope,
            ai_semantic_cache_scope_key(&changed_ctx, instance_id(&plugin))
        );
        assert_ne!(
            staged_cache_key_value(&plugin, &base_ctx),
            staged_cache_key_value(&plugin, &changed_ctx)
        );
    }
}

fn make_plugin(config: serde_json::Value) -> AiSemanticCache {
    AiSemanticCache::new(&config, PluginHttpClient::default()).unwrap()
}

fn staging_key(plugin: &AiSemanticCache, suffix: &str) -> String {
    ai_semantic_cache_staging_metadata_key_for_test(plugin, suffix)
}

fn instance_id(plugin: &AiSemanticCache) -> u64 {
    ai_semantic_cache_instance_id_for_test(plugin)
}

fn staged_status<'a>(plugin: &AiSemanticCache, ctx: &'a RequestContext) -> Option<&'a str> {
    ctx.metadata
        .get(&staging_key(plugin, "cache_status"))
        .map(String::as_str)
}

fn staged_match<'a>(plugin: &AiSemanticCache, ctx: &'a RequestContext) -> Option<&'a str> {
    ctx.metadata
        .get(&staging_key(plugin, "cache_match"))
        .map(String::as_str)
}

fn has_staged_cache_key(plugin: &AiSemanticCache, ctx: &RequestContext) -> bool {
    ctx.metadata.contains_key(&staging_key(plugin, "cache_key"))
}

fn staged_cache_key_value<'a>(
    plugin: &AiSemanticCache,
    ctx: &'a RequestContext,
) -> Option<&'a str> {
    ctx.metadata
        .get(&staging_key(plugin, "cache_key"))
        .map(String::as_str)
}

fn compress_semantic_cache_request(encoding: &str, plaintext: &[u8]) -> Vec<u8> {
    match encoding {
        "gzip" => {
            use flate2::write::GzEncoder;
            use std::io::Write;

            let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(plaintext).unwrap();
            encoder.finish().unwrap()
        }
        "br" => {
            let params = brotli::enc::BrotliEncoderParams::default();
            let mut compressed = Vec::new();
            brotli::BrotliCompress(&mut &plaintext[..], &mut compressed, &params).unwrap();
            compressed
        }
        other => panic!("unsupported test encoding {other}"),
    }
}

async fn normalize_semantic_cache_request(
    compression: &Arc<CompressionPlugin>,
    encoding: &str,
    plaintext: &[u8],
) -> (RequestContext, HashMap<String, String>, Vec<u8>) {
    let mut body = compress_semantic_cache_request(encoding, plaintext);
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.headers
        .insert("content-encoding".to_string(), encoding.to_string());
    ctx.request_body_bytes = Some(bytes::Bytes::copy_from_slice(&body));
    let mut headers = ctx.headers.clone();
    headers.insert("content-length".to_string(), body.len().to_string());
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::clone(compression) as Arc<dyn Plugin>];

    let result = apply_buffered_request_body_normalization_before_before_proxy_for_test(
        &plugins,
        &mut ctx,
        &mut headers,
        &mut body,
    )
    .await;
    ctx.headers = headers.clone();
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(body, plaintext);
    assert_eq!(
        ctx.metadata.get("request_body").map(String::as_bytes),
        Some(plaintext)
    );
    assert!(!headers.contains_key("content-encoding"));
    assert!(!headers.contains_key("content-length"));
    (ctx, headers, body)
}

async fn mount_embedding_mock(server: &MockServer, expected_calls: u64) {
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {"embedding": [1.0, 0.0, 0.0]}
            ]
        })))
        .expect(expected_calls)
        .mount(server)
        .await;
}

async fn mount_embedding_mock_for_input(
    server: &MockServer,
    input_fragment: &str,
    embedding: [f32; 3],
    expected_calls: u64,
) {
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .and(body_string_contains(input_fragment))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {"embedding": embedding}
            ]
        })))
        .expect(expected_calls)
        .mount(server)
        .await;
}

async fn mount_embedding_failure_mock(server: &MockServer, expected_calls: u64) {
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(503).set_body_string("unavailable"))
        .expect(expected_calls)
        .mount(server)
        .await;
}

async fn mount_google_gemini_embedding_mock(server: &MockServer, expected_calls: u64) {
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("x-goog-api-key", "test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embedding": {
                "values": [1.0, 0.0, 0.0]
            }
        })))
        .expect(expected_calls)
        .mount(server)
        .await;
}

async fn mount_large_embedding_mock(server: &MockServer, expected_calls: u64) {
    let mut embedding = vec![0.0; 128];
    embedding[0] = 1.0;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {"embedding": embedding}
            ]
        })))
        .expect(expected_calls)
        .mount(server)
        .await;
}

fn semantic_config(server: &MockServer) -> serde_json::Value {
    json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", server.uri()),
        "semantic_embedding_model": "test-embedding-model",
        "semantic_embedding_api_key": "test-key",
        "semantic_similarity_threshold": 0.95
    })
}

fn multimodal_body(part: Value) -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this image?"},
                part
            ]
        }]
    })
}

fn multimodal_image_url_body(url: &str) -> Value {
    multimodal_body(json!({
        "type": "image_url",
        "image_url": {
            "url": url,
            "detail": "high"
        }
    }))
}

#[test]
fn test_new_default_config() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_semantic_cache");
    assert_eq!(plugin.priority(), priority::AI_SEMANTIC_CACHE);
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.needs_final_request_body_context());
    assert!(plugin.requires_final_request_body_before_backend_dispatch());
    // Lookup no longer reads the pre-`before_proxy` body snapshot: it runs over
    // the finalized backend-visible bytes in the final-request-body hook.
    assert!(!plugin.requires_request_body_before_before_proxy());
    assert!(plugin.requires_response_body_buffering());
    assert!(!plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(!plugin.is_auth_plugin());
}

#[test]
fn test_new_custom_config() {
    let config = json!({
        "ttl_seconds": 600,
        "max_entries": 5000,
        "max_entry_size_bytes": 524288,
        "max_total_size_bytes": 52428800,
        "include_model_in_key": true,
        "include_params_in_key": true,
        "scope_by_consumer": true
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_semantic_cache");
}

fn assert_constructor_debug_fields_withheld(config: Value) {
    // Capture the real constructor before any startup renderer or secret-aware
    // sink. Reuse the shared interest floor so parallel tests cannot lose DEBUG.
    let http_client = PluginHttpClient::default();
    super::plugin_utils::install_interest_floor();
    let writer = super::plugin_utils::CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(writer.clone())
        .finish();
    let plugin = {
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        AiSemanticCache::new(&config, http_client)
            .expect("valid cache config must still be admitted")
    };
    assert_eq!(plugin.name(), "ai_semantic_cache");

    let logs = writer.contents();
    let events: Vec<Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).expect("captured event must be JSON"))
        .collect();
    assert_eq!(events.len(), 1, "expected one admission event: {logs}");
    let event = &events[0];
    assert_eq!(event["level"], "DEBUG");
    assert_eq!(event["target"], "ferrum_edge::plugins::ai_semantic_cache");
    // Exact field/message equality rejects raw numbers, booleans, enum aliases,
    // normalized selections, and values moved into the message or extra fields.
    assert_eq!(
        event["fields"],
        json!({
            "message": "ai_semantic_cache: admitted with effective retention and storage posture",
            "ttl_seconds": "<redacted scalar>",
            "max_entries": "<redacted scalar>",
            "max_entry_size_bytes": "<redacted scalar>",
            "max_total_size_bytes": "<redacted scalar>",
            "redis_local_copy_max_bytes": "<redacted scalar>",
            "include_model_in_key": "<redacted scalar>",
            "include_params_in_key": "<redacted scalar>",
            "scope_by_consumer": "<redacted scalar>",
            "cache_multimodal": "<redacted scalar>",
            "anonymous_caller_scope": "<redacted scalar>",
            "semantic_similarity_enabled": "<redacted scalar>",
            "sync_mode": "<redacted scalar>"
        }),
        "constructor must withhold every selection at emission: {logs}"
    );
}

#[test]
fn test_new_debug_diagnostic_withholds_numeric_and_boolean_values() {
    // These values are deliberately not registered as external secrets. Exercise
    // both boolean choices, including the selection derived from semantic config.
    for enabled in [false, true] {
        assert_constructor_debug_fields_withheld(json!({
            "ttl_seconds": 918273,
            "max_entries": 817263,
            "max_entry_size_bytes": 716253,
            "max_total_size_bytes": 5142637,
            "include_model_in_key": enabled,
            "include_params_in_key": enabled,
            "scope_by_consumer": enabled,
            "semantic_similarity_enabled": enabled,
            "semantic_embedding_endpoint": "http://127.0.0.1:12345/embeddings",
            "anonymous_caller_scope": "shared",
            "sync_mode": "local"
        }));
    }
}

#[test]
fn test_new_debug_diagnostic_withholds_normalized_exact_only_alias() {
    // No Redis or embedding endpoint is needed to reach successful admission.
    // Neither the supplied alias nor its canonical `exact_only` may be emitted.
    assert_constructor_debug_fields_withheld(json!({
        "ttl_seconds": 918273,
        "max_entries": 817263,
        "include_model_in_key": false,
        "cache_multimodal": "exact-only",
        "anonymous_caller_scope": "caller-address"
    }));
}

#[test]
fn test_new_debug_diagnostic_withholds_default_selections() {
    assert_constructor_debug_fields_withheld(json!({}));
}

#[test]
fn test_new_zero_ttl_fails() {
    let config = json!({"ttl_seconds": 0});
    let result = AiSemanticCache::new(&config, PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("ttl_seconds"));
}

#[test]
fn test_new_invalid_config_shapes_fail() {
    for config in [
        json!("bad"),
        json!({"ttl_seconds": "300"}),
        json!({"max_entries": 0}),
        json!({"max_entries": "100"}),
        json!({"max_entry_size_bytes": 0}),
        json!({"max_total_size_bytes": "1000"}),
        json!({"include_model_in_key": "true"}),
        json!({"include_params_in_key": "true"}),
        json!({"scope_by_consumer": "false"}),
        json!({"cache_multimodal": true}),
        json!({"cache_multimodal": ""}),
        json!({"cache_multimodal": "bad"}),
        json!({"semantic_similarity_enabled": "true"}),
        json!({"semantic_similarity_enabled": true}),
        json!({"semantic_similarity_enabled": true, "semantic_embedding_endpoint": "not a url"}),
        json!({"semantic_similarity_enabled": true, "semantic_embedding_endpoint": "file:///tmp/embed"}),
        json!({"semantic_similarity_threshold": 0.0}),
        json!({"semantic_similarity_threshold": 1.1}),
        json!({"semantic_vector_max_candidates": 0}),
        json!({"semantic_vector_max_candidates": 1025}),
        json!({"semantic_embedding_timeout_ms": 0}),
        json!({"semantic_embedding_auth_header": "bad header"}),
        json!({"semantic_embedding_provider": "bogus"}),
        json!({"semantic_embedding_provider": ""}),
        json!({"semantic_embedding_input_type": ""}),
        json!({"semantic_embedding_output_dimension": 0}),
        json!({"semantic_embedding_output_dimension": "1024"}),
    ] {
        let result = AiSemanticCache::new(&config, PluginHttpClient::default());
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }
}

#[test]
fn test_semantic_endpoint_rejects_literal_ips_denied_by_backend_policy() {
    let http_client = plugin_http_client_with_ip_policy(BackendAllowIps::Public);

    for endpoint in [
        "http://127.0.0.1:12345/embeddings",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:12345/embeddings",
    ] {
        let result = AiSemanticCache::new(
            &json!({
                "semantic_similarity_enabled": true,
                "semantic_embedding_endpoint": endpoint,
            }),
            http_client.clone(),
        );

        let Err(error) = result else {
            panic!("literal internal endpoint should be rejected: {endpoint}");
        };
        assert!(
            error.contains("denied by backend egress policy"),
            "unexpected error for {endpoint}: {error}"
        );
    }
}

#[test]
fn test_semantic_endpoint_allows_literal_ips_permitted_by_backend_policy() {
    let public_client = plugin_http_client_with_ip_policy(BackendAllowIps::Public);
    let public_endpoint = json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "https://8.8.8.8/embeddings",
    });
    assert!(AiSemanticCache::new(&public_endpoint, public_client).is_ok());

    let private_client = plugin_http_client_with_ip_policy(BackendAllowIps::Private);
    let private_endpoint = json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:12345/embeddings",
    });
    assert!(AiSemanticCache::new(&private_endpoint, private_client).is_ok());
}

#[test]
fn test_semantic_embedding_endpoint_rejects_userinfo_without_echoing_credentials() {
    let secret = "userinfo-secret-canary";
    let result = AiSemanticCache::new(
        &json!({
            "semantic_similarity_enabled": true,
            "semantic_embedding_endpoint": format!(
                "https://operator:{secret}@embeddings.example.com/v1/embeddings"
            ),
        }),
        PluginHttpClient::default(),
    );
    let error = result.err().expect("URL userinfo must be rejected");
    assert!(
        error.contains("must not include username or password"),
        "unexpected error: {error}"
    );
    assert!(
        !error.contains(secret),
        "config error leaked URL credential: {error}"
    );

    let empty_userinfo = AiSemanticCache::new(
        &json!({
            "semantic_similarity_enabled": true,
            "semantic_embedding_endpoint": "https://@embeddings.example.com/v1/embeddings",
        }),
        PluginHttpClient::default(),
    );
    assert!(
        empty_userinfo.is_err(),
        "an explicit empty userinfo section must also be rejected"
    );
}

#[tokio::test]
async fn test_semantic_embedding_signed_query_endpoint_still_reaches_provider() {
    let mock_server = MockServer::start().await;
    let query_secret = "signed-query-secret-canary";
    let path_secret = "path-secret-canary";
    Mock::given(method("POST"))
        .and(path(format!("/{path_secret}/embeddings")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(&mock_server)
        .await;

    let plugin = AiSemanticCache::new(
        &semantic_endpoint_config(format!(
            "{}/{path_secret}/embeddings?api_key={query_secret}",
            mock_server.uri()
        )),
        PluginHttpClient::default(),
    )
    .expect("signed query endpoint must be admitted");

    let body = serde_json::to_string(&semantic_request_body()).unwrap();
    let (_, result) = run_lookup(&plugin, &body, None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "embedding call must fall through as a miss when no semantic hit exists"
    );
    assert_eq!(
        mock_server.received_requests().await.unwrap().len(),
        1,
        "signed query/path endpoint must still reach the provider"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_semantic_embedding_transport_diagnostics_redact_endpoint_secrets() {
    use tokio::net::TcpListener;

    let (writer, guard) = super::plugin_utils::capture_debug_logs();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let path_secret = "path-token-secret-canary";
    let query_secret = "query-token-secret-canary";
    let plugin = AiSemanticCache::new(
        &semantic_endpoint_config(format!(
            "http://{addr}/{path_secret}/embeddings?token={query_secret}"
        )),
        PluginHttpClient::default(),
    )
    .expect("credential-bearing endpoint must be admitted");

    let body = serde_json::to_string(&semantic_request_body()).unwrap();
    let _ = run_lookup(&plugin, &body, None).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !writer.contents().contains("semantic embedding unavailable")
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(guard);

    let logs = writer.contents();
    for secret in [path_secret, query_secret] {
        assert!(
            !logs.contains(secret),
            "transport diagnostic leaked {secret}: {logs}"
        );
    }
    assert!(
        logs.contains("/..."),
        "expected canonical redacted endpoint form in diagnostics: {logs}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_semantic_embedding_slow_call_diagnostics_redact_endpoint_secrets() {
    let (writer, guard) = super::plugin_utils::capture_logs();

    let mock_server = MockServer::start().await;
    let path_secret = "path-token-secret-canary";
    let query_secret = "query-token-secret-canary";
    Mock::given(method("POST"))
        .and(path(format!("/{path_secret}/embeddings")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(200))
                .set_body_json(json!({
                    "data": [{"embedding": [1.0, 0.0, 0.0]}]
                })),
        )
        .mount(&mock_server)
        .await;

    let http_client = PluginHttpClient::from_pool_config_with_threshold(&PoolConfig::default(), 50);
    let plugin = AiSemanticCache::new(
        &semantic_endpoint_config(format!(
            "{}/{path_secret}/embeddings?token={query_secret}",
            mock_server.uri()
        )),
        http_client,
    )
    .expect("credential-bearing endpoint must be admitted");

    let body = serde_json::to_string(&semantic_request_body()).unwrap();
    let _ = run_lookup(&plugin, &body, None).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !writer.contents().contains("Slow plugin HTTP call")
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(guard);

    let logs = writer.contents();
    assert!(
        logs.contains("Slow plugin HTTP call"),
        "expected slow-call log: {logs}"
    );
    for secret in [path_secret, query_secret] {
        assert!(
            !logs.contains(secret),
            "slow-call diagnostic leaked {secret}: {logs}"
        );
    }
    assert!(
        logs.contains("/..."),
        "expected canonical redacted endpoint form in slow-call diagnostics: {logs}"
    );
}

#[test]
fn semantic_and_redis_hostnames_participate_in_dns_warmup() {
    let embedding_only = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "https://Embeddings.Example.COM/v1/embeddings",
    }));
    assert_eq!(
        embedding_only.warmup_hostnames(),
        vec!["embeddings.example.com".to_string()]
    );

    let redis_only = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://Cache.Example.COM:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    }));
    assert_eq!(
        redis_only.warmup_hostnames(),
        vec!["cache.example.com".to_string()]
    );

    let both = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "https://Embeddings.Example.COM/v1/embeddings",
        "sync_mode": "redis",
        "redis_url": "redis://Cache.Example.COM:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    }));
    assert_eq!(
        both.warmup_hostnames(),
        vec![
            "embeddings.example.com".to_string(),
            "cache.example.com".to_string(),
        ]
    );

    let duplicate = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "https://Shared.Example.COM/v1/embeddings",
        "sync_mode": "redis",
        "redis_url": "redis://shared.example.com:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    }));
    assert_eq!(
        duplicate.warmup_hostnames(),
        vec!["shared.example.com".to_string()]
    );

    let literal_ip = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:12345/embeddings",
    }));
    assert!(literal_ip.warmup_hostnames().is_empty());
}

#[test]
fn test_semantic_config_is_optional_and_valid_when_enabled() {
    let exact_only = make_plugin(json!({}));
    assert_eq!(exact_only.name(), "ai_semantic_cache");

    let semantic = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:12345/embeddings",
        "semantic_embedding_model": "text-embedding-test",
        "semantic_embedding_provider": "claude",
        "semantic_embedding_input_type": "document",
        "semantic_embedding_output_dimension": 1024,
        "semantic_similarity_threshold": 0.90,
        "semantic_vector_max_candidates": 8,
        "semantic_embedding_timeout_ms": 2500
    }));
    assert_eq!(semantic.name(), "ai_semantic_cache");
}

#[test]
fn test_new_with_redis_config() {
    let config = json!({
        "sync_mode": "redis",
        "redis_url": "redis://localhost:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_semantic_cache");
}

#[test]
fn validate_plugin_config_with_policy_screens_denied_redis_endpoint() {
    use ferrum_edge::config::BackendEgressPolicy;
    use ferrum_edge::plugins::validate_plugin_config_with_policy;

    // Production default policy (mode `both` + dangerous-range baseline) — the
    // file/db config-load path. A Redis-backed semantic cache pointed at the
    // cloud-metadata address must be rejected at config-load: the Redis client
    // builds from `redis_url` WITHOUT the policy and skips IP literals, so the
    // literal endpoint must be caught here.
    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid");

    let denied = json!({
        "sync_mode": "redis",
        "redis_url": "redis://169.254.169.254:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    });
    assert!(
        validate_plugin_config_with_policy("ai_semantic_cache", &denied, &default_policy).is_err(),
        "metadata Redis endpoint must be rejected under the default policy"
    );

    // A loopback Redis (local cache) still validates by default.
    let loopback = json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:6379/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    });
    assert!(
        validate_plugin_config_with_policy("ai_semantic_cache", &loopback, &default_policy).is_ok(),
        "loopback Redis must remain valid by default"
    );

    // The fully-unrestricted policy accepts the metadata endpoint (legacy posture).
    assert!(
        validate_plugin_config_with_policy(
            "ai_semantic_cache",
            &denied,
            &BackendEgressPolicy::unrestricted()
        )
        .is_ok()
    );
}

// `#[tokio::test]` because kafka_logging's constructor spawns a background
// batching-flush task, which requires a Tokio reactor.
#[tokio::test]
async fn validate_plugin_config_with_policy_screens_denied_direct_client_endpoints() {
    use ferrum_edge::config::BackendEgressPolicy;
    use ferrum_edge::plugins::validate_plugin_config_with_policy;

    // ldap_auth (ldap3 crate) and kafka_logging (librdkafka) dial their OWN
    // resolver, outside the shared PluginHttpClient + DnsCache — so a literal
    // metadata endpoint that constructs fine must still be rejected at config
    // load under the default policy (mode `both` + dangerous-range baseline).
    let default_policy =
        BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).expect("valid");

    let ldap_denied = json!({
        "ldap_url": "ldap://169.254.169.254:389",
        "bind_dn_template": "uid={username},dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "allow_plaintext": true
    });
    assert!(
        validate_plugin_config_with_policy("ldap_auth", &ldap_denied, &default_policy).is_err(),
        "metadata ldap_url must be rejected under the default policy"
    );

    let ldap_loopback = json!({
        "ldap_url": "ldap://127.0.0.1:389",
        "bind_dn_template": "uid={username},dc=example,dc=com",
        "canonical_identity_attribute": "uid"
    });
    assert!(
        validate_plugin_config_with_policy("ldap_auth", &ldap_loopback, &default_policy).is_ok(),
        "loopback ldap_url must remain valid by default"
    );

    // A comma-separated broker_list with a denied broker (alongside an allowed
    // RFC1918 one) is rejected — the screen checks every entry.
    let kafka_denied = json!({
        "broker_list": "10.0.0.1:9092,169.254.169.254:9092",
        "topic": "logs"
    });
    assert!(
        validate_plugin_config_with_policy("kafka_logging", &kafka_denied, &default_policy)
            .is_err(),
        "a metadata broker in broker_list must be rejected under the default policy"
    );

    let kafka_loopback = json!({
        "broker_list": "127.0.0.1:9092",
        "topic": "logs"
    });
    assert!(
        validate_plugin_config_with_policy("kafka_logging", &kafka_loopback, &default_policy)
            .is_err(),
        "kafka_logging must be refused under policies that can deny any address because \
         librdkafka cannot enforce metadata-advertised broker dials"
    );

    // ws_logging dials its endpoint_url via tungstenite (outside the shared
    // client); a literal metadata endpoint must be rejected before the flush
    // loop spawns.
    let ws_denied = json!({ "endpoint_url": "ws://169.254.169.254/logs" });
    assert!(
        validate_plugin_config_with_policy("ws_logging", &ws_denied, &default_policy).is_err(),
        "metadata ws_logging endpoint_url must be rejected under the default policy"
    );
    let ws_loopback = json!({ "endpoint_url": "ws://127.0.0.1:9000/logs" });
    assert!(
        validate_plugin_config_with_policy("ws_logging", &ws_loopback, &default_policy).is_ok(),
        "loopback ws_logging endpoint must remain valid by default"
    );

    // The fully-unrestricted policy accepts all (legacy posture).
    assert!(
        validate_plugin_config_with_policy(
            "ws_logging",
            &ws_denied,
            &BackendEgressPolicy::unrestricted()
        )
        .is_ok()
    );
    assert!(
        validate_plugin_config_with_policy(
            "ldap_auth",
            &ldap_denied,
            &BackendEgressPolicy::unrestricted()
        )
        .is_ok()
    );
    assert!(
        validate_plugin_config_with_policy(
            "kafka_logging",
            &kafka_denied,
            &BackendEgressPolicy::unrestricted()
        )
        .is_ok()
    );
}

#[test]
fn test_requires_response_body_buffering() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert!(plugin.requires_response_body_buffering());
}

#[tokio::test]
async fn test_response_buffering_only_for_cache_misses() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut get_ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut get_ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    let mut get_headers = HashMap::new();
    get_headers.insert("content-type".to_string(), "application/json".to_string());
    let result = drive_cache_lookup(&plugin, &mut get_ctx, &get_headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!plugin.should_buffer_response_body(&get_ctx));

    let mut json_post_ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut json_post_ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    json_post_ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hello"}]
        })
        .to_string(),
    );
    let mut json_post_headers = HashMap::new();
    json_post_headers.insert("content-type".to_string(), "application/json".to_string());
    let result = drive_cache_lookup(&plugin, &mut json_post_ctx, &json_post_headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(plugin.should_buffer_response_body(&json_post_ctx));
}

#[tokio::test]
async fn test_response_buffering_releases_streaming_ai_responses() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": "hello"}]
        })
        .to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(matches!(result, PluginResult::Continue));

    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &HashMap::new()
    ));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new()
    ));
}

#[test]
fn test_requires_request_body() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert!(plugin.requires_request_body_buffering());
}

#[tokio::test]
async fn test_cache_miss_then_hit() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    let body_json = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What is the capital of France?"}
        ]
    });
    let body_str = serde_json::to_string(&body_json).unwrap();

    // First request — cache MISS
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx1).unwrap(), "MISS");
    assert!(has_staged_cache_key(&plugin, &ctx1));

    // Simulate caching the response
    let response_body = br#"{"choices":[{"message":{"content":"Paris"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());

    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, response_body)
        .await;

    // Second request with same prompt — cache HIT
    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
            assert_eq!(&body[..], response_body);
        }
        _ => panic!("Expected cache HIT (RejectBinary), got {:?}", result),
    }
}

#[tokio::test]
async fn configured_decompression_preserves_semantic_cache_miss_store_hit_lifecycle() {
    let body = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "compressed cache identity"}]
    }))
    .unwrap();
    let response_body = br#"{"choices":[{"message":{"content":"cached"}}]}"#;

    for encoding in ["gzip", "br"] {
        let cache = make_plugin(json!({"ttl_seconds": 300}));
        let compression =
            Arc::new(CompressionPlugin::new(&json!({"decompress_request": true})).unwrap());

        let (mut first_ctx, first_headers, first_body) =
            normalize_semantic_cache_request(&compression, encoding, &body).await;
        assert_eq!(first_body, body);
        let first = drive_cache_lookup(&cache, &mut first_ctx, &first_headers).await;
        assert!(matches!(first, PluginResult::Continue));
        assert_eq!(staged_status(&cache, &first_ctx), Some("MISS"));

        let response_headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        let stored = cache
            .on_final_response_body(&mut first_ctx, 200, &response_headers, response_body)
            .await;
        assert!(matches!(stored, PluginResult::Continue));

        let (mut retry_ctx, retry_headers, retry_body) =
            normalize_semantic_cache_request(&compression, encoding, &body).await;
        assert_eq!(retry_body, body);
        match drive_cache_lookup(&cache, &mut retry_ctx, &retry_headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body: cached_body,
                ..
            } => {
                assert_eq!(status_code, 200);
                assert_eq!(
                    headers.get("x-ai-cache-status").map(String::as_str),
                    Some("HIT")
                );
                assert_eq!(cached_body.as_ref(), response_body);
            }
            other => panic!("expected {encoding} cache HIT after normalization, got {other:?}"),
        }
    }
}

// Regression: a synthetic short-circuit 2xx body (produced by a LATER
// later plugin such as `ai_federation` / `mesh_route_dispatch` /
// `response_mock` / `serverless_function`, all of which run AFTER this plugin)
// must NOT be stored under the cache key that this plugin set on its own MISS.
// Storing it would replay a locally-generated body — that never reached the
// upstream model — to every future semantically-similar request (cache
// poisoning). The proxy marks the context with the synthetic short-circuit key
// for the duration of the response-body-hook phase; emulate that here.
#[tokio::test]
async fn synthetic_short_circuit_2xx_is_not_stored_in_semantic_cache() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    let body_json = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What is the capital of France?"}
        ]
    });
    let body_str = serde_json::to_string(&body_json).unwrap();

    // First request — cache MISS. This stages the instance cache_key, which is exactly
    // what would still be set when a later plugin's synthetic 2xx flows back
    // through `on_final_response_body`.
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx1).unwrap(), "MISS");
    assert!(has_staged_cache_key(&plugin, &ctx1));

    // A later plugin short-circuits with a synthetic 2xx body. The
    // proxy sets the synthetic marker before running the response-body hooks.
    ctx1.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let synthetic_body = br#"{"choices":[{"message":{"content":"SYNTHETIC"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, synthetic_body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "synthetic body hook must Continue, got {result:?}"
    );

    // Nothing was stored — the cache is still empty.
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(0),
        "synthetic short-circuit body must not be written to the semantic cache"
    );

    // A second, IDENTICAL request must therefore be a MISS (Continue), not a HIT
    // replaying the synthetic body. (No synthetic marker this time — a genuine
    // fresh request.)
    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "request matching a synthetic short-circuit must MISS, not replay a poisoned cache entry; got {result:?}"
    );
    assert_eq!(staged_status(&plugin, &ctx2), Some("MISS"));
}

// Control: a GENUINE backend response (no synthetic marker) on a MISS IS stored
// and replayed on the next identical request. Guards against the synthetic skip
// accidentally disabling normal caching.
#[tokio::test]
async fn genuine_backend_response_is_still_stored_without_synthetic_marker() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    let body_json = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What is the capital of Spain?"}
        ]
    });
    let body_str = serde_json::to_string(&body_json).unwrap();

    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(has_staged_cache_key(&plugin, &ctx1));

    // No synthetic marker: a real backend 2xx.
    let backend_body = br#"{"choices":[{"message":{"content":"Madrid"}}]}"#;
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, backend_body)
        .await;

    assert_eq!(
        plugin.tracked_keys_count(),
        Some(1),
        "a genuine backend response must be cached normally"
    );

    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(&body[..], backend_body);
        }
        _ => panic!("Expected cache HIT for genuine backend response, got {result:?}"),
    }
}

#[tokio::test]
async fn exact_cache_key_differs_for_different_image_url() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body_a = multimodal_image_url_body("https://example.com/a.png");
    let body_b = multimodal_image_url_body("https://example.com/b.png");

    store_response(
        &plugin,
        &serde_json::to_string(&body_a).unwrap(),
        None,
        br#""A""#,
    )
    .await;

    let body_b_str = serde_json::to_string(&body_b).unwrap();
    let (mut ctx_b, result) = run_lookup(&plugin, &body_b_str, None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "different image_url must exact-miss instead of replaying cached response A"
    );
    assert_eq!(staged_status(&plugin, &ctx_b), Some("MISS"));

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx_b, 200, &response_headers, br#""B""#)
        .await;

    let (_, result) = run_lookup(&plugin, &body_b_str, None).await;
    match result {
        PluginResult::RejectBinary { body, .. } => {
            assert_eq!(&body[..], br#""B""#);
        }
        other => panic!("Expected exact cache HIT for request B, got {other:?}"),
    }
}

#[tokio::test]
async fn exact_cache_key_differs_for_base64_audio_and_file_parts() {
    let cases = [
        (
            "base64 image_url",
            multimodal_body(json!({
                "type": "image_url",
                "image_url": {
                    "url": "data:image/png;base64,QUFB",
                    "detail": "high"
                }
            })),
            multimodal_body(json!({
                "type": "image_url",
                "image_url": {
                    "url": "data:image/png;base64,QkJC",
                    "detail": "high"
                }
            })),
        ),
        (
            "input_audio",
            multimodal_body(json!({
                "type": "input_audio",
                "input_audio": {
                    "data": "QUFB",
                    "format": "wav"
                }
            })),
            multimodal_body(json!({
                "type": "input_audio",
                "input_audio": {
                    "data": "QkJC",
                    "format": "wav"
                }
            })),
        ),
        (
            "file_id",
            multimodal_body(json!({
                "type": "file",
                "file": {
                    "file_id": "file-a"
                }
            })),
            multimodal_body(json!({
                "type": "file",
                "file": {
                    "file_id": "file-b"
                }
            })),
        ),
    ];

    for (name, body_a, body_b) in cases {
        let plugin = make_plugin(json!({"ttl_seconds": 300}));
        store_response(
            &plugin,
            &serde_json::to_string(&body_a).unwrap(),
            None,
            br#""A""#,
        )
        .await;

        let (_, result) = run_lookup(&plugin, &serde_json::to_string(&body_b).unwrap(), None).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{name} content must exact-miss instead of replaying cached response A"
        );
    }
}

#[tokio::test]
async fn exact_cache_key_treats_mixed_case_text_type_as_non_text() {
    // A content part typed lowercase "text" is folded into the message text and
    // is NOT fingerprinted; a part typed mixed-case "Text" must be treated as a
    // non-text part (case-sensitive, matching extract_message_content /
    // normalize_system_value), so it IS fingerprinted and CHANGES the exact key.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let lowercase_body = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this image?"},
                {"type": "text", "text": "describe it"}
            ]
        }]
    });
    let mixed_case_body = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this image?"},
                {"type": "Text", "text": "describe it"}
            ]
        }]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&lowercase_body).unwrap(),
        None,
        br#""A""#,
    )
    .await;

    let (ctx_mixed, result) = run_lookup(
        &plugin,
        &serde_json::to_string(&mixed_case_body).unwrap(),
        None,
    )
    .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "mixed-case \"Text\" part must be fingerprinted (non-text) and exact-miss vs lowercase \"text\""
    );
    assert_eq!(staged_status(&plugin, &ctx_mixed), Some("MISS"));
}

#[tokio::test]
async fn exact_cache_key_treats_text_type_without_string_text_as_non_text() {
    // A part typed "text" but lacking a usable string `text` field (e.g.
    // `{"type": "text", "text": 123}`) is NOT folded into the message text by
    // `extract_message_content`, so it must also be treated as non-text by the
    // fingerprint and folded into the exact key. Otherwise such parts land in a
    // seam (skipped by both halves) and two requests differing only in that
    // part would collide. Here the two bodies differ ONLY in the non-string
    // `text` value of that malformed part, so the difference can ONLY surface
    // through the multimodal fingerprint.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body_a = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe it"},
                {"type": "text", "text": 123}
            ]
        }]
    });
    let body_b = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe it"},
                {"type": "text", "text": 456}
            ]
        }]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body_a).unwrap(),
        None,
        br#""A""#,
    )
    .await;

    let (ctx_b, result) = run_lookup(&plugin, &serde_json::to_string(&body_b).unwrap(), None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a \"text\"-typed part without a string `text` must be fingerprinted, so a differing non-string value is an exact MISS"
    );
    assert_eq!(
        staged_status(&plugin, &ctx_b),
        Some("MISS"),
        "bodies differing only in a malformed text part's value must not collide"
    );
}

#[tokio::test]
async fn semantic_cache_scope_differs_for_different_image_url() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let mut config = semantic_config(&mock_server);
    config["cache_multimodal"] = json!("include_fingerprints");
    let plugin = make_plugin(config);

    let body_a = multimodal_image_url_body("https://example.com/a.png");
    let body_b = multimodal_image_url_body("https://example.com/b.png");

    store_response(
        &plugin,
        &serde_json::to_string(&body_a).unwrap(),
        None,
        br#""A""#,
    )
    .await;

    let (ctx_b, result) = run_lookup(&plugin, &serde_json::to_string(&body_b).unwrap(), None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "semantic scope must include image fingerprint and miss different image_url"
    );
    assert_eq!(staged_status(&plugin, &ctx_b), Some("MISS"));
}

#[tokio::test]
async fn cache_does_not_store_raw_multimodal_url_in_metadata() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 1).await;
    let mut config = semantic_config(&mock_server);
    config["cache_multimodal"] = json!("include_fingerprints");
    let plugin = make_plugin(config);

    let url = "https://example.com/private-image.png?token=secret";
    let body = multimodal_image_url_body(url);
    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&body).unwrap(), None).await;
    assert!(matches!(result, PluginResult::Continue));

    for key in [
        staging_key(&plugin, "cache_key"),
        staging_key(&plugin, "cache_status"),
        staging_key(&plugin, "cache_match"),
    ] {
        if let Some(value) = ctx.metadata.get(&key) {
            assert!(
                !value.contains(url),
                "plugin metadata key {key} must not contain raw multimodal URL"
            );
            assert!(
                !value.contains("private-image.png"),
                "plugin metadata key {key} must not contain raw multimodal URL path"
            );
        }
    }
    if let Some(scope_key) = ai_semantic_cache_scope_key(&ctx, instance_id(&plugin)) {
        assert!(!scope_key.contains(url));
        assert!(!scope_key.contains("private-image.png"));
    }
}

#[tokio::test]
async fn scope_by_consumer_false_still_does_not_cross_replay_multimodal() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let mut config = semantic_config(&mock_server);
    config["scope_by_consumer"] = json!(false);
    config["cache_multimodal"] = json!("include_fingerprints");
    let plugin = make_plugin(config);
    let alice = make_consumer("alice");
    let bob = make_consumer("bob");

    let body_a = multimodal_image_url_body("https://example.com/a.png");
    let body_b = multimodal_image_url_body("https://example.com/b.png");

    store_response(
        &plugin,
        &serde_json::to_string(&body_a).unwrap(),
        Some(alice),
        br#""alice-image-answer""#,
    )
    .await;

    let (ctx_b, result) =
        run_lookup(&plugin, &serde_json::to_string(&body_b).unwrap(), Some(bob)).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "multimodal fingerprint must prevent cross-replay even when consumer scoping is disabled"
    );
    assert_eq!(staged_status(&plugin, &ctx_b), Some("MISS"));
}

#[tokio::test]
async fn cache_multimodal_reject_bypasses_multimodal_and_text_only_still_caches() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "cache_multimodal": "reject"
    }));

    let body = multimodal_image_url_body("https://example.com/a.png");
    let body_str = serde_json::to_string(&body).unwrap();
    let (mut ctx, result) = run_lookup(&plugin, &body_str, None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("BYPASS"));
    assert!(
        !has_staged_cache_key(&plugin, &ctx),
        "reject-mode multimodal bypass must not mark the response for storage"
    );

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, br#""A""#)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(0));

    let (ctx, result) = run_lookup(&plugin, &body_str, None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("BYPASS"));
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(0),
        "second identical multimodal request must still bypass instead of hitting stored data"
    );

    let text_body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });
    let text_body_str = serde_json::to_string(&text_body).unwrap();
    store_response(&plugin, &text_body_str, None, br#""Paris""#).await;

    let (_, result) = run_lookup(&plugin, &text_body_str, None).await;
    match result {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], br#""Paris""#),
        other => panic!("Expected text-only exact cache HIT under reject mode, got {other:?}"),
    }
}

#[tokio::test]
async fn exact_only_multimodal_skips_semantic_embedding_call() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 0).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body = multimodal_image_url_body("https://example.com/a.png");
    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&body).unwrap(), None).await;

    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("MISS"));
    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&plugin)).is_none(),
        "default exact_only mode must not compute text-only embeddings for multimodal requests"
    );
    assert!(
        ai_semantic_cache_scope_key(&ctx, instance_id(&plugin)).is_none(),
        "default exact_only mode must not store semantic scope for multimodal requests"
    );
}

#[tokio::test]
async fn test_semantic_similarity_hit_after_exact_miss() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body1 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What is the capital of France?"}
        ]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "Which city is France's capital?"}
        ]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body2).unwrap(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    match result {
        PluginResult::RejectBinary { headers, body, .. } => {
            assert_eq!(
                headers.get("x-ai-cache-status").map(String::as_str),
                Some("HIT")
            );
            assert_eq!(
                headers.get("x-ai-cache-match").map(String::as_str),
                Some("semantic")
            );
            assert_eq!(&body[..], br#""Paris""#);
            assert_eq!(staged_match(&plugin, &ctx), Some("semantic"));
        }
        _ => panic!(
            "Expected semantic cache HIT (RejectBinary), got {:?}",
            result
        ),
    }
}

#[tokio::test]
async fn test_semantic_similarity_miss_below_threshold() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock_for_input(&mock_server, "vector seed one", [1.0, 0.0, 0.0], 1).await;
    mount_embedding_mock_for_input(&mock_server, "vector seed two", [0.0, 1.0, 0.0], 1).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body1 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Vector seed one"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Vector seed two"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""first""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "orthogonal embeddings should miss when below semantic_similarity_threshold"
    );
}

#[tokio::test]
async fn test_semantic_embedding_failure_falls_back_to_miss() {
    let mock_server = MockServer::start().await;
    mount_embedding_failure_mock(&mock_server, 1).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Will the embedding endpoint fail?"}]
    });
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body).unwrap(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("MISS"));

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, br#""backend""#)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
}

#[tokio::test]
async fn test_semantic_similarity_respects_response_shaping_scope() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body1 = json!({
        "model": "gpt-4o",
        "n": 1,
        "stop": ["END"],
        "messages": [{"role": "user", "content": "Summarize this response-shape case."}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "n": 2,
        "stop": ["DONE"],
        "messages": [{"role": "user", "content": "Summarize that response-shape case."}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""one-choice""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "semantic hit must not cross response-shaping parameters"
    );
}

#[tokio::test]
async fn test_semantic_similarity_respects_system_message_scope() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let body1 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "Return JSON only."},
            {"role": "user", "content": "What is the capital of France?"}
        ]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "Return plain text only."},
            {"role": "user", "content": "Which city is France's capital?"}
        ]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#"{"answer":"Paris"}"#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "semantic cache must not cross system/developer instruction scopes"
    );
}

#[tokio::test]
async fn test_google_gemini_semantic_provider_uses_provider_response_shape() {
    let mock_server = MockServer::start().await;
    mount_google_gemini_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_provider": "google_gemini",
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "semantic_similarity_threshold": 0.95
    }));

    let body1 = json!({
        "model": "gemini-embedding-test",
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });
    let body2 = json!({
        "model": "gemini-embedding-test",
        "messages": [{"role": "user", "content": "Which city is France's capital?"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        hit,
        "Gemini embedding.values responses should support semantic hits"
    );
}

#[tokio::test]
async fn test_semantic_embedding_size_counts_against_total_cache_limit() {
    let mock_server = MockServer::start().await;
    mount_large_embedding_mock(&mock_server, 1).await;
    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "max_entry_size_bytes": 512,
        "max_total_size_bytes": 512
    }));

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;

    assert_eq!(
        plugin.tracked_keys_count(),
        Some(0),
        "entry should be rejected when body plus semantic vector exceeds max_total_size_bytes"
    );
}

#[tokio::test]
async fn test_semantic_similarity_respects_consumer_scope() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(semantic_config(&mock_server));
    let alice = make_consumer("alice");
    let bob = make_consumer("bob");

    let body1 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is my account balance?"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "How much money is in my account?"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        Some(alice),
        br#""alice-account-data""#,
    )
    .await;

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body2).unwrap(),
    );
    ctx.identified_consumer = Some(bob);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "semantic match must not cross consumer scope"
    );
    assert_eq!(staged_status(&plugin, &ctx), Some("MISS"));
}

#[tokio::test]
async fn test_different_prompts_no_cache_hit() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    // First request
    let body1 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body1).unwrap(),
    );
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let _ = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, br#""cached""#)
        .await;

    // Different prompt — should MISS
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the capital of Germany?"}]
    });
    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body2).unwrap(),
    );
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx2).unwrap(), "MISS");
}

#[tokio::test]
async fn test_exact_key_preserves_case_and_whitespace() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    // First request with normal spacing
    let body1 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body1).unwrap(),
    );
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let _ = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, br#""Paris""#)
        .await;

    // Same words with extra whitespace and case differences — must MISS.
    let body2 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "  What  is  the  Capital  of  France?  "}]
    });
    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body2).unwrap(),
    );
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "exact keys must preserve LLM-significant case and whitespace"
    );
    assert_eq!(staged_status(&plugin, &ctx2).unwrap(), "MISS");
}

#[tokio::test]
async fn exact_key_length_frames_user_controlled_instruction_fields() {
    let embedded_separator = json!({
        "model": "claude-3-5-sonnet",
        "system": "guard\npreamble:evil",
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    let separate_field = json!({
        "model": "claude-3-5-sonnet",
        "system": "guard",
        "preamble": "evil",
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    assert_exact_miss_for_variant(embedded_separator, separate_field, br#""safe""#).await;

    let model_with_separator = json!({
        "model": "model\nt:0",
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    let model_and_temperature = json!({
        "model": "model",
        "temperature": 0,
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    assert_exact_miss_for_variant(model_with_separator, model_and_temperature, br#""safe""#).await;

    let two_text_parts = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "hello"},
                {"type": "text", "text": "world"}
            ]
        }]
    });
    let one_text_part = json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [{"type": "text", "text": "hello world"}]
        }]
    });
    assert_exact_miss_for_variant(two_text_parts, one_text_part, br#""safe""#).await;
}

#[tokio::test]
async fn exact_key_recursively_canonicalizes_json_object_order() {
    let plugin = make_plugin(json!({"ttl_seconds": 300, "scope_by_consumer": false}));
    let first = r#"{
        "model":"gpt-4o",
        "messages":[{
            "role":"user",
            "content":[{"type":"text","text":"same","metadata":{"z":2,"a":1}}]
        }],
        "response_format":{"type":"json_schema","json_schema":{"schema":{
            "type":"object","properties":{"z":{"type":"string"},"a":{"type":"number"}}
        }}}
    }"#;
    let reordered = r#"{
        "response_format":{"json_schema":{"schema":{
            "properties":{"a":{"type":"number"},"z":{"type":"string"}},"type":"object"
        }},"type":"json_schema"},
        "messages":[{
            "content":[{"metadata":{"a":1,"z":2},"text":"same","type":"text"}],
            "role":"user"
        }],
        "model":"gpt-4o"
    }"#;

    store_response(&plugin, first, None, br#""canonical""#).await;
    let hit = run_lookup_get_status(&plugin, reordered, None).await;
    assert!(
        hit,
        "object insertion order at every nesting level must not change the exact key"
    );
}

#[tokio::test]
async fn test_exact_key_distinguishes_code_case_and_indentation() {
    let plugin = make_plugin(json!({"ttl_seconds": 300, "scope_by_consumer": false}));

    let body_print_a = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "print(\"A\")"}]
    });
    store_response(
        &plugin,
        &serde_json::to_string(&body_print_a).unwrap(),
        None,
        br#""uppercase-A""#,
    )
    .await;

    let body_print_a_lower = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "print(\"a\")"}]
    });
    let miss = run_lookup_get_status(
        &plugin,
        &serde_json::to_string(&body_print_a_lower).unwrap(),
        None,
    )
    .await;
    assert!(
        !miss,
        "case-sensitive string literals must not collide on exact keys"
    );

    let body_indent_two = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "def f():\n  return 1"}]
    });
    store_response(
        &plugin,
        &serde_json::to_string(&body_indent_two).unwrap(),
        None,
        br#""indent-2""#,
    )
    .await;
    let body_indent_four = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "def f():\n    return 1"}]
    });
    let miss_indent = run_lookup_get_status(
        &plugin,
        &serde_json::to_string(&body_indent_four).unwrap(),
        None,
    )
    .await;
    assert!(
        !miss_indent,
        "Python/Markdown indentation must not collapse on exact keys"
    );
}

#[tokio::test]
async fn test_different_model_no_cache_hit() {
    let config = json!({"ttl_seconds": 300, "include_model_in_key": true});
    let plugin = make_plugin(config);

    // Cache with gpt-4o
    let body1 = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body1).unwrap(),
    );
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());

    let _ = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, br#""hi""#)
        .await;

    // Same prompt but different model — should MISS
    let body2 = json!({
        "model": "gpt-3.5-turbo",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body2).unwrap(),
    );
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    assert!(matches!(result, PluginResult::Continue));

    // Provider model identifiers may differ only by case.
    let body3 = json!({
        "model": "GPT-4O",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx3 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx3,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx3.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body3).unwrap(),
    );
    let mut headers3 = HashMap::new();
    headers3.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx3, &headers3).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "case-distinct model identifiers must not share exact cache entries"
    );
}

#[tokio::test]
async fn test_get_request_skipped() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    let headers = HashMap::new();

    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(staged_status(&plugin, &ctx).is_none());
}

#[tokio::test]
async fn test_non_json_skipped() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_error_response_not_cached() {
    let config = json!({"ttl_seconds": 300});
    let plugin = make_plugin(config);

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body).unwrap(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let _ = drive_cache_lookup(&plugin, &mut ctx, &headers).await;

    // 500 response should not be cached
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let _ = plugin
        .on_final_response_body(&mut ctx, 500, &response_headers, b"error")
        .await;

    assert_eq!(plugin.tracked_keys_count(), Some(0));
}

#[tokio::test]
async fn response_admission_requires_valid_json_media_type_and_body() {
    struct Case {
        name: &'static str,
        status: u16,
        content_type: Option<&'static str>,
        body: &'static [u8],
        cached: bool,
    }

    let cases = [
        Case {
            name: "application/json",
            status: 200,
            content_type: Some("application/json; charset=utf-8"),
            body: br#"{"choices":[]}"#,
            cached: true,
        },
        Case {
            name: "mixed-case +json",
            status: 200,
            content_type: Some("Application/Vnd.Acme+Json; version=2"),
            body: br#"["ok"]"#,
            cached: true,
        },
        Case {
            name: "missing content type",
            status: 200,
            content_type: None,
            body: br#"{"ok":true}"#,
            cached: false,
        },
        Case {
            name: "HTML maintenance response",
            status: 200,
            content_type: Some("text/html"),
            body: b"<html>maintenance</html>",
            cached: false,
        },
        Case {
            name: "plain text response",
            status: 200,
            content_type: Some("text/plain"),
            body: b"temporarily unavailable",
            cached: false,
        },
        Case {
            name: "malformed JSON",
            status: 200,
            content_type: Some("application/json"),
            body: br#"{"choices": [}"#,
            cached: false,
        },
        Case {
            name: "empty JSON body",
            status: 200,
            content_type: Some("application/json"),
            body: b"",
            cached: false,
        },
        Case {
            name: "empty 204",
            status: 204,
            content_type: Some("application/json"),
            body: b"",
            cached: false,
        },
        Case {
            name: "empty 205",
            status: 205,
            content_type: Some("application/json"),
            body: b"",
            cached: false,
        },
        Case {
            name: "SSE",
            status: 200,
            content_type: Some("text/event-stream"),
            body: b"data: {\"ok\":true}\n\n",
            cached: false,
        },
    ];

    for case in cases {
        let plugin = make_plugin(json!({"ttl_seconds": 300}));
        let request = json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": case.name}]
        });
        let (mut ctx, result) =
            run_lookup(&plugin, &serde_json::to_string(&request).unwrap(), None).await;
        assert!(matches!(result, PluginResult::Continue));

        let mut response_headers = HashMap::new();
        if let Some(content_type) = case.content_type {
            response_headers.insert("Content-Type".to_string(), content_type.to_string());
        }
        let result = plugin
            .on_final_response_body(&mut ctx, case.status, &response_headers, case.body)
            .await;

        assert!(
            matches!(result, PluginResult::Continue),
            "{} must pass through unchanged",
            case.name
        );
        assert_eq!(
            plugin.tracked_keys_count(),
            Some(usize::from(case.cached)),
            "unexpected cache admission for {}",
            case.name
        );
    }
}

#[test]
fn test_tracked_keys_count() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert_eq!(plugin.tracked_keys_count(), Some(0));
}

#[tokio::test]
async fn test_sensitive_response_headers_not_replayed_on_cache_hit() {
    // SECURITY: Cached responses must not replay per-response identity
    // (cookies, auth tokens) or per-request rate-limit/trace headers to a
    // different consumer. Without this, a cache hit would leak the original
    // user's session cookie to the next user that asks the same question.
    // Two anonymous callers from different addresses only share one retained
    // response under the explicit `shared` attestation; the default
    // `caller_address` scope would partition them and make the replay this test
    // is about unreachable.
    let config = json!({"ttl_seconds": 300, "anonymous_caller_scope": "shared"});
    let plugin = make_plugin(config);

    let body_json = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hello"}]
    });
    let body_str = serde_json::to_string(&body_json).unwrap();

    // First request — cache MISS, store response with an Authorization header.
    // (A `Set-Cookie` response is not retained at all; see
    // `response_retention_directives_and_set_cookie_are_never_stored`.)
    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers1 = HashMap::new();
    headers1.insert("content-type".to_string(), "application/json".to_string());
    let _ = drive_cache_lookup(&plugin, &mut ctx1, &headers1).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    response_headers.insert(
        "authorization".to_string(),
        "Bearer user-A-token".to_string(),
    );
    response_headers.insert(
        "X-Request-Id".to_string(),
        "request-id-from-user-A".to_string(),
    );
    response_headers.insert("x-ai-ratelimit-remaining".to_string(), "999".to_string());

    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, br#""Hello back""#)
        .await;

    // Second request from a different consumer (different IP) hits the cache.
    let mut ctx2 = RequestContext::new(
        "203.0.113.99".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());

    let result = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    match result {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers.contains_key("Set-Cookie"),
                "cache MUST NOT replay Set-Cookie to a different consumer"
            );
            assert!(
                !headers.contains_key("authorization"),
                "cache MUST NOT replay Authorization to a different consumer"
            );
            assert!(
                !headers.contains_key("X-Request-Id"),
                "cache MUST NOT replay X-Request-Id to a different consumer"
            );
            assert!(
                !headers.contains_key("x-ai-ratelimit-remaining"),
                "cache MUST NOT replay rate-limit counters from the original request"
            );
            // The cache-status indicator and content-type must still be present.
            assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        _ => panic!("Expected cache HIT (RejectBinary), got {:?}", result),
    }
}

#[tokio::test]
async fn test_ietf_ratelimit_headers_not_replayed_on_cache_hit() {
    // The non-`X-` IETF-draft rate-limit family (`RateLimit` combined field
    // and split `RateLimit-*` fields, including `RateLimit-Policy`) reports
    // the original response's quota and reset. A cache hit must not replay
    // it, or clients pace themselves against a stale budget.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let body_json = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "quota?"}]
    });
    let body_str = serde_json::to_string(&body_json).unwrap();

    let mut ctx1 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx1,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx1.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut req = HashMap::new();
    req.insert("content-type".to_string(), "application/json".to_string());
    let _ = drive_cache_lookup(&plugin, &mut ctx1, &req).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    response_headers.insert("RateLimit-Remaining".to_string(), "0".to_string());
    response_headers.insert("RateLimit-Reset".to_string(), "60".to_string());
    response_headers.insert("RateLimit".to_string(), "\"api\";r=0;t=60".to_string());
    response_headers.insert("RateLimit-Policy".to_string(), "\"api\";q=100".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, br#""answer""#)
        .await;

    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.metadata.insert("request_body".to_string(), body_str);
    let result = drive_cache_lookup(&plugin, &mut ctx2, &req).await;
    match result {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers
                    .keys()
                    .any(|k| k.to_ascii_lowercase().starts_with("ratelimit")),
                "IETF rate-limit headers must not be replayed: {headers:?}"
            );
            assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        _ => panic!("Expected cache HIT (RejectBinary), got {:?}", result),
    }
}

#[test]
fn test_redis_hit_resanitizes_ratelimit_headers_from_persisted_entry() {
    // An authentic L2 entry sealed before the current header policy still
    // carries quota headers; admission must re-sanitize rather than replay
    // what was stored.
    let plugin = make_plugin(json!({"redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS}));
    let stored = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("x-app-version".to_string(), "7".to_string()),
        ("RateLimit-Remaining".to_string(), "0".to_string()),
        ("ratelimit-reset".to_string(), "60".to_string()),
        ("rAtElImIt".to_string(), "\"api\";r=0;t=60".to_string()),
        ("RateLimit-Policy".to_string(), "\"api\";q=100".to_string()),
        ("X-RateLimit-Remaining".to_string(), "0".to_string()),
        ("Set-Cookie".to_string(), "session=stored".to_string()),
    ]);
    let (status, headers) = ai_semantic_cache_admit_sealed_redis_hit_for_test(
        &plugin,
        "persisted-entry",
        200,
        &stored,
        br#"{"answer":"cached"}"#,
    )
    .expect("an authentic, fresh JSON entry must be admitted");
    assert_eq!(status, 200);
    let mut names: Vec<&str> = headers.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["content-type", "x-app-version"],
        "L2 admission must strip every stored quota header and keep ordinary headers"
    );
}

// -------------------------------------------------------------------------
// Cross-prompt / param-collapse / consumer-leak hardening tests.
//
// These guard against four distinct correctness/security gaps:
//   1. Anthropic top-level `system` prompt collapsing into the messages key.
//   2. Sampling-parameter differences (temperature) collapsing under the old
//      `include_params_in_key=false` default.
//   3. Cross-consumer cache replay under the old `scope_by_consumer=false`
//      default.
//   4. `stream:true` vs `stream:false` collapsing into the same entry, which
//      would let a non-streaming MISS-then-store replay JSON to a streaming
//      caller (and vice versa).
// -------------------------------------------------------------------------

#[tokio::test]
async fn test_different_system_prompt_no_cache_hit() {
    // SECURITY: Anthropic Messages API uses a top-level `system` field, not
    // an in-`messages` system role. Without including it in the key, two
    // requests with identical messages but different system prompts would
    // collapse to the same cache entry — a cross-prompt poisoning vector.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "claude-3-5-sonnet-20241022",
        "system": "You are a helpful assistant.",
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    let body2 = json!({
        "model": "claude-3-5-sonnet-20241022",
        "system": "You are a pirate. Speak in pirate dialect.",
        "messages": [{"role": "user", "content": "Say hi."}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""Hello!""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "different `system` prompts must NOT collapse to the same cache key"
    );
}

#[tokio::test]
async fn test_different_system_array_form_no_cache_hit() {
    // Anthropic also accepts `system` as an array of content blocks; the
    // array form must produce different keys for different system text.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "claude-3-5-sonnet-20241022",
        "system": [{"type": "text", "text": "Be terse."}],
        "messages": [{"role": "user", "content": "ping"}]
    });
    let body2 = json!({
        "model": "claude-3-5-sonnet-20241022",
        "system": [{"type": "text", "text": "Be verbose."}],
        "messages": [{"role": "user", "content": "ping"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""pong""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "different array-form `system` prompts must NOT collapse to the same cache key"
    );
}

#[tokio::test]
async fn test_different_temperature_no_cache_hit_with_default_config() {
    // SECURITY: With the new `include_params_in_key=true` default, two
    // requests differing only in `temperature` must produce different cache
    // keys. The old default (`false`) silently served a temperature=0
    // response to a temperature=1.5 request.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "gpt-4o",
        "temperature": 0.0,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "temperature": 1.5,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""poem-from-temp-0""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "different `temperature` must NOT collapse with `include_params_in_key=true` default"
    );
}

#[tokio::test]
async fn test_sub_cent_sampling_params_do_not_collapse() {
    // Regression: cache-key hardening used to format `temperature` and
    // `top_p` with two decimal places, so 0.001 and 0.004 both became 0.00.
    let temperature_plugin = make_plugin(json!({"ttl_seconds": 300}));
    let low_temperature = json!({
        "model": "gpt-4o",
        "temperature": 0.001,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });
    let nearby_temperature = json!({
        "model": "gpt-4o",
        "temperature": 0.004,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });

    store_response(
        &temperature_plugin,
        &serde_json::to_string(&low_temperature).unwrap(),
        None,
        br#""poem-from-temp-0.001""#,
    )
    .await;

    let temperature_hit = run_lookup_get_status(
        &temperature_plugin,
        &serde_json::to_string(&nearby_temperature).unwrap(),
        None,
    )
    .await;
    assert!(
        !temperature_hit,
        "sub-cent `temperature` values must not collapse to the same cache key"
    );

    let top_p_plugin = make_plugin(json!({"ttl_seconds": 300}));
    let low_top_p = json!({
        "model": "gpt-4o",
        "top_p": 0.001,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });
    let nearby_top_p = json!({
        "model": "gpt-4o",
        "top_p": 0.004,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });

    store_response(
        &top_p_plugin,
        &serde_json::to_string(&low_top_p).unwrap(),
        None,
        br#""poem-from-top-p-0.001""#,
    )
    .await;

    let top_p_hit = run_lookup_get_status(
        &top_p_plugin,
        &serde_json::to_string(&nearby_top_p).unwrap(),
        None,
    )
    .await;
    assert!(
        !top_p_hit,
        "sub-cent `top_p` values must not collapse to the same cache key"
    );
}

#[tokio::test]
async fn test_numerically_equivalent_sampling_params_collapse() {
    // #55: semantically identical sampling-parameter encodings must canonicalize
    // to the same cache key. Integer vs float (`1` vs `1.0`) and trailing-zero
    // (`0.5` vs `0.50`) forms previously produced different key fragments
    // ("1" vs "1.0", "0.5" vs "0.50") and missed the cache; canonicalizing
    // through the f64 form collapses them.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let stored = json!({
        "model": "gpt-4o",
        "temperature": 1,
        "top_p": 0.5,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });
    let equivalent = json!({
        "model": "gpt-4o",
        "temperature": 1.0,
        "top_p": 0.50,
        "messages": [{"role": "user", "content": "draft a poem"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&stored).unwrap(),
        None,
        br#""poem-from-temp-1""#,
    )
    .await;

    let hit =
        run_lookup_get_status(&plugin, &serde_json::to_string(&equivalent).unwrap(), None).await;
    assert!(
        hit,
        "numerically equivalent sampling params (1 vs 1.0, 0.5 vs 0.50) must hit the same entry"
    );
}

#[tokio::test]
async fn test_same_request_different_consumer_no_cache_hit_with_default_config() {
    // SECURITY: With the new `scope_by_consumer=true` default, two requests
    // from different authenticated consumers must NOT share a cache entry.
    // The old default (`false`) leaked one consumer's response to the next.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "what's my last invoice"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();

    let alice = make_consumer("alice");
    let bob = make_consumer("bob");

    store_response(
        &plugin,
        &body_str,
        Some(alice.clone()),
        br#""alice-only-data""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &body_str, Some(bob.clone())).await;
    assert!(
        !hit,
        "consumer `bob` MUST NOT receive a cache hit on `alice`'s entry under default config"
    );

    // Sanity check: alice's repeat hits her own entry.
    let alice_hit = run_lookup_get_status(&plugin, &body_str, Some(alice.clone())).await;
    assert!(
        alice_hit,
        "consumer `alice` SHOULD see her own cache entry on repeat"
    );
}

#[tokio::test]
async fn test_same_request_same_consumer_same_params_cache_hit_positive() {
    // POSITIVE control: when *every* key field matches (messages, model,
    // params, system, stream, consumer), the second call must HIT. Confirms
    // the harder-to-collide key composition is not over-broken.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let consumer = make_consumer("carol");

    let body = json!({
        "model": "gpt-4o",
        "temperature": 0.7,
        "max_tokens": 256,
        "stream": false,
        "system": "You are concise.",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();

    store_response(
        &plugin,
        &body_str,
        Some(consumer.clone()),
        br#""hello-back""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &body_str, Some(consumer)).await;
    assert!(
        hit,
        "fully-identical request from the same consumer MUST hit the cache (positive control)"
    );
}

#[tokio::test]
async fn test_stream_true_vs_false_no_cache_hit() {
    // SECURITY: `stream:true` produces SSE; `stream:false` produces a single
    // JSON response. They must not share a cache entry. Note that we cache
    // the `stream:false` response (since SSE is filtered out at store time)
    // — without `stream` in the key, a `stream:true` follow-up would receive
    // the buffered JSON in a `RejectBinary` reply and the client SDK would
    // fail to parse SSE.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body_nostream = json!({
        "model": "gpt-4o",
        "stream": false,
        "messages": [{"role": "user", "content": "hello"}]
    });
    let body_stream = json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [{"role": "user", "content": "hello"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body_nostream).unwrap(),
        None,
        b"{\"choices\":[{\"message\":{\"content\":\"hi\"}}]}",
    )
    .await;

    let hit =
        run_lookup_get_status(&plugin, &serde_json::to_string(&body_stream).unwrap(), None).await;
    assert!(
        !hit,
        "`stream:true` request MUST NOT receive the `stream:false` cached entry"
    );
}

#[tokio::test]
async fn type_tolerant_max_tokens_stream_and_cohere_history_isolate_exact_keys() {
    // #4183: max_tokens/stream must not be type-gated, and Cohere chat_history
    // must bind both `message` and `content` when both are present.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let low_tokens = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 50.0
    });
    let high_tokens = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 4096.0
    });
    let key_low = miss_cache_key(&plugin, &serde_json::to_string(&low_tokens).unwrap()).await;
    let key_high = miss_cache_key(&plugin, &serde_json::to_string(&high_tokens).unwrap()).await;
    assert_ne!(
        key_low, key_high,
        "float `max_tokens` values must not collapse to the same cache key"
    );

    let int_tokens = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 256
    });
    let key_int = miss_cache_key(&plugin, &serde_json::to_string(&int_tokens).unwrap()).await;
    let key_int_repeat =
        miss_cache_key(&plugin, &serde_json::to_string(&int_tokens).unwrap()).await;
    assert_eq!(
        key_int, key_int_repeat,
        "byte-identical requests must produce the same cache key"
    );
    // The staged key is `KeyParts::finish`'s partition hash, not the readable
    // key input, so bind the field by DIFFERENCE rather than by substring: a
    // request that omits `max_tokens`, and one that sets a neighbouring integer,
    // must both key differently from `max_tokens: 256`.
    let no_tokens = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let key_absent = miss_cache_key(&plugin, &serde_json::to_string(&no_tokens).unwrap()).await;
    assert_ne!(
        key_int, key_absent,
        "integer `max_tokens` must bind into the exact key"
    );
    let adjacent_tokens = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 257
    });
    let key_adjacent =
        miss_cache_key(&plugin, &serde_json::to_string(&adjacent_tokens).unwrap()).await;
    assert_ne!(
        key_int, key_adjacent,
        "adjacent integer `max_tokens` values must not collide"
    );

    let with_stream = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "stream": 1
    });
    let no_stream = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}]
    });
    assert_exact_miss_for_variant(with_stream, no_stream, br#""ok""#).await;

    let cohere_a = json!({
        "model": "command-r",
        "chat_history": [{"role": "USER", "message": "Hi", "content": "Hello"}],
        "message": "What is 2 + 2?"
    });
    let cohere_b = json!({
        "model": "command-r",
        "chat_history": [{"role": "USER", "message": "Hi", "content": "Goodbye"}],
        "message": "What is 2 + 2?"
    });
    assert_exact_miss_for_variant(cohere_a.clone(), cohere_b, br#""4""#).await;
    assert_exact_hit_roundtrip(cohere_a, br#""4""#).await;
}

#[tokio::test]
async fn test_different_tools_no_cache_hit() {
    // SECURITY: Two requests with identical messages but different tool
    // schemas should produce different responses (model may invoke a tool in
    // one and not the other). Must not collapse to the same key.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "gpt-4o",
        "tools": [{"type": "function", "function": {"name": "get_weather"}}],
        "messages": [{"role": "user", "content": "weather in NYC?"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "tools": [{"type": "function", "function": {"name": "get_news"}}],
        "messages": [{"role": "user", "content": "weather in NYC?"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""weather-tool-call""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "different `tools` definitions must NOT collapse to the same cache key"
    );
}

#[tokio::test]
async fn test_different_response_format_no_cache_hit() {
    // OpenAI: `response_format: {"type":"json_object"}` vs `text` produces
    // structurally different responses; must not collide.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "gpt-4o",
        "response_format": {"type": "json_object"},
        "messages": [{"role": "user", "content": "give me a fruit"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "response_format": {"type": "text"},
        "messages": [{"role": "user", "content": "give me a fruit"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        b"{\"fruit\":\"apple\"}",
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(
        !hit,
        "different `response_format` must NOT collapse to the same cache key"
    );
}

#[tokio::test]
async fn test_different_seed_no_cache_hit() {
    // OpenAI's `seed` controls reproducibility; different seeds can produce
    // different completions and should not collide.
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    let body1 = json!({
        "model": "gpt-4o",
        "seed": 42,
        "messages": [{"role": "user", "content": "tell a joke"}]
    });
    let body2 = json!({
        "model": "gpt-4o",
        "seed": 99,
        "messages": [{"role": "user", "content": "tell a joke"}]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        br#""joke-seed-42""#,
    )
    .await;

    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(!hit, "different `seed` must NOT collapse cache keys");
}

#[test]
fn rendered_unknown_config_retains_context_and_suggestion_without_supplied_data() {
    for (key, payload) in [
        ("suppliedKey918273", json!("payloadValue918273")),
        ("918273", json!({"payloadKey918273": "payloadValue918273"})),
        (
            "'suppliedKey918273\"\\\n`suppliedTail918273`",
            json!([918273]),
        ),
    ] {
        let error = AiSemanticCache::new(
            &json!({"ttl_secondz": payload, (key): payload}),
            PluginHttpClient::default(),
        )
        .err()
        .expect("unknown keys must reject admission");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("ai_semantic_cache: `config`:"),
            "{rendered}"
        );
        assert!(
            rendered.contains("unknown configuration key(s)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("did you mean `ttl_seconds`?"),
            "{rendered}"
        );
        for supplied in ["918273", "ttl_secondz", "payloadKey", "payloadValue"] {
            assert!(!rendered.contains(supplied), "{rendered}");
        }
    }
}

#[test]
fn unknown_retention_multimodal_isolation_size_semantic_and_redis_typos_are_rejected() {
    for (typo, suggestion) in [
        ("ttl_second", "ttl_seconds"),
        ("cache_multimoda", "cache_multimodal"),
        ("scope_by_consumr", "scope_by_consumer"),
        ("max_entrie", "max_entries"),
        ("max_entry_size_byte", "max_entry_size_bytes"),
        ("semantic_similarity_enable", "semantic_similarity_enabled"),
        ("sync_mod", "sync_mode"),
        ("redis_ur", "redis_url"),
    ] {
        let err = AiSemanticCache::new(&json!({(typo): true}), PluginHttpClient::default())
            .err()
            .unwrap_or_else(|| panic!("unknown key {typo} must fail closed"));
        assert!(
            err.contains(&format!("\"config.{typo}\"")),
            "path-qualified diagnostic missing for {typo}: {err}"
        );
        assert!(
            err.contains(&format!("did you mean `{suggestion}`?")),
            "spelling suggestion missing for {typo}: {err}"
        );
        assert!(
            err.starts_with("ai_semantic_cache: `config`: unknown configuration key(s):"),
            "unexpected prefix for {typo}: {err}"
        );
    }
}

#[test]
fn multiple_unknown_keys_are_reported_deterministically_with_suggestions() {
    let err = AiSemanticCache::new(
        &json!({
            "ttl_second": 30,
            "cache_multimoda": "reject",
            "sync_mod": "redis",
        }),
        PluginHttpClient::default(),
    )
    .err()
    .expect("multiple typos must fail closed");
    assert_eq!(
        err,
        "ai_semantic_cache: `config`: unknown configuration key(s): \
         \"config.cache_multimoda\" (did you mean `cache_multimodal`?), \
         \"config.sync_mod\" (did you mean `sync_mode`?), \
         \"config.ttl_second\" (did you mean `ttl_seconds`?)"
    );
}

#[test]
fn every_documented_config_key_is_accepted_together() {
    let plugin = AiSemanticCache::new(
        &json!({
            "ttl_seconds": 120,
            "max_entries": 100,
            "max_entry_size_bytes": 4096,
            "max_total_size_bytes": 8192,
            "include_model_in_key": true,
            "include_params_in_key": true,
            "scope_by_consumer": true,
            "cache_multimodal": "reject",
            "semantic_similarity_enabled": false,
            "semantic_embedding_provider": "openai",
            "semantic_embedding_endpoint": "https://api.openai.com/v1/embeddings",
            "semantic_embedding_model": "text-embedding-3-small",
            "semantic_embedding_input_type": "query",
            "semantic_embedding_output_dimension": 512,
            "semantic_embedding_api_key": "test-key",
            "semantic_embedding_auth_header": "Authorization",
            "semantic_embedding_auth_scheme": "Bearer",
            "semantic_similarity_threshold": 0.9,
            "semantic_vector_max_candidates": 8,
            "semantic_embedding_timeout_ms": 1000,
            "sync_mode": "local",
            "redis_url": "redis://127.0.0.1:6379/0",
            "redis_tls": false,
            "redis_key_prefix": "test:ai_cache",
            "redis_pool_size": 2,
            "redis_connect_timeout_seconds": 3,
            "redis_health_check_interval_seconds": 4,
            "redis_username": "cache-user",
            "redis_password": "cache-pass",
            "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
        }),
        PluginHttpClient::default(),
    )
    .expect("every known key must remain admissible together");
    assert_eq!(plugin.name(), "ai_semantic_cache");
}

#[test]
fn shared_admission_rejects_unknown_keys_with_keep_last_known_good_policy() {
    use ferrum_edge::plugins::{
        PluginFailurePolicy, plugin_failure_policy, validate_plugin_config,
    };

    assert_eq!(
        plugin_failure_policy("ai_semantic_cache"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );

    let err = validate_plugin_config(
        "ai_semantic_cache",
        &json!({"cache_multimoda": "reject", "ttl_seconds": 60}),
    )
    .expect_err("shared admission must reject multimodal typos");
    assert!(
        err.contains("\"config.cache_multimoda\""),
        "unexpected admission error: {err}"
    );
    assert!(
        err.contains("did you mean `cache_multimodal`?"),
        "unexpected admission error: {err}"
    );
}

// === Concurrent same-key size accounting (#2273) ===

fn assert_size_accounting_exact(plugin: &AiSemanticCache) -> usize {
    let (tracked, actual) = ai_semantic_cache_size_accounting_snapshot_for_test(plugin);
    assert_eq!(
        tracked,
        actual,
        "tracked cache_budget.used() must equal retained entry approx_size \
         + published HNSW generation + in-flight rebuild reservation \
         (tracked={tracked}, actual={actual}, keys={:?})",
        plugin.tracked_keys_count()
    );
    tracked
}

fn json_pad_body(tag: &str, pad_bytes: usize) -> Vec<u8> {
    // Valid JSON string large enough to exercise distinct approx_size values.
    let mut body = format!(r#""{tag}-"#).into_bytes();
    body.extend(std::iter::repeat_n(b'x', pad_bytes));
    body.push(b'"');
    body
}

async fn miss_cache_key(plugin: &AiSemanticCache, request_body: &str) -> String {
    let (ctx, result) = run_lookup(plugin, request_body, None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "expected cache MISS so the store path is exercised"
    );
    staged_cache_key_value(plugin, &ctx)
        .map(str::to_string)
        .expect("MISS must stage cache_key")
}

async fn store_with_cache_key(
    plugin: &AiSemanticCache,
    cache_key: &str,
    response_body: &[u8],
    embedding: Option<Vec<f32>>,
    scope_key: Option<String>,
) {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert(staging_key(plugin, "cache_key"), cache_key.to_string());
    set_ai_semantic_cache_embedding(&mut ctx, instance_id(plugin), embedding);
    set_ai_semantic_cache_scope_key(&mut ctx, instance_id(plugin), scope_key);
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, response_body)
        .await;
}

fn install_post_admit_barrier(plugin: &AiSemanticCache, workers: usize) -> Arc<Barrier> {
    let barrier = Arc::new(Barrier::new(workers));
    ai_semantic_cache_set_store_post_admit_hook_for_test(
        plugin,
        Some(Arc::new({
            let barrier = Arc::clone(&barrier);
            move || {
                let _ = barrier.wait();
            }
        })),
    );
    barrier
}

fn clear_post_admit_hook(plugin: &AiSemanticCache) {
    ai_semantic_cache_set_store_post_admit_hook_for_test(plugin, None);
}

/// Concurrent empty same-key inserts must leave one retained entry whose size
/// equals the tracked counter (no phantom bytes from ignored DashMap overwrites).
#[tokio::test]
async fn test_concurrent_empty_same_key_inserts_reconcile_size() {
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_total_size_bytes": 1_048_576
    })));
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "same-key concurrent insert"}]
    });
    let request_body = serde_json::to_string(&request).unwrap();
    let cache_key = miss_cache_key(&plugin, &request_body).await;
    let response_body = json_pad_body("insert", 256);

    const WORKERS: usize = 16;
    let _barrier = install_post_admit_barrier(&plugin, WORKERS);
    let mut tasks = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let plugin = Arc::clone(&plugin);
        let cache_key = cache_key.clone();
        let response_body = response_body.clone();
        // Blocking pool so the sync post-admit barrier does not stall tokio workers.
        tasks.push(tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(store_with_cache_key(
                &plugin,
                &cache_key,
                &response_body,
                None,
                None,
            ));
        }));
    }
    for task in tasks {
        task.await.expect("same-key insert task panicked");
    }
    clear_post_admit_hook(&plugin);

    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_size_accounting_exact(&plugin);
}

/// Concurrent same-key replacements with different body sizes must keep the
/// counter equal to the single retained winner's approx_size.
#[tokio::test]
async fn test_concurrent_same_key_replacement_different_sizes_reconcile() {
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_total_size_bytes": 1_048_576
    })));
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "same-key size replacement"}]
    });
    let request_body = serde_json::to_string(&request).unwrap();
    let cache_key = miss_cache_key(&plugin, &request_body).await;

    // Seed an existing entry so replacements displace a non-empty value.
    store_with_cache_key(&plugin, &cache_key, &json_pad_body("seed", 64), None, None).await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    let seed_total = assert_size_accounting_exact(&plugin);
    assert!(seed_total > 0);

    const WORKERS: usize = 12;
    let _barrier = install_post_admit_barrier(&plugin, WORKERS);
    let mut tasks = Vec::with_capacity(WORKERS);
    for i in 0..WORKERS {
        let plugin = Arc::clone(&plugin);
        let cache_key = cache_key.clone();
        let response_body = json_pad_body(&format!("repl-{i}"), 128 + i * 97);
        tasks.push(tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(store_with_cache_key(
                &plugin,
                &cache_key,
                &response_body,
                None,
                None,
            ));
        }));
    }
    for task in tasks {
        task.await.expect("same-key replacement task panicked");
    }
    clear_post_admit_hook(&plugin);

    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_size_accounting_exact(&plugin);
}

/// After a same-key race settles, expiry must subtract exactly the retained
/// entry — no leftover phantom bytes that would poison later admits.
#[tokio::test]
async fn test_expiry_after_same_key_race_reconciles_to_zero() {
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_total_size_bytes": 1_048_576
    })));
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "same-key expiry after race"}]
    });
    let request_body = serde_json::to_string(&request).unwrap();
    let cache_key = miss_cache_key(&plugin, &request_body).await;

    const WORKERS: usize = 16;
    let _barrier = install_post_admit_barrier(&plugin, WORKERS);
    let mut tasks = Vec::with_capacity(WORKERS);
    for i in 0..WORKERS {
        let plugin = Arc::clone(&plugin);
        let cache_key = cache_key.clone();
        let response_body = json_pad_body(&format!("expire-{i}"), 160 + i * 17);
        tasks.push(tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(store_with_cache_key(
                &plugin,
                &cache_key,
                &response_body,
                None,
                None,
            ));
        }));
    }
    for task in tasks {
        task.await.expect("expiry-race store task panicked");
    }
    clear_post_admit_hook(&plugin);

    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_size_accounting_exact(&plugin);

    ai_semantic_cache_expire_all_entries_for_test(&plugin);
    ai_semantic_cache_force_cleanup_for_test(&plugin);

    assert_eq!(plugin.tracked_keys_count(), Some(0));
    assert_eq!(assert_size_accounting_exact(&plugin), 0);
}

/// Different-key admits that cannot both fit under `max_total_size_bytes` are
/// hard-capped by lock-free byte leases: at most one of two concurrent stores
/// retains when each alone fits but together they would exceed the budget.
#[tokio::test]
async fn test_concurrent_different_key_budget_rejects_overshoot() {
    // Each ~4 KiB body plus structural overhead fits under 6 KiB alone; two
    // concurrent admits cannot both reserve against the shared budget.
    let max_total = 6_000usize;
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_total_size_bytes": max_total,
        "max_entry_size_bytes": max_total
    })));

    let request_a = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "soft-cap key A"}]
    });
    let request_b = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "soft-cap key B"}]
    });
    let key_a = miss_cache_key(&plugin, &serde_json::to_string(&request_a).unwrap()).await;
    let key_b = miss_cache_key(&plugin, &serde_json::to_string(&request_b).unwrap()).await;
    assert_ne!(key_a, key_b);

    let body_a = json_pad_body("soft-a", 4_096);
    let body_b = json_pad_body("soft-b", 4_096);
    // Do not use the post-admit barrier here: the losing admit fails inside
    // try_acquire before the hook and would otherwise leave the winner parked.
    let mut tasks = Vec::with_capacity(2);
    for (cache_key, response_body) in [(key_a, body_a), (key_b, body_b)] {
        let plugin = Arc::clone(&plugin);
        tasks.push(tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(store_with_cache_key(
                &plugin,
                &cache_key,
                &response_body,
                None,
                None,
            ));
        }));
    }
    for task in tasks {
        task.await.expect("budget race task panicked");
    }

    assert_eq!(
        plugin.tracked_keys_count(),
        Some(1),
        "hard byte budget must admit only one of two concurrent oversize-together stores"
    );
    let total = assert_size_accounting_exact(&plugin);
    assert!(
        total <= max_total,
        "retained bytes must stay within max_total_size_bytes (total={total}, max={max_total})"
    );
}

/// Same-key replacement that gains or loses an embedding must still dirty the
/// semantic vector index (accounting fix must not drop that side effect).
#[tokio::test]
async fn test_same_key_replacement_dirties_vector_index_on_embedding_change() {
    // Semantic mode is required so `mark_vector_index_dirty` is armed; the
    // embedding itself is staged directly so we do not depend on a live
    // embedding HTTP round-trip for this dirtying side-effect check.
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
        "semantic_embedding_api_key": "test-key",
        "semantic_similarity_threshold": 0.95
    }));

    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "embedding dirty on replace"}]
    });
    let request_body = serde_json::to_string(&request).unwrap();
    // Force an exact-path cache key without calling the (unreachable) embedding
    // endpoint: stage cache_key via a miss that fails closed to exact.
    let cache_key = {
        let (ctx, result) = run_lookup(&plugin, &request_body, None).await;
        assert!(matches!(result, PluginResult::Continue));
        ctx.metadata
            .get(&staging_key(&plugin, "cache_key"))
            .cloned()
            .expect("embedding failure still stages an exact-cache key")
    };

    // Exact-only seed (no embedding) then a replace that gains an embedding.
    store_with_cache_key(&plugin, &cache_key, br#""seed""#, None, None).await;
    ai_semantic_cache_clear_vector_index_dirty_for_test(&plugin);
    assert!(!ai_semantic_cache_vector_index_dirty_for_test(&plugin));
    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(&plugin, true);

    store_with_cache_key(
        &plugin,
        &cache_key,
        br#""with-embedding""#,
        Some(vec![1.0, 0.0, 0.0]),
        Some("scope:embedding-dirty".to_string()),
    )
    .await;
    assert!(
        ai_semantic_cache_vector_index_dirty_for_test(&plugin),
        "gaining an embedding on same-key replace must dirty the vector index"
    );
    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(&plugin, false);
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_size_accounting_exact(&plugin);

    // Losing the embedding on a later replace must also dirty.
    ai_semantic_cache_clear_vector_index_dirty_for_test(&plugin);
    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(&plugin, true);
    store_with_cache_key(&plugin, &cache_key, br#""no-embedding""#, None, None).await;
    assert!(
        ai_semantic_cache_vector_index_dirty_for_test(&plugin),
        "losing an embedding on same-key replace must dirty the vector index"
    );
    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(&plugin, false);
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_size_accounting_exact(&plugin);
}

// -------------------------------------------------------------------------
// Provider-native request-family coverage (#2286).
//
// Exact hit/miss, semantic hit/isolation, multimodal/native tool blocks, and
// deliberate unknown/ambiguous-shape bypass for every family Ferrum caches.
// -------------------------------------------------------------------------

async fn assert_exact_hit_roundtrip(body: serde_json::Value, response_body: &[u8]) {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let body_str = serde_json::to_string(&body).unwrap();
    store_response(&plugin, &body_str, None, response_body).await;
    let (ctx, result) = run_lookup(&plugin, &body_str, None).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
            assert_eq!(&body[..], response_body);
            assert_eq!(staged_status(&plugin, &ctx).unwrap(), "HIT");
        }
        other => panic!("expected exact HIT, got {other:?}"),
    }
}

async fn assert_exact_miss_for_variant(
    body1: serde_json::Value,
    body2: serde_json::Value,
    response_body: &[u8],
) {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    store_response(
        &plugin,
        &serde_json::to_string(&body1).unwrap(),
        None,
        response_body,
    )
    .await;
    let hit = run_lookup_get_status(&plugin, &serde_json::to_string(&body2).unwrap(), None).await;
    assert!(!hit, "variant must miss the exact cache");
}

#[tokio::test]
async fn openai_responses_exact_hit_and_instruction_isolation() {
    let body = json!({
        "model": "gpt-4.1",
        "instructions": "Answer briefly.",
        "input": "What is 2 + 2?"
    });
    assert_exact_hit_roundtrip(body.clone(), br#""4""#).await;

    let different_instructions = json!({
        "model": "gpt-4.1",
        "instructions": "Answer in Spanish.",
        "input": "What is 2 + 2?"
    });
    assert_exact_miss_for_variant(body, different_instructions, br#""4""#).await;
}

#[tokio::test]
async fn openai_responses_tools_and_previous_response_isolation() {
    let base = json!({
        "model": "gpt-4.1",
        "input": "Weather in NYC?",
        "tools": [{"type": "function", "name": "get_weather"}]
    });
    let other_tools = json!({
        "model": "gpt-4.1",
        "input": "Weather in NYC?",
        "tools": [{"type": "function", "name": "get_time"}]
    });
    assert_exact_miss_for_variant(base, other_tools, br#""sunny""#).await;

    let with_previous = json!({
        "model": "gpt-4.1",
        "input": "Continue.",
        "previous_response_id": "resp_1"
    });
    let other_previous = json!({
        "model": "gpt-4.1",
        "input": "Continue.",
        "previous_response_id": "resp_2"
    });
    assert_exact_miss_for_variant(with_previous, other_previous, br#""ok""#).await;
}

#[tokio::test]
async fn openai_responses_item_roles_isolate_identical_text() {
    let user_input = json!({
        "model": "gpt-4.1",
        "input": [{
            "role": "user",
            "content": [{"type": "input_text", "text": "Continue."}]
        }]
    });
    let assistant_input = json!({
        "model": "gpt-4.1",
        "input": [{
            "role": "assistant",
            "content": [{"type": "input_text", "text": "Continue."}]
        }]
    });
    assert_exact_miss_for_variant(user_input, assistant_input, br#""ok""#).await;
}

#[tokio::test]
async fn messages_native_tool_call_state_isolates_exact_keys() {
    let paris = json!({
        "model": "gpt-4.1",
        "messages": [{
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {"name": "lookup", "arguments": "{\"city\":\"Paris\"}"}
            }]
        }]
    });
    let lyon = json!({
        "model": "gpt-4.1",
        "messages": [{
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {"name": "lookup", "arguments": "{\"city\":\"Lyon\"}"}
            }]
        }]
    });
    assert_exact_miss_for_variant(paris, lyon, br#""ok""#).await;

    assert_exact_miss_for_variant(
        json!({"messages": [{"role": "tool", "name": "lookup_a", "tool_call_id": "call_1", "content": "done"}]}),
        json!({"messages": [{"role": "tool", "name": "lookup_b", "tool_call_id": "call_1", "content": "done"}]}),
        br#""ok""#,
    )
    .await;
    assert_exact_miss_for_variant(
        json!({"messages": [{"role": "tool", "name": "lookup", "tool_call_id": "call_1", "content": "done"}]}),
        json!({"messages": [{"role": "tool", "name": "lookup", "tool_call_id": "call_2", "content": "done"}]}),
        br#""ok""#,
    )
    .await;
}

#[tokio::test]
async fn gemini_contents_exact_hit_and_generation_config_isolation() {
    let body = json!({
        "model": "gemini-2.5-flash",
        "contents": [{"role": "user", "parts": [{"text": "What is 2 + 2?"}]}],
        "generationConfig": {"temperature": 0}
    });
    assert_exact_hit_roundtrip(body.clone(), br#""4""#).await;

    let other_temp = json!({
        "model": "gemini-2.5-flash",
        "contents": [{"role": "user", "parts": [{"text": "What is 2 + 2?"}]}],
        "generationConfig": {"temperature": 0.9}
    });
    assert_exact_miss_for_variant(body, other_temp, br#""4""#).await;
}

#[tokio::test]
async fn gemini_system_instruction_and_tool_isolation() {
    let body = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "Be terse."}]},
        "contents": [{"role": "user", "parts": [{"text": "Capital of France?"}]}],
        "tools": [{"functionDeclarations": [{"name": "lookup"}]}]
    });
    let other_system = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "Be verbose."}]},
        "contents": [{"role": "user", "parts": [{"text": "Capital of France?"}]}],
        "tools": [{"functionDeclarations": [{"name": "lookup"}]}]
    });
    assert_exact_miss_for_variant(body.clone(), other_system, br#""Paris""#).await;

    let other_tools = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "Be terse."}]},
        "contents": [{"role": "user", "parts": [{"text": "Capital of France?"}]}],
        "tools": [{"functionDeclarations": [{"name": "search"}]}]
    });
    assert_exact_miss_for_variant(body, other_tools, br#""Paris""#).await;
}

#[tokio::test]
async fn cohere_chat_history_exact_hit_and_preamble_isolation() {
    let body = json!({
        "model": "command-r",
        "preamble": "You are helpful.",
        "chat_history": [{"role": "USER", "message": "Hi"}],
        "message": "What is 2 + 2?"
    });
    assert_exact_hit_roundtrip(body.clone(), br#""4""#).await;

    let other_preamble = json!({
        "model": "command-r",
        "preamble": "You are a pirate.",
        "chat_history": [{"role": "USER", "message": "Hi"}],
        "message": "What is 2 + 2?"
    });
    assert_exact_miss_for_variant(body.clone(), other_preamble, br#""4""#).await;

    let stateful = json!({
        "model": "command-r",
        "conversation_id": "victim",
        "message": "summarize this"
    });
    let other_conversation = json!({
        "model": "command-r",
        "conversation_id": "attacker",
        "message": "summarize this"
    });
    assert_exact_miss_for_variant(stateful, other_conversation, br#""victim summary""#).await;
}

#[tokio::test]
async fn legacy_prompt_tgi_inputs_and_titan_input_text_exact_hits() {
    assert_exact_hit_roundtrip(
        json!({
            "model": "gpt-3.5-turbo-instruct",
            "prompt": "What is 2 + 2?",
            "temperature": 0
        }),
        br#""4""#,
    )
    .await;

    assert_exact_hit_roundtrip(
        json!({
            "inputs": "What is 2 + 2?",
            "parameters": {"temperature": 0.0, "max_new_tokens": 16}
        }),
        br#""4""#,
    )
    .await;

    assert_exact_hit_roundtrip(
        json!({
            "inputText": "What is 2 + 2?",
            "textGenerationConfig": {"temperature": 0.0, "maxTokenCount": 32}
        }),
        br#""4""#,
    )
    .await;
}

#[tokio::test]
async fn legacy_tgi_titan_generation_control_misses() {
    assert_exact_miss_for_variant(
        json!({"prompt": "Hello", "temperature": 0.0}),
        json!({"prompt": "Hello", "temperature": 1.0}),
        br#""hi""#,
    )
    .await;
    assert_exact_miss_for_variant(
        json!({"inputs": "Hello", "parameters": {"temperature": 0.0}}),
        json!({"inputs": "Hello", "parameters": {"temperature": 1.0}}),
        br#""hi""#,
    )
    .await;
    assert_exact_miss_for_variant(
        json!({
            "inputText": "Hello",
            "textGenerationConfig": {"temperature": 0.0}
        }),
        json!({
            "inputText": "Hello",
            "textGenerationConfig": {"temperature": 1.0}
        }),
        br#""hi""#,
    )
    .await;
}

#[tokio::test]
async fn messages_provider_native_generation_controls_isolate_exact_keys() {
    assert_exact_miss_for_variant(
        json!({
            "messages": [{"role": "user", "content": "Write a report"}],
            "max_completion_tokens": 32
        }),
        json!({
            "messages": [{"role": "user", "content": "Write a report"}],
            "max_completion_tokens": 2048
        }),
        br#""short""#,
    )
    .await;
    assert_exact_miss_for_variant(
        json!({
            "messages": [{"role": "user", "content": "Write a report"}],
            "stop_sequences": ["END"]
        }),
        json!({
            "messages": [{"role": "user", "content": "Write a report"}],
            "stop_sequences": ["STOP"]
        }),
        br#""stopped""#,
    )
    .await;
}

#[tokio::test]
async fn anthropic_messages_system_still_exact_hits() {
    let body = json!({
        "model": "claude-3-5-sonnet-20241022",
        "system": "Be concise.",
        "messages": [{"role": "user", "content": "Say hi."}]
    });
    assert_exact_hit_roundtrip(body, br#""hi""#).await;
}

#[tokio::test]
async fn unknown_and_ambiguous_shapes_bypass_caching() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));

    for body in [
        json!({"model": "gpt-4o", "foo": "bar"}),
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}],
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}]
        }),
        json!({
            "model": "gpt-4o",
            "prompt": "hi",
            "inputText": "hi"
        }),
        json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "hi"}],
            "input": "hi"
        }),
    ] {
        let body_str = serde_json::to_string(&body).unwrap();
        let (ctx, result) = run_lookup(&plugin, &body_str, None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(
            staged_status(&plugin, &ctx),
            Some("BYPASS"),
            "unknown/ambiguous body must bypass: {body}"
        );
        assert!(
            !has_staged_cache_key(&plugin, &ctx),
            "bypass must not stage a cache key"
        );
    }
}

#[tokio::test]
async fn gemini_and_responses_multimodal_fingerprints_isolate_exact_keys() {
    let gemini_a = json!({
        "model": "gemini-2.5-flash",
        "contents": [{
            "role": "user",
            "parts": [
                {"text": "Describe this"},
                {"inlineData": {"mimeType": "image/png", "data": "aaa"}}
            ]
        }]
    });
    let gemini_b = json!({
        "model": "gemini-2.5-flash",
        "contents": [{
            "role": "user",
            "parts": [
                {"text": "Describe this"},
                {"inlineData": {"mimeType": "image/png", "data": "bbb"}}
            ]
        }]
    });
    assert_exact_miss_for_variant(gemini_a, gemini_b, br#""img""#).await;

    let responses_a = json!({
        "model": "gpt-4.1",
        "input": [{
            "role": "user",
            "content": [
                {"type": "input_text", "text": "Describe this"},
                {"type": "input_image", "image_url": "https://example.com/a.png"}
            ]
        }]
    });
    let responses_b = json!({
        "model": "gpt-4.1",
        "input": [{
            "role": "user",
            "content": [
                {"type": "input_text", "text": "Describe this"},
                {"type": "input_image", "image_url": "https://example.com/b.png"}
            ]
        }]
    });
    assert_exact_miss_for_variant(responses_a, responses_b, br#""img""#).await;
}

/// A role takes part in the key at any length, also one that is too long to repeat
/// for each part of the message.
#[tokio::test]
async fn a_long_role_of_multimodal_content_is_part_of_the_key() {
    let body = |role: String| {
        json!({"model": "gpt-4o", "messages": [{"role": role, "content": [
            {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
            {"type": "image_url", "image_url": {"url": "https://example.com/b.png"}}
        ]}]})
    };
    for len in [4, 64, 65, 5000] {
        let role = "r".repeat(len);
        assert_exact_miss_for_variant(
            body(format!("{role}a")),
            body(format!("{role}b")),
            br#""ok""#,
        )
        .await;

        let plugin = make_plugin(json!({"ttl_seconds": 300}));
        let stored = body(role).to_string();
        store_response(&plugin, &stored, None, br#""ok""#).await;
        assert!(run_lookup_get_status(&plugin, &stored, None).await, "{len}");
    }
}

#[tokio::test]
async fn gemini_native_function_call_blocks_are_fingerprinted() {
    let with_call = json!({
        "model": "gemini-2.5-flash",
        "contents": [{
            "role": "model",
            "parts": [{
                "functionCall": {"name": "lookup", "args": {"q": "paris"}}
            }]
        }, {
            "role": "user",
            "parts": [{"text": "thanks"}]
        }]
    });
    let other_call = json!({
        "model": "gemini-2.5-flash",
        "contents": [{
            "role": "model",
            "parts": [{
                "functionCall": {"name": "lookup", "args": {"q": "lyon"}}
            }]
        }, {
            "role": "user",
            "parts": [{"text": "thanks"}]
        }]
    });
    assert_exact_miss_for_variant(with_call, other_call, br#""ok""#).await;
}

#[tokio::test]
async fn provider_family_semantic_hit_and_instruction_isolation() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 6).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let gemini1 = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "JSON only."}]},
        "contents": [{"role": "user", "parts": [{"text": "Capital of France?"}]}],
        "generationConfig": {"temperature": 0}
    });
    let gemini2_same_scope = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "JSON only."}]},
        "contents": [{"role": "user", "parts": [{"text": "What city is France's capital?"}]}],
        "generationConfig": {"temperature": 0}
    });
    store_response(
        &plugin,
        &serde_json::to_string(&gemini1).unwrap(),
        None,
        br#"{"city":"Paris"}"#,
    )
    .await;
    let (ctx, result) = run_lookup(
        &plugin,
        &serde_json::to_string(&gemini2_same_scope).unwrap(),
        None,
    )
    .await;
    match result {
        PluginResult::RejectBinary { headers, body, .. } => {
            assert_eq!(
                headers.get("x-ai-cache-match").map(String::as_str),
                Some("semantic")
            );
            assert_eq!(&body[..], br#"{"city":"Paris"}"#);
            assert_eq!(staged_match(&plugin, &ctx), Some("semantic"));
        }
        other => panic!("expected Gemini semantic HIT, got {other:?}"),
    }

    let gemini_other_instruction = json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "Plain text only."}]},
        "contents": [{"role": "user", "parts": [{"text": "What city is France's capital?"}]}],
        "generationConfig": {"temperature": 0}
    });
    let isolated = run_lookup_get_status(
        &plugin,
        &serde_json::to_string(&gemini_other_instruction).unwrap(),
        None,
    )
    .await;
    assert!(
        !isolated,
        "Gemini semantic hits must not cross systemInstruction scopes"
    );

    let responses1 = json!({
        "model": "gpt-4.1",
        "instructions": "JSON only.",
        "input": "Capital of France?"
    });
    let responses2 = json!({
        "model": "gpt-4.1",
        "instructions": "JSON only.",
        "input": "What city is France's capital?"
    });
    store_response(
        &plugin,
        &serde_json::to_string(&responses1).unwrap(),
        None,
        br#"{"city":"Paris"}"#,
    )
    .await;
    let hit =
        run_lookup_get_status(&plugin, &serde_json::to_string(&responses2).unwrap(), None).await;
    assert!(
        hit,
        "Responses family should semantic-hit within one instruction scope"
    );

    let responses_isolated = json!({
        "model": "gpt-4.1",
        "instructions": "Plain text only.",
        "input": "What city is France's capital?"
    });
    let isolated = run_lookup_get_status(
        &plugin,
        &serde_json::to_string(&responses_isolated).unwrap(),
        None,
    )
    .await;
    assert!(
        !isolated,
        "Responses semantic hits must not cross instructions scopes"
    );
}

#[tokio::test]
async fn messages_semantic_scope_isolates_tool_state_and_native_controls() {
    let mock_server = MockServer::start().await;
    // One embedding for the staged base entry plus one for each of the eight
    // deliberately isolated variants below.
    mount_embedding_mock(&mock_server, 9).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let base = json!({
        "model": "gpt-4.1",
        "max_completion_tokens": 32,
        "top_k": 4,
        "stop_sequences": ["END"],
        "toolConfig": {"tools": [{"toolSpec": {"name": "lookup"}}]},
        "messages": [
            {
                "role": "assistant",
                "name": "planner",
                "content": "",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "lookup", "arguments": "{\"city\":\"Paris\"}"}
                }]
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "sunny"},
            {"role": "user", "content": "What should I do next?"}
        ]
    });
    store_response(
        &plugin,
        &serde_json::to_string(&base).unwrap(),
        None,
        br#""walk""#,
    )
    .await;

    let mut variants = Vec::new();
    let mut changed_name = base.clone();
    changed_name["messages"][0]["name"] = json!("other_planner");
    variants.push(changed_name);
    let mut changed_tool_call = base.clone();
    changed_tool_call["messages"][0]["tool_calls"][0]["function"]["arguments"] =
        json!("{\"city\":\"Lyon\"}");
    variants.push(changed_tool_call);
    let mut changed_tool_call_id = base.clone();
    changed_tool_call_id["messages"][1]["tool_call_id"] = json!("call_2");
    variants.push(changed_tool_call_id);
    let mut changed_tool_result = base.clone();
    changed_tool_result["messages"][1]["content"] = json!("storm warning");
    variants.push(changed_tool_result);
    let mut changed_max = base.clone();
    changed_max["max_completion_tokens"] = json!(2048);
    variants.push(changed_max);
    let mut changed_stop = base.clone();
    changed_stop["stop_sequences"] = json!(["STOP"]);
    variants.push(changed_stop);
    let mut changed_top_k = base.clone();
    changed_top_k["top_k"] = json!(40);
    variants.push(changed_top_k);
    let mut changed_tool_config = base.clone();
    changed_tool_config["toolConfig"]["tools"][0]["toolSpec"]["name"] = json!("search");
    variants.push(changed_tool_config);

    for variant in variants {
        assert!(
            !run_lookup_get_status(&plugin, &serde_json::to_string(&variant).unwrap(), None).await,
            "semantic lookup must not cross message tool state or provider-native controls"
        );
    }
}

/// A tool result is data the answer reports: it is compared exactly and never
/// sent to the embedding provider. A legacy `function` message has no call ID
/// that could keep two results apart.
#[tokio::test]
async fn tool_results_are_exact_scope_and_not_embedded() {
    for role in ["tool", "function"] {
        let mock_server = MockServer::start().await;
        mount_embedding_mock(&mock_server, 3).await;
        let plugin = make_plugin(semantic_config(&mock_server));
        let request = |balance: &str, question: &str| {
            json!({
                "model": "gpt-4.1",
                "messages": [
                    {"role": role, "name": "get_balance", "content": balance},
                    {"role": "user", "content": question}
                ]
            })
            .to_string()
        };

        store_response(
            &plugin,
            &request("balance-is-100", "What is my balance?"),
            None,
            br#""100""#,
        )
        .await;
        assert!(
            run_lookup_get_status(
                &plugin,
                &request("balance-is-100", "Tell me my balance."),
                None
            )
            .await,
            "{role}: a similar question about the same result still hits"
        );
        assert!(
            !run_lookup_get_status(
                &plugin,
                &request("balance-is-900", "Tell me my balance now."),
                None
            )
            .await,
            "{role}: another result needs another answer"
        );
        for call in mock_server.received_requests().await.unwrap() {
            let body = String::from_utf8_lossy(&call.body).into_owned();
            assert!(!body.contains("balance-is-"), "{role}: {body}");
        }
    }
}

#[tokio::test]
async fn cohere_titan_and_tgi_semantic_hits_respect_family_scope() {
    let mock_server = MockServer::start().await;
    // Three embedding requests per provider family. The Cohere
    // `conversation_id` requests bypass before any embedding call, because a
    // persisted conversation is provider-managed state.
    mount_embedding_mock(&mock_server, 9).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let cohere1 = json!({
        "model": "command-r",
        "preamble": "Be brief.",
        "message": "Capital of France?"
    });
    let cohere2 = json!({
        "model": "command-r",
        "preamble": "Be brief.",
        "message": "What city is France's capital?"
    });
    store_response(
        &plugin,
        &serde_json::to_string(&cohere1).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;
    assert!(run_lookup_get_status(&plugin, &serde_json::to_string(&cohere2).unwrap(), None).await);
    let cohere_isolated = json!({
        "model": "command-r",
        "preamble": "Be poetic.",
        "message": "What city is France's capital?"
    });
    assert!(
        !run_lookup_get_status(
            &plugin,
            &serde_json::to_string(&cohere_isolated).unwrap(),
            None
        )
        .await
    );

    let cohere_stateful = json!({
        "model": "command-r",
        "conversation_id": "victim",
        "message": "summarize this"
    });
    let cohere_other_conversation = json!({
        "model": "command-r",
        "conversation_id": "attacker",
        "message": "summarize this another way"
    });
    store_response(
        &plugin,
        &serde_json::to_string(&cohere_stateful).unwrap(),
        None,
        br#""victim summary""#,
    )
    .await;
    assert!(
        !run_lookup_get_status(
            &plugin,
            &serde_json::to_string(&cohere_other_conversation).unwrap(),
            None
        )
        .await,
        "Cohere conversation_id requests must never be answered from the cache"
    );

    let tgi1 = json!({
        "inputs": "Capital of France?",
        "parameters": {"temperature": 0.0}
    });
    let tgi2 = json!({
        "inputs": "What city is France's capital?",
        "parameters": {"temperature": 0.0}
    });
    store_response(
        &plugin,
        &serde_json::to_string(&tgi1).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;
    assert!(run_lookup_get_status(&plugin, &serde_json::to_string(&tgi2).unwrap(), None).await);
    let tgi_isolated = json!({
        "inputs": "What city is France's capital?",
        "parameters": {"temperature": 1.0}
    });
    assert!(
        !run_lookup_get_status(
            &plugin,
            &serde_json::to_string(&tgi_isolated).unwrap(),
            None
        )
        .await
    );

    let titan1 = json!({
        "inputText": "Capital of France?",
        "textGenerationConfig": {"temperature": 0.0}
    });
    let titan2 = json!({
        "inputText": "What city is France's capital?",
        "textGenerationConfig": {"temperature": 0.0}
    });
    store_response(
        &plugin,
        &serde_json::to_string(&titan1).unwrap(),
        None,
        br#""Paris""#,
    )
    .await;
    assert!(run_lookup_get_status(&plugin, &serde_json::to_string(&titan2).unwrap(), None).await);
    let titan_isolated = json!({
        "inputText": "What city is France's capital?",
        "textGenerationConfig": {"temperature": 1.0}
    });
    assert!(
        !run_lookup_get_status(
            &plugin,
            &serde_json::to_string(&titan_isolated).unwrap(),
            None
        )
        .await
    );
}

#[tokio::test]
async fn complex_provider_native_inputs_build_semantic_keys_without_collisions() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 6).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let responses_pairs = [
        (
            json!({
                "model": "gpt-4.1",
                "input": [
                    "Seed context",
                    {"role": "user", "content": "Capital of France?"},
                    {
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "Considering it"}]
                    },
                    {"type": "input_text", "text": "Answer briefly"}
                ]
            }),
            json!({
                "model": "gpt-4.1",
                "input": [
                    "Different seed",
                    {"role": "user", "content": "Which city is France's capital?"},
                    {
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "Working on it"}]
                    },
                    {"type": "input_text", "text": "Use one word"}
                ]
            }),
        ),
        (
            json!({
                "model": "command-r",
                "chat_history": [
                    {"role": "SYSTEM", "message": "Use facts."},
                    {"role": "USER", "message": "Capital of France?"},
                    {"role": "CHATBOT", "content": ""},
                    {"message": "Relevant context"}
                ],
                "message": "Answer briefly."
            }),
            json!({
                "model": "command-r",
                "chat_history": [
                    {"role": "SYSTEM", "message": "Use facts."},
                    {"role": "USER", "message": "Which city is France's capital?"},
                    {"role": "CHATBOT", "content": ""},
                    {"message": "Different context"}
                ],
                "message": "Use one word."
            }),
        ),
        (
            json!({
                "model": "legacy-model",
                "prompt": ["Capital", {"country": "France"}, 1, true, null]
            }),
            json!({
                "model": "legacy-model",
                "prompt": ["Largest city", {"country": "France"}, 2, false, null]
            }),
        ),
    ];

    for (stored, lookup) in responses_pairs {
        store_response(
            &plugin,
            &serde_json::to_string(&stored).unwrap(),
            None,
            br#""semantic""#,
        )
        .await;
        assert!(
            run_lookup_get_status(&plugin, &serde_json::to_string(&lookup).unwrap(), None,).await,
            "same-family structured prompt variants should semantic-hit"
        );
    }
}

#[tokio::test]
async fn reject_mode_detects_provider_native_multimodal_shapes() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "cache_multimodal": "reject"
    }));

    let cases = [
        (json!({"input": "plain Responses text"}), false),
        (
            json!({"input": {"type": "input_text", "text": "plain text"}}),
            false,
        ),
        (json!({"input": {"text": "plain untyped text"}}), false),
        (json!({"input": 7}), true),
        (json!({"input": {"type": "input_text"}}), true),
        (
            json!({"input": {"type": "input_image", "image_url": "image.png"}}),
            true,
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "plain Gemini text"}]}],
                "systemInstruction": "plain instruction"
            }),
            false,
        ),
        (
            json!({
                "contents": [{"parts": [{"functionCall": {"name": "lookup"}}]}]
            }),
            true,
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "plain Gemini text", "toolCall": {"toolName": "lookup"}}]}]
            }),
            true,
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "plain Gemini text", "tool_response": {"response": {}}}]}]
            }),
            true,
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "plain Gemini text"}]}],
                "systemInstruction": {
                    "parts": [{"inlineData": {"mimeType": "image/png", "data": "aaa"}}]
                }
            }),
            true,
        ),
        (
            json!({
                "contents": [{"parts": [{"text": "plain Gemini text"}]}],
                "systemInstruction": [{"text": "plain instruction"}]
            }),
            false,
        ),
        (
            json!({
                "messages": [{"role": "user", "content": null}],
                "system": null
            }),
            false,
        ),
        (
            json!({
                "messages": [{"role": "user", "content": "plain text"}],
                "system": {"type": "image", "image_url": "system.png"}
            }),
            true,
        ),
    ];

    for (body, multimodal) in cases {
        let body_str = serde_json::to_string(&body).unwrap();
        let (ctx, result) = run_lookup(&plugin, &body_str, None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(
            staged_status(&plugin, &ctx),
            Some(if multimodal { "BYPASS" } else { "MISS" }),
            "unexpected reject-mode classification for {body}"
        );
    }
}

#[tokio::test]
async fn distinct_families_do_not_exact_or_semantic_collide() {
    let mock_server = MockServer::start().await;
    mount_embedding_mock(&mock_server, 2).await;
    let plugin = make_plugin(semantic_config(&mock_server));

    let messages = json!({
        "model": "shared-model",
        "messages": [{"role": "user", "content": "What is 2 + 2?"}]
    });
    let gemini = json!({
        "model": "shared-model",
        "contents": [{"role": "user", "parts": [{"text": "What is 2 + 2?"}]}]
    });
    store_response(
        &plugin,
        &serde_json::to_string(&messages).unwrap(),
        None,
        br#""messages-family""#,
    )
    .await;

    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&gemini).unwrap(), None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "Gemini body must not exact-hit a Messages-family entry"
    );
    assert_eq!(staged_status(&plugin, &ctx).unwrap(), "MISS");
    assert_ne!(
        staged_match(&plugin, &ctx),
        Some("semantic"),
        "Gemini body must not semantic-hit a Messages-family entry"
    );
}

/// REGRESSION (issue #2267): sibling `ai_semantic_cache` instances must stage,
/// consume, store, and clear only their own cache key / embedding / scope.
/// Covers both priority orders with differing key policies and a
/// non-semantic + semantic pairing.
async fn run_two_instance_miss_store_semantic_hit(exact_first: bool) {
    let mock_server = MockServer::start().await;
    // One embedding for the shared miss, one for the later semantic lookup.
    mount_embedding_mock(&mock_server, 2).await;

    let exact = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "include_params_in_key": false,
        "semantic_similarity_enabled": false
    }));
    let mut semantic_cfg = semantic_config(&mock_server);
    semantic_cfg["scope_by_consumer"] = json!(false);
    semantic_cfg["include_params_in_key"] = json!(true);
    let semantic = make_plugin(semantic_cfg);

    assert_ne!(
        instance_id(&exact),
        instance_id(&semantic),
        "each ai_semantic_cache constructor must mint a distinct staging id"
    );
    assert_ne!(
        staging_key(&exact, "cache_key"),
        staging_key(&semantic, "cache_key")
    );

    let (first, second) = if exact_first {
        (&exact, &semantic)
    } else {
        (&semantic, &exact)
    };

    let body1 = json!({
        "model": "gpt-4o",
        "temperature": 0.2,
        "messages": [{"role": "user", "content": "What is the capital of France?"}]
    });
    let body1_str = serde_json::to_string(&body1).unwrap();
    let response_body = br#""Paris""#;

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert("request_body".to_string(), body1_str.clone());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    assert!(matches!(
        drive_cache_lookup(first, &mut ctx, &headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        drive_cache_lookup(second, &mut ctx, &headers).await,
        PluginResult::Continue
    ));

    assert_eq!(staged_status(first, &ctx), Some("MISS"));
    assert_eq!(staged_status(second, &ctx), Some("MISS"));

    let first_key = staged_cache_key_value(first, &ctx)
        .expect("first instance must stage its own cache key")
        .to_string();
    let second_key = staged_cache_key_value(second, &ctx)
        .expect("second instance must stage its own cache key")
        .to_string();
    assert_ne!(
        first_key, second_key,
        "differing include_params_in_key policies must stage independent keys"
    );

    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&exact)).is_none(),
        "non-semantic instance must not stage an embedding"
    );
    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&semantic)).is_some(),
        "semantic miss must stage an embedding under its own instance id"
    );
    assert!(
        ai_semantic_cache_scope_key(&ctx, instance_id(&semantic)).is_some(),
        "semantic miss must stage a scope key under its own instance id"
    );

    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    first
        .on_final_response_body(&mut ctx, 200, &response_headers, response_body)
        .await;
    if exact_first {
        assert!(
            ai_semantic_cache_embedding(&ctx, instance_id(&semantic)).is_some(),
            "earlier exact store must not consume the semantic instance's embedding"
        );
        assert!(
            has_staged_cache_key(&semantic, &ctx),
            "earlier exact store must leave the semantic instance's cache key intact"
        );
    }
    second
        .on_final_response_body(&mut ctx, 200, &response_headers, response_body)
        .await;

    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&semantic)).is_none(),
        "semantic store must consume only its own embedding"
    );
    assert!(
        !has_staged_cache_key(&exact, &ctx) && !has_staged_cache_key(&semantic, &ctx),
        "both instances must clear their store staging after a successful admit"
    );

    rebuild_ai_semantic_cache_vector_index(&semantic).await;

    // Exact instance exact-hits the identical prompt from its own store.
    let (ctx_exact_hit, exact_hit) = run_lookup(&exact, &body1_str, None).await;
    match exact_hit {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(&body[..], response_body);
        }
        other => panic!("exact instance should HIT its own entry, got {other:?}"),
    }
    assert_eq!(staged_status(&exact, &ctx_exact_hit), Some("HIT"));
    assert!(
        !has_staged_cache_key(&exact, &ctx_exact_hit),
        "HIT path must clear only the hitting instance's lookup staging"
    );

    // Semantic instance semantic-hits a similar but non-identical prompt.
    let body2 = json!({
        "model": "gpt-4o",
        "temperature": 0.2,
        "messages": [{"role": "user", "content": "Which city is France's capital?"}]
    });
    let body2_str = serde_json::to_string(&body2).unwrap();
    let (ctx_semantic_hit, semantic_hit) = run_lookup(&semantic, &body2_str, None).await;
    match semantic_hit {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(
                headers.get("x-ai-cache-match").map(String::as_str),
                Some("semantic")
            );
            assert_eq!(&body[..], response_body);
        }
        other => panic!("semantic instance should semantic-HIT, got {other:?}"),
    }
    assert_eq!(staged_status(&semantic, &ctx_semantic_hit), Some("HIT"));
    assert_eq!(staged_match(&semantic, &ctx_semantic_hit), Some("semantic"));

    // Exact instance must still miss the non-identical prompt (no stolen vector).
    let (ctx_exact_miss, exact_miss) = run_lookup(&exact, &body2_str, None).await;
    assert!(
        matches!(exact_miss, PluginResult::Continue),
        "non-semantic instance must not inherit a sibling semantic hit"
    );
    assert_eq!(staged_status(&exact, &ctx_exact_miss), Some("MISS"));
}

#[tokio::test]
async fn multiple_instances_isolate_staging_in_both_priority_orders() {
    run_two_instance_miss_store_semantic_hit(true).await;
    run_two_instance_miss_store_semantic_hit(false).await;
}

#[tokio::test]
async fn reject_bypass_clears_only_current_instance_staging() {
    let text_cache = make_plugin(json!({
        "ttl_seconds": 300,
        "cache_multimodal": "exact_only",
        "scope_by_consumer": false
    }));
    let reject_cache = make_plugin(json!({
        "ttl_seconds": 300,
        "cache_multimodal": "reject",
        "scope_by_consumer": false
    }));

    let body = multimodal_image_url_body("https://example.com/a.png");
    let body_str = serde_json::to_string(&body).unwrap();

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata.insert("request_body".to_string(), body_str);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    assert!(matches!(
        drive_cache_lookup(&text_cache, &mut ctx, &headers).await,
        PluginResult::Continue
    ));
    assert_eq!(staged_status(&text_cache, &ctx), Some("MISS"));
    assert!(has_staged_cache_key(&text_cache, &ctx));

    assert!(matches!(
        drive_cache_lookup(&reject_cache, &mut ctx, &headers).await,
        PluginResult::Continue
    ));
    assert_eq!(staged_status(&reject_cache, &ctx), Some("BYPASS"));
    assert!(
        !has_staged_cache_key(&reject_cache, &ctx),
        "reject bypass must clear only the reject instance's staging"
    );
    assert!(
        has_staged_cache_key(&text_cache, &ctx),
        "reject bypass must not clear a sibling instance's staged cache key"
    );
    assert_eq!(staged_status(&text_cache, &ctx), Some("MISS"));
}

// === Semantic cache byte-budget / embedding bounds (#3061/#3062/#3063) ===

#[tokio::test]
async fn test_hnsw_rebuild_peak_charges_old_and_candidate_generations() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_total_size_bytes": 1_048_576,
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
        "semantic_embedding_api_key": "test-key",
        "semantic_similarity_threshold": 0.95
    }));

    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "vector seed for budget peak"}]
    });
    let cache_key = miss_cache_key(&plugin, &serde_json::to_string(&request).unwrap()).await;
    store_with_cache_key(
        &plugin,
        &cache_key,
        br#""seed""#,
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        Some("scope-peak".to_string()),
    )
    .await;

    let first_peak = rebuild_ai_semantic_cache_vector_index(&plugin).await;
    let after_first = assert_size_accounting_exact(&plugin);
    let first_snapshot = ai_semantic_cache_vector_snapshot_accounted_bytes_for_test(&plugin);
    assert!(
        first_snapshot > 0,
        "first rebuild must publish an HNSW generation"
    );
    assert!(
        after_first >= first_snapshot,
        "published HNSW bytes must be charged against the shared budget"
    );

    // Second rebuild overlaps the published generation with a candidate lease.
    let second_peak = rebuild_ai_semantic_cache_vector_index(&plugin).await;
    let after_second = assert_size_accounting_exact(&plugin);
    assert!(
        second_peak >= after_second.saturating_add(first_snapshot),
        "peak retained bytes during rebuild must cover old + candidate generations \
         (peak={second_peak}, after={after_second}, prior_snapshot={first_snapshot}, first_peak={first_peak})"
    );
    assert_eq!(
        ai_semantic_cache_cache_budget_used_for_test(&plugin),
        after_second
    );
}

#[tokio::test]
async fn test_hnsw_rebuild_budget_failure_releases_candidate_lease() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "max_entry_size_bytes": 65_536,
        "max_total_size_bytes": 65_536,
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
        "semantic_embedding_api_key": "test-key",
        "semantic_similarity_threshold": 0.95
    }));

    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "vector seed for budget failure"}]
    });
    let cache_key = miss_cache_key(&plugin, &serde_json::to_string(&request).unwrap()).await;
    store_with_cache_key(
        &plugin,
        &cache_key,
        br#""seed""#,
        Some(vec![1.0, 0.0, 0.0]),
        Some("scope-fail".to_string()),
    )
    .await;
    let _ = rebuild_ai_semantic_cache_vector_index(&plugin).await;
    let before = assert_size_accounting_exact(&plugin);
    assert!(ai_semantic_cache_vector_snapshot_accounted_bytes_for_test(&plugin) > 0);

    let rejected = ai_semantic_cache_force_vector_rebuild_budget_failure_for_test(&plugin).await;
    assert!(
        rejected,
        "saturated budget must reject the candidate rebuild reservation"
    );
    assert_eq!(assert_size_accounting_exact(&plugin), before);
    assert!(
        ai_semantic_cache_vector_index_dirty_for_test(&plugin),
        "failed rebuild must leave the index dirty for retry"
    );
}

#[tokio::test]
async fn test_embedding_response_rejects_oversize_body() {
    let mock_server = MockServer::start().await;
    let huge = format!(r#"{{"embedding":[{}]}}"#, "0.0,".repeat(300_000) + "1.0");
    assert!(
        huge.len() > 1024 * 1024,
        "fixture must exceed the embedding response byte cap"
    );
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_string(huge))
        .expect(1)
        .mount(&mock_server)
        .await;

    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "scope_by_consumer": false
    }));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "oversize embedding body"}]
    });
    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&body).unwrap(), None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx).unwrap(), "MISS");
    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&plugin)).is_none(),
        "oversize embedding bodies must not stage a vector"
    );
}

#[tokio::test]
async fn test_embedding_response_rejects_oversize_dimension() {
    let mock_server = MockServer::start().await;
    let mut embedding = vec![0.0; 16_385];
    embedding[0] = 1.0;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": embedding}]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "scope_by_consumer": false
    }));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "oversize embedding dimension"}]
    });
    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&body).unwrap(), None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx).unwrap(), "MISS");
    assert!(
        ai_semantic_cache_embedding(&ctx, instance_id(&plugin)).is_none(),
        "adversarial embedding dimensions must not stage a vector"
    );
}

#[tokio::test]
async fn large_finite_embedding_components_normalize_without_zero_collapse() {
    // Squaring ~3e38 in f32 overflows the norm to +inf and previously normalized
    // every component to 0, admitting an invalid zero vector. f64 reduction must
    // keep large finite provider values on a unit-length vector.
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [3.0e38_f32, f32::from_bits(1), 0.0]}]
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "scope_by_consumer": false
    }));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "large finite embedding components"}]
    });
    let (ctx, result) = run_lookup(&plugin, &serde_json::to_string(&body).unwrap(), None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx).unwrap(), "MISS");
    let embedding = ai_semantic_cache_embedding(&ctx, instance_id(&plugin))
        .expect("large finite embeddings must stage a normalized vector");
    assert_eq!(embedding.len(), 3);
    assert!(
        embedding.iter().all(|value| value.is_finite()),
        "normalized embedding must remain finite: {embedding:?}"
    );
    assert!(
        embedding.iter().any(|value| *value != 0.0),
        "large finite overflow must not collapse to an all-zero vector: {embedding:?}"
    );
    let unit_norm = embedding
        .iter()
        .fold(0.0_f64, |acc, value| {
            acc + f64::from(*value) * f64::from(*value)
        })
        .sqrt();
    assert!(
        (unit_norm - 1.0).abs() < 1.0e-4,
        "normalized embedding must have unit length, got {unit_norm}"
    );
}

#[tokio::test]
async fn invalid_first_embedding_does_not_pin_learned_dimension() {
    // An invalid first provider response must fail closed without initializing
    // embedding_dimension, so a later valid vector of a different length is
    // still admitted.
    let mock_server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let responder_calls = Arc::clone(&calls);
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(move |_request: &Request| {
            let call = responder_calls.fetch_add(1, Ordering::AcqRel) + 1;
            if call == 1 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": [{"embedding": [0.0, 0.0, 0.0]}]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": [{"embedding": [0.0, 1.0, 0.0, 0.0]}]
                }))
            }
        })
        .expect(2)
        .mount(&mock_server)
        .await;

    let plugin = make_plugin(json!({
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": format!("{}/embeddings", mock_server.uri()),
        "semantic_embedding_api_key": "test-key",
        "scope_by_consumer": false
    }));

    let first_body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "invalid first embedding"}]
    });
    let (first_ctx, first_result) =
        run_lookup(&plugin, &serde_json::to_string(&first_body).unwrap(), None).await;
    assert!(matches!(first_result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &first_ctx).unwrap(), "MISS");
    assert!(
        ai_semantic_cache_embedding(&first_ctx, instance_id(&plugin)).is_none(),
        "zero-length first embedding must not stage or pin a dimension"
    );

    let second_body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "valid second embedding different dim"}]
    });
    let (second_ctx, second_result) =
        run_lookup(&plugin, &serde_json::to_string(&second_body).unwrap(), None).await;
    assert!(matches!(second_result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &second_ctx).unwrap(), "MISS");
    let embedding = ai_semantic_cache_embedding(&second_ctx, instance_id(&plugin))
        .expect("valid later embedding must be admitted after an invalid first response");
    assert_eq!(
        embedding.len(),
        4,
        "learned dimension must come from the first successfully admitted vector"
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);
}

#[test]
fn semantic_vector_max_candidates_rejects_above_deployment_hard_cap() {
    let at_cap = AiSemanticCache::new(
        &json!({
            "semantic_similarity_enabled": true,
            "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
            "semantic_vector_max_candidates": 1024,
        }),
        PluginHttpClient::default(),
    );
    assert!(
        at_cap.is_ok(),
        "hard-cap boundary must be accepted: {:?}",
        at_cap.err()
    );

    let above = AiSemanticCache::new(
        &json!({
            "semantic_similarity_enabled": true,
            "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
            "semantic_vector_max_candidates": 1025,
        }),
        PluginHttpClient::default(),
    );
    let Err(error) = above else {
        panic!("semantic_vector_max_candidates above hard cap must be rejected");
    };
    assert!(
        error.contains("semantic_vector_max_candidates") && error.contains("1024"),
        "unexpected admission error: {error}"
    );
}

#[tokio::test]
async fn test_canonical_numeric_params_still_collapse_for_exact_keys() {
    // Intentionally preserved structural canonicalization: 1 / 1.0 / 1e0 must
    // still share an exact key when sampling params are included.
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "scope_by_consumer": false,
        "include_params_in_key": true
    }));
    let body_int = json!({
        "model": "gpt-4o",
        "temperature": 1,
        "messages": [{"role": "user", "content": "canonical params"}]
    });
    store_response(
        &plugin,
        &serde_json::to_string(&body_int).unwrap(),
        None,
        br#""ok""#,
    )
    .await;

    let body_float = json!({
        "model": "gpt-4o",
        "temperature": 1.0,
        "messages": [{"role": "user", "content": "canonical params"}]
    });
    let hit =
        run_lookup_get_status(&plugin, &serde_json::to_string(&body_float).unwrap(), None).await;
    assert!(
        hit,
        "canonical numeric sampling-parameter forms remain exact-key equivalent"
    );
}

/// #3076: within one proxy, a cached response for request path A must not be
/// replayed to a distinct request path B carrying an identical body. The same
/// path + body must still hit.
#[tokio::test]
async fn distinct_request_paths_do_not_collide_within_one_proxy() {
    async fn drive(
        plugin: &AiSemanticCache,
        proxy: &Arc<ferrum_edge::config::types::Proxy>,
        path: &str,
        body_str: &str,
    ) -> (RequestContext, PluginResult) {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            path.to_string(),
        );
        set_response_presentation_policy_digest_for_test(
            &mut ctx,
            Some(TEST_PRESENTATION_POLICY_DIGEST),
        );
        ctx.matched_proxy = Some(Arc::clone(proxy));
        ctx.metadata
            .insert("request_body".to_string(), body_str.to_string());
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let result = drive_cache_lookup(plugin, &mut ctx, &headers).await;
        (ctx, result)
    }

    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false
    }));
    let proxy = Arc::new(create_test_proxy());
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "same body, different route"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();

    // Populate the cache under path A.
    let (mut ctx_a, miss_a) = drive(&plugin, &proxy, "/v1/chat/completions", &body_str).await;
    assert!(
        matches!(miss_a, PluginResult::Continue),
        "path A first request must miss"
    );
    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx_a, 200, &resp_headers, br#"{"route":"A"}"#)
        .await;

    // Same proxy + path + body must now hit.
    let (_ctx_a2, hit_a) = drive(&plugin, &proxy, "/v1/chat/completions", &body_str).await;
    assert!(
        matches!(hit_a, PluginResult::RejectBinary { .. }),
        "identical path + body must hit the entry we just stored"
    );

    // A distinct path with the identical body/proxy must not replay A's response.
    let (_ctx_b, miss_b) = drive(&plugin, &proxy, "/v2/responses", &body_str).await;
    assert!(
        matches!(miss_b, PluginResult::Continue),
        "a distinct route within the same proxy must not receive another route's cached response"
    );
}

// === Correction-round coverage for #3073–#3076 / #3074 hard caps ===

#[test]
fn redis_mode_requires_integrity_key_and_rejects_over_hard_caps() {
    let missing = AiSemanticCache::new(
        &json!({
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:6379/0",
        }),
        PluginHttpClient::default(),
    );
    assert!(
        missing.is_err(),
        "redis mode without redis_integrity_key must fail closed"
    );

    let short = AiSemanticCache::new(
        &json!({
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:6379/0",
            "redis_integrity_key": "too-short",
        }),
        PluginHttpClient::default(),
    );
    assert!(short.is_err(), "short integrity keys must be rejected");

    assert!(
        AiSemanticCache::new(
            &json!({"max_entry_size_bytes": 16 * 1024 * 1024 + 1}),
            PluginHttpClient::default(),
        )
        .is_err(),
        "max_entry_size_bytes above the deployment hard cap must be rejected"
    );
    assert!(
        AiSemanticCache::new(
            &json!({
                "max_entry_size_bytes": 2 * 1024 * 1024,
                "max_total_size_bytes": 1024 * 1024,
            }),
            PluginHttpClient::default(),
        )
        .is_err(),
        "max_entry_size_bytes > max_total_size_bytes must be rejected"
    );
}

#[tokio::test]
async fn maintenance_workers_stage_commit_and_abort_on_drop() {
    let plugin = make_plugin(json!({"ttl_seconds": 600, "max_entries": 3}));
    assert!(
        !ai_semantic_cache_maintenance_staged_for_test(&plugin),
        "constructors must not start maintenance without a runtime activation"
    );

    plugin
        .start_background_tasks()
        .expect("start_background_tasks must succeed on a Tokio runtime");
    assert!(ai_semantic_cache_maintenance_staged_for_test(&plugin));
    assert!(!ai_semantic_cache_maintenance_committed_for_test(&plugin));
    assert_eq!(
        ai_semantic_cache_maintenance_handle_count_for_test(&plugin),
        1
    );

    // Activation rollback: drop before commit must abort staged workers.
    drop(plugin);

    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "max_entries": 3,
        "semantic_similarity_enabled": true,
        "semantic_embedding_endpoint": "http://127.0.0.1:9/embeddings",
    }));
    plugin
        .start_background_tasks()
        .expect("semantic mode stages cleanup + rebuild workers");
    assert_eq!(
        ai_semantic_cache_maintenance_handle_count_for_test(&plugin),
        2
    );
    plugin.commit_background_tasks();
    assert!(ai_semantic_cache_maintenance_committed_for_test(&plugin));

    // Hot-path notification and the synchronous external test seam both remain
    // available while production cleanup runs only on the lifecycle worker.
    ai_semantic_cache_notify_cleanup_for_test(&plugin);
    ai_semantic_cache_force_cleanup_for_test(&plugin);
    drop(plugin);
}

#[tokio::test]
async fn identical_semantic_misses_coalesce_to_one_embedding_call() {
    let mock_server = MockServer::start().await;
    // Delayed so all waiters attach before the leader publishes.
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(150))
                .set_body_json(json!({
                    "data": [{"embedding": [1.0, 0.0, 0.0]}]
                })),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let plugin = Arc::new(make_plugin(semantic_config(&mock_server)));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "coalesce me"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();
    let proxy = Arc::new(create_test_proxy());
    let start = Arc::new(tokio::sync::Barrier::new(13));

    let mut tasks = Vec::new();
    for _ in 0..12 {
        let plugin = Arc::clone(&plugin);
        let body_str = body_str.clone();
        let proxy = Arc::clone(&proxy);
        let start = Arc::clone(&start);
        tasks.push(tokio::spawn(async move {
            start.wait().await;
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            set_response_presentation_policy_digest_for_test(
                &mut ctx,
                Some(TEST_PRESENTATION_POLICY_DIGEST),
            );
            ctx.matched_proxy = Some(proxy);
            ctx.metadata.insert("request_body".to_string(), body_str);
            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            drive_cache_lookup(&plugin, &mut ctx, &headers).await
        }));
    }
    start.wait().await;
    for task in tasks {
        let result = task.await.expect("join");
        assert!(
            matches!(result, PluginResult::Continue),
            "identical misses must continue after a shared embedding"
        );
    }
}

#[tokio::test]
async fn leader_cancel_reelects_one_replacement_without_stampede() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(300))
                .set_body_json(json!({
                    "data": [{"embedding": [1.0, 0.0, 0.0]}]
                })),
        )
        .expect(1..=2)
        .mount(&mock_server)
        .await;

    let plugin = Arc::new(make_plugin(semantic_config(&mock_server)));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "cancel leader"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();
    let proxy = Arc::new(create_test_proxy());

    let plugin_leader = Arc::clone(&plugin);
    let body_leader = body_str.clone();
    let proxy_leader = Arc::clone(&proxy);
    let leader = tokio::spawn(async move {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/chat/completions".to_string(),
        );
        set_response_presentation_policy_digest_for_test(
            &mut ctx,
            Some(TEST_PRESENTATION_POLICY_DIGEST),
        );
        ctx.matched_proxy = Some(proxy_leader);
        ctx.metadata.insert("request_body".to_string(), body_leader);
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        drive_cache_lookup(&plugin_leader, &mut ctx, &headers).await
    });
    // Let the leader claim the slot, then cancel before it publishes.
    tokio::time::sleep(Duration::from_millis(40)).await;
    leader.abort();
    let _ = leader.await;

    let mut followers = Vec::new();
    for _ in 0..8 {
        let plugin = Arc::clone(&plugin);
        let body_str = body_str.clone();
        let proxy = Arc::clone(&proxy);
        followers.push(tokio::spawn(async move {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            set_response_presentation_policy_digest_for_test(
                &mut ctx,
                Some(TEST_PRESENTATION_POLICY_DIGEST),
            );
            ctx.matched_proxy = Some(proxy);
            ctx.metadata.insert("request_body".to_string(), body_str);
            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            drive_cache_lookup(&plugin, &mut ctx, &headers).await
        }));
    }
    for task in followers {
        let result = task.await.expect("follower join");
        assert!(matches!(result, PluginResult::Continue));
    }
}

#[tokio::test]
#[serial_test::serial(ai_semantic_cache_singleflight_wait)]
async fn singleflight_timeout_bypasses_without_duplicating_live_leader() {
    let mock_server = MockServer::start().await;
    // The live leader runs past the follower wait bound. Followers must bypass
    // semantic lookup rather than evicting it and issuing a duplicate request.
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(500))
                .set_body_json(json!({
                    "data": [{"embedding": [1.0, 0.0, 0.0]}]
                })),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let plugin = Arc::new(make_plugin(semantic_config(&mock_server)));
    let _wait_override =
        SingleflightWaitOverrideGuard::install(plugin.as_ref(), Duration::from_millis(80));
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "timeout reelect"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();
    let proxy = Arc::new(create_test_proxy());

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let plugin = Arc::clone(&plugin);
        let body_str = body_str.clone();
        let proxy = Arc::clone(&proxy);
        tasks.push(tokio::spawn(async move {
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            set_response_presentation_policy_digest_for_test(
                &mut ctx,
                Some(TEST_PRESENTATION_POLICY_DIGEST),
            );
            ctx.matched_proxy = Some(proxy);
            ctx.metadata.insert("request_body".to_string(), body_str);
            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            drive_cache_lookup(&plugin, &mut ctx, &headers).await
        }));
    }
    for task in tasks {
        let result = task.await.expect("join");
        assert!(matches!(result, PluginResult::Continue));
    }
}

#[tokio::test]
async fn high_cardinality_distinct_misses_are_semaphore_bounded() {
    let mock_server = MockServer::start().await;
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ConcurrencyTrackingEmbeddingResponder {
            active: Arc::clone(&active),
            peak: Arc::clone(&peak),
            tracking_duration: Duration::from_millis(400),
            response_delay: Duration::from_millis(500),
        })
        .expect(16)
        .mount(&mock_server)
        .await;
    let plugin = Arc::new(make_plugin(semantic_config(&mock_server)));
    let proxy = Arc::new(create_test_proxy());

    let mut tasks = Vec::new();
    for i in 0..16 {
        let plugin = Arc::clone(&plugin);
        let proxy = Arc::clone(&proxy);
        tasks.push(tokio::spawn(async move {
            let body = json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": format!("distinct prompt {i}")}]
            });
            let body_str = serde_json::to_string(&body).unwrap();
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            set_response_presentation_policy_digest_for_test(
                &mut ctx,
                Some(TEST_PRESENTATION_POLICY_DIGEST),
            );
            ctx.matched_proxy = Some(proxy);
            ctx.metadata.insert("request_body".to_string(), body_str);
            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            drive_cache_lookup(&plugin, &mut ctx, &headers).await
        }));
    }
    for task in tasks {
        assert!(matches!(task.await.expect("join"), PluginResult::Continue));
    }
    let observed_peak = peak.load(Ordering::Acquire);
    assert!(
        (2..=8).contains(&observed_peak),
        "embedding concurrency peak {observed_peak} must show overlap without exceeding the semaphore"
    );
}

#[tokio::test]
async fn embedding_semaphore_admission_wait_is_bounded() {
    let mock_server = MockServer::start().await;
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ConcurrencyTrackingEmbeddingResponder {
            active: Arc::clone(&active),
            peak: Arc::clone(&peak),
            tracking_duration: Duration::from_millis(400),
            response_delay: Duration::from_millis(500),
        })
        .expect(8)
        .mount(&mock_server)
        .await;

    let plugin = Arc::new(make_plugin(semantic_config(&mock_server)));
    let _wait_override =
        SingleflightWaitOverrideGuard::install(plugin.as_ref(), Duration::from_millis(80));
    let proxy = Arc::new(create_test_proxy());

    let mut tasks = Vec::new();
    for index in 0..9 {
        let plugin = Arc::clone(&plugin);
        let proxy = Arc::clone(&proxy);
        tasks.push(tokio::spawn(async move {
            let body = json!({
                "model": "gpt-4o",
                "messages": [{
                    "role": "user",
                    "content": format!("saturated prompt {index}")
                }]
            });
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "POST".to_string(),
                "/v1/chat/completions".to_string(),
            );
            set_response_presentation_policy_digest_for_test(
                &mut ctx,
                Some(TEST_PRESENTATION_POLICY_DIGEST),
            );
            ctx.matched_proxy = Some(proxy);
            ctx.metadata.insert(
                "request_body".to_string(),
                serde_json::to_string(&body).unwrap(),
            );
            let mut headers = HashMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            drive_cache_lookup(&plugin, &mut ctx, &headers).await
        }));
    }

    for task in tasks {
        assert!(matches!(task.await.expect("join"), PluginResult::Continue));
    }
    assert!(
        (2..=8).contains(&peak.load(Ordering::Acquire)),
        "saturated embedding requests must overlap without exceeding the semaphore"
    );
}

#[tokio::test]
async fn route_rewrite_and_effective_upstream_isolate_cache_entries() {
    async fn drive(
        plugin: &AiSemanticCache,
        proxy: &Arc<ferrum_edge::config::types::Proxy>,
        path: &str,
        body_str: &str,
        upstream: Option<&str>,
        rewrite: Option<&str>,
    ) -> (RequestContext, PluginResult) {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            path.to_string(),
        );
        set_response_presentation_policy_digest_for_test(
            &mut ctx,
            Some(TEST_PRESENTATION_POLICY_DIGEST),
        );
        ctx.matched_proxy = Some(Arc::clone(proxy));
        if let Some(upstream) = upstream {
            ctx.route_override_upstream_id = Some(upstream.to_string());
        }
        if let Some(rewrite) = rewrite {
            ctx.route_override_path = Some(rewrite.to_string());
            ctx.route_override_path_is_absolute = true;
        }
        ctx.metadata
            .insert("request_body".to_string(), body_str.to_string());
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let result = drive_cache_lookup(plugin, &mut ctx, &headers).await;
        (ctx, result)
    }

    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false
    }));
    let proxy = Arc::new(create_test_proxy());
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "same body"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();

    let (mut ctx_a, miss_a) = drive(
        &plugin,
        &proxy,
        "/v1/chat/completions",
        &body_str,
        Some("upstream-a"),
        None,
    )
    .await;
    assert!(matches!(miss_a, PluginResult::Continue));
    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx_a, 200, &resp_headers, br#"{"up":"A"}"#)
        .await;

    // Same path/body but different effective upstream must miss.
    let (_ctx_b, miss_b) = drive(
        &plugin,
        &proxy,
        "/v1/chat/completions",
        &body_str,
        Some("upstream-b"),
        None,
    )
    .await;
    assert!(
        matches!(miss_b, PluginResult::Continue),
        "different effective upstream/provider must not share a cache entry"
    );

    // Same upstream + path hit.
    let (_ctx_a2, hit_a) = drive(
        &plugin,
        &proxy,
        "/v1/chat/completions",
        &body_str,
        Some("upstream-a"),
        None,
    )
    .await;
    assert!(matches!(hit_a, PluginResult::RejectBinary { .. }));

    // Rewritten backend path under the same public path / upstream isolates.
    let (mut ctx_rw, miss_rw) = drive(
        &plugin,
        &proxy,
        "/v1/chat/completions",
        &body_str,
        Some("upstream-a"),
        Some("/provider/v1/chat"),
    )
    .await;
    assert!(
        matches!(miss_rw, PluginResult::Continue),
        "a post-routing rewrite path must not receive the unre rewritten entry"
    );
    let _ = plugin
        .on_final_response_body(&mut ctx_rw, 200, &resp_headers, br#"{"up":"RW"}"#)
        .await;
    let (_ctx_rw2, hit_rw) = drive(
        &plugin,
        &proxy,
        "/v1/chat/completions",
        &body_str,
        Some("upstream-a"),
        Some("/provider/v1/chat"),
    )
    .await;
    assert!(matches!(hit_rw, PluginResult::RejectBinary { .. }));
}

#[test]
fn priority_is_after_route_dispatch_plugins() {
    let plugin = make_plugin(json!({}));
    assert_eq!(plugin.priority(), priority::AI_SEMANTIC_CACHE);
    const {
        assert!(
            priority::AI_SEMANTIC_CACHE > priority::MESH_ROUTE_DISPATCH,
            "cache lookup must observe mesh_route_dispatch overrides"
        );
        assert!(
            priority::AI_SEMANTIC_CACHE > priority::AI_STREAM_ROUTER,
            "cache lookup must observe ai_stream_router destination overrides"
        );
    }
}

/// The lookup priority is load-bearing in both directions.
///
/// Above `ai_prompt_compressor` (4055): that plugin stages a
/// marker-sanitization rejection in `transform_request_body_with_context` and
/// enforces it in `on_final_request_body_with_context`. A cache hit ordered
/// ahead of that hook would answer a request the gateway had already refused.
///
/// Below `ai_federation` (4060): federation performs provider I/O from the same
/// stage, so a hit that lands after it saves nothing.
#[test]
fn lookup_priority_sits_between_prompt_compressor_and_federation() {
    let plugin = make_plugin(json!({}));
    assert!(plugin.requires_final_request_body_before_backend_dispatch());
    assert!(plugin.needs_final_request_body_context());
    const {
        assert!(
            priority::AI_SEMANTIC_CACHE > priority::AI_PROMPT_COMPRESSOR,
            "a hit must not bypass ai_prompt_compressor's staged final rejection"
        );
        assert!(
            priority::AI_SEMANTIC_CACHE < priority::AI_FEDERATION,
            "lookup must precede ai_federation's external provider dispatch"
        );
        // Every request-body transform, including `request_transformer` and
        // `compression` request decode, has run before this point.
        assert!(priority::AI_SEMANTIC_CACHE > priority::REQUEST_TRANSFORMER);
        assert!(priority::AI_SEMANTIC_CACHE > priority::COMPRESSION);
    }
}

// ── Redis quarantine-delete failure suppressor (issue #3213) ─────────────────

fn quarantine_fp(label: &str) -> [u8; 32] {
    ai_semantic_cache_redis_quarantine_fingerprint_content_for_test(label.as_bytes())
}

#[test]
fn redis_quarantine_denied_del_installs_local_suppressor() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "max_entries": 100,
    }));
    assert_eq!(
        ai_semantic_cache_redis_quarantine_ttl_for_test(&plugin),
        std::time::Duration::from_secs(30)
    );
    assert!(ai_semantic_cache_redis_quarantine_cap_for_test(&plugin) <= 4096);

    let key = "semantic-key-denied-del";
    let fp = quarantine_fp("poison-v1");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, false);

    assert_eq!(
        ai_semantic_cache_redis_quarantine_delete_failures_for_test(&plugin),
        1,
        "denied/failed DEL must be counted"
    );
    assert!(
        ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, key),
        "failed quarantine delete must install a local suppressor"
    );
    assert!(
        ai_semantic_cache_redis_quarantine_is_suppressed_for_test(&plugin, key),
        "hot-path probe must treat the key as suppressed"
    );
    assert_eq!(
        ai_semantic_cache_redis_quarantine_suppressions_for_test(&plugin),
        1,
        "suppression probe must be observable"
    );
}

#[test]
fn redis_quarantine_successful_del_clears_suppressor() {
    let plugin = make_plugin(json!({}));
    let key = "semantic-key-del-ok";
    let fp = quarantine_fp("poison");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, false);
    assert!(ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &plugin, key
    ));

    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, true);
    assert!(
        !ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, key),
        "successful DEL must clear the local suppressor"
    );
}

#[test]
fn redis_quarantine_transient_failure_suppresses_repeated_access() {
    let plugin = make_plugin(json!({}));
    let key = "semantic-key-transient";
    let fp = quarantine_fp("same-poison");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, false);

    for _ in 0..5 {
        assert!(ai_semantic_cache_redis_quarantine_is_suppressed_for_test(
            &plugin, key
        ));
    }
    assert!(
        ai_semantic_cache_redis_quarantine_suppressions_for_test(&plugin) >= 5,
        "repeated access while suppressed must not require another Redis round-trip"
    );
    assert_eq!(
        ai_semantic_cache_redis_quarantine_delete_failures_for_test(&plugin),
        1,
        "suppressed repeats must not re-count delete failures"
    );
}

#[test]
fn redis_quarantine_ttl_recovery_reconsiders_key() {
    let plugin = make_plugin(json!({}));
    let key = "semantic-key-ttl";
    let fp = quarantine_fp("poison");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, false);
    assert!(ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &plugin, key
    ));

    ai_semantic_cache_expire_redis_quarantine_for_test(&plugin, key);
    assert!(
        !ai_semantic_cache_redis_quarantine_is_suppressed_for_test(&plugin, key),
        "after TTL the same key must be reconsidered (suppressor cleared)"
    );
    assert!(
        !ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, key),
        "expired markers must be removed on the reconsider path"
    );
}

#[test]
fn redis_quarantine_fingerprint_replacement_clears_marker() {
    let plugin = make_plugin(json!({}));
    let key = "semantic-key-replaced";
    let fp_old = quarantine_fp("old-poison");
    let fp_new = quarantine_fp("repaired-value");
    assert_ne!(fp_old, fp_new);

    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp_old, false);
    assert!(ai_semantic_cache_redis_quarantine_matches_active_for_test(
        &plugin, key, &fp_old
    ));
    assert!(
        !ai_semantic_cache_redis_quarantine_matches_active_for_test(&plugin, key, &fp_new),
        "a replaced remote fingerprint must clear the suppressor for reconsideration"
    );
    assert!(
        !ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, key),
        "replaced fingerprint must leave the key unsuppressed"
    );
}

#[test]
fn redis_quarantine_fingerprints_distinguish_inadmissible_shapes() {
    let content = ai_semantic_cache_redis_quarantine_fingerprint_content_for_test(b"{\"bad\":1}");
    let oversized = ai_semantic_cache_redis_quarantine_fingerprint_oversized_for_test(1_000_000);
    let empty = ai_semantic_cache_redis_quarantine_fingerprint_empty_for_test();
    assert_ne!(content, oversized);
    assert_ne!(content, empty);
    assert_ne!(oversized, empty);
    assert_eq!(
        ai_semantic_cache_redis_quarantine_fingerprint_oversized_for_test(1_000_000),
        oversized
    );
}

#[test]
fn redis_quarantine_capacity_eviction_is_bounded() {
    let plugin = make_plugin(json!({
        "max_entries": 8,
    }));
    let cap = ai_semantic_cache_redis_quarantine_cap_for_test(&plugin);
    assert_eq!(cap, 8);

    for i in 0..(cap + 16) {
        let key = format!("q-key-{i}");
        let fp = quarantine_fp(&key);
        ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, &key, fp, false);
    }
    assert!(
        ai_semantic_cache_redis_quarantine_len_for_test(&plugin) <= cap,
        "quarantine map must never exceed its hard cap"
    );
}

#[test]
fn redis_quarantine_concurrent_record_and_probe_stay_bounded() {
    let plugin = std::sync::Arc::new(make_plugin(json!({
        "max_entries": 64,
    })));
    let cap = ai_semantic_cache_redis_quarantine_cap_for_test(&plugin);

    std::thread::scope(|scope| {
        for worker in 0..8 {
            let plugin = std::sync::Arc::clone(&plugin);
            scope.spawn(move || {
                for i in 0..64 {
                    let key = format!("w{worker}-k{i}");
                    let fp = quarantine_fp(&key);
                    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(
                        &plugin, &key, fp, false,
                    );
                    let _ =
                        ai_semantic_cache_redis_quarantine_is_suppressed_for_test(&plugin, &key);
                }
            });
        }
    });

    assert!(ai_semantic_cache_redis_quarantine_len_for_test(&plugin) <= cap);
    assert!(ai_semantic_cache_redis_quarantine_delete_failures_for_test(&plugin) > 0);
}

#[test]
fn redis_quarantine_reload_instances_are_isolated() {
    let first = make_plugin(json!({}));
    let second = make_plugin(json!({}));
    assert_ne!(instance_id(&first), instance_id(&second));

    let key = "shared-looking-key";
    let fp = quarantine_fp("poison");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&first, key, fp, false);

    assert!(ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &first, key
    ));
    assert!(
        !ai_semantic_cache_redis_quarantine_suppressed_for_test(&second, key),
        "reload/sibling instances must not share quarantine suppressors"
    );
    ai_semantic_cache_clear_redis_quarantine_for_test(&first, key);
    assert!(!ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &first, key
    ));
}

#[tokio::test]
async fn redis_quarantine_suppressed_key_stays_fail_closed_miss() {
    // Redis client is constructed but pointing at an unused port; the local
    // suppressor must keep the request on the miss path without converting a
    // quarantine failure into a hit.
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "scope_by_consumer": false,
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
    }));
    let proxy = Arc::new(create_test_proxy());
    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "quarantine miss"}]
    });
    let body_str = serde_json::to_string(&body).unwrap();

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.matched_proxy = Some(Arc::clone(&proxy));
    ctx.metadata
        .insert("request_body".to_string(), body_str.clone());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let first = drive_cache_lookup(&plugin, &mut ctx, &headers).await;
    assert!(matches!(first, PluginResult::Continue));
    let cache_key = staged_cache_key_value(&plugin, &ctx)
        .expect("miss must stage a cache key")
        .to_string();

    let fp = quarantine_fp("remote-poison");
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(
        &plugin, &cache_key, fp, false,
    );
    let before = ai_semantic_cache_redis_quarantine_suppressions_for_test(&plugin);

    let mut ctx2 = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx2,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx2.matched_proxy = Some(proxy);
    ctx2.metadata.insert("request_body".to_string(), body_str);
    let mut headers2 = HashMap::new();
    headers2.insert("content-type".to_string(), "application/json".to_string());
    let second = drive_cache_lookup(&plugin, &mut ctx2, &headers2).await;
    assert!(
        matches!(second, PluginResult::Continue),
        "suppressed quarantine must remain a miss, never a hit"
    );
    assert_eq!(staged_status(&plugin, &ctx2), Some("MISS"));
    assert!(
        ai_semantic_cache_redis_quarantine_suppressions_for_test(&plugin) > before,
        "cache lookup must observe the local suppressor on the Redis path"
    );
}

#[test]
fn redis_quarantine_in_flight_claim_collapses_concurrent_dials() {
    let plugin = make_plugin(json!({}));
    let key = "hot-poisoned-key";
    let fp = quarantine_fp("poison");

    assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin, key, fp
    ));
    assert!(
        ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, key),
        "the claim must be visible before the compare-and-delete dials"
    );
    assert!(
        !ai_semantic_cache_redis_quarantine_try_claim_for_test(&plugin, key, fp),
        "a concurrent request on the same poisoned value must not dial again"
    );
    assert_eq!(
        ai_semantic_cache_redis_quarantine_delete_failures_for_test(&plugin),
        0,
        "an in-flight claim is not a delete failure"
    );

    // A replaced (different) poisoned value may be quarantined on its own.
    let replaced = quarantine_fp("replaced-poison");
    assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin, key, replaced
    ));

    // Success or a proven mismatch releases the claim.
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, replaced, true);
    assert!(!ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &plugin, key
    ));
    assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin, key, fp
    ));

    // Failure keeps the marker, so no request redials until it expires.
    ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, key, fp, false);
    assert!(ai_semantic_cache_redis_quarantine_suppressed_for_test(
        &plugin, key
    ));
    assert!(!ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin, key, fp
    ));
    assert_eq!(
        ai_semantic_cache_redis_quarantine_delete_failures_for_test(&plugin),
        1
    );

    // An expired claim (for example a cancelled request) is taken over.
    ai_semantic_cache_expire_redis_quarantine_for_test(&plugin, key);
    assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin, key, fp
    ));
    assert_eq!(ai_semantic_cache_redis_quarantine_len_for_test(&plugin), 1);
}

#[test]
fn redis_quarantine_concurrent_claims_admit_exactly_one_dial() {
    let plugin = std::sync::Arc::new(make_plugin(json!({})));
    let fp = quarantine_fp("hot-poison");
    let winners = std::sync::atomic::AtomicUsize::new(0);

    std::thread::scope(|scope| {
        for _ in 0..16 {
            let plugin = std::sync::Arc::clone(&plugin);
            let winners = &winners;
            scope.spawn(move || {
                if ai_semantic_cache_redis_quarantine_try_claim_for_test(&plugin, "hot-key", fp) {
                    winners.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });

    assert_eq!(winners.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(ai_semantic_cache_redis_quarantine_len_for_test(&plugin), 1);
}

#[test]
fn redis_quarantine_claims_stay_hard_capped() {
    let plugin = make_plugin(json!({ "max_entries": 8 }));
    let cap = ai_semantic_cache_redis_quarantine_cap_for_test(&plugin);
    for i in 0..(cap * 4) {
        let key = format!("claim-{i}");
        let fp = quarantine_fp(&key);
        assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
            &plugin, &key, fp
        ));
    }
    assert!(ai_semantic_cache_redis_quarantine_len_for_test(&plugin) <= cap);
}

#[test]
fn redis_quarantine_dial_permits_are_bounded_per_instance() {
    let first = make_plugin(json!({}));
    let second = make_plugin(json!({}));
    assert_eq!(
        ai_semantic_cache_redis_quarantine_dial_permits_for_test(&first),
        4
    );
    assert_eq!(
        ai_semantic_cache_redis_quarantine_dial_permits_for_test(&second),
        4
    );
}

/// With every dedicated dial permit taken, a request that reaches quarantine
/// must not wait: it leaves its in-flight claim in place and stays a
/// suppressed miss (issue #6018, review L2).
#[tokio::test]
async fn redis_quarantine_without_a_dial_permit_never_waits() {
    use ferrum_edge::_test_support::{
        RedisConfig, ai_semantic_cache_quarantine_invalid_redis_entry_for_test,
        ai_semantic_cache_redis_quarantine_hold_all_dials_for_test,
        redis_client_without_server_clock_for_test,
    };

    let plugin = make_plugin(json!({}));
    let cache_key = "permit-exhausted-key";
    let fingerprint = quarantine_fp("permit-exhausted");
    assert!(ai_semantic_cache_redis_quarantine_try_claim_for_test(
        &plugin,
        cache_key,
        fingerprint
    ));

    let held = ai_semantic_cache_redis_quarantine_hold_all_dials_for_test(&plugin);
    assert_eq!(held.len(), 4, "the test must hold every dial permit");

    // An unroutable client proves the dial is never attempted: if it were, the
    // call would wait on the connect timeout instead of returning at once.
    let redis = redis_client_without_server_clock_for_test(RedisConfig {
        url: "redis://127.0.0.1:1/0".to_string(),
        tls: false,
        key_prefix: "ferrum:test".to_string(),
        pool_size: 1,
        connect_timeout_seconds: 5,
        health_check_interval_seconds: 3600,
        username: None,
        password: None,
    });

    let started = std::time::Instant::now();
    ai_semantic_cache_quarantine_invalid_redis_entry_for_test(
        &plugin,
        &redis,
        "ferrum:test:redis-key",
        cache_key,
        fingerprint,
        b"{}",
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "a request without a dial permit must not wait"
    );
    assert!(
        ai_semantic_cache_redis_quarantine_suppressed_for_test(&plugin, cache_key),
        "the in-flight claim must stay in place when no permit is available"
    );

    drop(held);
    assert_eq!(
        ai_semantic_cache_redis_quarantine_dial_permits_for_test(&plugin),
        4,
        "permits return when the holder drops"
    );
}

/// Source text with every whitespace run removed and trailing commas before a
/// closing delimiter dropped, so structural source pins compare tokens rather
/// than rustfmt layout (issue #6018).
fn compact_source(source: &str) -> String {
    let mut compact: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    for (trailing, closing) in [(",)", ")"), (",]", "]"), (",}", "}")] {
        compact = compact.replace(trailing, closing);
    }
    compact
}

/// The text strictly between the first `start` and the following `end`.
fn source_region<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .and_then(|(_, rest)| rest.split_once(end))
        .map(|(body, _)| body)
        .unwrap_or_else(|| panic!("source region {start} .. {end}"))
}

#[test]
fn redis_quarantine_found_hit_admits_before_fingerprint() {
    // Behavioral seam that counted hash invocations would distort production;
    // pin the Found-path order in source so valid hits never pay a quarantine
    // SHA-256 pass and fingerprints run only after admission failure.
    let source = compact_source(include_str!("../../../src/plugins/ai_semantic_cache.rs"));
    let found = source_region(
        &source,
        "Ok(BoundedRedisValue::Found(data))=>{",
        "Ok(BoundedRedisValue::Oversized{length})=>{",
    );
    let admit = found
        .find("self.classify_redis_hit(entry,&redis_key)")
        .expect("Found path must admit before fingerprinting");
    let fingerprint = found
        .find("redis_quarantine_fingerprint_content(&data)")
        .expect("Found path must fingerprint only after admission failure");
    assert!(
        admit < fingerprint,
        "valid Redis Found hits must admit/serve without a quarantine fingerprint pass"
    );
    let after = &found[fingerprint..];
    let claim = after
        .find("self.redis_quarantine.try_claim(&cache_key,fingerprint,Instant::now())")
        .expect("inadmissible Found values must claim the per-key in-flight marker");
    let dial = after
        .find("quarantine_invalid_redis_entry(")
        .expect("inadmissible Found values must be quarantined");
    let invalid = found
        .find("RedisHitVerdict::Invalid=>{")
        .expect("inadmissible Found values must take the Invalid arm");
    assert!(
        invalid < fingerprint && claim < dial,
        "inadmissible Found values must fingerprint, then claim the key before any DEL dial"
    );
    assert!(
        !found[..admit].contains("redis_quarantine_fingerprint_content"),
        "quarantine fingerprint must not precede classify_redis_hit on the Found path"
    );
    // An authentic but not-fresh envelope (expired, or sealed beyond the
    // clock-skew allowance) is a plain miss: its arm must neither fingerprint,
    // claim, nor dial a compare-and-delete.
    let not_fresh = source_region(
        found,
        "RedisHitVerdict::NotFresh=>{",
        "RedisHitVerdict::Invalid=>{",
    );
    for forbidden in [
        "redis_quarantine_fingerprint_content",
        "try_claim",
        "quarantine_invalid_redis_entry",
    ] {
        assert!(
            !not_fresh.contains(forbidden),
            "the NotFresh arm must not quarantine ({forbidden})"
        );
    }
}

#[test]
fn redis_quarantine_insert_avoids_full_map_expired_sweep() {
    // Sustained over-cap unique poison churn must not invoke a request-driven
    // O(capacity) expired sweep; pin constant-work victim policy in source.
    let source = compact_source(include_str!("../../../src/plugins/ai_semantic_cache.rs"));
    let insert = source_region(
        &source,
        "fninsert(&self,cache_key:&str,marker:RedisQuarantineMarker)",
        "fnrelease_slot(&self)",
    );
    assert!(
        !insert.contains("evict_expired"),
        "insert must not call a full-map expired sweep under capacity pressure"
    );
    assert!(
        !insert.contains("Vec<String>") && !insert.contains(".collect()"),
        "insert must not allocate a vector of cloned keys for a map-wide scan"
    );
    assert!(
        insert.contains("self.entries.iter().next()"),
        "over-cap insert must use constant-work arbitrary/sample victim selection"
    );
    assert!(
        !source.contains("fnevict_expired(&self"),
        "request-path full-map expired sweep helper must remain removed"
    );
    // Behavioral: sustained unique over-cap churn stays hard-capped.
    let plugin = make_plugin(json!({ "max_entries": 16 }));
    let cap = ai_semantic_cache_redis_quarantine_cap_for_test(&plugin);
    for i in 0..(cap * 8) {
        let key = format!("churn-{i}");
        let fp = quarantine_fp(&key);
        ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(&plugin, &key, fp, false);
    }
    assert!(ai_semantic_cache_redis_quarantine_len_for_test(&plugin) <= cap);
}

#[test]
fn redis_quarantine_delete_outcome_handler_is_shared() {
    // Production DEL mapping and the external test seam must share one private
    // synchronous outcome handler rather than duplicating success/failure logic.
    let source = compact_source(include_str!("../../../src/plugins/ai_semantic_cache.rs"));
    let production = source_region(
        &source,
        "asyncfnquarantine_invalid_redis_entry(",
        "asyncfnbuild_vector_snapshot(",
    );
    let permit = production
        .find("self.redis_quarantine_dials.try_acquire()")
        .expect("dedicated quarantine dials must be bounded by a non-blocking permit");
    let delete = production
        .find(".delete_if_value_matches_bounded(redis_key,observed_value).await.is_ok()")
        .expect("production must map exact observed-byte compare-delete, including false");
    assert!(
        permit < delete
            && !production[permit..delete].contains("apply_redis_quarantine_delete_outcome(")
            && !production[permit..delete].contains(".clear("),
        "a request without a dial permit must leave its in-flight claim in place"
    );
    assert!(
        !production.contains(".acquire().await") && !production.contains(".acquire_owned("),
        "a request must never wait for a quarantine dial permit"
    );
    assert!(
        production.contains("apply_redis_quarantine_delete_outcome("),
        "production must map the compare-delete outcome through the shared handler"
    );
    assert!(
        !production.contains("record_delete_failure(")
            && !production.contains("maybe_warn_delete_failure("),
        "production quarantine path must not re-implement outcome mapping inline"
    );
    assert!(
        !production.contains(".delete(") && !production.contains(".get_bytes("),
        "quarantine must not delete unconditionally or re-read an unbounded value"
    );
    let lookup = source_region(
        &source,
        "Ok(BoundedRedisValue::Found(data))=>{",
        "Ok(BoundedRedisValue::Missing)=>{",
    );
    let (found, remaining) = lookup
        .split_once("Ok(BoundedRedisValue::Oversized{length})=>{")
        .expect("oversized branch");
    let (oversized, empty) = remaining
        .split_once("Ok(BoundedRedisValue::Empty)=>{")
        .expect("empty branch");
    assert!(
        found.contains(
            "quarantine_invalid_redis_entry(redis,&redis_key,&cache_key,fingerprint,&data)"
        ),
        "every deserialization/admission failure must fence deletion with the observed full bytes"
    );
    assert!(
        empty.contains("self.redis_quarantine.try_claim(&cache_key,fingerprint,Instant::now())")
            && empty.contains(
                "quarantine_invalid_redis_entry(redis,&redis_key,&cache_key,fingerprint,b\"\")"
            ),
        "empty entries must claim the key, then compare exactly against an empty byte string"
    );
    assert!(
        oversized.contains(
            "self.redis_quarantine.record_suppression(&cache_key,fingerprint,Instant::now())"
        ) && !oversized.contains("quarantine_invalid_redis_entry(")
            && !oversized.contains("apply_redis_quarantine_delete_outcome(")
            && !oversized.contains(".delete"),
        "unobserved oversized values must only install a bounded marker, without DEL or delete-failure accounting"
    );
    let suppression = source_region(&source, "fnrecord_suppression(", "fnclear(");
    assert!(
        suppression.contains("expires_at:now+self.ttl")
            && suppression.contains("self.insert(cache_key,marker)")
            && !suppression.contains("delete_failures_total")
            && !suppression.contains("warn"),
        "oversized suppression must preserve TTL/capacity without reporting a failed delete"
    );
    let claim = source_region(&source, "fntry_claim(", "fnupsert(");
    assert!(
        claim.contains("expires_at:now+self.ttl")
            && claim.contains("existing.expires_at<=now||existing.fingerprint!=fingerprint")
            && !claim.contains("delete_failures_total"),
        "the in-flight claim must be TTL-bounded and yield only to an expired or replaced marker"
    );
    let test_seam = source_region(
        &source,
        "fnapply_redis_quarantine_delete_outcome_for_tests(",
        "fnredis_quarantine_suppressed_for_tests(",
    );
    assert!(
        test_seam.contains("self.apply_redis_quarantine_delete_outcome("),
        "test seam must call the same private outcome handler"
    );
    assert!(
        !test_seam.contains("record_delete_failure(")
            && !test_seam.contains("maybe_warn_delete_failure("),
        "test seam must not duplicate success/failure mapping"
    );
}

#[test]
fn redis_quarantine_compare_delete_read_is_bounded_and_watched() {
    let source = compact_source(include_str!(
        "../../../src/plugins/utils/redis_rate_limiter.rs"
    ));
    let helper = source_region(
        &source,
        "pubasyncfndelete_if_value_matches_bounded(",
        "fnnote_quarantine_command_failure(",
    );
    let checked_index = helper
        .find("redis_getrange_end_index(expected.len())")
        .unwrap();
    let connection = helper.find("self.get_quarantine_connection()").unwrap();
    let watch = helper.find("redis::cmd(\"WATCH\")").unwrap();
    let range = helper.find(".cmd(\"GETRANGE\")").unwrap();
    let delete = helper.find("redis::cmd(\"DEL\")").unwrap();
    assert!(checked_index < connection && connection < watch && watch < range && range < delete);
    assert!(
        helper.contains("expected.len().checked_add(1)")
            && helper.contains("ifexpected.is_empty(){0")
            && helper.contains(".cmd(\"EXISTS\").arg(key)")
            && helper.contains(".cmd(\"STRLEN\").arg(key)")
            && helper.contains(".arg(0).arg(end)")
            && helper.contains("prefix.len()>max_prefix")
            && helper.contains("exists==1&&length==expected.len()&&prefix==expected")
            && helper.contains("redis::cmd(\"MULTI\")")
            && helper.contains("redis::cmd(\"EXEC\")")
            && helper.contains("Ok(reply)ifreply==\"QUEUED\"=>{}"),
        "only a full bounded byte/length match on the dedicated watched connection may authorize DEL"
    );
    let multi = helper.find("redis::cmd(\"MULTI\")").unwrap();
    let multi_error = helper
        .find("self.require_quarantine_ok_acknowledgement(&reply,\"MULTI\")?")
        .unwrap();
    let exec = helper.find("redis::cmd(\"EXEC\")").unwrap();
    assert!(range < multi && multi < multi_error && multi_error < delete && delete < exec);
    let mismatch = source_region(helper, "prefix==expected=>{}", "Err(e)=>{");
    assert!(
        mismatch.contains("self.note_command_success()?;returnOk(false);"),
        "a proven mismatch must return false directly"
    );
    assert!(
        !helper.contains("UNWATCH"),
        "dropping the dedicated connection clears WATCH; UNWATCH could only turn a mismatch into an error"
    );
    assert!(
        !helper.contains(".atomic()")
            && !helper.contains("cmd(\"GET\")")
            && !helper.contains("get_connection()")
            && !helper.contains("get_dedicated_connection()")
            && !helper.contains(".get_bytes(")
            && !helper.contains("cmd(\"EVAL"),
        "compare-delete must remain bounded, dedicated, and RESP-compatible without Lua"
    );
}

// ---------------------------------------------------------------------------
// Replay-partition contract (GHSA-w27g-65rf-h7xm, GHSA-v4g3-2r4f-f6pc)
// ---------------------------------------------------------------------------

fn semantic_ctx(client_ip: &str, body_str: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        client_ip.to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.metadata
        .insert("request_body".to_string(), body_str.to_string());
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx
}

async fn semantic_store(plugin: &AiSemanticCache, ctx: &mut RequestContext, response_body: &[u8]) {
    let headers = ctx.headers.clone();
    let _ = drive_cache_lookup(plugin, ctx, &headers).await;
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(ctx, 200, &response_headers, response_body)
        .await;
}

async fn semantic_is_hit(plugin: &AiSemanticCache, ctx: &mut RequestContext) -> bool {
    let headers = ctx.headers.clone();
    matches!(
        drive_cache_lookup(plugin, ctx, &headers).await,
        PluginResult::RejectBinary { .. }
    )
}

const REPLAY_BODY: &str = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;

#[tokio::test]
async fn semantic_cache_isolates_same_subject_different_credential_scope() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));

    let mut narrow = semantic_ctx("127.0.0.1", REPLAY_BODY);
    narrow.authenticated_identity = Some("alice@example.com".to_string());
    narrow.headers.insert(
        "authorization".to_string(),
        "Bearer scope-read-only".to_string(),
    );
    semantic_store(&plugin, &mut narrow, br#""narrow""#).await;

    let mut broad = semantic_ctx("127.0.0.1", REPLAY_BODY);
    broad.authenticated_identity = Some("alice@example.com".to_string());
    broad.headers.insert(
        "authorization".to_string(),
        "Bearer scope-read-write-admin".to_string(),
    );
    assert!(
        !semantic_is_hit(&plugin, &mut broad).await,
        "a different credential scope for one subject must not replay"
    );
}

#[tokio::test]
async fn semantic_cache_isolates_anonymous_callers_by_canonical_address() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));

    let mut first = semantic_ctx("203.0.113.7", REPLAY_BODY);
    semantic_store(&plugin, &mut first, br#""first""#).await;

    let mut second = semantic_ctx("198.51.100.9", REPLAY_BODY);
    assert!(
        !semantic_is_hit(&plugin, &mut second).await,
        "anonymous callers at different canonical addresses must not share a completion"
    );

    let mut same = semantic_ctx("203.0.113.7", REPLAY_BODY);
    assert!(
        semantic_is_hit(&plugin, &mut same).await,
        "the same canonical address must still hit"
    );
}

#[tokio::test]
async fn semantic_cache_anonymous_caller_scope_shared_is_an_explicit_opt_out() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "anonymous_caller_scope": "shared"
    }));

    let mut first = semantic_ctx("203.0.113.7", REPLAY_BODY);
    semantic_store(&plugin, &mut first, br#""shared""#).await;

    let mut second = semantic_ctx("198.51.100.9", REPLAY_BODY);
    assert!(
        semantic_is_hit(&plugin, &mut second).await,
        "the explicit shared attestation must let anonymous callers share"
    );

    assert!(
        AiSemanticCache::new(
            &json!({ "anonymous_caller_scope": "everyone" }),
            PluginHttpClient::default()
        )
        .is_err(),
        "an unknown anonymous_caller_scope must fail closed"
    );
}

#[tokio::test]
async fn semantic_cache_scope_by_consumer_false_still_isolates_callers() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut alice = semantic_ctx("127.0.0.1", REPLAY_BODY);
    alice.headers.insert(
        "authorization".to_string(),
        "Bearer alice-token".to_string(),
    );
    semantic_store(&plugin, &mut alice, br#""alice""#).await;

    let mut bob = semantic_ctx("127.0.0.1", REPLAY_BODY);
    bob.headers
        .insert("authorization".to_string(), "Bearer bob-token".to_string());
    assert!(
        !semantic_is_hit(&plugin, &mut bob).await,
        "scope_by_consumer=false must no longer let distinct credentials share a completion"
    );
}

#[tokio::test]
async fn exact_key_framing_defeats_role_content_delimiter_collisions() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    // The advisory's collision pair: one message whose content embeds the
    // delimiters versus the two messages that used to serialize identically.
    let collided = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "a|assistant:b"}]
    });
    let genuine = json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": "b"}
        ]
    });

    store_response(
        &plugin,
        &serde_json::to_string(&collided).unwrap(),
        None,
        br#""collided""#,
    )
    .await;
    assert!(
        !run_lookup_get_status(&plugin, &serde_json::to_string(&genuine).unwrap(), None).await,
        "delimiter-bearing message content must not collide with a different conversation"
    );
}

#[tokio::test]
async fn exact_key_framing_defeats_newline_field_boundary_forgery() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    // `start_key_part` used to separate broader key fields with a raw newline,
    // which a model name can contain.
    let forged = json!({
        "model": "gpt-4o\nsys:0:",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let plain = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "system": ""
    });

    store_response(
        &plugin,
        &serde_json::to_string(&forged).unwrap(),
        None,
        br#""forged""#,
    )
    .await;
    assert!(
        !run_lookup_get_status(&plugin, &serde_json::to_string(&plain).unwrap(), None).await,
        "a newline inside a model name must not forge a key-part boundary"
    );
}

#[tokio::test]
async fn semantic_cache_config_admits_anonymous_caller_scope_key() {
    for value in [
        "caller_address",
        "caller-address",
        "shared",
        " SHARED ",
        " Caller-Address ",
        "\u{85}SHARED\u{85}",
    ] {
        assert!(
            AiSemanticCache::new(
                &json!({ "anonymous_caller_scope": value }),
                PluginHttpClient::default()
            )
            .is_ok(),
            "anonymous_caller_scope must accept {value:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Destination + request-context partition (GHSA-37gg-v9m4-8445)
//
// The plugin's key is derived from the request *body*, so without an explicit
// binding the effective destination, the original authority, the raw query, and
// the backend-visible headers are all unbound. The custom destination encoding
// this plugin used to carry additionally omitted the proxy namespace.
// ---------------------------------------------------------------------------

/// A proxy identical to `create_test_proxy()` except for its namespace, so a
/// test can hold the proxy *ID* fixed and vary only the tenant boundary.
fn proxy_in_namespace(namespace: &str) -> Arc<ferrum_edge::config::types::Proxy> {
    let mut proxy = create_test_proxy();
    proxy.namespace = namespace.to_string();
    Arc::new(proxy)
}

/// Build a context for the replay-partition tests with every dimension the
/// caller wants to vary made explicit.
fn partition_ctx(
    proxy: Option<Arc<ferrum_edge::config::types::Proxy>>,
    client_ip: &str,
    raw_query: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> RequestContext {
    let mut ctx = RequestContext::new(
        client_ip.to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    ctx.matched_proxy = proxy;
    ctx.metadata
        .insert("request_body".to_string(), REPLAY_BODY.to_string());
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    for (name, value) in extra_headers {
        ctx.headers
            .insert((*name).to_string(), (*value).to_string());
    }
    if let Some(query) = raw_query {
        ctx.set_raw_query_string(query.to_string());
    }
    ctx
}

async fn partition_store(plugin: &AiSemanticCache, ctx: &mut RequestContext) {
    let headers = ctx.headers.clone();
    let _ = drive_cache_lookup(plugin, ctx, &headers).await;
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(ctx, 200, &response_headers, br#""stored""#)
        .await;
}

async fn partition_is_hit(plugin: &AiSemanticCache, ctx: &mut RequestContext) -> bool {
    let headers = ctx.headers.clone();
    matches!(
        drive_cache_lookup(plugin, ctx, &headers).await,
        PluginResult::RejectBinary { .. }
    )
}

/// The former encoding wrote only `proxy.id`, so two tenants on one proxy ID in
/// separate namespaces shared every exact and semantic partition.
#[tokio::test]
async fn exact_key_isolates_one_proxy_id_across_namespaces() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut tenant_a = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    partition_store(&plugin, &mut tenant_a).await;

    let mut tenant_b = partition_ctx(Some(proxy_in_namespace("tenant-b")), "127.0.0.1", None, &[]);
    assert!(
        !partition_is_hit(&plugin, &mut tenant_b).await,
        "one proxy ID in two namespaces must not share a completion"
    );

    let mut tenant_a_again =
        partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    assert!(
        partition_is_hit(&plugin, &mut tenant_a_again).await,
        "the same namespace must still hit"
    );
}

/// A global or proxy-group instance outlives an edit of the proxy, so an answer
/// from the old backend path must not be replayed for the new one.
#[tokio::test]
async fn exact_key_binds_how_the_route_builds_the_backend_request() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));
    let ctx_for = |proxy: &ferrum_edge::config::types::Proxy| {
        partition_ctx(Some(Arc::new(proxy.clone())), "127.0.0.1", None, &[])
    };

    let mut blue = create_test_proxy();
    blue.backend_path = Some("/blue".to_string());
    blue.upstream_id = Some("llm".to_string());
    partition_store(&plugin, &mut ctx_for(&blue)).await;
    assert!(
        partition_is_hit(&plugin, &mut ctx_for(&blue)).await,
        "an unchanged route must still hit"
    );

    let edit = |change: fn(&mut ferrum_edge::config::types::Proxy)| {
        let mut proxy = blue.clone();
        change(&mut proxy);
        proxy
    };
    for (field, edited) in [
        (
            "backend_path",
            edit(|p| p.backend_path = Some("/green".to_string())),
        ),
        (
            "strip_listen_path",
            edit(|p| p.strip_listen_path = !p.strip_listen_path),
        ),
        (
            "preserve_host_header",
            edit(|p| p.preserve_host_header = !p.preserve_host_header),
        ),
        (
            "upstream_subset",
            edit(|p| p.upstream_subset = Some("v2".to_string())),
        ),
        (
            "dns_override",
            edit(|p| p.dns_override = Some("192.0.2.7".to_string())),
        ),
        (
            "backend_scheme",
            edit(|p| p.backend_scheme = Some(ferrum_edge::config::types::BackendScheme::Https)),
        ),
        (
            "backend_tls_client_cert_path",
            edit(|p| p.resolved_tls.client_cert_path = Some("/etc/other.pem".to_string())),
        ),
        (
            "backend_tls_refused",
            edit(|p| p.resolved_tls.tls_refused = true),
        ),
        (
            "pool_enable_http2",
            edit(|p| p.pool_enable_http2 = Some(false)),
        ),
    ] {
        assert!(
            !partition_is_hit(&plugin, &mut ctx_for(&edited)).await,
            "an answer stored before an edit of {field} must not be replayed after it"
        );
    }
}

/// The raw query is backend-visible and was entirely unbound.
#[tokio::test]
async fn exact_key_isolates_query_only_differences() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut with_beta = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        Some("api-version=2024-beta"),
        &[],
    );
    partition_store(&plugin, &mut with_beta).await;

    let mut with_ga = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        Some("api-version=2024-ga"),
        &[],
    );
    assert!(
        !partition_is_hit(&plugin, &mut with_ga).await,
        "a query parameter the backend acts on must partition the cache"
    );
}

/// Non-credential request headers are backend-visible policy dimensions.
#[tokio::test]
async fn exact_key_isolates_header_only_differences() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut tenant_a = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[("x-tenant-id", "acme")],
    );
    partition_store(&plugin, &mut tenant_a).await;

    let mut tenant_b = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[("x-tenant-id", "globex")],
    );
    assert!(
        !partition_is_hit(&plugin, &mut tenant_b).await,
        "a tenant-selecting request header must partition the cache"
    );
}

/// Tracing and correlation identifiers are backend-visible and therefore bound.
///
/// The previous revision excluded them by reusing the *response*-cache
/// sanitation classifier and arguing they are fresh "by construction". That is
/// not a valid request-side proof: `correlation_id` preserves a valid
/// client-supplied identifier, the plugin may not be configured at all, and the
/// value reaches the origin either way — so a client can pin a stable trace ID
/// and the origin can vary on it. Under the complete backend-visible partition
/// contract a changed trace header is a conservative miss.
#[tokio::test]
async fn exact_key_binds_per_request_trace_headers() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut first = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )],
    );
    partition_store(&plugin, &mut first).await;

    let mut second = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[(
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        )],
    );
    assert!(
        !partition_is_hit(&plugin, &mut second).await,
        "a changed backend-visible trace identifier must partition the cache"
    );

    // The identical trace context still hits, so the binding is a partition and
    // not an unconditional bypass.
    let mut repeat = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )],
    );
    assert!(
        partition_is_hit(&plugin, &mut repeat).await,
        "an unchanged trace identifier must still hit"
    );
}

/// Correlation identifiers are bound for the same reason: `correlation_id`
/// preserves a valid client-supplied `x-request-id` rather than regenerating
/// one, so the value is attacker-chosen, stable, and reaches the origin.
#[tokio::test]
async fn exact_key_binds_client_supplied_correlation_id() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut first = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[("x-request-id", "client-chosen-a")],
    );
    partition_store(&plugin, &mut first).await;

    let mut second = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[("x-request-id", "client-chosen-b")],
    );
    assert!(
        !partition_is_hit(&plugin, &mut second).await,
        "a client-supplied correlation ID is backend-visible and must partition"
    );
}

/// A `correlation_id` value the gateway minted because the client sent none is
/// unique per request, so binding it would store one entry per request and never
/// serve one (issue #7130). It is omitted under the same private-provenance rule
/// `response_caching` uses (issue #3929); a client-supplied value stays bound.
#[tokio::test]
async fn exact_key_omits_a_gateway_generated_correlation_id() {
    use ferrum_edge::plugins::correlation_id::CorrelationId;

    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));
    let correlation = CorrelationId::new(&json!({})).unwrap();
    async fn correlated(correlation: &CorrelationId, client_id: Option<&str>) -> RequestContext {
        let extra: Vec<(&str, &str)> = client_id
            .map(|id| vec![("x-request-id", id)])
            .unwrap_or_default();
        let mut ctx = partition_ctx(
            Some(proxy_in_namespace("tenant-a")),
            "127.0.0.1",
            None,
            &extra,
        );
        assert!(matches!(
            correlation.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            correlation.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        ctx.headers = headers;
        ctx
    }

    let mut first = correlated(&correlation, None).await;
    let first_id = first
        .headers
        .get("x-request-id")
        .cloned()
        .expect("the gateway forwards a generated id");
    partition_store(&plugin, &mut first).await;

    let mut second = correlated(&correlation, None).await;
    let second_id = second
        .headers
        .get("x-request-id")
        .cloned()
        .expect("the gateway forwards a generated id");
    assert_ne!(first_id, second_id, "each request mints a unique id");
    assert!(
        partition_is_hit(&plugin, &mut second).await,
        "only the gateway-minted correlation id differs, so the completion must replay"
    );

    // A client-supplied id is a real backend-visible dimension even when the
    // correlation plugin is configured.
    let mut client_a = correlated(&correlation, Some("client-chosen-a")).await;
    assert_eq!(
        client_a.headers.get("x-request-id").map(String::as_str),
        Some("client-chosen-a")
    );
    partition_store(&plugin, &mut client_a).await;
    let mut client_b = correlated(&correlation, Some("client-chosen-b")).await;
    assert!(
        !partition_is_hit(&plugin, &mut client_b).await,
        "a client-supplied correlation ID is backend-visible and must partition"
    );
    let mut client_a_again = correlated(&correlation, Some("client-chosen-a")).await;
    assert!(
        partition_is_hit(&plugin, &mut client_a_again).await,
        "the same client-supplied correlation ID must still hit"
    );
}

/// `otel_tracing` forwards its gateway SERVER span's `traceparent`, whose span
/// id is fresh on every request (a new root, or a trusted caller's trace id
/// under a new gateway span), so binding it stored one entry per request and
/// never served one (issue #7130). The forwarded value is omitted while it
/// still equals the value the trace owner minted; a rewritten value stays
/// bound.
#[tokio::test]
async fn exact_key_omits_the_gateway_minted_traceparent() {
    use ferrum_edge::plugins::otel_tracing::OtelTracing;

    const CLIENT_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    async fn traced(
        tracing: &OtelTracing,
        namespace: &str,
        client_traceparent: Option<&str>,
    ) -> RequestContext {
        let extra: Vec<(&str, &str)> = client_traceparent
            .map(|value| vec![("traceparent", value)])
            .unwrap_or_default();
        let mut ctx = partition_ctx(
            Some(proxy_in_namespace(namespace)),
            "127.0.0.1",
            None,
            &extra,
        );
        assert!(matches!(
            tracing.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            tracing.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        ctx.headers = headers;
        ctx
    }

    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));
    for (trust, client_traceparent) in [
        ("untrusted", None),
        ("untrusted", Some(CLIENT_TRACEPARENT)),
        ("trusted", Some(CLIENT_TRACEPARENT)),
    ] {
        let namespace = format!("trace-{trust}-{}", client_traceparent.is_some());
        let tracing = OtelTracing::new_with_http_client(
            &json!({
                "endpoint": "http://127.0.0.1:4318/v1/traces",
                "trace_context_trust": trust
            }),
            PluginHttpClient::default(),
        )
        .unwrap();

        let mut first = traced(&tracing, &namespace, client_traceparent).await;
        let first_forwarded = first
            .headers
            .get("traceparent")
            .cloned()
            .expect("otel_tracing forwards its SERVER span");
        assert_ne!(Some(first_forwarded.as_str()), client_traceparent);
        partition_store(&plugin, &mut first).await;

        let mut second = traced(&tracing, &namespace, client_traceparent).await;
        assert_ne!(
            second.headers.get("traceparent"),
            Some(&first_forwarded),
            "{trust}: every request forwards a fresh gateway span"
        );
        assert!(
            partition_is_hit(&plugin, &mut second).await,
            "{trust}: only the gateway-minted traceparent differs, so the completion must replay"
        );

        // A value rewritten after the trace owner minted it is no longer the
        // gateway's own, so it stays a backend-visible dimension.
        let mut rewritten = traced(&tracing, &namespace, client_traceparent).await;
        rewritten.headers.insert(
            "traceparent".to_string(),
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string(),
        );
        assert!(
            !partition_is_hit(&plugin, &mut rewritten).await,
            "{trust}: a traceparent the gateway did not mint must partition"
        );
    }
}

/// `rate_limiting` with `expose_headers: true` forwards the caller's current
/// budget to the backend. `x-ratelimit-remaining` changes on every admitted
/// request, so binding the limiter's own value made every completion
/// unreachable; a value the limiter did not publish stays bound.
#[tokio::test]
async fn forwarded_rate_limit_telemetry_is_omitted_from_the_exact_key() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));
    let limiter = ferrum_edge::plugins::rate_limiting::RateLimiting::new(
        &json!({
            "limit_by": "ip",
            "expose_headers": true,
            "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    async fn rate_limited(
        limiter: &ferrum_edge::plugins::rate_limiting::RateLimiting,
        forged_remaining: Option<&str>,
    ) -> RequestContext {
        let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
        assert!(matches!(
            limiter.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            limiter.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        if let Some(forged) = forged_remaining {
            headers.insert("x-ratelimit-remaining".to_string(), forged.to_string());
        }
        ctx.headers = headers;
        ctx
    }

    let mut first = rate_limited(&limiter, None).await;
    assert_eq!(
        first
            .headers
            .get("x-ratelimit-remaining")
            .map(String::as_str),
        Some("99")
    );
    partition_store(&plugin, &mut first).await;

    let mut second = rate_limited(&limiter, None).await;
    assert_eq!(
        second
            .headers
            .get("x-ratelimit-remaining")
            .map(String::as_str),
        Some("98")
    );
    assert!(
        partition_is_hit(&plugin, &mut second).await,
        "only the gateway's own budget counter differs, so the completion must replay"
    );

    // H1/H2 run final request-body hooks on a compatibility clone of the live
    // context. The provenance must survive that clone, or H1/H2 lookups would
    // miss while native H3 (which uses the real context) hits.
    let mut live = rate_limited(&limiter, None).await;
    let mut hook_clone =
        ferrum_edge::_test_support::clone_for_final_request_body_hooks_for_test(&mut live);
    // The clone deliberately drops the `request_body` metadata view (the hook
    // receives the final body as an argument); this harness derives the body
    // from that view, so hand it the same bytes.
    hook_clone
        .metadata
        .insert("request_body".to_string(), REPLAY_BODY.to_string());
    assert!(
        partition_is_hit(&plugin, &mut hook_clone).await,
        "the H1/H2 final-body hook clone must carry the limiter's provenance"
    );

    let mut forged = rate_limited(&limiter, Some("forged")).await;
    assert!(
        !partition_is_hit(&plugin, &mut forged).await,
        "a value the limiter did not publish is backend-visible and must partition"
    );

    // A case-variant duplicate line folds with the limiter's own line on
    // egress, so it keeps the whole field bound even with a coinciding value.
    let mut duplicated = rate_limited(&limiter, None).await;
    duplicated
        .headers
        .insert("X-RateLimit-Limit".to_string(), "100".to_string());
    assert!(
        !partition_is_hit(&plugin, &mut duplicated).await,
        "a duplicated published field is a different backend request"
    );
}

/// An earlier `ai_stream_router` replaces the client credential with the
/// provider's. Binding only the live header view would collapse two clients.
#[tokio::test]
async fn exact_key_survives_an_earlier_credential_rewrite() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let build = |client_token: &str| {
        let mut ctx = partition_ctx(
            Some(proxy_in_namespace("tenant-a")),
            "127.0.0.1",
            None,
            &[("authorization", "Bearer sk-provider-shared")],
        );
        let mut raw = http::HeaderMap::new();
        raw.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_bytes(client_token.as_bytes()).expect("client token"),
        );
        ctx.set_raw_headers(raw);
        ctx
    };

    let mut narrow = build("Bearer client-token-read-only");
    partition_store(&plugin, &mut narrow).await;

    let mut broad = build("Bearer client-token-read-write-admin");
    assert!(
        !partition_is_hit(&plugin, &mut broad).await,
        "an earlier router rewrite must not erase the original caller distinction"
    );

    let mut same = build("Bearer client-token-read-only");
    assert!(
        partition_is_hit(&plugin, &mut same).await,
        "the same original caller must still hit"
    );
}

/// The provider still receives Ferrum's regenerated forwarding identity for an
/// authenticated caller, so the address is bound for them too.
#[tokio::test]
async fn exact_key_isolates_authenticated_callers_by_canonical_address() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));

    let mut office = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "203.0.113.7",
        None,
        &[("authorization", "Bearer alice-token")],
    );
    office.authenticated_identity = Some("alice@example.com".to_string());
    partition_store(&plugin, &mut office).await;

    let mut cafe = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "198.51.100.9",
        None,
        &[("authorization", "Bearer alice-token")],
    );
    cafe.authenticated_identity = Some("alice@example.com".to_string());
    assert!(
        !partition_is_hit(&plugin, &mut cafe).await,
        "one authenticated caller at two canonical addresses must not share a completion"
    );
}

/// `anonymous_caller_scope: shared` attests about anonymous callers only.
#[tokio::test]
async fn shared_anonymous_scope_does_not_relax_authenticated_callers() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "anonymous_caller_scope": "shared"
    }));

    let mut office = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "203.0.113.7",
        None,
        &[("authorization", "Bearer alice-token")],
    );
    office.authenticated_identity = Some("alice@example.com".to_string());
    partition_store(&plugin, &mut office).await;

    let mut cafe = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "198.51.100.9",
        None,
        &[("authorization", "Bearer alice-token")],
    );
    cafe.authenticated_identity = Some("alice@example.com".to_string());
    assert!(
        !partition_is_hit(&plugin, &mut cafe).await,
        "the shared attestation covers anonymous callers only"
    );
}

// --- Semantic scope key -----------------------------------------------------
//
// The exact key and the semantic scope key share `append_identity_key_parts`,
// but the *semantic* lookup scope is what admits an approximate match, so it is
// asserted directly rather than by inference. The staged scope key is read back
// through `_test_support`; two contexts that must not share a semantic
// neighborhood must stage different scope keys.

async fn staged_scope_key(plugin: &AiSemanticCache, ctx: &mut RequestContext) -> Option<String> {
    let headers = ctx.headers.clone();
    let _ = drive_cache_lookup(plugin, ctx, &headers).await;
    ai_semantic_cache_scope_key(ctx, instance_id(plugin)).map(str::to_string)
}

#[tokio::test]
async fn semantic_scope_key_isolates_namespace_query_and_header_dimensions() {
    let mock_server = MockServer::start().await;
    // Every request here is a semantic miss, so each one embeds. The exact call
    // count is not the property under test (singleflight coalescing may fold
    // repeats), so no `expect` bound is asserted.
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(&mock_server)
        .await;
    let mut config = semantic_config(&mock_server);
    config["scope_by_consumer"] = json!(false);
    let plugin = make_plugin(config);

    let mut baseline = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    let baseline_scope = staged_scope_key(&plugin, &mut baseline)
        .await
        .expect("a semantic miss stages its scope key");

    let mut other_namespace =
        partition_ctx(Some(proxy_in_namespace("tenant-b")), "127.0.0.1", None, &[]);
    assert_ne!(
        staged_scope_key(&plugin, &mut other_namespace).await,
        Some(baseline_scope.clone()),
        "one proxy ID in two namespaces must not share a semantic scope"
    );

    let mut other_query = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        Some("api-version=2024-beta"),
        &[],
    );
    assert_ne!(
        staged_scope_key(&plugin, &mut other_query).await,
        Some(baseline_scope.clone()),
        "a backend-visible query must not share a semantic scope"
    );

    let mut other_header = partition_ctx(
        Some(proxy_in_namespace("tenant-a")),
        "127.0.0.1",
        None,
        &[("x-tenant-id", "globex")],
    );
    assert_ne!(
        staged_scope_key(&plugin, &mut other_header).await,
        Some(baseline_scope),
        "a tenant-selecting request header must not share a semantic scope"
    );
}

// ---------------------------------------------------------------------------
// Lookup lifecycle: the partition describes the request the provider receives
//
// Lookup runs in `on_final_request_body_with_context` at priority 4057, after
// `request_transformer` (3000) rewrites headers/query, after every
// `transform_request_body` hook, and after `ai_prompt_compressor` (4055)
// enforces its staged marker-sanitization rejection — but before
// `ai_federation` (4060) performs provider I/O. Each test below pins one arm of
// that contract.
// ---------------------------------------------------------------------------

/// Build the ordered plugin slice the proxy would run for one buffered request.
fn ordered_plugins(plugins: Vec<Arc<dyn Plugin>>) -> Vec<Arc<dyn Plugin>> {
    let mut plugins = plugins;
    plugins.sort_by_key(|plugin| plugin.priority());
    plugins
}

/// A header/query transform changes the final key, because the partition is
/// taken over the *outbound* header map and the transformer-published query.
///
/// The pre-transform view — what a `before_proxy` lookup would have keyed —
/// does not reach the entry stored under the post-transform view, which is the
/// whole point: the earlier lookup site described a request that is never sent.
#[tokio::test]
async fn header_and_query_transform_change_the_lookup_partition() {
    use ferrum_edge::plugins::request_transformer::RequestTransformer;

    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    // Two transformer generations that differ only in what they author onto the
    // backend-visible request.
    let transformer = |tenant: &str| {
        RequestTransformer::new(&json!({
            "rules": [
                {"operation": "add", "target": "header", "key": "X-Tenant-Id", "value": tenant},
                {"operation": "add", "target": "query", "key": "tenant", "value": tenant},
            ]
        }))
        .expect("transformer config must be valid")
    };

    // Run `request_transformer` exactly where the proxy does (`before_proxy`),
    // then hand the resulting outbound view to the cache lookup.
    async fn transformed_lookup(
        cache: &AiSemanticCache,
        transformer: &RequestTransformer,
    ) -> (RequestContext, PluginResult) {
        let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            transformer.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let result = drive_cache_lookup(cache, &mut ctx, &headers).await;
        (ctx, result)
    }

    let acme = transformer("acme");
    let (mut seeded_ctx, seeded) = transformed_lookup(&plugin, &acme).await;
    assert!(matches!(seeded, PluginResult::Continue), "first is a miss");
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut seeded_ctx, 200, &response_headers, br#""stored""#)
        .await;

    // A different transform generation authors a different tenant header and
    // query pair, so it must not replay the first tenant's completion.
    let globex = transformer("globex");
    let (_, other_tenant) = transformed_lookup(&plugin, &globex).await;
    assert!(
        matches!(other_tenant, PluginResult::Continue),
        "a transform-authored header/query must partition the cache"
    );

    // The identical transform still hits, so the binding partitions rather than
    // disabling the cache.
    let (_, same_tenant) = transformed_lookup(&plugin, &acme).await;
    assert!(
        matches!(same_tenant, PluginResult::RejectBinary { .. }),
        "the same finalized request must still hit"
    );

    // And the *pre-transform* view — the one a `before_proxy` lookup would have
    // keyed — cannot reach the entry stored under the finalized view.
    let mut untransformed =
        partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    assert!(
        !partition_is_hit(&plugin, &mut untransformed).await,
        "the pre-transform request must not share the finalized partition"
    );
}

/// A request-body transform changes both the exact key and the semantic scope
/// identity, because the lookup keys the hook's final body — not the
/// pre-transform snapshot staged in `ctx.metadata["request_body"]`.
#[tokio::test]
async fn request_body_transform_changes_exact_and_semantic_identity() {
    let mock_server = MockServer::start().await;
    // Each distinct final body is a semantic miss and embeds once; the exact
    // count is not the property under test.
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(&mock_server)
        .await;
    let mut config = semantic_config(&mock_server);
    config["ttl_seconds"] = json!(300);
    config["scope_by_consumer"] = json!(false);
    let plugin = make_plugin(config);

    let pre_transform =
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"the original prompt"}]}"#;
    // The semantic scope key binds the non-prompt dimensions (model, role
    // shape, instruction/generation state) while the prompt text itself is the
    // embedding input, so the transformed bodies differ in `model` too. That is
    // what makes the scope observably follow the final body rather than the
    // pre-transform snapshot, which names `gpt-4o` in both cases.
    let transformed_a =
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"compressed prompt A"}]}"#;
    let transformed_b =
        r#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"compressed prompt B"}]}"#;

    // Same staged pre-transform body in every case; only the final backend
    // body differs.
    async fn identity(
        plugin: &AiSemanticCache,
        pre_transform: &str,
        final_body: &str,
    ) -> (String, String) {
        let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
        ctx.metadata
            .insert("request_body".to_string(), pre_transform.to_string());
        let headers = ctx.headers.clone();
        let result =
            drive_cache_lookup_with_body(plugin, &mut ctx, &headers, final_body.as_bytes()).await;
        assert!(matches!(result, PluginResult::Continue), "each body misses");
        let exact = staged_cache_key_value(plugin, &ctx)
            .expect("an ordinary miss must stage a store key")
            .to_string();
        let scope = ai_semantic_cache_scope_key(&ctx, instance_id(plugin))
            .map(str::to_string)
            .expect("a semantic miss must stage a scope key");
        (exact, scope)
    }

    let (exact_a, scope_a) = identity(&plugin, pre_transform, transformed_a).await;
    let (exact_b, scope_b) = identity(&plugin, pre_transform, transformed_b).await;
    let (exact_a_again, scope_a_again) = identity(&plugin, pre_transform, transformed_a).await;

    assert_ne!(
        exact_a, exact_b,
        "the exact key must follow the transformed backend-visible body"
    );
    assert_ne!(
        scope_a, scope_b,
        "the semantic scope must follow the transformed backend-visible body"
    );
    assert_eq!(exact_a, exact_a_again, "identical final bodies key alike");
    assert_eq!(scope_a, scope_a_again, "identical final bodies scope alike");
}

/// `ai_prompt_compressor` stages a marker-sanitization rejection in its body
/// transform and enforces it in its final hook at 4055. A cache hit at 4057
/// must not be able to answer that request.
///
/// The cache is seeded with the identical body first, so if lookup ran ahead of
/// the rejection boundary this request would return `200` from the cache
/// instead of the compressor's `413`.
#[tokio::test]
async fn staged_prompt_compressor_rejection_is_not_bypassed_by_a_cache_hit() {
    use ferrum_edge::_test_support::run_request_body_stage_with_context_for_test;
    use ferrum_edge::plugins::ai_prompt_compressor::AiPromptCompressor;

    let cache = Arc::new(make_plugin(
        json!({ "ttl_seconds": 300, "scope_by_consumer": false }),
    ));
    // A configured preserve tag makes marker sanitation a correctness boundary,
    // so a body above the hard scan bound fails closed with `413` instead of
    // passing through with markers intact.
    let compressor = Arc::new(
        AiPromptCompressor::new(&json!({ "preserve_tag": "keep" }))
            .expect("compressor config must be valid"),
    );

    // > 1 MiB (HARD_MAX_SCAN_BYTES) so the compressor stages `413`.
    let oversized_prompt = "a".repeat(1_200_000);
    let body = serde_json::to_string(&json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": oversized_prompt}]
    }))
    .expect("body serializes");

    // Seed the cache with this exact request so a bypass would be observable.
    let mut seed_ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    seed_ctx
        .metadata
        .insert("request_body".to_string(), body.clone());
    let seed_headers = seed_ctx.headers.clone();
    assert!(matches!(
        drive_cache_lookup(&cache, &mut seed_ctx, &seed_headers).await,
        PluginResult::Continue
    ));
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = cache
        .on_final_response_body(&mut seed_ctx, 200, &response_headers, br#""cached""#)
        .await;

    // Sanity: with the compressor absent, the very same request is a HIT.
    let mut hit_ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    hit_ctx
        .metadata
        .insert("request_body".to_string(), body.clone());
    let hit_headers = hit_ctx.headers.clone();
    assert!(
        matches!(
            drive_cache_lookup(&cache, &mut hit_ctx, &hit_headers).await,
            PluginResult::RejectBinary { .. }
        ),
        "the seeded entry must be reachable without the compressor"
    );

    // With the compressor composed, the staged rejection wins.
    let plugins = ordered_plugins(vec![
        Arc::clone(&compressor) as Arc<dyn Plugin>,
        Arc::clone(&cache) as Arc<dyn Plugin>,
    ]);
    assert_eq!(
        plugins
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["ai_prompt_compressor", "ai_semantic_cache"],
        "the compressor's final hook must run before cache lookup"
    );

    let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    ctx.metadata
        .insert("request_body".to_string(), body.clone());
    let headers = ctx.headers.clone();
    let (_, result) =
        run_request_body_stage_with_context_for_test(&plugins, &mut ctx, &headers, body.as_bytes())
            .await;
    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(
            status_code, 413,
            "the staged marker-sanitization rejection must be the response"
        ),
        other => panic!("a cache hit must not bypass the staged rejection: {other:?}"),
    }
    assert!(
        !has_staged_cache_key(&cache, &ctx),
        "a request refused before lookup must not stage a store key"
    );
}

/// Lookup precedes `ai_federation`'s external dispatch, and an ordinary miss
/// still stages a store key so the genuine backend response is retained.
///
/// The federation provider points at an unresolvable host, so if lookup were
/// ordered after federation this request would come back as a provider failure
/// rather than the retained completion.
#[tokio::test]
async fn lookup_precedes_federation_dispatch_and_misses_still_stage_a_store_key() {
    use ferrum_edge::_test_support::run_request_body_stage_with_context_for_test;
    use ferrum_edge::plugins::ai_federation::AiFederation;

    let cache = Arc::new(make_plugin(
        json!({ "ttl_seconds": 300, "scope_by_consumer": false }),
    ));
    let federation = Arc::new(
        AiFederation::new(
            &json!({
                "providers": [{
                    "name": "unreachable",
                    "provider_type": "openai",
                    "api_key": "sk-test-key",
                    "model_patterns": ["gpt-*"],
                    "base_url": "https://provider.example.invalid/v1/chat/completions"
                }]
            }),
            PluginHttpClient::default(),
        )
        .expect("federation config must be valid"),
    );

    let plugins = ordered_plugins(vec![
        Arc::clone(&cache) as Arc<dyn Plugin>,
        Arc::clone(&federation) as Arc<dyn Plugin>,
    ]);
    assert_eq!(
        plugins
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["ai_semantic_cache", "ai_federation"],
        "cache lookup must be ordered before federation's provider dispatch"
    );

    // An ordinary miss stages a store key so the genuine backend response is
    // retained by `on_final_response_body`.
    let mut seed_ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    let seed_headers = seed_ctx.headers.clone();
    assert!(matches!(
        drive_cache_lookup(&cache, &mut seed_ctx, &seed_headers).await,
        PluginResult::Continue
    ));
    assert!(
        has_staged_cache_key(&cache, &seed_ctx),
        "an ordinary miss must stage a store key for the genuine backend response"
    );
    assert_eq!(staged_status(&cache, &seed_ctx), Some("MISS"));
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = cache
        .on_final_response_body(&mut seed_ctx, 200, &response_headers, br#"{"id":"cached"}"#)
        .await;

    // Replaying the identical request through the composed stage is answered by
    // the cache; federation never dispatches to its (unreachable) provider.
    let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    let headers = ctx.headers.clone();
    let (_, result) = run_request_body_stage_with_context_for_test(
        &plugins,
        &mut ctx,
        &headers,
        REPLAY_BODY.as_bytes(),
    )
    .await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(body.as_ref(), br#"{"id":"cached"}"#.as_slice());
        }
        other => panic!("the cache must answer before federation dispatches: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Caller classification: a credential consumed by an earlier plugin is still
// authentication (GHSA-w27g-65rf-h7xm).
// ---------------------------------------------------------------------------

/// Build a context whose credential exists only on the pristine inbound wire —
/// an earlier plugin (`key_auth` stripping its key header, `ai_stream_router`
/// replacing the client token) removed it from the live view and resolved no
/// gateway identity.
fn pristine_only_credential_ctx(client_ip: &str, token: &str) -> RequestContext {
    let mut ctx = partition_ctx(Some(proxy_in_namespace("tenant-a")), client_ip, None, &[]);
    let mut raw = http::HeaderMap::new();
    raw.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_bytes(token.as_bytes())
            .expect("token must be a valid header value"),
    );
    ctx.set_raw_headers(raw);
    ctx
}

/// A credential present only in the pristine view still partitions by caller.
#[tokio::test]
async fn pristine_only_credential_still_partitions_by_caller() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut narrow = pristine_only_credential_ctx("127.0.0.1", "Bearer client-token-read-only");
    partition_store(&plugin, &mut narrow).await;

    let mut broad = pristine_only_credential_ctx("127.0.0.1", "Bearer client-token-admin");
    assert!(
        !partition_is_hit(&plugin, &mut broad).await,
        "a consumed credential must still separate two callers"
    );

    let mut same = pristine_only_credential_ctx("127.0.0.1", "Bearer client-token-read-only");
    assert!(
        partition_is_hit(&plugin, &mut same).await,
        "the same consumed credential must still hit"
    );
}

/// A pristine-only credential is classified as *authenticated*, so the caller is
/// bound to its canonical address like any other authenticated caller.
#[tokio::test]
async fn pristine_only_credential_is_address_partitioned() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "scope_by_consumer": false }));

    let mut first = pristine_only_credential_ctx("127.0.0.1", "Bearer client-token-read-only");
    partition_store(&plugin, &mut first).await;

    let mut other_address =
        pristine_only_credential_ctx("10.0.0.7", "Bearer client-token-read-only");
    assert!(
        !partition_is_hit(&plugin, &mut other_address).await,
        "an authenticated caller binds its canonical address"
    );
}

/// `anonymous_caller_scope: shared` relaxes the address binding for *anonymous*
/// callers only. A caller whose credential an earlier plugin consumed is not
/// anonymous, so the opt-out must not reach it.
///
/// Without treating the pristine view as authentication, this caller would have
/// been classified anonymous and two different source addresses would have
/// shared one retained completion.
#[tokio::test]
async fn anonymous_shared_opt_out_does_not_reach_a_pristine_only_credential() {
    let shared = make_plugin(json!({
        "ttl_seconds": 300,
        "scope_by_consumer": false,
        "anonymous_caller_scope": "shared"
    }));

    let mut first = pristine_only_credential_ctx("127.0.0.1", "Bearer client-token-read-only");
    partition_store(&shared, &mut first).await;

    let mut other_address =
        pristine_only_credential_ctx("10.0.0.7", "Bearer client-token-read-only");
    assert!(
        !partition_is_hit(&shared, &mut other_address).await,
        "the anonymous shared opt-out must not relax an authenticated caller"
    );

    // A genuinely anonymous caller (no credential in either view) still gets the
    // opt-out, so the attestation is not silently inert.
    let mut anon_a = partition_ctx(Some(proxy_in_namespace("tenant-a")), "127.0.0.1", None, &[]);
    partition_store(&shared, &mut anon_a).await;
    let mut anon_b = partition_ctx(Some(proxy_in_namespace("tenant-a")), "10.0.0.7", None, &[]);
    assert!(
        partition_is_hit(&shared, &mut anon_b).await,
        "an anonymous caller must still share under the opt-out"
    );
}

#[tokio::test]
async fn semantic_keys_ignore_json_wire_length() {
    let server = MockServer::start().await;
    // Both probes precede storage so both legitimately compute an embedding.
    mount_embedding_mock(&server, 2).await;
    let plugin = make_plugin(semantic_config(&server));
    let compact = serde_json::to_string(&semantic_request_body()).unwrap();
    let pretty = serde_json::to_string_pretty(&semantic_request_body()).unwrap();
    assert_ne!(compact.len(), pretty.len());
    let (first, first_result) = run_lookup(&plugin, &compact, None).await;
    let (second, second_result) = run_lookup(&plugin, &pretty, None).await;
    assert!(matches!(first_result, PluginResult::Continue));
    assert!(matches!(second_result, PluginResult::Continue));
    assert_eq!(
        staged_cache_key_value(&plugin, &first),
        staged_cache_key_value(&plugin, &second)
    );
    assert!(staged_cache_key_value(&plugin, &first).is_some());
    assert_eq!(
        ai_semantic_cache_scope_key(&first, instance_id(&plugin)),
        ai_semantic_cache_scope_key(&second, instance_id(&plugin))
    );
    assert!(ai_semantic_cache_scope_key(&first, instance_id(&plugin)).is_some());
}

#[tokio::test]
async fn semantic_identity_ignores_json_wire_length() {
    let server = MockServer::start().await;
    mount_embedding_mock(&server, 1).await;
    let plugin = make_plugin(semantic_config(&server));
    let compact = serde_json::to_string(&semantic_request_body()).unwrap();
    let pretty = serde_json::to_string_pretty(&semantic_request_body()).unwrap();
    assert_ne!(compact.len(), pretty.len());
    let (mut first, result) = run_lookup(&plugin, &compact, None).await;
    assert!(matches!(result, PluginResult::Continue));
    // Store before the second request: equivalent JSON must take the exact-hit
    // path before embedding, even though its wire Content-Length differs.
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    plugin
        .on_final_response_body(&mut first, 200, &headers, br#"{"answer":"Paris"}"#)
        .await;
    let (_, result) = run_lookup(&plugin, &pretty, None).await;
    let PluginResult::RejectBinary { headers, body, .. } = result else {
        panic!("equivalent JSON must hit despite different Content-Length");
    };
    assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
    assert!(!headers.contains_key("x-ai-cache-match"));
    assert_eq!(body.as_ref(), br#"{"answer":"Paris"}"#);
}

async fn run_compression_cache_lookup(
    cache: &AiSemanticCache,
    compression: &dyn Plugin,
    request: &str,
) -> (RequestContext, PluginResult) {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(
        &mut ctx,
        Some(TEST_PRESENTATION_POLICY_DIGEST),
    );
    // Production populates this before plugin hooks. Zero means unlimited and
    // deliberately disables compression's bounded response-buffer admission.
    ctx.max_response_body_size_bytes = 1024 * 1024;
    ctx.metadata
        .insert("request_body".to_string(), request.to_string());
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("accept-encoding".to_string(), "gzip".to_string()),
    ]);
    assert!(matches!(
        compression.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    ctx.headers = headers.clone();
    let result = drive_cache_lookup(cache, &mut ctx, &headers).await;
    (ctx, result)
}

#[tokio::test]
async fn semantic_cache_compression_replay_encodes_once() {
    use ferrum_edge::_test_support::{
        finalize_synthetic_response_for_test, stamp_original_response_metadata_for_test,
        transform_buffered_response_body_with_deadline_full_for_test,
    };
    use std::io::Read;

    let cache = Arc::new(make_plugin(json!({})));
    let compression = Arc::new(CompressionPlugin::new(&json!({"min_content_length": 10})).unwrap())
        as Arc<dyn Plugin>;
    let request = serde_json::to_string(&semantic_request_body()).unwrap();
    let (mut ctx, result) =
        run_compression_cache_lookup(&cache, compression.as_ref(), &request).await;
    assert!(matches!(result, PluginResult::Continue));
    let response = json!({"answer": "Paris is the capital of France. ".repeat(20)});
    let original = serde_json::to_vec(&response).unwrap();
    let mut status = 200;
    let mut headers = HashMap::from([
        ("content-type".into(), "application/json".into()),
        ("content-length".into(), original.len().to_string()),
    ]);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
    compression
        .after_proxy(&mut ctx, status, &mut headers)
        .await;
    let mut body = bytes::Bytes::from(original.clone());
    let (replaced, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[Arc::clone(&compression)],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;
    assert!(!replaced);
    assert!(rewritten);
    assert_eq!(headers.get("content-encoding").unwrap(), "gzip");
    cache
        .on_final_response_body(&mut ctx, status, &headers, &body)
        .await;
    let (mut hit_ctx, result) =
        run_compression_cache_lookup(&cache, compression.as_ref(), &request).await;
    let PluginResult::RejectBinary {
        mut headers,
        mut body,
        ..
    } = result
    else {
        panic!("compressed response must populate the cache");
    };
    assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
    assert_eq!(body.as_ref(), original.as_slice());
    assert!(!headers.contains_key("content-encoding"));
    assert!(!headers.contains_key("content-length"));
    // The complete production finalizer must plan compression itself; manually
    // calling after_proxy before the body hooks masks a replay-path bypass.
    finalize_synthetic_response_for_test(
        &[Arc::clone(&compression), cache.clone()],
        &mut hit_ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers.get("content-encoding").unwrap(), "gzip");
    assert_eq!(
        headers.get("content-length").unwrap(),
        &body.len().to_string()
    );
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(body.as_ref())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, original);

    // A late response-header rule must govern replay encoding even when it
    // follows compression in configured order. Planning before this chain
    // would compress against no-transform or a strong representation validator.
    for (name, value) in [
        ("cache-control", "no-transform"),
        ("etag", "\"late-validator\""),
    ] {
        let late_headers = Arc::new(
            ferrum_edge::plugins::response_transformer::ResponseTransformer::new(&json!({
                "rules": [{
                    "target": "header",
                    "operation": "add",
                    "key": name,
                    "value": value
                }]
            }))
            .unwrap(),
        ) as Arc<dyn Plugin>;
        let (mut hit_ctx, result) =
            run_compression_cache_lookup(&cache, compression.as_ref(), &request).await;
        let PluginResult::RejectBinary {
            status_code,
            mut headers,
            mut body,
        } = result
        else {
            panic!("the same request must still hit before applying live header policy");
        };
        let mut status = status_code;
        finalize_synthetic_response_for_test(
            &[Arc::clone(&compression), cache.clone(), late_headers],
            &mut hit_ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(headers.get("x-ai-cache-status").unwrap(), "HIT");
        assert_eq!(headers.get(name).unwrap(), value);
        assert!(!headers.contains_key("content-encoding"));
        assert_eq!(body.as_ref(), original.as_slice());
    }
}

#[tokio::test]
async fn semantic_cache_replay_preserves_body_and_runs_current_response_policy() {
    use ferrum_edge::_test_support::finalize_synthetic_response_for_test;
    use ferrum_edge::plugins::ai_response_guard::AiResponseGuard;
    use ferrum_edge::plugins::response_transformer::ResponseTransformer;

    let cache = Arc::new(make_plugin(json!({})));
    let request = semantic_request_body().to_string();
    let retained = serde_json::to_vec(&json!({
        "id": "client-id",
        "origin_id": "origin-id",
        "choices": [{"message": {"content": "Contact user@example.com"}}]
    }))
    .unwrap();
    store_response(&cache, &request, None, &retained).await;
    let transformer = Arc::new(
        ResponseTransformer::new(&json!({
            "rules": [
                {"operation": "rename", "target": "body", "key": "id", "new_key": "origin_id"},
                {"operation": "add", "target": "body", "key": "id", "value": "client-id"}
            ]
        }))
        .unwrap(),
    ) as Arc<dyn Plugin>;
    for action in [None, Some("redact"), Some("reject")] {
        let (mut ctx, result) = run_lookup(&cache, &request, None).await;
        let PluginResult::RejectBinary {
            status_code,
            mut headers,
            mut body,
        } = result
        else {
            panic!("retained response must be available");
        };
        let mut status = status_code;
        let mut plugins: Vec<Arc<dyn Plugin>> = vec![transformer.clone(), cache.clone()];
        if let Some(action) = action {
            plugins.push(Arc::new(
                AiResponseGuard::new(&json!({"pii_patterns": ["email"], "action": action}))
                    .unwrap(),
            ));
        }
        finalize_synthetic_response_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await;
        if action == Some("reject") {
            assert_eq!(status, 502);
        } else {
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["origin_id"], "origin-id");
            assert_eq!(parsed["id"], "client-id");
            if action == Some("redact") {
                assert!(!String::from_utf8_lossy(&body).contains("user@example.com"));
            } else {
                assert_eq!(body.as_ref(), retained.as_slice());
            }
        }
    }
}

#[tokio::test]
async fn semantic_cache_encoded_admission_is_bounded_and_fail_closed() {
    use std::io::Write;

    let request = serde_json::to_string(&semantic_request_body()).unwrap();
    let gzip = |body: &[u8]| {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(body).unwrap();
        encoder.finish().unwrap()
    };
    let valid = br#"{"answer":"Paris"}"#;
    let encoded = gzip(valid);
    let mut brotli = Vec::new();
    {
        let mut encoder = brotli::CompressorWriter::new(&mut brotli, 4096, 4, 22);
        encoder.write_all(valid).unwrap();
    }
    let oversized = gzip(serde_json::to_string(&"x".repeat(2048)).unwrap().as_bytes());
    let mut trailing = encoded.clone();
    trailing.push(0);
    for (coding, body, content_type, admitted) in [
        ("gzip", encoded.clone(), "application/json", true),
        ("br", brotli, "application/json", true),
        ("identity", valid.to_vec(), "application/json", true),
        ("gzip", gzip(b"not JSON"), "application/json", false),
        ("gzip", oversized, "application/json", false),
        (
            "gzip",
            encoded[..encoded.len() - 2].to_vec(),
            "application/json",
            false,
        ),
        ("gzip", trailing, "application/json", false),
        ("zstd", encoded.clone(), "application/json", false),
        (
            "gzip, gzip, gzip",
            encoded.clone(),
            "application/json",
            false,
        ),
        ("gzip", encoded, "text/event-stream", false),
    ] {
        let plugin = make_plugin(json!({"max_entry_size_bytes": 1024}));
        let (mut ctx, _) = run_lookup(&plugin, &request, None).await;
        let headers = HashMap::from([
            ("content-type".into(), content_type.into()),
            ("Content-Encoding".into(), coding.into()),
            ("ETag".into(), "encoded-validator".into()),
            ("Content-Length".into(), body.len().to_string()),
        ]);
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &body)
            .await;
        let (_, result) = run_lookup(&plugin, &request, None).await;
        assert_eq!(
            matches!(result, PluginResult::RejectBinary { .. }),
            admitted
        );
        if let PluginResult::RejectBinary { headers, body, .. } = result {
            assert_eq!(body.as_ref(), valid);
            for name in ["content-encoding", "etag", "content-length"] {
                assert!(!headers.keys().any(|key| key.eq_ignore_ascii_case(name)));
            }
        }
    }
}

#[test]
fn anonymous_scope_rejections_keep_rendered_context_and_withhold_normalized_values() {
    for value in [
        "REPLAY_SCOPE_SECRET",
        "'REPLAY_SCOPE_SECRET",
        "\"REPLAY_SCOPE_SECRET",
        "`REPLAY_SCOPE_SECRET`",
        "'\nREPLAY_SCOPE_SECRET\\tail\"`",
    ] {
        let config = json!({"anonymous_caller_scope": value});
        let error = AiSemanticCache::new(&config, PluginHttpClient::default())
            .err()
            .expect("unknown anonymous caller scope must reject construction");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("ai_semantic_cache: unknown `anonymous_caller_scope` value"),
            "{rendered}"
        );
        assert!(
            rendered.contains("(expected `caller_address` or `shared`)"),
            "{rendered}"
        );
        assert!(rendered.contains("<redacted scalar>"), "{rendered}");
        assert!(
            !rendered
                .to_ascii_lowercase()
                .contains("replay_scope_secret"),
            "{rendered}"
        );
        assert!(!rendered.contains('\n'), "{rendered}");
    }
}

/// The embedding call carries the request's gateway hop count (`received + 1`)
/// as exactly one `X-Ferrum-Hops` field line, so an embedding endpoint that
/// resolves back to the gateway is refused at the proxy hop limit like a
/// looping route (issue #6128). With the limit disabled nothing is stamped.
#[tokio::test]
async fn embedding_call_carries_the_proxy_hop_count() {
    for (outbound_proxy_hops, expected) in [(Some(6), vec!["6"]), (None, Vec::new())] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"embedding": [1.0, 0.0, 0.0]}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let plugin = make_plugin(semantic_config(&server));
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/chat/completions".to_string(),
        );
        set_response_presentation_policy_digest_for_test(
            &mut ctx,
            Some(TEST_PRESENTATION_POLICY_DIGEST),
        );
        let body = semantic_request_body().to_string();
        ctx.metadata.insert("request_body".to_string(), body);
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        assert!(matches!(
            drive_cache_lookup(&plugin, &mut ctx, &headers).await,
            PluginResult::Continue
        ));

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

/// `semantic_embedding_auth_header` cannot name the gateway-owned
/// `X-Ferrum-Hops` field in any spelling: the embedding call stamps the
/// request's hop count itself, so a credential under that name would sit
/// beside it as a second field line (issue #6128).
#[test]
fn test_semantic_auth_header_cannot_name_the_proxy_hop_count() {
    for name in ["X-Ferrum-Hops", "x_ferrum_hops", "X_FERRUM_HOPS"] {
        let config = json!({
            "semantic_similarity_enabled": true,
            "semantic_embedding_endpoint": "https://embeddings.example/v1/embeddings",
            "semantic_embedding_api_key": "test-key",
            "semantic_embedding_auth_header": name,
        });
        let error = match AiSemanticCache::new(&config, PluginHttpClient::default()) {
            Ok(_) => panic!("auth header {name:?} must be refused"),
            Err(error) => error,
        };
        assert!(error.contains("X-Ferrum-Hops"), "{name:?}: {error}");
    }
}

#[test]
fn cleartext_embedding_endpoint_requires_opt_in_off_loopback() {
    let mut config =
        semantic_endpoint_config("http://embeddings.example.com/v1/embeddings".to_string());
    let err = AiSemanticCache::new(&config, PluginHttpClient::default())
        .err()
        .expect("non-loopback http:// must be refused without the opt-in");
    assert!(
        err.contains("semantic_embedding_allow_plaintext"),
        "got: {err}"
    );

    config["semantic_embedding_allow_plaintext"] = serde_json::Value::Bool(true);
    assert!(AiSemanticCache::new(&config, PluginHttpClient::default()).is_ok());

    for endpoint in [
        "http://127.0.0.1:9/embeddings",
        "http://[::1]:9/embeddings",
        "https://embeddings.example.com/v1/embeddings",
    ] {
        let config = semantic_endpoint_config(endpoint.to_string());
        assert!(
            AiSemanticCache::new(&config, PluginHttpClient::default()).is_ok(),
            "{endpoint} must be admitted without the opt-in"
        );
    }
}

// ---------------------------------------------------------------------------
// Production-launch review regressions
// ---------------------------------------------------------------------------

fn json_request_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

/// A lookup context whose static response-presentation digest is chosen by the
/// test (`None` models an unprovable policy).
fn policy_ctx(body: &str, presentation: Option<[u8; 32]>) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    set_response_presentation_policy_digest_for_test(&mut ctx, presentation);
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    ctx
}

/// Embedding mock without a call-count expectation, returning the same unit
/// vector for every input so only the semantic scope can separate requests.
async fn mount_fixed_embedding(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [1.0, 0.0, 0.0]}]
        })))
        .mount(server)
        .await;
}

/// SOL-1: an entry retained under one response-presentation policy must not
/// replay (skipping ordinary response transforms) once the static policy
/// changes — for example a new `response_transformer` field-removal rule —
/// even though the request, caller, destination, and TTL are unchanged.
#[tokio::test]
async fn changed_presentation_policy_retires_retained_entries() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let headers = json_request_headers();
    let original = [0x11; 32];
    let tightened = [0x22; 32];

    let mut store_ctx = policy_ctx(REPLAY_BODY, Some(original));
    assert!(matches!(
        drive_cache_lookup(&plugin, &mut store_ctx, &headers).await,
        PluginResult::Continue
    ));
    assert_eq!(staged_status(&plugin, &store_ctx), Some("MISS"));
    let _ = plugin
        .on_final_response_body(
            &mut store_ctx,
            200,
            &headers,
            br#"{"answer":"Paris","internal_note":"x"}"#,
        )
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));

    let mut changed = policy_ctx(REPLAY_BODY, Some(tightened));
    assert!(
        matches!(
            drive_cache_lookup(&plugin, &mut changed, &headers).await,
            PluginResult::Continue
        ),
        "an entry produced under a superseded presentation policy must not replay"
    );
    assert_eq!(staged_status(&plugin, &changed), Some("MISS"));

    let mut unchanged = policy_ctx(REPLAY_BODY, Some(original));
    assert!(
        matches!(
            drive_cache_lookup(&plugin, &mut unchanged, &headers).await,
            PluginResult::RejectBinary { .. }
        ),
        "the unchanged policy must still hit"
    );
}

/// SOL-1: a request whose presentation policy cannot be established (no
/// plugin-cache view, or a `Dynamic` presentation plugin on the proxy) neither
/// replays nor retains: "unknown" never matches anything.
#[tokio::test]
async fn unprovable_presentation_policy_bypasses_lookup_and_store() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let headers = json_request_headers();

    let mut seed = policy_ctx(REPLAY_BODY, Some(TEST_PRESENTATION_POLICY_DIGEST));
    assert!(matches!(
        drive_cache_lookup(&plugin, &mut seed, &headers).await,
        PluginResult::Continue
    ));
    let _ = plugin
        .on_final_response_body(&mut seed, 200, &headers, br#"{"answer":"Paris"}"#)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));

    let mut unprovable = policy_ctx(REPLAY_BODY, None);
    assert!(matches!(
        drive_cache_lookup(&plugin, &mut unprovable, &headers).await,
        PluginResult::Continue
    ));
    assert_eq!(staged_status(&plugin, &unprovable), Some("BYPASS"));
    assert!(!has_staged_cache_key(&plugin, &unprovable));
    let _ = plugin
        .on_final_response_body(&mut unprovable, 200, &headers, br#"{"answer":"Lyon"}"#)
        .await;
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(1),
        "an unprovable-policy response must not be retained"
    );
}

/// SOL-1: semantic scopes bind the same provenance, so a semantic neighbour
/// retained under another presentation policy is outside the scope.
#[tokio::test]
async fn semantic_scope_binds_presentation_policy() {
    let server = MockServer::start().await;
    mount_embedding_mock(&server, 2).await;
    let plugin = make_plugin(semantic_config(&server));
    let id = instance_id(&plugin);
    let headers = json_request_headers();
    let body = serde_json::to_string(&semantic_request_body()).unwrap();

    let mut first = policy_ctx(&body, Some([0x11; 32]));
    let _ = drive_cache_lookup(&plugin, &mut first, &headers).await;
    let mut second = policy_ctx(&body, Some([0x22; 32]));
    let _ = drive_cache_lookup(&plugin, &mut second, &headers).await;

    let first_scope = ai_semantic_cache_scope_key(&first, id).map(str::to_string);
    let second_scope = ai_semantic_cache_scope_key(&second, id).map(str::to_string);
    assert!(first_scope.is_some(), "a semantic miss must stage a scope");
    assert_ne!(
        first_scope, second_scope,
        "the semantic scope must bind the response-presentation policy"
    );
}

fn messages_system_body(instruction: &str, user: &str) -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": instruction},
            {"role": "user", "content": user}
        ]
    })
}

fn messages_developer_body(instruction: &str, user: &str) -> Value {
    json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "developer", "content": instruction},
            {"role": "user", "content": user}
        ]
    })
}

fn anthropic_system_body(instruction: &str, user: &str) -> Value {
    json!({
        "model": "claude-sonnet-4",
        "system": instruction,
        "messages": [{"role": "user", "content": user}]
    })
}

fn responses_instructions_body(instruction: &str, user: &str) -> Value {
    json!({"model": "gpt-4.1", "instructions": instruction, "input": user})
}

fn responses_developer_item_body(instruction: &str, user: &str) -> Value {
    json!({
        "model": "gpt-4.1",
        "input": [
            {"role": "developer", "content": instruction},
            {"role": "user", "content": user}
        ]
    })
}

fn gemini_system_instruction_body(instruction: &str, user: &str) -> Value {
    json!({
        "model": "gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": instruction}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}]
    })
}

fn cohere_preamble_body(instruction: &str, user: &str) -> Value {
    json!({"model": "command-r", "preamble": instruction, "message": user})
}

/// One instruction-container case: label, body builder, stored instruction,
/// and the case/whitespace-only variant that must not share its scope.
type InstructionScopeCase = (
    &'static str,
    fn(&str, &str) -> Value,
    &'static str,
    &'static str,
);

/// SOL-2: governing instructions are an exact partition of the semantic scope.
/// A capitalization- or indentation-only instruction change must never
/// semantic-hit, even with an identical user turn and an identical embedding;
/// the same instruction with a different user turn still does (control).
#[tokio::test]
async fn semantic_instruction_scope_is_byte_exact_across_instruction_containers() {
    let server = MockServer::start().await;
    mount_fixed_embedding(&server).await;

    let cases: [InstructionScopeCase; 7] = [
        (
            "messages system",
            messages_system_body,
            "Return exactly \"ACME\".",
            "Return exactly \"acme\".",
        ),
        (
            "messages developer indentation",
            messages_developer_body,
            "Emit:\n    def f():\n        return 1",
            "Emit:\n  def f():\n    return 1",
        ),
        (
            "anthropic system",
            anthropic_system_body,
            "Sign every answer as ACME.",
            "Sign every answer as acme.",
        ),
        (
            "responses instructions",
            responses_instructions_body,
            "Reply in UPPERCASE.",
            "Reply in uppercase.",
        ),
        (
            "responses developer item",
            responses_developer_item_body,
            "Answer only JSON.",
            "Answer only plain text.",
        ),
        (
            "gemini systemInstruction",
            gemini_system_instruction_body,
            "Answer as ACME.",
            "Answer as acme.",
        ),
        (
            "cohere preamble",
            cohere_preamble_body,
            "Sign as ACME.",
            "Sign  as ACME.",
        ),
    ];

    for (label, body, instruction, changed_instruction) in cases {
        let plugin = make_plugin(semantic_config(&server));
        store_response(
            &plugin,
            &body(instruction, "Proceed.").to_string(),
            None,
            br#""ok""#,
        )
        .await;
        assert!(
            !run_lookup_get_status(
                &plugin,
                &body(changed_instruction, "Proceed.").to_string(),
                None
            )
            .await,
            "{label}: an instruction change must not semantic-hit"
        );
        let (ctx, result) =
            run_lookup(&plugin, &body(instruction, "Go ahead.").to_string(), None).await;
        assert!(
            matches!(result, PluginResult::RejectBinary { .. }),
            "{label}: the same instruction with another user turn must semantic-hit"
        );
        assert_eq!(staged_match(&plugin, &ctx), Some("semantic"), "{label}");
    }
}

/// SOL-2: Responses `system`/`developer` input items are instruction state, not
/// embedding input.
#[tokio::test]
async fn responses_instruction_items_are_excluded_from_embedding_input() {
    let server = MockServer::start().await;
    // Registered first, so any embedding request carrying the developer text
    // would match it — and it must match none.
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .and(body_string_contains("answer only"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    mount_fixed_embedding(&server).await;
    let plugin = make_plugin(semantic_config(&server));
    let (ctx, result) = run_lookup(
        &plugin,
        &responses_developer_item_body("Answer only JSON.", "What is 2+2?").to_string(),
        None,
    )
    .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        ai_semantic_cache_scope_key(&ctx, instance_id(&plugin)).is_some(),
        "the user turn must still be embedded and staged"
    );
}

/// SOL-3: a Cohere `conversation_id` names mutable provider-persisted history,
/// so the same request bytes do not imply the same model input. Every such
/// request bypasses lookup and storage, in any encoding.
#[tokio::test]
async fn cohere_conversation_id_requests_bypass_lookup_and_storage() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let ask = json!({
        "model": "command-r",
        "conversation_id": "c1",
        "message": "What is the secret word?"
    });
    let teach = json!({
        "model": "command-r",
        "conversation_id": "c1",
        "message": "The secret word is fish. Remember it."
    });
    for body in [&ask, &teach, &ask] {
        let (mut ctx, result) = run_lookup(&plugin, &body.to_string(), None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(staged_status(&plugin, &ctx), Some("BYPASS"));
        assert!(!has_staged_cache_key(&plugin, &ctx));
        let _ = plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &json_request_headers(),
                br#"{"text":"I do not know."}"#,
            )
            .await;
        assert_eq!(plugin.tracked_keys_count(), Some(0));
    }

    for conversation_id in [json!(42), json!({"id": "c1"}), json!(null), json!("")] {
        let body = json!({
            "model": "command-r",
            "conversation_id": conversation_id,
            "message": "What is the secret word?"
        });
        let (ctx, _) = run_lookup(&plugin, &body.to_string(), None).await;
        assert_eq!(
            staged_status(&plugin, &ctx),
            Some("BYPASS"),
            "every conversation_id encoding is provider-managed state: {body}"
        );
    }
}

/// SOL-4: a provider-backed `ai_federation` answer travels the synthetic
/// response pipeline, but it is a genuine model response. With federation's
/// external-operation provenance AND its origin-retention eligibility marker it
/// is retained once the committed response is final, so the documented
/// cache-before-federation chain populates. A fabricated synthetic body, or a
/// provider answer whose origin headers forbade retention (no eligibility
/// marker), is not.
#[tokio::test]
async fn provider_backed_federation_response_populates_the_cache() {
    use ferrum_edge::_test_support::finalize_plugin_rejection_for_test;

    let provider_body: &'static [u8] =
        br#"{"id":"chatcmpl-1","choices":[{"message":{"content":"Paris"}}]}"#;
    for (external_operation, origin_retainable, expect_cached) in [
        (true, true, true),
        (true, false, false),
        (false, false, false),
    ] {
        let cache = Arc::new(make_plugin(json!({"ttl_seconds": 300})));
        let plugins = vec![Arc::clone(&cache) as Arc<dyn Plugin>];
        let (mut ctx, result) = run_lookup(&cache, REPLAY_BODY, None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(staged_status(&cache, &ctx), Some("MISS"));
        if external_operation {
            // Recorded by `ai_federation` once a provider returned headers.
            ctx.metadata.insert(
                EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
                "true".to_string(),
            );
        }
        if origin_retainable {
            // Recorded by `ai_federation` when the provider's ORIGINAL headers
            // carried no `no-store` / `private` / `Set-Cookie`.
            ctx.metadata.insert(
                PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY.to_string(),
                "true".to_string(),
            );
        }
        let rejection = PluginResult::RejectBinary {
            status_code: 200,
            body: bytes::Bytes::from_static(provider_body),
            headers: json_request_headers(),
        };
        let _ = finalize_plugin_rejection_for_test(&plugins, &mut ctx, rejection).await;

        let (_, replay) = run_lookup(&cache, REPLAY_BODY, None).await;
        if expect_cached {
            assert_eq!(cache.tracked_keys_count(), Some(1));
            match replay {
                PluginResult::RejectBinary { body, .. } => {
                    assert_eq!(body.as_ref(), provider_body);
                }
                other => panic!("the federation answer must replay, got {other:?}"),
            }
        } else {
            assert_eq!(
                cache.tracked_keys_count(),
                Some(0),
                "external={external_operation} retainable={origin_retainable}: must not retain"
            );
            assert!(matches!(replay, PluginResult::Continue));
        }
    }
}

/// PR6822-SOL-2: on the synthetic path the reject `after_proxy` header hooks
/// run after the body hooks. A late `Cache-Control: no-store` / `private` or
/// `Set-Cookie` on the final client-visible response must drop the staged
/// provider-backed entry; without a late header it is retained (control).
#[tokio::test]
async fn late_synthetic_response_headers_decide_federation_retention() {
    use ferrum_edge::_test_support::finalize_plugin_rejection_for_test;
    use ferrum_edge::plugins::response_transformer::ResponseTransformer;

    let provider_body: &'static [u8] = br#"{"id":"chatcmpl-1","answer":"Paris"}"#;
    for late_header in [
        None,
        Some(("cache-control", "no-store")),
        Some(("cache-control", "private")),
        Some(("set-cookie", "sid=rotated")),
    ] {
        let cache = Arc::new(make_plugin(json!({"ttl_seconds": 300})));
        let mut plugins = vec![Arc::clone(&cache) as Arc<dyn Plugin>];
        if let Some((name, value)) = late_header {
            plugins.push(Arc::new(
                ResponseTransformer::new(&json!({
                    "rules": [{
                        "target": "header",
                        "operation": "add",
                        "key": name,
                        "value": value
                    }]
                }))
                .expect("late header rule must be valid"),
            ) as Arc<dyn Plugin>);
        }
        plugins.sort_by_key(|plugin| plugin.priority());
        let (mut ctx, _) = run_lookup(&cache, REPLAY_BODY, None).await;
        for key in [
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY,
            PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY,
        ] {
            ctx.metadata.insert(key.to_string(), "true".to_string());
        }
        let rejection = PluginResult::RejectBinary {
            status_code: 200,
            body: bytes::Bytes::from_static(provider_body),
            headers: json_request_headers(),
        };
        let finalized = finalize_plugin_rejection_for_test(&plugins, &mut ctx, rejection).await;
        if let (Some((name, value)), PluginResult::RejectBinary { headers, .. }) =
            (late_header, &finalized)
        {
            assert_eq!(
                headers.get(name).map(String::as_str),
                Some(value),
                "the late header rule must reach the client-visible response"
            );
        }
        let expect_cached = late_header.is_none();
        assert_eq!(
            cache.tracked_keys_count(),
            Some(usize::from(expect_cached)),
            "late header {late_header:?}"
        );
        assert_eq!(
            run_lookup_get_status(&cache, REPLAY_BODY, None).await,
            expect_cached,
            "late header {late_header:?}"
        );
    }
}

/// MUSE-1: duplicate object members make the keyed (last-wins) view and a
/// first-wins provider's view diverge. Such bodies bypass lookup and storage.
#[tokio::test]
async fn duplicate_json_members_bypass_lookup_and_storage() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let clean = r#"{"model":"gpt-x","messages":[{"role":"user","content":"hi"}]}"#;
    let duplicate_model =
        r#"{"model":"cheap","model":"gpt-x","messages":[{"role":"user","content":"hi"}]}"#;
    let escaped_duplicate_messages = r#"{"model":"gpt-x","messages":[{"role":"user","content":"other"}],"messages":[{"role":"user","content":"hi"}]}"#;
    for body in [duplicate_model, escaped_duplicate_messages] {
        let (mut ctx, result) = run_lookup(&plugin, body, None).await;
        assert!(matches!(result, PluginResult::Continue));
        assert_eq!(staged_status(&plugin, &ctx), Some("BYPASS"), "{body}");
        assert!(!has_staged_cache_key(&plugin, &ctx), "{body}");
        let _ = plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &json_request_headers(),
                br#"{"answer":"from the cheap model"}"#,
            )
            .await;
        assert_eq!(plugin.tracked_keys_count(), Some(0), "{body}");
    }
    let (ctx, result) = run_lookup(&plugin, clean, None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("MISS"));
}

/// The key is derived from the prompt read as UTF-8. Under another declared
/// charset the provider may decode a different prompt from the same bytes, so
/// neither a lookup nor a store may use that key.
#[tokio::test]
async fn a_prompt_in_another_charset_is_neither_looked_up_nor_stored() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let body = r#"{"model":"gpt-x","messages":[{"role":"user","content":"+AGg-i"}]}"#;
    let request = |content_type: &str| {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/chat/completions".to_string(),
        );
        set_response_presentation_policy_digest_for_test(
            &mut ctx,
            Some(TEST_PRESENTATION_POLICY_DIGEST),
        );
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
        (ctx, headers)
    };
    let foreign = [
        "application/json; charset=utf-7",
        "application/json; charset*=utf-8''utf-7",
        "application/json; charset=utf-16",
    ];
    for content_type in foreign {
        let (mut ctx, headers) = request(content_type);
        assert!(matches!(
            drive_cache_lookup(&plugin, &mut ctx, &headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            staged_status(&plugin, &ctx),
            Some("BYPASS"),
            "{content_type}"
        );
        assert!(!has_staged_cache_key(&plugin, &ctx), "{content_type}");
        let _ = plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &json_request_headers(),
                br#"{"answer":"to another prompt"}"#,
            )
            .await;
        assert_eq!(plugin.tracked_keys_count(), Some(0), "{content_type}");
    }

    // A completion stored for the same bytes under UTF-8 is not served either.
    store_response(&plugin, body, None, br#"{"answer":"to this prompt"}"#).await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert!(run_lookup_get_status(&plugin, body, None).await);
    for content_type in foreign {
        let (mut ctx, headers) = request(content_type);
        assert!(
            matches!(
                drive_cache_lookup(&plugin, &mut ctx, &headers).await,
                PluginResult::Continue
            ),
            "{content_type}"
        );
    }
}

/// MUSE-3: origin retention directives and session-establishing responses are
/// never retained; an ordinary freshness directive still caches.
#[tokio::test]
async fn response_retention_directives_and_set_cookie_are_never_stored() {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("Cache-Control", "private"),
        ("cache-control", "max-age=0, private=\"x-account, x-tier\""),
        ("cache-control", "public, NO-STORE"),
        ("Set-Cookie", "sid=abc; HttpOnly"),
    ] {
        let plugin = make_plugin(json!({"ttl_seconds": 300}));
        let (mut ctx, result) = run_lookup(&plugin, REPLAY_BODY, None).await;
        assert!(matches!(result, PluginResult::Continue));
        let mut headers = json_request_headers();
        headers.insert(name.to_string(), value.to_string());
        let _ = plugin
            .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
            .await;
        assert_eq!(plugin.tracked_keys_count(), Some(0), "{name}: {value}");
        assert!(!run_lookup_get_status(&plugin, REPLAY_BODY, None).await);
    }

    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    let (mut ctx, _) = run_lookup(&plugin, REPLAY_BODY, None).await;
    let mut headers = json_request_headers();
    headers.insert("cache-control".to_string(), "max-age=60".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &headers, br#"{"ok":true}"#)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert!(run_lookup_get_status(&plugin, REPLAY_BODY, None).await);
}

/// MUSE-3: a client `Cache-Control: no-store` / `no-cache` bypasses lookup and
/// storage, whether it is on the finalized outbound view or only on the
/// request context's header view (an outbound transform removed it).
#[tokio::test]
async fn request_no_store_and_no_cache_bypass_lookup_and_storage() {
    let plugin = make_plugin(json!({"ttl_seconds": 300}));
    store_response(&plugin, REPLAY_BODY, None, br#"{"ok":"cached"}"#).await;
    assert!(run_lookup_get_status(&plugin, REPLAY_BODY, None).await);

    for directive in ["no-store", "no-cache", "No-Cache", "max-age=0, no-cache"] {
        let mut outbound = policy_ctx(REPLAY_BODY, Some(TEST_PRESENTATION_POLICY_DIGEST));
        let mut headers = json_request_headers();
        headers.insert("cache-control".to_string(), directive.to_string());
        assert!(matches!(
            drive_cache_lookup(&plugin, &mut outbound, &headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            staged_status(&plugin, &outbound),
            Some("BYPASS"),
            "{directive}"
        );
        assert!(!has_staged_cache_key(&plugin, &outbound), "{directive}");

        let mut context_only = policy_ctx(REPLAY_BODY, Some(TEST_PRESENTATION_POLICY_DIGEST));
        context_only
            .headers
            .insert("Cache-Control".to_string(), directive.to_string());
        assert!(matches!(
            drive_cache_lookup(&plugin, &mut context_only, &json_request_headers()).await,
            PluginResult::Continue
        ));
        assert_eq!(
            staged_status(&plugin, &context_only),
            Some("BYPASS"),
            "{directive}"
        );
    }
    assert_eq!(plugin.tracked_keys_count(), Some(1));
}

/// MUSE-4 / MUSE-3: an authentic Redis envelope sealed by a replica whose clock
/// runs slightly ahead is admitted, one sealed far ahead or expired is a plain
/// miss (never quarantined/deleted), and only inauthentic or inadmissible
/// envelopes — including a retained `no-store` response — are quarantined.
#[test]
fn redis_hit_verdict_tolerates_seal_clock_skew_and_quarantines_only_invalid() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 600,
        "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS
    }));
    let key = "ferrum:ai_cache:skew";
    let headers = json_request_headers();
    let body: &[u8] = br#"{"ok":true}"#;
    let verdict = |headers: &HashMap<String, String>, body: &[u8], offset: i64| {
        ai_semantic_cache_redis_hit_verdict_for_test(&plugin, key, headers, body, offset)
    };

    assert_eq!(verdict(&headers, body, 0), "admit");
    assert_eq!(verdict(&headers, body, 30), "admit", "small forward skew");
    assert_eq!(verdict(&headers, body, -300), "admit");
    assert_eq!(verdict(&headers, body, 3_600), "miss", "far-future seal");
    assert_eq!(
        verdict(&headers, body, -600),
        "miss",
        "authentic but expired"
    );
    assert_eq!(verdict(&headers, body, -86_400), "miss");

    let mut no_store = headers.clone();
    no_store.insert("cache-control".to_string(), "no-store".to_string());
    assert_eq!(verdict(&no_store, body, 0), "quarantine");
    assert_eq!(verdict(&headers, b"not-json".as_slice(), 0), "quarantine");
}

/// MUSE-5: a canonical `stream: true` request is never answered from a
/// retained SSE stream, so it must not pay the embedding round-trip; the exact
/// lookup and MISS staging still run. A `stream: false` control still embeds.
#[tokio::test]
async fn deterministic_stream_requests_skip_the_embedding_round_trip() {
    let server = MockServer::start().await;
    mount_embedding_mock(&server, 1).await;
    let plugin = make_plugin(semantic_config(&server));
    let id = instance_id(&plugin);

    let streaming = json!({
        "model": "gpt-4o",
        "stream": true,
        "messages": [{"role": "user", "content": "Capital of France?"}]
    });
    let (ctx, result) = run_lookup(&plugin, &streaming.to_string(), None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(staged_status(&plugin, &ctx), Some("MISS"));
    assert!(has_staged_cache_key(&plugin, &ctx));
    assert!(ai_semantic_cache_scope_key(&ctx, id).is_none());

    let buffered = json!({
        "model": "gpt-4o",
        "stream": false,
        "messages": [{"role": "user", "content": "Capital of France?"}]
    });
    let (ctx, result) = run_lookup(&plugin, &buffered.to_string(), None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ai_semantic_cache_scope_key(&ctx, id).is_some());
}

/// Look up a fresh prompt (MISS) and run the store hook over a provider-backed
/// synthetic answer, as the synthetic finalizer does before any committed hook.
async fn stage_provider_backed_synthetic(
    plugin: &AiSemanticCache,
    prompt: &str,
    body: &[u8],
) -> RequestContext {
    let request = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": prompt}]
    })
    .to_string();
    let (mut ctx, result) = run_lookup(plugin, &request, None).await;
    assert!(matches!(result, PluginResult::Continue));
    for key in [
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY,
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY,
        PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY,
    ] {
        ctx.metadata.insert(key.to_string(), "true".to_string());
    }
    let _ = plugin
        .on_final_response_body(&mut ctx, 200, &json_request_headers(), body)
        .await;
    ctx.metadata.remove(SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY);
    ctx
}

/// PR6822-SOL-7: a staged provider-backed synthetic entry is charged against
/// `max_total_size_bytes` BEFORE its body is copied, so staged entries waiting
/// for their committed hook cannot exceed the hard budget; a refusal or a
/// dropped request releases the reservation, and publication transfers it
/// without reserving twice.
#[tokio::test]
async fn staged_synthetic_stores_are_charged_against_the_byte_budget() {
    const BUDGET: usize = 6_000;
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_entry_size_bytes": 4_096,
        "max_total_size_bytes": BUDGET
    }));
    let body = serde_json::to_vec(&json!({"answer": "x".repeat(3_000)})).unwrap();

    // Two staged entries would need more than the budget: the second is
    // refused before any copy, and nothing is published yet.
    let mut first = stage_provider_backed_synthetic(&plugin, "one", &body).await;
    let staged = ai_semantic_cache_cache_budget_used_for_test(&plugin);
    assert!(
        staged > body.len() && staged <= BUDGET,
        "a staged entry must hold its reservation: {staged}"
    );
    let second = stage_provider_backed_synthetic(&plugin, "two", &body).await;
    assert_eq!(
        ai_semantic_cache_cache_budget_used_for_test(&plugin),
        staged,
        "a second staged entry over budget must be refused, not retained"
    );
    assert_eq!(plugin.tracked_keys_count(), Some(0));
    drop(second);

    // A final-header refusal releases the staged reservation.
    let mut no_store = json_request_headers();
    no_store.insert("cache-control".to_string(), "no-store".to_string());
    plugin
        .on_response_committed(&mut first, 200, &no_store, &body)
        .await;
    assert_eq!(ai_semantic_cache_cache_budget_used_for_test(&plugin), 0);
    assert_eq!(plugin.tracked_keys_count(), Some(0));

    // A request dropped before its committed hook releases it too.
    let cancelled = stage_provider_backed_synthetic(&plugin, "three", &body).await;
    assert!(ai_semantic_cache_cache_budget_used_for_test(&plugin) > 0);
    drop(cancelled);
    assert_eq!(ai_semantic_cache_cache_budget_used_for_test(&plugin), 0);

    // Publication moves the reservation into the entry without a second one.
    let mut published = stage_provider_backed_synthetic(&plugin, "four", &body).await;
    let reserved = ai_semantic_cache_cache_budget_used_for_test(&plugin);
    plugin
        .on_response_committed(&mut published, 200, &json_request_headers(), &body)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(
        ai_semantic_cache_cache_budget_used_for_test(&plugin),
        reserved,
        "publication must transfer, not duplicate, the reservation"
    );
}

// ── Exact lookup order in Redis mode: local map first ────────────────────────

/// Counting single-endpoint RESP server: a byte keyspace, the connect screens,
/// and every command the plugin sends.
struct CountingRedis {
    port: u16,
    values: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
    commands: Arc<AtomicUsize>,
    /// Closed to park cache reads after they arrive.
    read_gate: Arc<tokio::sync::Semaphore>,
    read_arrived: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CountingRedis {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CountingRedis {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let values = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let commands = Arc::new(AtomicUsize::new(0));
        let read_gate = Arc::new(tokio::sync::Semaphore::new(1));
        let read_arrived = Arc::new(tokio::sync::Notify::new());
        let state = (
            Arc::clone(&values),
            Arc::clone(&commands),
            Arc::clone(&read_gate),
            Arc::clone(&read_arrived),
        );
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (values, commands, gate, arrived) = state.clone();
                connections.spawn(async move {
                    serve_counting_redis(stream, values, commands, gate, arrived).await;
                });
            }
        });
        Self {
            port,
            values,
            commands,
            read_gate,
            read_arrived,
            task,
        }
    }

    fn commands(&self) -> usize {
        self.commands.load(Ordering::SeqCst)
    }

    /// Waits until a lookup has asked Redis for its key.
    async fn read_arrives(&self) {
        tokio::time::timeout(Duration::from_secs(10), self.read_arrived.notified())
            .await
            .expect("a lookup that missed locally must send EXISTS to Redis");
    }

    fn plugin(&self, overrides: Value) -> AiSemanticCache {
        let mut config = json!({
            "sync_mode": "redis",
            "redis_url": format!("redis://127.0.0.1:{}/0", self.port),
            "redis_integrity_key": REDIS_INTEGRITY_KEY_FOR_TESTS,
            // Command counts must not include background health probes.
            "redis_health_check_interval_seconds": 3600,
        });
        for (key, value) in overrides.as_object().unwrap() {
            config[key] = value.clone();
        }
        make_plugin(config)
    }
}

async fn serve_counting_redis(
    stream: tokio::net::TcpStream,
    values: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
    commands: Arc<AtomicUsize>,
    read_gate: Arc<tokio::sync::Semaphore>,
    read_arrived: Arc<tokio::sync::Notify>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    async fn read_args(
        reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    ) -> std::io::Result<Vec<Vec<u8>>> {
        async fn read_length(
            reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
        ) -> std::io::Result<usize> {
            let mut line = String::new();
            if reader.read_line(&mut line).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            Ok(line[1..].trim_end().parse().unwrap())
        }
        let count = read_length(reader).await?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let length = read_length(reader).await?;
            let mut value = vec![0; length + 2];
            reader.read_exact(&mut value).await?;
            value.truncate(length);
            args.push(value);
        }
        Ok(args)
    }

    fn apply(values: &std::sync::Mutex<HashMap<String, Vec<u8>>>, args: &[Vec<u8>]) -> Vec<u8> {
        fn bulk(value: &[u8]) -> Vec<u8> {
            let mut reply = format!("${}\r\n", value.len()).into_bytes();
            reply.extend_from_slice(value);
            reply.extend_from_slice(b"\r\n");
            reply
        }
        let text = |index: usize| String::from_utf8_lossy(&args[index]).into_owned();
        let mut values = values.lock().unwrap();
        match text(0).to_ascii_uppercase().as_str() {
            "PING" => b"+PONG\r\n".to_vec(),
            "INFO" => bulk(b"# Cluster\r\ncluster_enabled:0\r\n"),
            "EXISTS" => format!(":{}\r\n", usize::from(values.contains_key(&text(1)))).into_bytes(),
            "STRLEN" => format!(":{}\r\n", values.get(&text(1)).map_or(0, Vec::len)).into_bytes(),
            // The cache always reads from offset 0 with an end past the value.
            "GETRANGE" => bulk(values.get(&text(1)).map_or(&[][..], Vec::as_slice)),
            "SET" => {
                values.insert(text(1), args[2].clone());
                b"+OK\r\n".to_vec()
            }
            "EXPIRE" => b":1\r\n".to_vec(),
            _ => b"+OK\r\n".to_vec(),
        }
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = tokio::io::BufReader::new(read_half);
    let mut queued: Option<Vec<Vec<Vec<u8>>>> = None;
    while let Ok(args) = read_args(&mut reader).await {
        commands.fetch_add(1, Ordering::SeqCst);
        let command = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        if command == "EXISTS" {
            read_arrived.notify_one();
            drop(read_gate.acquire().await.unwrap());
        }
        let reply = match command.as_str() {
            "MULTI" => {
                queued = Some(Vec::new());
                b"+OK\r\n".to_vec()
            }
            "EXEC" => {
                let members = queued.take().unwrap_or_default();
                let mut reply = format!("*{}\r\n", members.len()).into_bytes();
                for member in &members {
                    reply.extend_from_slice(&apply(&values, member));
                }
                reply
            }
            _ => match queued.as_mut() {
                Some(members) => {
                    members.push(args);
                    b"+QUEUED\r\n".to_vec()
                }
                None => apply(&values, &args),
            },
        };
        if write_half.write_all(&reply).await.is_err() {
            return;
        }
    }
}

fn hit_body(result: &PluginResult) -> Option<&[u8]> {
    match result {
        PluginResult::RejectBinary {
            status_code: 200,
            body,
            headers,
        } => {
            assert_eq!(
                headers.get("x-ai-cache-status").map(String::as_str),
                Some("HIT")
            );
            Some(body.as_ref())
        }
        _ => None,
    }
}

const ORDER_REQUEST: &str =
    r#"{"model":"gpt-4o","messages":[{"role":"user","content":"lookup order"}]}"#;
const ORDER_RESPONSE: &[u8] = br#"{"answer":"stored"}"#;

/// A fresh entry this process stored answers without a single Redis command. A
/// lookup it cannot answer still reads Redis.
#[tokio::test]
async fn redis_mode_local_exact_hit_issues_no_redis_command() {
    let redis = CountingRedis::start().await;
    let plugin = redis.plugin(json!({}));
    store_response(&plugin, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    assert_eq!(
        redis.values.lock().unwrap().len(),
        1,
        "the store must also reach Redis"
    );

    let before = redis.commands();
    let (ctx, result) = run_lookup(&plugin, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert_eq!(staged_status(&plugin, &ctx), Some("HIT"));
    assert!(!has_staged_cache_key(&plugin, &ctx));
    assert_eq!(redis.commands(), before, "a local hit must not touch Redis");

    let other = ORDER_REQUEST.replace("lookup order", "another prompt");
    let (_, result) = run_lookup(&plugin, &other, None).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(redis.commands() > before, "a local miss must read Redis");
}

/// A local miss still finds an entry only a peer stored, and an exact Redis hit
/// still precedes the embedding call and the semantic lookup.
#[tokio::test]
async fn redis_mode_local_miss_finds_a_peer_entry_before_semantic_lookup() {
    let redis = CountingRedis::start().await;
    let embeddings = MockServer::start().await;
    mount_embedding_mock(&embeddings, 0).await;
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;

    let reader = redis.plugin(semantic_config(&embeddings));
    let before = redis.commands();
    let (ctx, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert_eq!(staged_match(&reader, &ctx), None, "an exact hit");
    assert!(redis.commands() > before);
}

/// When Redis holds another valid answer for the same key, the gateway that
/// stored its own keeps serving that one until it expires. A gateway that
/// stored neither reads Redis on every hit, so it follows Redis at once.
#[tokio::test]
async fn redis_mode_local_answer_wins_until_it_expires() {
    const PEER_RESPONSE: &[u8] = br#"{"answer":"stored by a peer"}"#;
    let redis = CountingRedis::start().await;
    let owner = redis.plugin(json!({}));
    store_response(&owner, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    redis.values.lock().unwrap().clear();
    let peer = redis.plugin(json!({}));
    store_response(&peer, ORDER_REQUEST, None, PEER_RESPONSE).await;
    assert_eq!(redis.values.lock().unwrap().len(), 1);

    let before = redis.commands();
    let (_, result) = run_lookup(&owner, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert_eq!(redis.commands(), before, "a local hit must not touch Redis");

    let reader = redis.plugin(json!({}));
    for _ in 0..2 {
        let before = redis.commands();
        let (_, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
        assert_eq!(hit_body(&result), Some(PEER_RESPONSE));
        assert!(redis.commands() > before, "a peer entry is not copied");
    }

    ai_semantic_cache_expire_all_entries_for_test(&owner);
    let (_, result) = run_lookup(&owner, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(PEER_RESPONSE));
}

/// An expired local entry is not served; the lookup falls through to Redis.
#[tokio::test]
async fn redis_mode_expired_local_entry_falls_through_to_redis() {
    let redis = CountingRedis::start().await;
    let plugin = redis.plugin(json!({}));
    store_response(&plugin, ORDER_REQUEST, None, ORDER_RESPONSE).await;

    ai_semantic_cache_expire_all_entries_for_test(&plugin);
    let before = redis.commands();
    let (_, result) = run_lookup(&plugin, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert!(redis.commands() > before);

    ai_semantic_cache_expire_all_entries_for_test(&plugin);
    redis.values.lock().unwrap().clear();
    let (_, result) = run_lookup(&plugin, ORDER_REQUEST, None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "an entry expired here and absent from Redis is a miss"
    );
}

/// A lookup that missed locally and is waiting for Redis is still answered by
/// an entry a concurrent request stores in the meantime, as it was when Redis
/// was read before the local map.
#[tokio::test]
async fn redis_mode_store_during_the_redis_read_still_hits() {
    let redis = CountingRedis::start().await;
    let plugin = Arc::new(redis.plugin(json!({"redis_pool_size": 1})));

    let (mut store_ctx, result) = run_lookup(&plugin, ORDER_REQUEST, None).await;
    assert!(matches!(result, PluginResult::Continue));
    redis.read_arrives().await;

    let gate = Arc::clone(&redis.read_gate).acquire_owned().await.unwrap();
    let waiting_plugin = Arc::clone(&plugin);
    let waiting =
        tokio::spawn(async move { run_lookup(&waiting_plugin, ORDER_REQUEST, None).await });
    redis.read_arrives().await;

    // The local store completes at once; its Redis write queues behind the
    // parked read, which therefore reports the key as absent.
    let storing_plugin = Arc::clone(&plugin);
    let storing = tokio::spawn(async move {
        storing_plugin
            .on_final_response_body(&mut store_ctx, 200, &json_request_headers(), ORDER_RESPONSE)
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while plugin.tracked_keys_count() != Some(1) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the concurrent response must be stored locally");
    drop(gate);

    let (_, result) = waiting.await.unwrap();
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    storing.await.unwrap();
}

// ── In-memory copies of Redis hits (`redis_local_copy_max_bytes`) ────────────

/// A gateway that keeps copies, unless `overrides` says otherwise.
fn copying_plugin(redis: &CountingRedis, overrides: Value) -> AiSemanticCache {
    let mut config = json!({"redis_local_copy_max_bytes": 1_048_576});
    for (key, value) in overrides.as_object().unwrap() {
        config[key] = value.clone();
    }
    redis.plugin(config)
}

fn copies_kept(plugin: &AiSemanticCache) -> u64 {
    ai_semantic_cache_peer_copies_for_test(plugin).unwrap().0
}

fn prompt(text: &str) -> String {
    json!({"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}).to_string()
}

fn answer(size: usize) -> Vec<u8> {
    serde_json::to_vec(&json!({"answer": "x".repeat(size)})).unwrap()
}

/// Whether a lookup is a hit, and how many Redis commands it cost.
async fn hit_and_commands(
    redis: &CountingRedis,
    plugin: &AiSemanticCache,
    request: &str,
) -> (bool, usize) {
    let before = redis.commands();
    let (_, result) = run_lookup(plugin, request, None).await;
    (hit_body(&result).is_some(), redis.commands() - before)
}

/// Replace every Redis value with one a trusted peer sealed `seconds_ago`.
fn reseal_redis_values(redis: &CountingRedis, writer: &AiSemanticCache, seconds_ago: u64) {
    for (key, value) in redis.values.lock().unwrap().iter_mut() {
        *value = ai_semantic_cache_redis_value_sealed_ago_for_test(
            writer,
            key,
            &json_request_headers(),
            ORDER_RESPONSE,
            seconds_ago,
        )
        .unwrap();
    }
}

/// Park the first admission of a copy after its Redis read, run `meanwhile`,
/// then let it publish. Returns the parked lookup's result.
async fn with_parked_admission<F: Future<Output = ()>>(
    plugin: &Arc<AiSemanticCache>,
    meanwhile: impl FnOnce() -> F,
) -> PluginResult {
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let resume_rx = std::sync::Mutex::new(Some(resume_rx));
    ai_semantic_cache_set_store_post_admit_hook_for_test(
        plugin,
        Some(Arc::new(move || {
            let Some(resume) = resume_rx.lock().unwrap().take() else {
                return;
            };
            parked_tx.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        })),
    );
    // On a thread of its own: parking a runtime worker would also park the
    // tasks queued on it, which `meanwhile` may wait for.
    let (parked_plugin, runtime) = (Arc::clone(plugin), tokio::runtime::Handle::current());
    let lookup = std::thread::spawn(move || {
        runtime
            .block_on(run_lookup(&parked_plugin, ORDER_REQUEST, None))
            .1
    });
    tokio::task::spawn_blocking(move || parked_rx.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .unwrap();
    meanwhile().await;
    resume_tx.send(()).unwrap();
    let result = tokio::task::spawn_blocking(move || lookup.join().unwrap())
        .await
        .unwrap();
    ai_semantic_cache_set_store_post_admit_hook_for_test(plugin, None);
    result
}

/// Copies need Redis mode and a nonzero budget. The schema test above covers
/// which values are accepted.
#[tokio::test]
async fn peer_copies_are_opt_in() {
    let redis = CountingRedis::start().await;
    let local = make_plugin(json!({"redis_local_copy_max_bytes": 1024}));
    let unset = redis.plugin(json!({}));
    let zero = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": 0}));
    for plugin in [local, unset, zero] {
        assert_eq!(ai_semantic_cache_peer_copies_for_test(&plugin), None);
    }
    assert_eq!(copies_kept(&copying_plugin(&redis, json!({}))), 0);
}

/// A Redis hit is kept in memory: repeats cost no Redis command, and nothing is
/// charged to the budget of this gateway's own entries.
#[tokio::test]
async fn peer_copy_answers_repeats_without_redis() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;

    let reader = copying_plugin(&redis, json!({}));
    let (hit, commands) = hit_and_commands(&redis, &reader, ORDER_REQUEST).await;
    assert!(hit && commands > 0);
    let before = redis.commands();
    let (ctx, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert_eq!(staged_status(&reader, &ctx), Some("HIT"));
    assert_eq!(redis.commands(), before);
    assert_eq!(ai_semantic_cache_cache_budget_used_for_test(&reader), 0);
}

/// The limit holds as soon as the lookups that filled the copies returned.
#[tokio::test]
async fn peer_copies_stay_within_their_budget() {
    const BUDGET: u64 = 100_000;
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    let reader = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": BUDGET}));
    for i in 0..8 {
        let request = prompt(&format!("budget {i}"));
        store_response(&writer, &request, None, &answer(20_000)).await;
    }
    for i in 0..8 {
        let request = prompt(&format!("budget {i}"));
        assert!(hit_and_commands(&redis, &reader, &request).await.0);
        let (copies, bytes, _) = ai_semantic_cache_peer_copies_for_test(&reader).unwrap();
        assert!(copies >= 1);
        assert!(bytes <= BUDGET, "{copies} copies hold {bytes} bytes");
    }
}

const COPY_LIFETIME: Duration = Duration::from_secs(60);

fn keep_copy(plugin: &AiSemanticCache, key: &str, body: &'static [u8]) {
    ai_semantic_cache_keep_peer_copy_for_test(plugin, key, body, COPY_LIFETIME, || {});
}

fn body_in_memory(plugin: &AiSemanticCache, key: &str) -> Option<bytes::Bytes> {
    ai_semantic_cache_lookup_in_memory_for_test(plugin, key, || {})
}

/// An entry over the limit is refused before anything is copied, and before it
/// takes the turn of one that fits.
#[tokio::test]
async fn overweight_peer_copy_is_refused_before_it_is_made() {
    static BODY: [u8; 20_000] = [b'x'; 20_000];
    let redis = CountingRedis::start().await;
    let plugin = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": 10_000}));
    let admissions = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&admissions);
    ai_semantic_cache_set_store_post_admit_hook_for_test(
        &plugin,
        Some(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        })),
    );
    keep_copy(&plugin, "large", &BODY);
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert_eq!(body_in_memory(&plugin, "large"), None);
    keep_copy(&plugin, "small", &BODY[..1000]);
    assert_eq!(admissions.load(Ordering::SeqCst), 1);
    assert!(body_in_memory(&plugin, "small").is_some());
}

/// While one admission has not evicted yet, another is skipped, so the excess is
/// one entry. The skipped one succeeds on its next try.
#[tokio::test]
async fn concurrent_peer_copy_admissions_exceed_the_limit_by_one_entry() {
    static BODY: [u8; 20_000] = [b'x'; 20_000];
    const LIMIT: u64 = 50_000;
    let redis = CountingRedis::start().await;
    let plugin = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": LIMIT}));
    let bytes = || ai_semantic_cache_peer_copies_for_test(&plugin).unwrap().1;
    keep_copy(&plugin, "key-1", &BODY);
    let entry = bytes();
    keep_copy(&plugin, "key-2", &BODY);
    let before = bytes();
    assert_eq!(before, 2 * entry);

    ai_semantic_cache_keep_peer_copy_for_test(&plugin, "key-3", &BODY, COPY_LIFETIME, || {
        keep_copy(&plugin, "key-4", &BODY);
        assert_eq!(body_in_memory(&plugin, "key-4"), None);
        assert_eq!(bytes(), before + entry);
    });
    assert!(bytes() <= LIMIT);

    let roomy = copying_plugin(&redis, json!({}));
    ai_semantic_cache_keep_peer_copy_for_test(&roomy, "a", &BODY, COPY_LIFETIME, || {
        keep_copy(&roomy, "b", &BODY);
    });
    assert_eq!(body_in_memory(&roomy, "b"), None);
    keep_copy(&roomy, "b", &BODY);
    assert!(body_in_memory(&roomy, "b").is_some());
}

/// An evicted copy counts until its memory is freed, which is some time after the
/// cache let go of it: what is allocated exceeds the limit by at most one entry,
/// however fast large answers follow each other. Copies are still made.
#[tokio::test]
async fn evicted_peer_copies_count_until_their_memory_is_freed() {
    static BODY: [u8; 20_000] = [b'x'; 20_000];
    const LIMIT: u64 = 50_000;
    let redis = CountingRedis::start().await;
    let plugin = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": LIMIT}));
    keep_copy(&plugin, "key-000000", &BODY);
    let entry = ai_semantic_cache_peer_copies_for_test(&plugin).unwrap().1;
    let mut copies = vec![ai_semantic_cache_peer_copy_for_test(&plugin, "key-000000").unwrap()];
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    for i in 1.. {
        if copies.len() == 20 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "copies must be made");
        let key = format!("key-{i:06}");
        ai_semantic_cache_keep_peer_copy_for_test(&plugin, &key, &BODY, COPY_LIFETIME, || {
            copies.push(ai_semantic_cache_peer_copy_for_test(&plugin, &key).unwrap());
            let allocated = copies.iter().filter(|copy| copy.strong_count() > 0).count() as u64;
            assert!(allocated * entry <= LIMIT + entry, "{allocated} allocated");
        });
        std::thread::yield_now();
    }
}

/// A local store that removes a copy just as it replaces an expired one of
/// another size leaves the total right: what fits is still accepted, and what is
/// kept stays within the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_store_during_a_refresh_keeps_the_peer_copy_total() {
    static BODY: [u8; 50_000] = [b'x'; 50_000];
    const LIMIT: u64 = 100_000;
    for (expired, refreshed) in [(50_000, 100), (100, 50_000)] {
        let redis = CountingRedis::start().await;
        let plugin = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": LIMIT}));
        let kept = || ai_semantic_cache_peer_copies_for_test(&plugin).unwrap().1;
        let (mut store_ctx, _) = run_lookup(&plugin, ORDER_REQUEST, None).await;
        let staged = staged_cache_key_value(&plugin, &store_ctx);
        let key = staged.unwrap().to_string();
        let runtime = tokio::runtime::Handle::current();

        keep_copy(&plugin, "other", &BODY[..30_000]);
        let other = kept();
        let old = &BODY[..expired];
        ai_semantic_cache_keep_peer_copy_for_test(&plugin, &key, old, Duration::ZERO, || {});
        assert!(kept() > other);
        let new = &BODY[..refreshed];
        ai_semantic_cache_keep_peer_copy_for_test(&plugin, &key, new, COPY_LIFETIME, || {
            assert!(ai_semantic_cache_peer_copy_for_test(&plugin, &key).is_some());
            let headers = json_request_headers();
            let store =
                plugin.on_final_response_body(&mut store_ctx, 200, &headers, ORDER_RESPONSE);
            tokio::task::block_in_place(|| runtime.block_on(store));
            assert!(ai_semantic_cache_peer_copy_for_test(&plugin, &key).is_none());
        });
        assert_eq!(kept(), other);

        keep_copy(&plugin, "fits", &BODY[..40_000]);
        assert!(body_in_memory(&plugin, "fits").is_some(), "{expired} bytes");
        keep_copy(&plugin, "too much", &BODY[..40_000]);
        assert!(kept() <= LIMIT, "{} bytes kept", kept());
    }
}

/// Neither a lookup nor the sweep that found an expired copy removes the fresh
/// one that replaces it, and an expired copy does not keep a fresh one out.
#[tokio::test]
async fn expired_peer_copy_gives_way_to_a_fresh_one() {
    let redis = CountingRedis::start().await;
    let plugin = copying_plugin(&redis, json!({}));
    let expired = |key: &str| {
        ai_semantic_cache_keep_peer_copy_for_test(&plugin, key, b"old", Duration::ZERO, || {});
    };
    expired("looked up");
    let found = ai_semantic_cache_lookup_in_memory_for_test(&plugin, "looked up", || {
        keep_copy(&plugin, "looked up", b"new");
    });
    assert_eq!(found, None);
    let kept = body_in_memory(&plugin, "looked up");
    assert_eq!(kept.as_deref(), Some(&b"new"[..]));

    expired("swept");
    let replaced = std::sync::Mutex::new(None);
    ai_semantic_cache_sweep_peer_copies_for_test(&plugin, || {
        keep_copy(&plugin, "swept", b"new");
        *replaced.lock().unwrap() = Some(body_in_memory(&plugin, "swept"));
    });
    let replaced = replaced.lock().unwrap().take();
    assert_eq!(replaced, Some(body_in_memory(&plugin, "swept")));
    keep_copy(&plugin, "swept", b"new");
    assert!(body_in_memory(&plugin, "swept").is_some());
}

/// A copy keeps the deadline from when its Redis entry was judged, even if the
/// clock stepped back before the copy was made.
#[tokio::test]
async fn peer_copy_deadline_survives_a_clock_step_before_admission() {
    let redis = CountingRedis::start().await;
    let plugin = copying_plugin(&redis, json!({}));
    let remaining = Duration::from_millis(300);
    ai_semantic_cache_keep_peer_copy_for_test(&plugin, "key", b"body", remaining, || {});
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(body_in_memory(&plugin, "key"), None);
}

/// Copies nobody repeats do not keep out one in demand, or push it out.
#[tokio::test]
async fn full_peer_copies_keep_the_one_in_demand() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    let reader = copying_plugin(&redis, json!({"redis_local_copy_max_bytes": 100_000}));
    let hot = prompt("hot");
    store_response(&writer, &hot, None, &answer(20_000)).await;
    let cold = |i: usize| prompt(&format!("cold {i}"));
    for i in 0..24 {
        store_response(&writer, &cold(i), None, &answer(20_000)).await;
    }
    for i in 0..4 {
        assert!(hit_and_commands(&redis, &reader, &cold(i)).await.0);
    }
    let mut lookups = 0;
    while hit_and_commands(&redis, &reader, &hot).await != (true, 0) {
        lookups += 1;
        assert!(lookups < 20, "a repeated entry must get in");
    }
    for i in 4..24 {
        assert!(hit_and_commands(&redis, &reader, &cold(i)).await.0);
    }
    assert_eq!(hit_and_commands(&redis, &reader, &hot).await, (true, 0));
}

/// A local store of the same key removes an existing copy, and a copy whose
/// admission was under way does not appear beside the local entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_store_of_the_same_key_removes_the_peer_copy() {
    const PEER: &[u8] = br#"{"answer":"peer"}"#;
    for store_during_admission in [false, true] {
        let redis = CountingRedis::start().await;
        let reader = Arc::new(copying_plugin(&redis, json!({})));
        let (mut store_ctx, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
        assert!(matches!(result, PluginResult::Continue));
        let writer = redis.plugin(json!({}));
        store_response(&writer, ORDER_REQUEST, None, PEER).await;

        let headers = json_request_headers();
        let result = if store_during_admission {
            with_parked_admission(&reader, || async {
                reader
                    .on_final_response_body(&mut store_ctx, 200, &headers, ORDER_RESPONSE)
                    .await;
            })
            .await
        } else {
            let (_, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
            assert_eq!(copies_kept(&reader), 1);
            reader
                .on_final_response_body(&mut store_ctx, 200, &headers, ORDER_RESPONSE)
                .await;
            result
        };
        assert_eq!(hit_body(&result), Some(PEER));
        assert_eq!(copies_kept(&reader), 0, "during={store_during_admission}");
        let (_, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
        assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    }
}

/// The background sweep frees a copy that a local store removed, although no
/// copy is left for it to find.
#[tokio::test]
async fn sweep_frees_a_copy_that_a_local_store_removed() {
    let redis = CountingRedis::start().await;
    let reader = copying_plugin(&redis, json!({}));
    let (mut store_ctx, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
    assert!(matches!(result, PluginResult::Continue));
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, br#"{"answer":"peer"}"#).await;
    assert!(hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    assert_eq!(copies_kept(&reader), 1);

    reader
        .on_final_response_body(&mut store_ctx, 200, &json_request_headers(), ORDER_RESPONSE)
        .await;
    ai_semantic_cache_sweep_peer_copies_for_test(&reader, || {});
    let (_, _, entries) = ai_semantic_cache_peer_copies_for_test(&reader).expect("copies");
    assert_eq!(entries, 0, "the removed copy must not stay counted");
}

/// An admission that read an older answer does not replace a fresh copy that
/// another request published in the meantime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_admission_does_not_replace_a_fresh_peer_copy() {
    const NEWER: &[u8] = br#"{"answer":"newer"}"#;
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    let reader = Arc::new(copying_plugin(&redis, json!({})));

    let result = with_parked_admission(&reader, || async {
        redis.values.lock().unwrap().clear();
        let later = redis.plugin(json!({}));
        store_response(&later, ORDER_REQUEST, None, NEWER).await;
        let (_, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
        assert_eq!(hit_body(&result), Some(NEWER));
    })
    .await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    let before = redis.commands();
    let (_, result) = run_lookup(&reader, ORDER_REQUEST, None).await;
    assert_eq!(hit_body(&result), Some(NEWER));
    assert_eq!(redis.commands(), before);
}

/// A lookup whose Redis read found nothing is answered by a copy that another
/// request published while it waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_copy_published_during_the_redis_read_still_hits() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    let reader = Arc::new(copying_plugin(&redis, json!({})));

    let waiting = Arc::new(std::sync::Mutex::new(None));
    let result = with_parked_admission(&reader, || async {
        // Forget the notifications of the reads so far.
        let _ = tokio::time::timeout(Duration::from_millis(1), redis.read_arrived.notified()).await;
        redis.values.lock().unwrap().clear();
        let gate = Arc::clone(&redis.read_gate).acquire_owned().await.unwrap();
        let second = Arc::clone(&reader);
        let lookup = tokio::spawn(async move { run_lookup(&second, ORDER_REQUEST, None).await.1 });
        redis.read_arrives().await;
        *waiting.lock().unwrap() = Some((gate, lookup));
    })
    .await;
    assert_eq!(hit_body(&result), Some(ORDER_RESPONSE));
    assert_eq!(copies_kept(&reader), 1);
    let (gate, lookup) = waiting.lock().unwrap().take().unwrap();
    drop(gate);
    assert_eq!(hit_body(&lookup.await.unwrap()), Some(ORDER_RESPONSE));
}

/// An HNSW point of an expired local entry never resolves to a copy under the
/// same key.
#[tokio::test]
async fn stale_vector_point_never_resolves_to_a_peer_copy() {
    let redis = CountingRedis::start().await;
    let embeddings = MockServer::start().await;
    mount_fixed_embedding(&embeddings).await;
    let reader = copying_plugin(&redis, semantic_config(&embeddings));
    store_response(&reader, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    let similar = prompt("lookup order, please");
    let (ctx, result) = run_lookup(&reader, &similar, None).await;
    assert!(matches!(result, PluginResult::RejectBinary { .. }));
    assert_eq!(staged_match(&reader, &ctx), Some("semantic"));

    ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(&reader, true);
    ai_semantic_cache_expire_all_entries_for_test(&reader);
    let (hit, commands) = hit_and_commands(&redis, &reader, ORDER_REQUEST).await;
    assert!(hit && commands > 0);
    assert_eq!(copies_kept(&reader), 1);

    let (_, result) = run_lookup(&reader, &similar, None).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a copy must stay exact-only"
    );
}

/// A lookup that sees a copy expired by wall clock drops it, so the clock
/// stepping back does not revive it.
#[tokio::test]
async fn peer_copy_expired_by_a_clock_step_stays_expired() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    let reader = copying_plugin(&redis, json!({}));
    assert!(hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    redis.values.lock().unwrap().clear();
    assert_eq!(
        hit_and_commands(&redis, &reader, ORDER_REQUEST).await,
        (true, 0)
    );

    ai_semantic_cache_shift_peer_copies_for_test(&reader, -300, Duration::ZERO);
    assert!(!hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    ai_semantic_cache_shift_peer_copies_for_test(&reader, 300, Duration::ZERO);
    assert!(!hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
}

/// The clock stepping back cannot extend a copy past the lifetime that was left
/// when Redis was read.
#[tokio::test]
async fn peer_copy_lifetime_is_bounded_by_elapsed_time() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({"ttl_seconds": 600}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    reseal_redis_values(&redis, &writer, 200);
    let reader = copying_plugin(&redis, json!({"ttl_seconds": 600}));
    assert!(hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    redis.values.lock().unwrap().clear();

    // 200 seconds back: by wall clock the copy is as fresh as when it was
    // stored, but only 400 seconds were left when Redis was read.
    ai_semantic_cache_shift_peer_copies_for_test(&reader, 200, Duration::from_secs(300));
    assert_eq!(
        hit_and_commands(&redis, &reader, ORDER_REQUEST).await,
        (true, 0)
    );
    ai_semantic_cache_shift_peer_copies_for_test(&reader, 0, Duration::from_secs(150));
    assert!(!hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);

    // The expired copy does not stand in the way of the next one.
    let later = redis.plugin(json!({"ttl_seconds": 600}));
    store_response(&later, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    assert!(hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    let repeat = hit_and_commands(&redis, &reader, ORDER_REQUEST).await;
    assert_eq!(repeat, (true, 0));
}

/// A copy lives for the READER's `ttl_seconds` after the seal: a longer one can
/// outlive the writer's Redis key, which the envelope does not reveal
/// (documented), a shorter one ends before it.
#[tokio::test]
async fn peer_copy_lifetime_follows_the_readers_ttl() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({"ttl_seconds": 300}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    reseal_redis_values(&redis, &writer, 100);
    let shorter = copying_plugin(&redis, json!({"ttl_seconds": 200}));
    let longer = copying_plugin(&redis, json!({"ttl_seconds": 600}));
    for reader in [&shorter, &longer] {
        assert!(hit_and_commands(&redis, reader, ORDER_REQUEST).await.0);
        // 250 seconds later the writer's key is gone from Redis.
        ai_semantic_cache_shift_peer_copies_for_test(reader, -250, Duration::ZERO);
    }
    redis.values.lock().unwrap().clear();
    assert!(!hit_and_commands(&redis, &shorter, ORDER_REQUEST).await.0);
    assert_eq!(
        hit_and_commands(&redis, &longer, ORDER_REQUEST).await,
        (true, 0)
    );
    ai_semantic_cache_shift_peer_copies_for_test(&longer, -250, Duration::ZERO);
    assert!(!hit_and_commands(&redis, &longer, ORDER_REQUEST).await.0);
}

/// Without any request, the lifecycle-owned cleanup worker reclaims expired
/// copies.
#[tokio::test]
async fn cleanup_worker_reclaims_expired_peer_copies() {
    let redis = CountingRedis::start().await;
    let writer = redis.plugin(json!({"ttl_seconds": 600}));
    store_response(&writer, ORDER_REQUEST, None, ORDER_RESPONSE).await;
    let reader = copying_plugin(&redis, json!({"ttl_seconds": 600}));
    assert!(hit_and_commands(&redis, &reader, ORDER_REQUEST).await.0);
    let entries = || ai_semantic_cache_peer_copies_for_test(&reader).unwrap().2;
    ai_semantic_cache_shift_peer_copies_for_test(&reader, -900, Duration::ZERO);
    assert_eq!(entries(), 1);
    reader.start_background_tasks().unwrap();
    reader.commit_background_tasks();
    tokio::time::timeout(Duration::from_secs(15), async {
        while entries() != 0 {
            ai_semantic_cache_notify_cleanup_for_test(&reader);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the cleanup worker must reclaim expired copies");
}
