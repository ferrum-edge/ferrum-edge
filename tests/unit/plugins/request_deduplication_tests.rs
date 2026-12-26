use async_trait::async_trait;
use bytes::Bytes;
use ferrum_edge::_test_support::{
    finalize_plugin_rejection_for_test, finalize_plugin_rejection_without_committed_hooks_for_test,
    finalized_response_replay_for_test, mark_query_credential_for_test,
    request_deduplication_backdate_inflight_for_test,
    request_deduplication_cleanup_visits_for_test,
    request_deduplication_completed_redis_record_for_test,
    request_deduplication_completed_size_snapshot_for_test,
    request_deduplication_expire_completed_entries_for_test,
    request_deduplication_expire_execution_barriers_for_test,
    request_deduplication_expire_inflight_entries_for_test,
    request_deduplication_expiry_index_matches_cache_for_test,
    request_deduplication_inflight_count_snapshot_for_test,
    request_deduplication_live_inflight_count_snapshot_for_test,
    request_deduplication_logical_keys_from_context_for_test,
    request_deduplication_redis_cached_response_payload_is_valid,
    request_deduplication_redis_payload_for_test,
    request_deduplication_redis_record_payload_is_valid,
    request_deduplication_redis_requires_no_eviction_for_test,
    request_deduplication_registry_work_for_test,
    request_deduplication_replay_stored_response_for_test,
    request_deduplication_request_identity_for_test,
    request_deduplication_set_cleanup_hook_for_test,
    request_deduplication_set_request_state_for_test,
    request_deduplication_with_instance_id_for_test,
    request_deduplication_with_policy_identity_for_test, set_request_headers_to_redact_for_test,
    set_response_presentation_policy_digest_for_test,
};
use ferrum_edge::config::types::Proxy;
use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};
use ferrum_edge::plugins::ai_response_guard::AiResponseGuard;
use ferrum_edge::plugins::ai_tool_governor::AiToolGovernor;
use ferrum_edge::plugins::rate_limiting::RateLimiting;
use ferrum_edge::plugins::request_deduplication::{
    CONDITIONALLY_DYNAMIC_RESPONSE_PRESENTATION_PLUGINS, DYNAMIC_RESPONSE_PRESENTATION_PLUGINS,
    RequestDeduplication,
};
use ferrum_edge::plugins::request_transformer::RequestTransformer;
use ferrum_edge::plugins::response_transformer::ResponseTransformer;
use ferrum_edge::plugins::serverless_function::ServerlessFunction;
use ferrum_edge::plugins::utils::policy_digest::presentation_policy_digest;
use ferrum_edge::plugins::utils::route_header_transform::{
    RouteHeaderTransformOp, RouteHeaderTransformRule,
};
use ferrum_edge::plugins::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, RequestContext,
    ResponsePresentationPolicy, create_plugin_with_http_client,
    create_plugin_with_http_client_and_config_id, priority,
};
use ferrum_edge::proxy::deferred_log::BodyOutcome;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Barrier;

/// Test shim for the finalized-request-egress phase (GHSA-4vr5-4wm3-x5xv).
///
/// `request_mirror` and `serverless_function` no longer have a `before_proxy`
/// hook. They dispatch over an immutable backend-visible snapshot, so this
/// derives the finalized body from the representation the test staged on the
/// context and folds the backend header overlay back into the mutable map.
async fn finalized_egress(
    plugin: &dyn Plugin,
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) -> PluginResult {
    let body: Vec<u8> = ctx
        .request_body_bytes
        .as_ref()
        .map(|body| body.to_vec())
        .or_else(|| {
            ctx.metadata
                .get("request_body")
                .map(|body| body.as_bytes().to_vec())
        })
        .unwrap_or_default();
    let mut overlay = HashMap::new();
    let snapshot = headers.clone();
    let result = plugin
        .dispatch_finalized_request_egress(ctx, &snapshot, &body, &mut overlay)
        .await;
    headers.extend(overlay);
    result
}

/// Stand-in for the effective static response-presentation policy digest a real
/// request copies from its plugin-cache view. Any fixed 32-byte value works:
/// the plugin only ever compares it for equality.
const TEST_PRESENTATION_DIGEST: Option<[u8; 32]> = Some([0x5a; 32]);

/// RequestContext as the protocol entry paths build it when the proxy has no
/// dynamic presentation policy: bound to a fixed stand-in digest.
fn new_ctx(method: &str, path: &str) -> RequestContext {
    new_ctx_from("127.0.0.1", method, path)
}

fn new_ctx_from(client_ip: &str, method: &str, path: &str) -> RequestContext {
    let mut ctx = RequestContext::new(client_ip.to_string(), method.to_string(), path.to_string());
    set_response_presentation_policy_digest_for_test(&mut ctx, TEST_PRESENTATION_DIGEST);
    ctx
}

struct AppendingResponseTransform;

struct FailingMandatoryReplayTransform;

#[async_trait]
impl Plugin for FailingMandatoryReplayTransform {
    /// Test producer: declares the bounded-construction contract so the
    /// buffered phases reserve a window for it (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::BoundedByRetainedCeiling
    }
    fn name(&self) -> &str {
        "failing_mandatory_replay_transform"
    }

    fn requires_replay_response_body_transform(&self, _ctx: &RequestContext) -> bool {
        true
    }

    fn requires_response_body_buffering(&self) -> bool {
        true
    }

    async fn transform_response_body(
        &self,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        None
    }
}

#[async_trait]
impl Plugin for AppendingResponseTransform {
    /// Test producer: declares the bounded-construction contract so the
    /// buffered phases reserve a window for it (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::BoundedByRetainedCeiling
    }
    fn name(&self) -> &str {
        "appending_response_transform"
    }

    fn priority(&self) -> u16 {
        4000
    }

    fn supported_protocols(&self) -> &'static [ferrum_edge::plugins::ProxyProtocol] {
        HTTP_ONLY_PROTOCOLS
    }

    fn requires_response_body_buffering(&self) -> bool {
        true
    }

    fn should_buffer_response_body(&self, _ctx: &RequestContext) -> bool {
        true
    }

    async fn on_response_body(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        ctx.metadata
            .insert("test:replay-inspected".to_string(), "true".to_string());
        PluginResult::Continue
    }

    async fn transform_response_body(
        &self,
        body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        let mut transformed = body.to_vec();
        transformed.extend_from_slice(b"|transformed");
        Some(transformed)
    }
}

fn make_plugin(config: serde_json::Value) -> RequestDeduplication {
    RequestDeduplication::new(&config, PluginHttpClient::default()).unwrap()
}

/// Hold the runtime-overlay serializer for a case that stores a completion and
/// later asserts on its replay or retention.
///
/// `RequestContext::response_policy_provenance` fingerprints the process-global
/// `response_transformer::runtime_overlay` gate stamp, pinned per request, and
/// `before_proxy` refuses a stored completion whose stamp no longer matches
/// (`409 ... superseded response policy`); `on_response_committed` likewise
/// publishes only a non-replayable barrier when the stamp moved during the
/// request. Sibling tests that `apply_overlay` / `reset_for_test` do so under
/// `runtime_overlay_consumers::test_lock()`, so a case holding the same lock
/// across its store and its replay can never observe their publication in
/// between. The lock is a `std` mutex and the cases are `#[tokio::test]`
/// bodies on a current-thread runtime, hence the per-case
/// `allow(clippy::await_holding_lock)`.
fn pinned_policy_guard() -> std::sync::MutexGuard<'static, ()> {
    ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock()
}

fn request_identity(
    plugin: &RequestDeduplication,
    ctx: &RequestContext,
) -> Option<(String, String)> {
    request_deduplication_request_identity_for_test(plugin, ctx)
}

#[tokio::test]
async fn request_context_debug_redacts_request_deduplication_state() {
    let plugin = make_plugin(json!({}));
    let mut ctx = body_ctx("POST", "/payments", br#"{"amount":100}"#);
    let mut upstream_headers = keyed_headers("ordinary-idempotency-key", "api.example.test", 14);

    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut upstream_headers).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&plugin, &ctx).is_some());

    let protected_values = [
        ("key", "dedup-debug-key-sentinel-9f21"),
        ("fingerprint", "dedup-debug-fingerprint-sentinel-6c38"),
        (
            "local_inflight_owner_token",
            "dedup-debug-local-owner-sentinel-4a57",
        ),
        ("redis_lock_token", "dedup-debug-redis-lock-sentinel-2d84"),
    ];
    request_deduplication_set_request_state_for_test(
        &plugin,
        &mut ctx,
        protected_values[0].1,
        protected_values[1].1,
        protected_values[2].1,
        Some(protected_values[3].1),
    );

    let debug_output = format!("{ctx:?}");
    assert!(debug_output.contains("RequestDeduplicationRequestState"));
    for (field, sentinel) in protected_values {
        assert!(
            debug_output.contains(&format!(r#"{field}: "<redacted>""#)),
            "missing redacted {field} structure: {debug_output}"
        );
        assert!(
            !debug_output.contains(sentinel),
            "{field} leaked through RequestContext Debug"
        );
    }
}

#[tokio::test]
async fn dedup_lifecycle_state_never_reaches_transaction_log_metadata() {
    use ferrum_edge::_test_support::clone_log_metadata;

    let plugin = make_plugin(json!({}));
    let mut ctx = body_ctx("POST", "/payments", br#"{"amount":100}"#);
    let mut upstream_headers = keyed_headers("log-projection-key", "api.example.test", 14);

    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut upstream_headers).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&plugin, &ctx).is_some());

    // Defense-in-depth: even if a hostile/custom producer reintroduces the
    // legacy public-metadata names, the shared fail-closed filter omits them.
    for (idx, key) in [
        "_dedup_key",
        "_dedup_fingerprint",
        "_dedup_local_inflight_token",
        "_dedup_redis_lock_token",
    ]
    .into_iter()
    .enumerate()
    {
        ctx.metadata
            .insert(key.to_string(), format!("planted-dedup-sentinel-{idx}"));
    }

    let logged = clone_log_metadata(&ctx);
    for key in [
        "_dedup_key",
        "_dedup_fingerprint",
        "_dedup_local_inflight_token",
        "_dedup_redis_lock_token",
    ] {
        assert!(
            !logged.contains_key(key),
            "{key} must never enter transaction-log metadata"
        );
    }
    for idx in 0..4 {
        let sentinel = format!("planted-dedup-sentinel-{idx}");
        assert!(
            !logged.values().any(|value| value.contains(&sentinel)),
            "dedup lifecycle value leaked into log metadata"
        );
    }

    // Incomplete stream termination retains typed ownership until TTL without
    // copying it into public metadata.
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(0))
        .await;
    assert!(request_identity(&plugin, &ctx).is_some());
    let after_incomplete = clone_log_metadata(&ctx);
    for key in [
        "_dedup_key",
        "_dedup_fingerprint",
        "_dedup_local_inflight_token",
        "_dedup_redis_lock_token",
    ] {
        assert!(!after_incomplete.contains_key(key));
    }
}

fn keyed_headers(key: &str, host: &str, body_len: usize) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), key.to_string());
    headers.insert("host".to_string(), host.to_string());
    headers.insert("content-length".to_string(), body_len.to_string());
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers
}

/// Two distinct-header instances on one request (issue #2378 reproduction shape).
fn dual_keyed_headers(
    idempotency_key: &str,
    operation_key: &str,
    host: &str,
    body_len: usize,
) -> HashMap<String, String> {
    let mut headers = keyed_headers(idempotency_key, host, body_len);
    headers.insert("x-operation-key".to_string(), operation_key.to_string());
    headers
}

fn make_local_sibling(header_name: &str, config_id: &str) -> RequestDeduplication {
    request_deduplication_with_instance_id_for_test(
        &json!({
            "header_name": header_name,
            "scope_by_consumer": false,
        }),
        PluginHttpClient::default(),
        config_id,
    )
    .unwrap()
}

fn make_redis_sibling(header_name: &str, config_id: &str, prefix: &str) -> RequestDeduplication {
    // Unreachable Redis forces local fallback while still constructing Redis-mode
    // instances with distinct explicit prefixes — the #2378 lifecycle shape that
    // is independent of shared-prefix self-conflict (#2379).
    request_deduplication_with_instance_id_for_test(
        &json!({
            "header_name": header_name,
            "scope_by_consumer": false,
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:1/0",
            "redis_connect_timeout_seconds": 1,
            "redis_key_prefix": prefix,
            // Redis mode fails closed with 503 by default; these lifecycle
            // fixtures deliberately exercise the opt-in local-only fallback.
            "on_redis_unavailable": "local_only",
        }),
        PluginHttpClient::default(),
        config_id,
    )
    .unwrap()
}

async fn mark_both_fresh(
    first: &RequestDeduplication,
    second: &RequestDeduplication,
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) {
    assert!(matches!(
        first.before_proxy(ctx, headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.before_proxy(ctx, headers).await,
        PluginResult::Continue
    ));
    let keys = request_deduplication_logical_keys_from_context_for_test(ctx);
    assert_eq!(
        keys.len(),
        2,
        "each instance must own an independent request-private completion slot"
    );
    let first_id = request_identity(first, ctx).expect("first instance ownership");
    let second_id = request_identity(second, ctx).expect("second instance ownership");
    assert_ne!(
        first_id.0, second_id.0,
        "distinct headers must produce distinct logical keys per instance"
    );
}

fn body_ctx(method: &str, path: &str, body: &'static [u8]) -> RequestContext {
    let mut ctx = new_ctx(method, path);
    ctx.request_body_bytes = Some(Bytes::from_static(body));
    ctx
}

/// A body-bearing POST as the pre-`before_proxy` buffering phase sees it:
/// client headers only, with no idempotency key on the wire yet.
fn post_ctx_with_declared_body() -> RequestContext {
    let mut ctx = new_ctx("POST", "/orders");
    ctx.headers
        .insert("content-length".to_string(), "7".to_string());
    ctx.headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    ctx
}

fn gzip_body(body: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).expect("gzip write failed");
    encoder.finish().expect("gzip finish failed")
}

async fn complete_response(plugin: &RequestDeduplication, ctx: &mut RequestContext) {
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let result = plugin
        .on_final_response_body(ctx, 201, &response_headers, b"{\"ok\":true}")
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

async fn complete_response_with_body(
    plugin: &RequestDeduplication,
    ctx: &mut RequestContext,
    body: &[u8],
) {
    let response_headers = HashMap::new();
    let result = plugin
        .on_final_response_body(ctx, 200, &response_headers, body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

fn assert_completed_size_exact(plugin: &RequestDeduplication) -> usize {
    let (tracked, actual) = request_deduplication_completed_size_snapshot_for_test(plugin);
    assert_eq!(
        tracked, actual,
        "tracked completed-response bytes must match retained completed entries"
    );
    assert!(
        request_deduplication_expiry_index_matches_cache_for_test(plugin),
        "the expiry index must hold exactly the retained entries and their deadlines"
    );
    tracked
}

fn assert_fingerprint_conflict(result: PluginResult) {
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409);
            assert!(body.contains("different request"), "body was {body}");
        }
        other => panic!("Expected fingerprint mismatch conflict, got {other:?}"),
    }
}

async fn assert_reused_key_for_different_request_conflicts(
    first_ctx: &mut RequestContext,
    first_headers: &mut HashMap<String, String>,
    second_ctx: &mut RequestContext,
    second_headers: &mut HashMap<String, String>,
) {
    let plugin = make_plugin(json!({
        "applicable_methods": ["POST", "PUT", "PATCH"]
    }));

    let result = plugin.before_proxy(first_ctx, first_headers).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response(&plugin, first_ctx).await;

    let result = plugin.before_proxy(second_ctx, second_headers).await;
    assert_fingerprint_conflict(result);
}

#[test]
fn test_new_default_config() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "request_deduplication");
    assert_eq!(plugin.priority(), priority::REQUEST_DEDUPLICATION);
    const _: () = {
        assert!(priority::MESH_ROUTE_DISPATCH < priority::REQUEST_TRANSFORMER);
        assert!(priority::REQUEST_TRANSFORMER < priority::REQUEST_DEDUPLICATION);
        assert!(priority::REQUEST_DEDUPLICATION < priority::SERVERLESS_FUNCTION);
    };
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(plugin.requires_response_body_buffering());
    assert!(!plugin.is_auth_plugin());
    assert!(!plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.requires_request_body_before_before_proxy());
    assert!(plugin.needs_request_body_bytes());
}

#[test]
fn test_new_custom_header() {
    let config = json!({
        "header_name": "X-Request-Id",
        "ttl_seconds": 60,
        "max_entries": 5000
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "request_deduplication");
}

#[test]
fn test_new_rejects_non_object_config() {
    let result = RequestDeduplication::new(&json!("bad"), PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("config must be an object"));
}

#[test]
fn new_with_instance_id_rejects_blank_stable_identity() {
    for blank in ["", "   ", "\t\n"] {
        let result = request_deduplication_with_instance_id_for_test(
            &json!({}),
            PluginHttpClient::default(),
            blank,
        );
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("blank plugin config id must fail closed"),
        };
        assert!(
            err.contains("plugin config id must be a non-empty stable identity"),
            "unexpected error for {blank:?}: {err}"
        );
    }
}

#[test]
fn production_factory_rejects_blank_plugin_config_id() {
    for blank in ["", "   ", "\t\n"] {
        let result = create_plugin_with_http_client_and_config_id(
            "request_deduplication",
            &json!({}),
            PluginHttpClient::default(),
            Some(blank),
        );
        let err = match result {
            Err(err) => err,
            Ok(_) => {
                panic!("blank plugin config id must fail closed through the production factory")
            }
        };
        assert!(
            err.contains("plugin config id must be a non-empty stable identity"),
            "unexpected error for {blank:?}: {err}"
        );
    }
}

#[test]
fn production_factory_without_config_id_keeps_direct_construction_coherent() {
    let via_default_factory = create_plugin_with_http_client(
        "request_deduplication",
        &json!({}),
        PluginHttpClient::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(via_default_factory.name(), "request_deduplication");
}

#[tokio::test]
async fn production_factory_partitions_logical_keys_by_plugin_config_id() {
    let config = json!({});
    let first = create_plugin_with_http_client_and_config_id(
        "request_deduplication",
        &config,
        PluginHttpClient::default(),
        Some("dedup-short"),
    )
    .unwrap()
    .unwrap();
    let sibling = create_plugin_with_http_client_and_config_id(
        "request_deduplication",
        &config,
        PluginHttpClient::default(),
        Some("dedup-long"),
    )
    .unwrap()
    .unwrap();
    let same_config_peer = create_plugin_with_http_client_and_config_id(
        "request_deduplication",
        &config,
        PluginHttpClient::default(),
        Some("dedup-short"),
    )
    .unwrap()
    .unwrap();
    let whitespace_distinct = create_plugin_with_http_client_and_config_id(
        "request_deduplication",
        &config,
        PluginHttpClient::default(),
        Some(" dedup-short "),
    )
    .unwrap()
    .unwrap();

    async fn logical_key(plugin: &Arc<dyn Plugin>) -> String {
        let mut ctx = body_ctx("POST", "/api/orders", b"{}");
        let mut headers = keyed_headers("shared-key", "api.example", 2);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let keys = request_deduplication_logical_keys_from_context_for_test(&ctx);
        assert_eq!(keys.len(), 1, "expected one acquired logical key");
        keys.into_iter().next().unwrap()
    }

    let first_key = logical_key(&first).await;
    let sibling_key = logical_key(&sibling).await;
    let peer_key = logical_key(&same_config_peer).await;
    let whitespace_distinct_key = logical_key(&whitespace_distinct).await;
    assert_ne!(
        first_key, sibling_key,
        "production factory must partition sibling plugin_config_id values"
    );
    assert_eq!(
        first_key, peer_key,
        "corresponding copies of one plugin_config_id must share Redis identity"
    );
    assert_ne!(
        first_key, whitespace_distinct_key,
        "distinct nonblank plugin_config_id bytes must not collapse after validation"
    );
}

/// A custom Redis prefix is allowed to be shared by multiple namespaces, so
/// namespace must remain part of the hashed operation identity even when all
/// resource IDs and request bytes are equal.
#[tokio::test]
async fn explicit_shared_redis_prefix_still_partitions_proxy_namespaces() {
    let plugin = make_redis_sibling(
        "idempotency-key",
        "shared-dedup-config",
        "ferrum:dedup:shared",
    );

    async fn logical_key(plugin: &RequestDeduplication, namespace: &str) -> String {
        let proxy: Proxy = serde_json::from_value(json!({
            "id": "orders",
            "namespace": namespace,
            "hosts": ["api.example"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": 8080
        }))
        .expect("proxy fixture");
        let mut ctx = body_ctx("POST", "/api/orders", b"{}");
        ctx.matched_proxy = Some(Arc::new(proxy));
        let mut headers = keyed_headers("shared-key", "api.example", 2);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let keys = request_deduplication_logical_keys_from_context_for_test(&ctx);
        assert_eq!(keys.len(), 1, "expected one acquired logical key");
        keys.into_iter().next().expect("logical key")
    }

    let blue = logical_key(&plugin, "blue").await;
    let green = logical_key(&plugin, "green").await;
    assert_ne!(
        blue, green,
        "equal proxy/config IDs under an explicit shared Redis prefix must remain namespace-scoped"
    );
}

#[test]
fn test_new_rejects_invalid_header_name() {
    let config = json!({
        "header_name": "not a header"
    });
    let result = RequestDeduplication::new(&config, PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("header_name"));
}

/// The idempotency key is read from the client request, and the gateway strips
/// the whole `x-consumer-*` namespace (either spelling) at ingress, so such a
/// name could never be supplied: with `enforce_required` every request would
/// be rejected. It is refused at load instead.
#[test]
fn test_new_rejects_consumer_assertion_namespace_header_name() {
    for header_name in [
        "x-consumer-idempotency-key",
        "X-Consumer-Request-Id",
        "X_Consumer_Key",
        "x_consumer-key",
    ] {
        let config = json!({ "header_name": header_name });
        let Err(error) = RequestDeduplication::new(&config, PluginHttpClient::default()) else {
            panic!("{header_name}: an x-consumer-* idempotency header must be refused");
        };
        assert!(
            error.contains("`header_name`") && error.contains("`x-consumer-*`"),
            "{header_name}: {error}"
        );
    }
    // A name that only resembles the namespace stays allowed.
    make_plugin(json!({ "header_name": "x-consumers-key" }));
}

#[test]
fn test_new_rejects_invalid_numeric_and_bool_types() {
    for config in [
        json!({"ttl_seconds": "300"}),
        json!({"inflight_ttl_seconds": "300"}),
        json!({"max_entries": "100"}),
        json!({"max_entries": 0}),
        json!({"max_entry_size_bytes": "1024"}),
        json!({"max_entry_size_bytes": 0}),
        json!({"max_total_size_bytes": "1048576"}),
        json!({"max_total_size_bytes": 0}),
        json!({"scope_by_consumer": "true"}),
        json!({"enforce_required": "false"}),
    ] {
        let result = RequestDeduplication::new(&config, PluginHttpClient::default());
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }
}

#[test]
fn test_new_rejects_invalid_applicable_methods() {
    for config in [
        json!({"applicable_methods": "POST"}),
        json!({"applicable_methods": ["POST", 123]}),
        json!({"applicable_methods": [""]}),
        json!({"applicable_methods": ["bad method"]}),
    ] {
        let result = RequestDeduplication::new(&config, PluginHttpClient::default());
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }
}

#[test]
fn test_new_zero_ttl_fails() {
    let config = json!({
        "ttl_seconds": 0
    });
    let result = RequestDeduplication::new(&config, PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("ttl_seconds"));
}

#[test]
fn test_new_zero_inflight_ttl_fails() {
    let config = json!({
        "inflight_ttl_seconds": 0
    });
    let result = RequestDeduplication::new(&config, PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("inflight_ttl_seconds"));
}

#[test]
fn test_new_custom_inflight_ttl() {
    let config = json!({
        "ttl_seconds": 300,
        "inflight_ttl_seconds": 1800
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "request_deduplication");
}

#[test]
fn test_new_empty_methods_fails() {
    let config = json!({
        "applicable_methods": []
    });
    let result = RequestDeduplication::new(&config, PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("applicable_methods"));
}

#[test]
fn test_new_with_redis_config() {
    let config = json!({
        "sync_mode": "redis",
        "redis_url": "redis://dedup-redis.internal:6379/0",
        "redis_key_prefix": "dedup"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "request_deduplication");
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["dedup-redis.internal".to_string()]
    );
}

/// GHSA-26gf-943w-w5x8: an idempotency record is this plugin's control, not a
/// cache copy, so its Redis client must demand the no-eviction screen. Built
/// with the generic operational client, an `allkeys-*` / `volatile-*` endpoint
/// under memory pressure silently drops a live in-flight or completed record
/// mid-lease and lets a retried non-idempotent request execute twice while
/// Redis stays reachable and every ownership transition stays atomic.
#[test]
fn redis_mode_demands_the_no_eviction_retention_screen() {
    let plugin = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://dedup-redis.internal:6379/0",
        "redis_key_prefix": "dedup",
    }));
    assert_eq!(
        request_deduplication_redis_requires_no_eviction_for_test(&plugin),
        Some(true),
        "the deduplication Redis client must prove the endpoint retains records"
    );

    // Local mode owns no client at all, so there is nothing to screen.
    let local = make_plugin(json!({}));
    assert_eq!(
        request_deduplication_redis_requires_no_eviction_for_test(&local),
        None
    );
}

/// Issue #5070: the constructor is the admission contract the published schema
/// is written to describe, so pin the normalization it actually performs.
/// `tests/unit/openapi_yaml_tests.rs` asserts the OpenAPI component agrees with
/// these rows (and names the two the enum keyword cannot express).
#[test]
fn config_admission_normalization_is_the_published_contract() {
    // Explicit null is NOT "omitted": the field must be a string or absent.
    // `RequestDeduplication` is not `Debug`, so take the error side directly.
    let null_scope = match RequestDeduplication::new(
        &json!({"anonymous_caller_scope": null}),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("null anonymous_caller_scope must be rejected"),
        Err(error) => error,
    };
    assert!(
        null_scope.contains("`anonymous_caller_scope` must be a string"),
        "{null_scope}"
    );

    // Enumerated strings are trimmed and case-insensitive, and `_`/`-` are
    // interchangeable in the shared anonymous-scope parser.
    for scope in ["caller_address", "caller-address", " SHARED ", "Shared"] {
        RequestDeduplication::new(
            &json!({ "anonymous_caller_scope": scope }),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|e| panic!("anonymous_caller_scope {scope:?} must be accepted: {e}"));
    }
    assert!(
        RequestDeduplication::new(
            &json!({"anonymous_caller_scope": "everyone"}),
            PluginHttpClient::default()
        )
        .is_err(),
        "an unknown scope must still be refused"
    );

    // `sync_mode` is lowercased before it is compared, so an uppercase value
    // selects the same mode — including the Redis-only key admission that
    // depends on it, and the client it really builds.
    let upper_redis = make_plugin(json!({
        "sync_mode": "REDIS",
        "redis_url": "redis://dedup-redis.internal:6379/0",
    }));
    assert_eq!(
        request_deduplication_redis_requires_no_eviction_for_test(&upper_redis),
        Some(true),
        "an uppercase sync_mode must really enable centralized mode"
    );

    // Methods are trimmed and uppercased before validation.
    let padded = make_plugin(json!({"applicable_methods": [" post ", "put"]}));
    assert!(padded.should_buffer_request_body(&post_ctx_with_declared_body()));

    // Every bounded unsigned field refuses a value that does not fit u64.
    for field in [
        "ttl_seconds",
        "inflight_ttl_seconds",
        "max_entries",
        "max_inflight_entries",
        "max_entry_size_bytes",
        "max_total_size_bytes",
    ] {
        // A JSON number larger than u64::MAX must reach the parser as a
        // number, so build it from raw JSON text rather than a Rust literal.
        let raw = format!("{{\"{field}\": 18446744073709551616}}");
        let config: serde_json::Value =
            serde_json::from_str(&raw).expect("oversized literal parses as JSON");
        assert!(
            RequestDeduplication::new(&config, PluginHttpClient::default()).is_err(),
            "{field} must refuse a value outside u64"
        );
        let zero: serde_json::Value =
            serde_json::from_str(&format!("{{\"{field}\": 0}}")).expect("zero parses");
        assert!(
            RequestDeduplication::new(&zero, PluginHttpClient::default()).is_err(),
            "{field} must refuse zero"
        );
    }
}

/// Issue #5071: this phase runs before every `before_proxy` hook, so it sees
/// the client's headers and not the effective ones. An earlier
/// `request_transformer` that supplies the key — a composition the plugin-cache
/// ordering guard admits precisely so it can — has not run yet, so gating the
/// prebuffer on the inbound header made that composition fail closed with 400
/// on the very requests it was configured to deduplicate.
#[test]
fn applicable_bodied_requests_prebuffer_even_without_an_inbound_key() {
    let plugin = make_plugin(json!({}));

    let keyless = post_ctx_with_declared_body();
    assert!(
        plugin.should_buffer_request_body(&keyless),
        "a body-bearing POST must be prebuffered so a later-added key can be fingerprinted"
    );

    let mut keyed = post_ctx_with_declared_body();
    keyed
        .headers
        .insert("idempotency-key".to_string(), "k-1".to_string());
    assert!(plugin.should_buffer_request_body(&keyed));

    // Still narrow: a method this instance never deduplicates is untouched.
    let mut get = post_ctx_with_declared_body();
    get.method = "GET".to_string();
    assert!(!plugin.should_buffer_request_body(&get));

    // And a bodyless request stays unbuffered even when its method IS
    // deduplicated, so the declared-body condition still does its work.
    let bodyless_methods = make_plugin(json!({"applicable_methods": ["GET"]}));
    let mut bodyless = new_ctx("GET", "/orders");
    assert!(!bodyless_methods.should_buffer_request_body(&bodyless));
    bodyless
        .headers
        .insert("content-length".to_string(), "7".to_string());
    assert!(bodyless_methods.should_buffer_request_body(&bodyless));
}

/// GHSA-h2c3-j3cm-7ghh: unknown root keys must fail closed with a
/// path-qualified diagnostic instead of being replaced by permissive defaults.
#[test]
fn unknown_root_keys_are_rejected_with_path_qualified_diagnostics() {
    for (config, unknown, suggestion) in [
        (
            json!({"enforce_requred": true}),
            "enforce_requred",
            "enforce_required",
        ),
        (json!({"sync_mod": "redis"}), "sync_mod", "sync_mode"),
        (
            json!({"scope_by_consumers": false}),
            "scope_by_consumers",
            "scope_by_consumer",
        ),
        (json!({"ttl_second": 30}), "ttl_second", "ttl_seconds"),
        (
            json!({"redis_ur": "redis://host:6379"}),
            "redis_ur",
            "redis_url",
        ),
    ] {
        let Err(error) = RequestDeduplication::new(&config, PluginHttpClient::default()) else {
            panic!("unknown key must be rejected");
        };
        assert!(
            error.contains("request_deduplication: `config`: unknown configuration key(s)"),
            "{error}"
        );
        assert!(error.contains(&format!("\"config.{unknown}\"")), "{error}");
        assert!(error.contains(suggestion), "{error}");
    }

    // Also rejected through the shared admission entrypoint used by file,
    // database, and CP/DP validation.
    assert!(
        ferrum_edge::plugins::validate_plugin_config(
            "request_deduplication",
            &json!({"enforce_requred": true})
        )
        .is_err(),
        "shared plugin-config validation must reject unknown keys"
    );
}

/// Every documented field is accepted, so the closed allowlist cannot drift
/// into rejecting a legitimate configuration.
#[test]
fn every_documented_config_key_is_accepted() {
    let config = json!({
        "header_name": "X-Idempotency-Key",
        "ttl_seconds": 120,
        "inflight_ttl_seconds": 30,
        "max_entries": 100,
        "max_inflight_entries": 50,
        "max_entry_size_bytes": 4096,
        "max_total_size_bytes": 65536,
        "applicable_methods": ["POST", "PUT"],
        "scope_by_consumer": false,
        "anonymous_caller_scope": "caller_address",
        "caller_partition": "authenticated_identity",
        "enforce_required": true,
        "sync_mode": "redis",
        "redis_url": "redis://dedup-redis.internal:6379/0",
        "redis_tls": false,
        "redis_key_prefix": "ferrum:dedup",
        "redis_pool_size": 2,
        "redis_connect_timeout_seconds": 2,
        "redis_health_check_interval_seconds": 2,
        "redis_username": "dedup",
        "redis_password": "unused-in-tests",
        "on_redis_unavailable": "local_only"
    });
    assert!(RequestDeduplication::new(&config, PluginHttpClient::default()).is_ok());
}

/// GHSA-h2c3-j3cm-7ghh: a Redis-only field supplied outside Redis mode is the
/// signature of a misspelled `sync_mode`, and must fail rather than leaving the
/// deployment silently process-local.
#[test]
fn redis_only_keys_outside_redis_mode_are_rejected() {
    for config in [
        json!({"redis_url": "redis://host:6379"}),
        json!({"sync_mode": "local", "redis_url": "redis://host:6379"}),
        json!({"sync_mode": "local", "redis_key_prefix": "dedup"}),
        json!({"on_redis_unavailable": "local_only"}),
    ] {
        let Err(error) = RequestDeduplication::new(&config, PluginHttpClient::default()) else {
            panic!("Redis-only key outside Redis mode must be rejected");
        };
        assert!(
            error.contains("require `sync_mode=redis`"),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn on_redis_unavailable_requires_a_known_policy() {
    const SENTINEL: &str = "sentinel-on-redis-unavailable-fallback-2d84";
    let Err(error) = RequestDeduplication::new(
        &json!({
            "sync_mode": "redis",
            "redis_url": "redis://host:6379",
            "on_redis_unavailable": SENTINEL
        }),
        PluginHttpClient::default(),
    ) else {
        panic!("unknown policy must be rejected");
    };
    assert!(error.contains("`on_redis_unavailable`"), "{error}");
    assert!(
        error.contains("`fail_closed`") && error.contains("`local_only`"),
        "diagnostic must name accepted values: {error}"
    );
    assert!(
        !error.contains(SENTINEL),
        "diagnostic must not echo the rejected value: {error}"
    );
    assert!(
        !error.contains("got:"),
        "diagnostic must stay value-redacted: {error}"
    );
}

/// request_deduplication's Redis admission path must not leak credential-bearing
/// values through shared `RedisConfig` validation diagnostics.
#[test]
fn request_deduplication_redis_validation_diagnostics_are_value_redacted() {
    const PASSWORD: &str = "sentinel-dedup-redis-password-aa11";
    const USER: &str = "sentinel-dedup-redis-user-bb22";

    // No Redis-only keys: admission reaches RedisConfig sync_mode validation.
    let Err(sync_error) = RequestDeduplication::new(
        &json!({
            "sync_mode": format!("redsi-{PASSWORD}"),
        }),
        PluginHttpClient::default(),
    ) else {
        panic!("invalid sync_mode must be rejected");
    };
    assert!(
        sync_error.contains("`sync_mode`") && sync_error.contains("`local` or `redis`"),
        "expected RedisConfig sync_mode diagnostic: {sync_error}"
    );
    assert!(
        !sync_error.contains(PASSWORD),
        "dedup sync_mode diagnostic must not echo sentinel: {sync_error}"
    );

    // Redis-only keys outside Redis mode: reject without echoing URL credentials.
    let Err(mode_error) = RequestDeduplication::new(
        &json!({
            "sync_mode": "local",
            "redis_url": format!("redis://{USER}:{PASSWORD}@cache.internal:6379/0"),
            "redis_password": PASSWORD,
        }),
        PluginHttpClient::default(),
    ) else {
        panic!("Redis-only keys outside Redis mode must be rejected");
    };
    assert!(
        mode_error.contains("require `sync_mode=redis`"),
        "expected redis-only-key diagnostic: {mode_error}"
    );
    for secret in [PASSWORD, USER, "cache.internal"] {
        assert!(
            !mode_error.contains(secret),
            "redis-only-key diagnostic must not echo {secret:?}: {mode_error}"
        );
    }

    let Err(url_error) = RequestDeduplication::new(
        &json!({
            "sync_mode": "redis",
            "redis_url": format!("http://{USER}:{PASSWORD}@cache.internal:6379/0#{PASSWORD}"),
        }),
        PluginHttpClient::default(),
    ) else {
        panic!("invalid redis_url scheme must be rejected");
    };
    assert!(
        url_error.contains("`redis_url`") && url_error.contains("scheme"),
        "expected redis_url diagnostic: {url_error}"
    );
    for secret in [PASSWORD, USER, "http://", "cache.internal"] {
        assert!(
            !url_error.contains(secret),
            "dedup redis_url diagnostic must not echo {secret:?}: {url_error}"
        );
    }
}

/// GHSA-f72h-jm2p-mc73: an unreachable coordination store must not silently
/// downgrade to a per-process ownership decision. The default refuses; the
/// opt-in policy preserves the previous availability behavior.
#[tokio::test]
async fn unreachable_redis_fails_closed_by_default_and_local_only_on_request() {
    let fail_closed = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1
    }));
    let mut ctx = body_ctx("POST", "/payments", br#"{"amount":1}"#);
    let mut headers = keyed_headers("outage-key", "api.example.test", 12);
    match fail_closed.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 503),
        other => panic!("expected fail-closed 503, got {other:?}"),
    }
    assert!(request_identity(&fail_closed, &ctx).is_none());

    let local_only = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1,
        "on_redis_unavailable": "local_only"
    }));
    let mut ctx = body_ctx("POST", "/payments", br#"{"amount":1}"#);
    let mut headers = keyed_headers("outage-key", "api.example.test", 12);
    assert!(matches!(
        local_only.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&local_only, &ctx).is_some());
}

#[tokio::test]
async fn test_get_request_passes_through() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("GET", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "abc-123".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_post_without_key_passes_through() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_enforce_required_rejects_missing_key() {
    let config = json!({
        "enforce_required": true
    });
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("idempotency"));
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                parsed["error"],
                "Missing required idempotency header: idempotency-key"
            );
        }
        _ => panic!("Expected Reject"),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_first_request_passes_then_replay() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    // First request with idempotency key — should pass through
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "key-1".to_string());

    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx1).is_some());

    // Simulate response caching
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let body = b"{\"id\": 123}";

    let _ = plugin
        .on_final_response_body(&mut ctx1, 201, &response_headers, body)
        .await;

    // Second request with same key — should replay
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "key-1".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(headers.get("x-idempotent-replayed").unwrap(), "true");
            assert_eq!(&body[..], b"{\"id\": 123}");
            assert_eq!(
                ctx2.metadata
                    .get("request_deduplication.replayed")
                    .map(String::as_str),
                Some("true"),
                "replays must publish the bounded marker consumed by transcript audit"
            );
        }
        _ => panic!("Expected RejectBinary replay, got {:?}", result),
    }
}

fn exposing_rate_limiter() -> RateLimiting {
    RateLimiting::new(
        &json!({
            "limit_by": "ip",
            "expose_headers": true,
            "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
        }),
        PluginHttpClient::default(),
    )
    .unwrap()
}

/// Run `rate_limiting` (2900) ahead of deduplication (3010) as the chain does:
/// charge the budget, then let it forward its `x-ratelimit-*` telemetry.
async fn keyed_request_after_rate_limit(
    limiter: &RateLimiting,
    key: &str,
) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = new_ctx("POST", "/api/rl");
    assert!(matches!(
        limiter.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), key.to_string());
    assert!(matches!(
        limiter.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    (ctx, headers)
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn forwarded_rate_limit_telemetry_does_not_split_a_retried_operation() {
    let _policy = pinned_policy_guard();
    let limiter = exposing_rate_limiter();
    let plugin = make_plugin(json!({}));

    let (mut first, mut first_headers) = keyed_request_after_rate_limit(&limiter, "rl-1").await;
    assert_eq!(
        first_headers
            .get("x-ratelimit-remaining")
            .map(String::as_str),
        Some("99")
    );
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first).await;

    // The client retries the identical operation. Only the gateway's own budget
    // counter differs, so it must replay rather than be refused as a different
    // request.
    let (mut retry, mut retry_headers) = keyed_request_after_rate_limit(&limiter, "rl-1").await;
    assert_eq!(
        retry_headers
            .get("x-ratelimit-remaining")
            .map(String::as_str),
        Some("98")
    );
    match plugin.before_proxy(&mut retry, &mut retry_headers).await {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
            assert_eq!(&body[..], b"{\"ok\":true}");
        }
        other => panic!("expected a replay of the completed operation, got {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn rewritten_rate_limit_header_still_distinguishes_operations() {
    let _policy = pinned_policy_guard();
    let limiter = exposing_rate_limiter();
    let plugin = make_plugin(json!({}));

    let (mut first, mut first_headers) = keyed_request_after_rate_limit(&limiter, "rl-2").await;
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first).await;

    // A value the limiter did not publish (client-chosen or rewritten by a
    // later plugin) is backend-visible request content and stays bound.
    let (mut other, mut other_headers) = keyed_request_after_rate_limit(&limiter, "rl-2").await;
    other_headers.insert("x-ratelimit-remaining".to_string(), "forged".to_string());
    assert_fingerprint_conflict(plugin.before_proxy(&mut other, &mut other_headers).await);

    // A case-variant duplicate of a published field is a second field line the
    // backend receives folded into the limiter's own value, so it is a
    // different request even though its value coincides.
    let (mut duplicated, mut duplicated_headers) =
        keyed_request_after_rate_limit(&limiter, "rl-2").await;
    assert_eq!(
        duplicated_headers
            .get("x-ratelimit-limit")
            .map(String::as_str),
        Some("100")
    );
    duplicated_headers.insert("X-RateLimit-Limit".to_string(), "100".to_string());
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut duplicated, &mut duplicated_headers)
            .await,
    );

    // A duplicate must not let the limiter's own line drop out while the
    // other line stands in for the field: `100` + `X-RateLimit-Limit: 200`
    // egresses as a folded `200, 100`, which is not the single `200` a
    // rewritten field carries.
    let (mut rewritten, mut rewritten_headers) =
        keyed_request_after_rate_limit(&limiter, "rl-3").await;
    rewritten_headers.insert("x-ratelimit-limit".to_string(), "200".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut rewritten, &mut rewritten_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut rewritten).await;
    let (mut folded, mut folded_headers) = keyed_request_after_rate_limit(&limiter, "rl-3").await;
    folded_headers.insert("X-RateLimit-Limit".to_string(), "200".to_string());
    assert_fingerprint_conflict(plugin.before_proxy(&mut folded, &mut folded_headers).await);
}

/// Run `correlation_id` ahead of deduplication as the chain does, on a keyed
/// body-bearing POST, optionally carrying a caller-supplied correlation value.
async fn keyed_request_after_custom_correlation(
    correlation: &ferrum_edge::plugins::correlation_id::CorrelationId,
    header_name: &str,
    key: &str,
    client_value: Option<&str>,
) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = body_ctx("POST", "/billing/invoices", br#"{"id":1}"#);
    if let Some(value) = client_value {
        ctx.headers
            .insert(header_name.to_string(), value.to_string());
    }
    assert!(matches!(
        correlation.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut headers = keyed_headers(key, "api.example.test", 8);
    if let Some(value) = client_value {
        headers.insert(header_name.to_string(), value.to_string());
    }
    assert!(matches!(
        correlation.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    (ctx, headers)
}

fn assert_replayed(result: PluginResult) {
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
            assert_eq!(&body[..], b"{\"ok\":true}");
        }
        other => panic!("expected a replay of the completed operation, got {other:?}"),
    }
}

/// A `correlation_id` instance with a custom `header_name` mints a fresh value
/// per request when the client sends none. That gateway-minted value is
/// per-request state, not caller intent, so a byte-identical retry must
/// replay instead of returning a false 409 (issue #7621). A caller-supplied
/// value in the same field stays bound.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn gateway_generated_custom_correlation_id_does_not_split_a_retried_operation() {
    use ferrum_edge::plugins::correlation_id::CorrelationId;

    let _policy = pinned_policy_guard();
    for header_name in ["x-billing-id", "x-order-reference"] {
        let correlation =
            CorrelationId::new(&json!({"header_name": header_name, "echo_downstream": true}))
                .expect("valid correlation config");
        let plugin = make_plugin(json!({"ttl_seconds": 120}));
        let key = format!("demo-{header_name}");

        let (mut first, mut first_headers) =
            keyed_request_after_custom_correlation(&correlation, header_name, &key, None).await;
        let first_id = first_headers
            .get(header_name)
            .cloned()
            .expect("the gateway forwards a generated id");
        assert!(matches!(
            plugin.before_proxy(&mut first, &mut first_headers).await,
            PluginResult::Continue
        ));
        complete_response(&plugin, &mut first).await;

        let (mut retry, mut retry_headers) =
            keyed_request_after_custom_correlation(&correlation, header_name, &key, None).await;
        assert_ne!(
            retry_headers.get(header_name),
            Some(&first_id),
            "each request mints a unique id"
        );
        assert_replayed(plugin.before_proxy(&mut retry, &mut retry_headers).await);

        // A later plugin rewriting the field to a value the gateway did not
        // mint is backend-visible request content and stays bound.
        let (mut rewritten, mut rewritten_headers) =
            keyed_request_after_custom_correlation(&correlation, header_name, &key, None).await;
        rewritten_headers.insert(header_name.to_string(), "rewritten".to_string());
        assert_fingerprint_conflict(
            plugin
                .before_proxy(&mut rewritten, &mut rewritten_headers)
                .await,
        );
    }
}

/// A case-variant duplicate line beside a gateway-generated correlation value
/// folds with it on egress (`march, <uuid>`), so the generated line must stay
/// bound rather than let the other line stand in for the whole field.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn generated_correlation_id_with_a_case_variant_duplicate_stays_bound() {
    use ferrum_edge::plugins::correlation_id::CorrelationId;

    let _policy = pinned_policy_guard();
    let correlation =
        CorrelationId::new(&json!({"header_name": "x-billing-id", "echo_downstream": true}))
            .expect("valid correlation config");
    let plugin = make_plugin(json!({"ttl_seconds": 120}));

    let (mut first, mut first_headers) = keyed_request_after_custom_correlation(
        &correlation,
        "x-billing-id",
        "demo-dup",
        Some("march"),
    )
    .await;
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first).await;

    let (mut folded, mut folded_headers) =
        keyed_request_after_custom_correlation(&correlation, "x-billing-id", "demo-dup", None)
            .await;
    folded_headers.insert("X-Billing-Id".to_string(), "march".to_string());
    assert_fingerprint_conflict(plugin.before_proxy(&mut folded, &mut folded_headers).await);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn caller_supplied_custom_correlation_id_still_distinguishes_operations() {
    use ferrum_edge::plugins::correlation_id::CorrelationId;

    let _policy = pinned_policy_guard();
    let correlation =
        CorrelationId::new(&json!({"header_name": "x-billing-id", "echo_downstream": true}))
            .expect("valid correlation config");
    let plugin = make_plugin(json!({"ttl_seconds": 120}));

    let (mut first, mut first_headers) = keyed_request_after_custom_correlation(
        &correlation,
        "x-billing-id",
        "demo-2",
        Some("march"),
    )
    .await;
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first).await;

    let (mut same, mut same_headers) = keyed_request_after_custom_correlation(
        &correlation,
        "x-billing-id",
        "demo-2",
        Some("march"),
    )
    .await;
    assert_replayed(plugin.before_proxy(&mut same, &mut same_headers).await);

    let (mut changed, mut changed_headers) = keyed_request_after_custom_correlation(
        &correlation,
        "x-billing-id",
        "demo-2",
        Some("april"),
    )
    .await;
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut changed, &mut changed_headers)
            .await,
    );

    // The gateway-minted exemption must not swallow a changed body.
    let (mut minted, mut minted_headers) =
        keyed_request_after_custom_correlation(&correlation, "x-billing-id", "demo-3", None).await;
    assert!(matches!(
        plugin.before_proxy(&mut minted, &mut minted_headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut minted).await;
    let (mut other_body, mut other_body_headers) =
        keyed_request_after_custom_correlation(&correlation, "x-billing-id", "demo-3", None).await;
    other_body.request_body_bytes = Some(Bytes::from_static(br#"{"id":2}"#));
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut other_body, &mut other_body_headers)
            .await,
    );
}

/// A dedup context as the protocol entry paths build it: bound to the effective
/// static response-presentation policy of the plugin-cache generation that will
/// run on its response path.
fn policy_bound_ctx(digest: Option<[u8; 32]>) -> RequestContext {
    let mut ctx = new_ctx("POST", "/api");
    set_response_presentation_policy_digest_for_test(&mut ctx, digest);
    ctx
}

/// Digest of the effective static response-presentation policy for an ordered
/// list of `response_transformer` configs, exactly as the plugin cache folds it.
fn presentation_digest_for(configs: &[serde_json::Value]) -> [u8; 32] {
    let mut plugins: Vec<ResponseTransformer> = Vec::new();
    for config in configs {
        let plugin = ResponseTransformer::new(config);
        plugins.push(plugin.expect("valid response_transformer config"));
    }
    let mut contributions: Vec<(&str, [u8; 32])> = Vec::new();
    for plugin in &plugins {
        let ResponsePresentationPolicy::Static(digest) = plugin
            .response_presentation_policy()
            .expect("response_transformer must enroll in replay provenance")
        else {
            panic!("response_transformer policy must be statically provable");
        };
        contributions.push((plugin.name(), digest));
    }
    presentation_policy_digest(contributions)
}

fn redaction_transformer(value: &str) -> serde_json::Value {
    json!({
        "runtime_overlay_scope": "redaction",
        "rules": [{
            "operation": "update",
            "target": "header",
            "key": "x-account",
            "value": value,
        }],
    })
}

/// An RTDS gate flip with no config reload must retire a stored replay: the
/// finalized replay path skips the transform the new gate just enabled.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn replay_is_rejected_after_response_policy_changes() {
    use ferrum_edge::modes::mesh::config::{MeshRuntimeOverlay, RuntimeValue};
    use ferrum_edge::plugins::response_transformer::runtime_overlay;

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));
    let digest = presentation_digest_for(&[redaction_transformer("redacted")]);
    let mut first_ctx = policy_bound_ctx(Some(digest));
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "policy-change".to_string())]);
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut fields = HashMap::new();
    fields.insert(
        "ferrum.response_transformer.redaction.enabled".to_string(),
        RuntimeValue::Bool(true),
    );
    runtime_overlay::apply_overlay(&MeshRuntimeOverlay { fields });

    let mut replay_ctx = policy_bound_ctx(Some(digest));
    let result = plugin
        .before_proxy(&mut replay_ctx, &mut first_headers)
        .await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));
    assert!(!finalized_response_replay_for_test(&replay_ctx));
    runtime_overlay::reset_for_test();
}

/// The residual the gate map alone cannot cover: the RTDS gate publication is
/// byte-identical, but the operator edited the static redaction rule. A replay
/// stored under the old rule must not skip the new one.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn replay_is_rejected_when_static_redaction_rules_change_under_an_unchanged_gate() {
    use ferrum_edge::plugins::response_transformer::runtime_overlay;

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));

    let before = presentation_digest_for(&[redaction_transformer("account-id")]);
    let after = presentation_digest_for(&[redaction_transformer("[redacted]")]);
    assert_ne!(
        before, after,
        "a static redaction-rule edit must change the presentation policy digest"
    );

    let mut first_ctx = policy_bound_ctx(Some(before));
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "static-rule-change".to_string(),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    // Same process, same gate map, same idempotency key — only the static rules
    // moved. The gate stamp is unchanged, so gate-only provenance would replay.
    let mut replay_ctx = policy_bound_ctx(Some(after));
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "a replay stored under superseded static rules must be refused, got {result:?}"
    );
    assert!(!finalized_response_replay_for_test(&replay_ctx));
    runtime_overlay::reset_for_test();
}

/// Equivalent policy must stay replayable: an unrelated reload that rebuilds the
/// same configuration derives the same digest, so retained responses survive.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn replay_survives_a_rebuild_of_equivalent_response_policy() {
    use ferrum_edge::plugins::response_transformer::runtime_overlay;

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));

    let stored_under = presentation_digest_for(&[redaction_transformer("[redacted]")]);
    // Rebuilt from an equivalent config whose keys were written in a different
    // order — the digest is content-derived and order-independent.
    let rebuilt = presentation_digest_for(&[json!({
        "rules": [{
            "key": "x-account",
            "value": "[redacted]",
            "target": "header",
            "operation": "update",
        }],
        "runtime_overlay_scope": "redaction",
    })]);
    assert_eq!(
        stored_under, rebuilt,
        "equivalent static policy must derive an identical digest across rebuilds"
    );

    let mut first_ctx = policy_bound_ctx(Some(stored_under));
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "equivalent-policy".to_string(),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut replay_ctx = policy_bound_ctx(Some(rebuilt));
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::RejectBinary {
                status_code: 201,
                ..
            }
        ),
        "an equivalent policy must still replay, got {result:?}"
    );
    assert!(finalized_response_replay_for_test(&replay_ctx));
    runtime_overlay::reset_for_test();
}

/// Response header/body rules are not commutative, so the same instances in a
/// different configured order are a different presentation policy.
#[test]
fn presentation_policy_digest_is_order_sensitive_across_transformer_instances() {
    let first = json!({
        "rules": [{"operation": "remove", "target": "header", "key": "x-internal"}],
    });
    let second = json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "x-internal",
            "value": "public",
        }],
    });

    let forward = presentation_digest_for(&[first.clone(), second.clone()]);
    let reversed = presentation_digest_for(&[second, first.clone()]);
    assert_ne!(
        forward, reversed,
        "reordered transformer instances produce a different client representation \
         and must not share replay provenance"
    );

    let single = presentation_digest_for(&[first]);
    assert_ne!(
        forward, single,
        "adding a transformer instance must change the presentation policy digest"
    );
    let empty = presentation_policy_digest(Vec::<(&str, [u8; 32])>::new());
    assert_ne!(
        empty, single,
        "an empty policy is itself a policy and must not collide with a configured one"
    );
}

/// Digest of the effective static response-presentation policy for an ordered
/// list of `(plugin_name, config)` pairs, exactly as the plugin cache folds it
/// over one proxy's configured execution order. Unlike `presentation_digest_for`
/// this spans plugin *types*, which is what the completeness claim rests on.
fn presentation_digest_for_plugin_specs(specs: &[(&str, serde_json::Value)]) -> [u8; 32] {
    let plugins: Vec<Arc<dyn Plugin>> = specs
        .iter()
        .map(|(name, config)| {
            create_plugin_with_http_client(name, config, PluginHttpClient::default())
                .unwrap_or_else(|err| panic!("{name} config must be valid: {err}"))
                .unwrap_or_else(|| panic!("{name} must be a built-in plugin"))
        })
        .collect();
    let contributions: Vec<(&str, [u8; 32])> = plugins
        .iter()
        .filter_map(|plugin| match plugin.response_presentation_policy() {
            Some(ResponsePresentationPolicy::Static(digest)) => Some((plugin.name(), digest)),
            Some(ResponsePresentationPolicy::Dynamic) => {
                panic!(
                    "{} has no statically provable policy to fold",
                    plugin.name()
                )
            }
            None => None,
        })
        .collect();
    presentation_policy_digest(contributions)
}

/// `sse` with the given wrapping policy. `wrap_non_sse_responses` rewrites the
/// client-visible body into `data: ...` event framing, and `require_get_method`
/// is off so the policy is reachable on the non-safe methods dedup covers.
fn sse_wrapping_config(wrap: bool, retry_ms: u64) -> serde_json::Value {
    json!({
        "require_get_method": false,
        "require_accept_header": false,
        "wrap_non_sse_responses": wrap,
        "retry_ms": retry_ms,
    })
}

fn mcp_gateway_config(upstream_url: &str) -> serde_json::Value {
    json!({
        "enabled": true,
        "mode": "aggregate_router",
        "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
        "servers": {
            "github": {
                "upstream_url": upstream_url,
                "namespace": "github",
                "enabled": true,
            }
        },
    })
}

/// The completeness residual this repair closes: the RTDS gate map and every
/// `response_transformer` rule are unchanged, but an `sse` wrap was enabled.
/// The finalized-replay path skips that wrap while `after_proxy` still relabels
/// the response `text/event-stream`, so a replay stored before the change would
/// be delivered unwrapped under an event-stream label.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn replay_is_rejected_when_a_non_response_transformer_presentation_policy_changes() {
    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    ferrum_edge::plugins::response_transformer::runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));
    let unchanged_transformer = redaction_transformer("[redacted]");

    let before = presentation_digest_for_plugin_specs(&[
        ("sse", sse_wrapping_config(false, 3000)),
        ("response_transformer", unchanged_transformer.clone()),
    ]);
    let after = presentation_digest_for_plugin_specs(&[
        ("sse", sse_wrapping_config(true, 3000)),
        ("response_transformer", unchanged_transformer),
    ]);
    assert_ne!(
        before, after,
        "enabling an sse body wrap must change the presentation policy digest"
    );

    let mut first_ctx = policy_bound_ctx(Some(before));
    let mut headers = HashMap::from([("idempotency-key".to_string(), "sse-wrap".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut replay_ctx = policy_bound_ctx(Some(after));
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "a replay stored before the sse wrap was enabled must be refused, got {result:?}"
    );
    assert!(!finalized_response_replay_for_test(&replay_ctx));
}

/// `mcp_gateway` must not claim a statically provable presentation policy. Its
/// public URI/name rewrite is resolved against a per-session catalog re-listed
/// from upstream on a discovery TTL, so no digest computed at construction
/// describes it and a static enrollment would be a false compatibility claim.
#[test]
fn mcp_gateway_reports_a_dynamic_presentation_policy() {
    let plugin = create_plugin_with_http_client(
        "mcp_gateway",
        &mcp_gateway_config("http://mcp-alpha:8080"),
        PluginHttpClient::default(),
    )
    .expect("mcp_gateway config must be valid")
    .expect("mcp_gateway must be a built-in plugin");

    assert_eq!(
        plugin.response_presentation_policy(),
        Some(ResponsePresentationPolicy::Dynamic),
        "mcp_gateway's rewrite comes from live catalog state, not configuration"
    );
}

#[test]
fn internally_disabled_mcp_gateway_reports_no_presentation_policy() {
    let mut config = mcp_gateway_config("http://mcp-alpha:8080");
    config["enabled"] = serde_json::Value::Bool(false);
    let plugin =
        create_plugin_with_http_client("mcp_gateway", &config, PluginHttpClient::default())
            .expect("disabled mcp_gateway config must be valid")
            .expect("disabled mcp_gateway must remain a built-in plugin");

    assert_eq!(
        plugin.response_presentation_policy(),
        None,
        "an internally disabled mcp_gateway applies no response rewrite"
    );
}

/// The name list config admission uses must not drift from the runtime
/// behavior it stands in for: admission works on `PluginConfig` names before any
/// plugin exists, so the join between the two surfaces is by name alone.
#[test]
fn every_dynamic_presentation_plugin_name_reports_dynamic_when_constructed() {
    for name in DYNAMIC_RESPONSE_PRESENTATION_PLUGINS {
        let config = match *name {
            "mcp_gateway" => mcp_gateway_config("http://mcp-alpha:8080"),
            other => panic!("no test config for dynamic presentation plugin '{other}'"),
        };
        let plugin = create_plugin_with_http_client(name, &config, PluginHttpClient::default())
            .unwrap_or_else(|err| panic!("{name} config must be valid: {err}"))
            .unwrap_or_else(|| panic!("{name} must be a built-in plugin"));
        assert_eq!(
            plugin.response_presentation_policy(),
            Some(ResponsePresentationPolicy::Dynamic),
            "{name} is listed as dynamic for config admission but does not report Dynamic"
        );
    }
}

/// A conditionally dynamic name is joined to runtime behavior by name *and* by
/// the classifier that decides which of its configurations are unprovable, so
/// both directions have to be pinned. Getting either wrong is a real defect:
/// classifying a provable configuration as dynamic refuses a composition the
/// runtime would happily serve, and classifying an unprovable one as static
/// admits a replay whose producing policy was never witnessed.
#[test]
fn every_conditionally_dynamic_presentation_plugin_reports_both_modes() {
    for name in CONDITIONALLY_DYNAMIC_RESPONSE_PRESENTATION_PLUGINS {
        let (dynamic_config, provable_config) = match *name {
            "a2a_gateway" => (
                json!({"discovery": {
                    "trust_forwarded_headers": true,
                    "allowed_public_origins": ["https://agents.example.com"]
                }}),
                json!({"discovery": {"public_base_url": "https://agents.example.com"}}),
            ),
            other => panic!("no test config for conditionally dynamic plugin '{other}'"),
        };

        let dynamic =
            create_plugin_with_http_client(name, &dynamic_config, PluginHttpClient::default())
                .unwrap_or_else(|err| panic!("{name} dynamic config must be valid: {err}"))
                .unwrap_or_else(|| panic!("{name} must be a built-in plugin"));
        assert_eq!(
            dynamic.response_presentation_policy(),
            Some(ResponsePresentationPolicy::Dynamic),
            "{name} is classified dynamic for this config but does not report Dynamic"
        );

        let provable =
            create_plugin_with_http_client(name, &provable_config, PluginHttpClient::default())
                .unwrap_or_else(|err| panic!("{name} provable config must be valid: {err}"))
                .unwrap_or_else(|| panic!("{name} must be a built-in plugin"));
        assert!(
            matches!(
                provable.response_presentation_policy(),
                Some(ResponsePresentationPolicy::Static(_))
            ),
            "{name} must stay composable with deduplication when its rewrite is \
             a pure function of configuration"
        );
    }
}

/// A proxy whose presentation policy cannot be established retains nothing for
/// replay. Without this, a `Dynamic` plugin's `None` digest would compare equal
/// to the next request's `None` and replay under a catalog nobody witnessed.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn unprovable_presentation_policy_retains_no_replayable_representation() {
    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    ferrum_edge::plugins::response_transformer::runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = policy_bound_ctx(None);
    let mut headers = HashMap::from([("idempotency-key".to_string(), "unprovable".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    // Same unestablished policy on both sides. "Unknown" must not match
    // "unknown" — the second request is refused rather than replayed.
    let mut replay_ctx = policy_bound_ctx(None);
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "an unprovable presentation policy must never replay, got {result:?}"
    );
    assert!(!finalized_response_replay_for_test(&replay_ctx));
}

/// A representation stored under a provable policy must not be replayed to a
/// later request whose policy could not be established — the direction that
/// matters after a reload adds an `mcp_gateway` to a proxy that already has
/// retained responses.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn provable_stored_policy_does_not_replay_under_an_unprovable_live_policy() {
    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    ferrum_edge::plugins::response_transformer::runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));

    let stored_under = presentation_digest_for(&[redaction_transformer("[redacted]")]);
    let mut first_ctx = policy_bound_ctx(Some(stored_under));
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "provable-then-not".to_string(),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut replay_ctx = policy_bound_ctx(None);
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "a stored replay must not be served once the live policy is unprovable, got {result:?}"
    );
    assert!(!finalized_response_replay_for_test(&replay_ctx));
}

/// The complement of the rejection above: an unrelated reload that rebuilds an
/// equivalent multi-plugin presentation policy must keep replays serviceable,
/// so provenance retires only representations that are genuinely superseded.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn replay_survives_an_equivalent_rebuild_of_a_multi_plugin_presentation_policy() {
    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    ferrum_edge::plugins::response_transformer::runtime_overlay::reset_for_test();
    let plugin = make_plugin(json!({}));

    let stored_under = presentation_digest_for_plugin_specs(&[
        ("sse", sse_wrapping_config(true, 3000)),
        ("response_transformer", redaction_transformer("[redacted]")),
    ]);
    // Same accepted policy, written with the object members in another order.
    let rebuilt = presentation_digest_for_plugin_specs(&[
        (
            "sse",
            json!({
                "retry_ms": 3000,
                "wrap_non_sse_responses": true,
                "require_accept_header": false,
                "require_get_method": false,
            }),
        ),
        (
            "response_transformer",
            json!({
                "rules": [{
                    "key": "x-account",
                    "value": "[redacted]",
                    "target": "header",
                    "operation": "update",
                }],
                "runtime_overlay_scope": "redaction",
            }),
        ),
    ]);
    assert_eq!(
        stored_under, rebuilt,
        "equivalent multi-plugin policy must derive an identical digest across rebuilds"
    );

    let mut first_ctx = policy_bound_ctx(Some(stored_under));
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "equivalent-multi".to_string(),
    )]);
    assert!(matches!(
        plugin.before_proxy(&mut first_ctx, &mut headers).await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut replay_ctx = policy_bound_ctx(Some(rebuilt));
    let result = plugin.before_proxy(&mut replay_ctx, &mut headers).await;
    assert!(
        matches!(
            result,
            PluginResult::RejectBinary {
                status_code: 201,
                ..
            }
        ),
        "an equivalent policy must still replay, got {result:?}"
    );
    assert!(finalized_response_replay_for_test(&replay_ctx));
}

/// Presence, multiplicity, and configured order across plugin *types* all move
/// the digest. Order matters in production because `priority_override` and
/// multiple instances can put an `sse` wrap on either side of a
/// `response_transformer` body rule, and the two orders are different bytes.
#[test]
fn presentation_policy_digest_covers_presence_multiplicity_and_order_across_plugin_types() {
    let sse = ("sse", sse_wrapping_config(true, 3000));
    let transformer = ("response_transformer", redaction_transformer("[redacted]"));

    let transformer_only = presentation_digest_for_plugin_specs(std::slice::from_ref(&transformer));
    let with_sse = presentation_digest_for_plugin_specs(&[sse.clone(), transformer.clone()]);
    assert_ne!(
        transformer_only, with_sse,
        "adding an enrolled plugin of another type must change the digest"
    );

    let reversed = presentation_digest_for_plugin_specs(&[transformer.clone(), sse.clone()]);
    assert_ne!(
        with_sse, reversed,
        "an sse wrap before vs. after a body rule is a different representation"
    );

    let duplicated =
        presentation_digest_for_plugin_specs(&[sse.clone(), sse.clone(), transformer.clone()]);
    assert_ne!(
        with_sse, duplicated,
        "a second instance of the same plugin must change the digest"
    );
}

/// Pins the audited exclusion set. These plugins transform response bodies but
/// deliberately contribute no provenance: `compression` and `grpc_web` are
/// coding/framing mechanics bound by the request fingerprint rather than static
/// presentation policy, and the AI guards re-run their current-policy decision
/// over the replayed bytes through `requires_replay_response_body_transform`.
/// Enrolling one of them later must be a deliberate change, not a drift.
#[test]
fn audited_non_presentation_body_transforms_do_not_contribute_provenance() {
    let guard = json!({"pii_patterns": ["email"], "action": "redact"});
    let governor = json!({
        "default_action": "allow",
        "tools": { "filesystem.write": { "action": "deny" } }
    });
    for (name, config) in [
        ("compression", json!({})),
        ("grpc_web", json!({})),
        ("ai_response_guard", guard),
        ("ai_tool_governor", governor),
    ] {
        let plugin = create_plugin_with_http_client(name, &config, PluginHttpClient::default())
            .unwrap_or_else(|err| panic!("{name} config must be valid: {err}"))
            .unwrap_or_else(|| panic!("{name} must be a built-in plugin"));
        assert!(
            plugin.response_presentation_policy().is_none(),
            "{name} is an audited exclusion from replay provenance; enrolling it must be \
             a deliberate change with its own reasoning"
        );
    }
}

/// A request that never observed the effective static policy has unprovable
/// provenance and must not leave a replayable representation in Redis.
#[test]
fn redis_persistence_is_refused_without_complete_provenance() {
    let plugin = make_plugin(json!({}));
    assert!(
        request_deduplication_redis_payload_for_test(
            &plugin,
            201,
            HashMap::new(),
            b"{\"ok\":true}",
            None,
        )
        .is_none(),
        "incomplete replay provenance must never be persisted for cross-process replay"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn committed_replay_skips_second_response_body_transform() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({}));
    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "finalized".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup
            .on_final_response_body(
                &mut first_ctx,
                200,
                &HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
                b"presented-once",
            )
            .await,
        PluginResult::Continue
    ));

    let mut replay_ctx = new_ctx("POST", "/api");
    let mut replay_headers =
        HashMap::from([("idempotency-key".to_string(), "finalized".to_string())]);
    let replay = dedup
        .before_proxy(&mut replay_ctx, &mut replay_headers)
        .await;
    let transforms: Vec<Arc<dyn Plugin>> = vec![Arc::new(AppendingResponseTransform)];
    match finalize_plugin_rejection_for_test(&transforms, &mut replay_ctx, replay).await {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"presented-once"),
        other => panic!("expected finalized replay, got {other:?}"),
    }
    assert_eq!(
        replay_ctx
            .metadata
            .get("test:replay-inspected")
            .map(String::as_str),
        Some("true"),
        "finalized replays must still run response inspection"
    );

    let mut ordinary_ctx = new_ctx("POST", "/api");
    let ordinary = PluginResult::RejectBinary {
        status_code: 200,
        body: Bytes::from_static(b"presented-once"),
        headers: HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
    };
    match finalize_plugin_rejection_for_test(&transforms, &mut ordinary_ctx, ordinary).await {
        PluginResult::RejectBinary { body, .. } => {
            assert_eq!(&body[..], b"presented-once|transformed")
        }
        other => panic!("expected ordinary transformed response, got {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn committed_replay_runs_current_ai_response_redaction() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({}));
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let stale_body = br#"{"choices":[{"message":{"content":"Contact user@example.com"}}]}"#;

    let mut first_ctx = new_ctx("POST", "/chat");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "guard-replay".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, 200, &response_headers, stale_body)
            .await,
        PluginResult::Continue
    ));

    let guard = AiResponseGuard::new(&json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }))
    .unwrap();
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(guard)];
    let mut replay_ctx = new_ctx("POST", "/chat");
    let mut replay_headers =
        HashMap::from([("idempotency-key".to_string(), "guard-replay".to_string())]);
    let replay = dedup
        .before_proxy(&mut replay_ctx, &mut replay_headers)
        .await;

    match finalize_plugin_rejection_for_test(&plugins, &mut replay_ctx, replay).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(
                !body.contains("user@example.com"),
                "stale PII replayed: {body}"
            );
            assert!(body.contains("[REDACTED:pii:email]"), "{body}");
        }
        other => panic!("expected redacted finalized replay, got {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn committed_replay_runs_current_tool_argument_redaction() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({}));
    let response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let stale_body = json!({
        "id": "chatcmpl-replay",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "filesystem.write",
                        "arguments": "{\"token\":\"sk-STALESECRET123\"}"
                    }
                }]
            }
        }]
    })
    .to_string()
    .into_bytes();

    let mut first_ctx = new_ctx("POST", "/chat");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "governor-replay".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, 200, &response_headers, &stale_body)
            .await,
        PluginResult::Continue
    ));

    let governor = AiToolGovernor::new(
        &json!({
            "default_action": "allow",
            "tools": {
                "filesystem.write": {
                    "action": "redact_args",
                    "blocked_arg_patterns": [{
                        "name": "secret",
                        "regex": "sk-[A-Za-z0-9]+"
                    }]
                }
            }
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(governor)];
    let mut replay_ctx = new_ctx("POST", "/chat");
    let mut replay_headers =
        HashMap::from([("idempotency-key".to_string(), "governor-replay".to_string())]);
    let replay = dedup
        .before_proxy(&mut replay_ctx, &mut replay_headers)
        .await;

    match finalize_plugin_rejection_for_test(&plugins, &mut replay_ctx, replay).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(
                !body.contains("sk-STALESECRET123"),
                "stale tool secret replayed: {body}"
            );
            assert!(body.contains("[REDACTED_TOOL_ARG:secret]"), "{body}");
        }
        other => panic!("expected governed finalized replay, got {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn committed_replay_fails_closed_when_required_transform_cannot_rewrite() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({}));
    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "failed-redaction".to_string(),
    )]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup
            .on_final_response_body(
                &mut first_ctx,
                200,
                &HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
                b"sensitive replay",
            )
            .await,
        PluginResult::Continue
    ));

    let mut replay_ctx = new_ctx("POST", "/api");
    let mut replay_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "failed-redaction".to_string(),
    )]);
    let replay = dedup
        .before_proxy(&mut replay_ctx, &mut replay_headers)
        .await;
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(FailingMandatoryReplayTransform)];

    match finalize_plugin_rejection_for_test(&plugins, &mut replay_ctx, replay).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert_eq!(&body[..], br#"{"error":"response redaction failed"}"#);
        }
        other => panic!("required replay rewrite must fail closed, got {other:?}"),
    }
}

// Marker set by the proxy on `ctx.metadata` while the response-body hooks run
// over a synthetic 2xx plugin short-circuit body (mirrors
// `crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY`, which is `pub(crate)` and
// therefore not reachable from this external test crate).
const SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY: &str = "ferrum:synthetic_short_circuit";

// Marker set by an ownership producer (e.g. `ai_federation`) on `ctx.metadata`
// once a billable/side-effecting external operation has a committed or ambiguous
// outcome behind a synthetic short-circuit (mirrors the `pub(crate)`
// `crate::plugins::EXTERNAL_OPERATION_COMPLETED_METADATA_KEY`, which is not
// reachable from this external test crate).
const EXTERNAL_OPERATION_COMPLETED_METADATA_KEY: &str = "ferrum:external_operation_completed";

// A FRESH request that this plugin marked in-flight, then short-circuited by a
// LATER `before_proxy` plugin (e.g. a 2xx `fault_injection` abort / synthetic AI
// response), must NOT have its synthetic body stored under the idempotency key.
// A subsequent request with the same key must be treated as a brand-new request
// (Continue), not replayed from a poisoned cache entry.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn synthetic_short_circuit_2xx_is_not_stored_under_dedup_key() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    // First request acquires the in-flight marker and a dedup key.
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "key-1".to_string());

    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx1).is_some());

    // A later before_proxy plugin short-circuits with a synthetic 2xx body. The
    // proxy marks the context before running the response-body hooks; emulate it.
    ctx1.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let result = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, b"{\"synthetic\": true}")
        .await;
    assert!(matches!(result, PluginResult::Continue));

    // Nothing was cached: no completed-response bytes are retained, and the
    // in-flight marker was released (not left dangling until TTL).
    assert_eq!(
        assert_completed_size_exact(&plugin),
        0,
        "synthetic short-circuit body must not be stored as a completed response"
    );

    // A second request with the SAME key is treated as Fresh — it passes
    // through to the backend rather than replaying the synthetic body.
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "key-1".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "second request with same key must pass through, not replay a synthetic body; got {result:?}"
    );
    assert!(request_identity(&plugin, &ctx2).is_some());
}

// Marker set by the shared H1/H2/H3 reject finalizer for every finalized
// successful HTTP 2xx synthetic short-circuit (including empty 200 and 204), independent
// of whether synthetic response-body hooks ran. Mirrors
// `crate::proxy::FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY`.
const FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY: &str = "ferrum:finalized_synthetic_response";

async fn finalize_empty_synthetic_and_assert_second_request_continues(
    status_code: u16,
    idempotency_key: &str,
) {
    let dedup = Arc::new(make_plugin(json!({})));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::clone(&dedup) as Arc<dyn Plugin>];

    let mut ctx = new_ctx("POST", "/orders");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), idempotency_key.to_string());
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&dedup, &ctx).is_some());

    let finalized = finalize_plugin_rejection_for_test(
        &plugins,
        &mut ctx,
        PluginResult::Reject {
            status_code,
            body: String::new(),
            headers: HashMap::new(),
        },
    )
    .await;
    match finalized {
        PluginResult::RejectBinary {
            status_code: final_status,
            ..
        } => assert_eq!(final_status, status_code),
        other => panic!("expected finalized RejectBinary, got {other:?}"),
    }
    assert!(
        !ctx.metadata
            .contains_key(FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY),
        "internal finalized-synthetic signal must be consumed before transaction logging"
    );
    assert_eq!(
        assert_completed_size_exact(&dedup),
        0,
        "empty/204 synthetic successes must not be stored as completed responses"
    );

    let mut retry_ctx = new_ctx("POST", "/orders");
    let mut retry_headers = HashMap::new();
    retry_headers.insert("idempotency-key".to_string(), idempotency_key.to_string());
    let retry = dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await;
    assert!(
        matches!(retry, PluginResult::Continue),
        "identical request after finalized empty/204 synthetic success must not see a stale 409; got {retry:?}"
    );
}

#[tokio::test]
async fn empty_synthetic_200_releases_dedup_inflight_via_finalized_signal() {
    finalize_empty_synthetic_and_assert_second_request_continues(200, "empty-200-key").await;
}

#[tokio::test]
async fn synthetic_204_releases_dedup_inflight_via_finalized_signal() {
    finalize_empty_synthetic_and_assert_second_request_continues(204, "empty-204-key").await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn h3_deferred_committed_hooks_keep_finalized_signal_for_empty_synthetic_success() {
    let _policy = pinned_policy_guard();
    let dedup = Arc::new(make_plugin(json!({})));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::clone(&dedup) as Arc<dyn Plugin>];

    let mut ctx = new_ctx("POST", "/orders");
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "h3-empty-204-key".to_string(),
    );
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    let finalized = finalize_plugin_rejection_without_committed_hooks_for_test(
        &plugins,
        &mut ctx,
        PluginResult::Reject {
            status_code: 204,
            body: String::new(),
            headers: HashMap::new(),
        },
    )
    .await;
    assert!(matches!(
        finalized,
        PluginResult::RejectBinary {
            status_code: 204,
            ..
        }
    ));
    assert!(
        ctx.metadata
            .contains_key(FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY),
        "H3 finalizer mode must preserve the marker for its later committed-hook phase"
    );

    dedup
        .on_response_committed(&mut ctx, 204, &HashMap::new(), &[])
        .await;
    ctx.metadata
        .remove(FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY);

    let mut retry_ctx = new_ctx("POST", "/orders");
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "h3-empty-204-key".to_string(),
    );
    let retry = dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await;
    assert!(
        matches!(retry, PluginResult::Continue),
        "later H3 committed hook must release in-flight ownership; got {retry:?}"
    );
}

#[tokio::test]
async fn non_2xx_plugin_reject_retains_dedup_inflight_until_ttl() {
    let dedup = Arc::new(make_plugin(json!({
        "inflight_ttl_seconds": 60,
        "ttl_seconds": 60
    })));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::clone(&dedup) as Arc<dyn Plugin>];

    let mut ctx = new_ctx("POST", "/orders");
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "non-2xx-retain-key".to_string(),
    );
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    let finalized = finalize_plugin_rejection_for_test(
        &plugins,
        &mut ctx,
        PluginResult::Reject {
            status_code: 503,
            body: r#"{"error":"upstream unavailable"}"#.to_string(),
            headers: HashMap::new(),
        },
    )
    .await;
    assert!(matches!(
        finalized,
        PluginResult::RejectBinary {
            status_code: 503,
            ..
        }
    ));
    assert!(
        !ctx.metadata
            .contains_key(FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY),
        "non-2xx rejects must not set the finalized-synthetic success signal"
    );

    let mut retry_ctx = new_ctx("POST", "/orders");
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "non-2xx-retain-key".to_string(),
    );
    assert!(
        matches!(
            dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "non-2xx downstream rejection must intentionally retain in-flight ownership until TTL"
    );

    request_deduplication_expire_inflight_entries_for_test(&dedup);
    let mut after_ttl_ctx = new_ctx("POST", "/orders");
    let mut after_ttl_headers = HashMap::new();
    after_ttl_headers.insert(
        "idempotency-key".to_string(),
        "non-2xx-retain-key".to_string(),
    );
    assert!(matches!(
        dedup
            .before_proxy(&mut after_ttl_ctx, &mut after_ttl_headers)
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn late_finalized_synthetic_release_does_not_clear_successor_marker() {
    let dedup = Arc::new(make_plugin(json!({
        "inflight_ttl_seconds": 1,
        "ttl_seconds": 60
    })));
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::clone(&dedup) as Arc<dyn Plugin>];

    let mut first_ctx = new_ctx("POST", "/orders");
    let mut first_headers = HashMap::new();
    first_headers.insert(
        "idempotency-key".to_string(),
        "successor-safe-key".to_string(),
    );
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));

    // Simulate the original request dying without committing; TTL cleanup makes
    // the key available for a successor with a new owner token.
    request_deduplication_expire_inflight_entries_for_test(&dedup);

    let mut successor_ctx = new_ctx("POST", "/orders");
    let mut successor_headers = HashMap::new();
    successor_headers.insert(
        "idempotency-key".to_string(),
        "successor-safe-key".to_string(),
    );
    assert!(matches!(
        dedup
            .before_proxy(&mut successor_ctx, &mut successor_headers)
            .await,
        PluginResult::Continue
    ));

    // A late finalizer for the original request still carries that request's
    // ownership state. Token matching must leave the successor's marker intact.
    let _ = finalize_plugin_rejection_for_test(
        &plugins,
        &mut first_ctx,
        PluginResult::Reject {
            status_code: 200,
            body: String::new(),
            headers: HashMap::new(),
        },
    )
    .await;

    let mut conflict_ctx = new_ctx("POST", "/orders");
    let mut conflict_headers = HashMap::new();
    conflict_headers.insert(
        "idempotency-key".to_string(),
        "successor-safe-key".to_string(),
    );
    assert!(
        matches!(
            dedup
                .before_proxy(&mut conflict_ctx, &mut conflict_headers)
                .await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "late finalized-synthetic release must not clear a successor's in-flight marker"
    );
}

// A FRESH request marked in-flight by this plugin, then short-circuited by a
// synthetic response AFTER a committed/ambiguous external operation (the
// `ai_federation` provider-call lifecycle), must not release the in-flight
// marker on the early final-body pass and must not cache the synthetic body.
// Instead the observe-only committed hook publishes a non-replayable 409
// tombstone so an identical retry is rejected deterministically for the cache
// TTL rather than either re-running the side effect (fresh) or eating a bare
// "already in progress" in-flight conflict. This isolates the shared dedup
// lifecycle exercised end-to-end by the `ai_federation` suite, without the
// federation plugin, so a future dedup refactor cannot silently drop it again.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn external_operation_completed_publishes_non_replayable_tombstone_at_commit() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    // First request acquires the in-flight marker and a dedup key.
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "ext-op-key".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx1, &mut headers1).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&plugin, &ctx1).is_some());

    // The proxy marks the synthetic short-circuit before running the response
    // body hooks; the external-operation marker is what a committed provider
    // call sets. The early final-body pass must retain ownership: it neither
    // stores the synthetic body nor releases the in-flight marker.
    ctx1.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    ctx1.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    assert!(matches!(
        plugin
            .on_final_response_body(&mut ctx1, 200, &response_headers, b"{\"synthetic\": true}")
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        assert_completed_size_exact(&plugin),
        0,
        "synthetic external-operation body must not be stored as a replayable response"
    );

    // The proxy clears the synthetic marker before the committed hook. The
    // observe-only committed hook then publishes the non-replayable tombstone.
    ctx1.metadata.remove(SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY);
    plugin
        .on_response_committed(&mut ctx1, 200, &response_headers, b"{\"synthetic\": true}")
        .await;

    // A retry with the SAME key must be rejected as a completed non-replayable
    // operation (409 "cannot be replayed safely"), NOT treated as fresh (which
    // would re-run the side effect) and NOT returned as a bare in-flight 409.
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "ext-op-key".to_string());
    match plugin.before_proxy(&mut ctx2, &mut headers2).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 409);
            assert!(
                String::from_utf8_lossy(&body).contains("cannot be replayed safely"),
                "retry after a committed external operation must return the non-replayable tombstone, got {}",
                String::from_utf8_lossy(&body)
            );
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("expected non-replayable completed tombstone, got {other:?}"),
    }
}

/// GHSA-8cr6-rw38-7j59: the external-operation tombstone replaces an in-flight
/// marker that blocked duplicates for `inflight_ttl_seconds`, so it must never
/// expire sooner than that lease. `inflight_ttl_seconds` may legitimately exceed
/// `ttl_seconds` (a long-running backend with a short replay-retention window);
/// retaining the barrier for only `ttl_seconds` there would make an
/// already-performed billable operation executable again EARLIER than the bare
/// marker did.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn external_operation_tombstone_outlives_a_shorter_ttl_than_the_inflight_lease() {
    let _policy = pinned_policy_guard();
    // Short replay retention, long in-flight protection.
    let plugin = make_plugin(json!({
        "ttl_seconds": 1,
        "inflight_ttl_seconds": 60
    }));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "barrier-key".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut ctx1, &mut headers1).await,
        PluginResult::Continue
    ));

    ctx1.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    ctx1.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    assert!(matches!(
        plugin
            .on_final_response_body(&mut ctx1, 200, &response_headers, b"{\"synthetic\": true}")
            .await,
        PluginResult::Continue
    ));
    ctx1.metadata.remove(SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY);
    plugin
        .on_response_committed(&mut ctx1, 200, &response_headers, b"{\"synthetic\": true}")
        .await;

    // Past `ttl_seconds`, well inside `inflight_ttl_seconds`. An ordinary
    // completed replay would legitimately have expired here; the execution
    // barrier must not.
    tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "barrier-key".to_string());
    match plugin.before_proxy(&mut ctx2, &mut headers2).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409);
            assert!(
                String::from_utf8_lossy(&body).contains("cannot be replayed safely"),
                "unexpected barrier body: {}",
                String::from_utf8_lossy(&body)
            );
        }
        other => panic!(
            "the external-operation barrier must outlive ttl_seconds when \
             inflight_ttl_seconds is longer, got {other:?}"
        ),
    }
}

/// GHSA-8cr6-rw38-7j59: neither response-byte admission limit may demote a
/// completed external operation back to an `InFlight` lease. The fixed-size
/// fallback barrier owns the longer completion deadline and consumes no
/// completed-response byte budget.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn external_operation_barrier_survives_tiny_entry_and_total_byte_budgets() {
    let _policy = pinned_policy_guard();
    for (label, config) in [
        (
            "entry",
            json!({
                "ttl_seconds": 60,
                "inflight_ttl_seconds": 1,
                "max_entry_size_bytes": 1,
                "max_total_size_bytes": 8192
            }),
        ),
        (
            "total",
            json!({
                "ttl_seconds": 60,
                "inflight_ttl_seconds": 1,
                "max_entry_size_bytes": 8192,
                "max_total_size_bytes": 1
            }),
        ),
    ] {
        let plugin = make_plugin(config);
        let key = format!("tiny-{label}-barrier");
        let mut owner_ctx = new_ctx("POST", "/api");
        let mut owner_headers = HashMap::from([("idempotency-key".to_string(), key.clone())]);
        assert!(matches!(
            plugin
                .before_proxy(&mut owner_ctx, &mut owner_headers)
                .await,
            PluginResult::Continue
        ));

        owner_ctx.metadata.insert(
            SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
            "true".to_string(),
        );
        owner_ctx.metadata.insert(
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
            "true".to_string(),
        );
        assert!(matches!(
            plugin
                .on_final_response_body(
                    &mut owner_ctx,
                    200,
                    &HashMap::new(),
                    b"externally-executed"
                )
                .await,
            PluginResult::Continue
        ));
        owner_ctx
            .metadata
            .remove(SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY);
        plugin
            .on_response_committed(&mut owner_ctx, 200, &HashMap::new(), b"externally-executed")
            .await;

        assert_eq!(plugin.tracked_keys_count(), Some(1));
        assert_eq!(
            assert_completed_size_exact(&plugin),
            0,
            "{label} budget must retain no response bytes"
        );

        // If admission had merely retained the old in-flight marker, this
        // deterministic expiry would reopen the operation. It must not affect
        // the explicit completion barrier.
        request_deduplication_expire_inflight_entries_for_test(&plugin);
        let mut protected_ctx = new_ctx("POST", "/api");
        let mut protected_headers = HashMap::from([("idempotency-key".to_string(), key.clone())]);
        assert!(
            matches!(
                plugin
                    .before_proxy(&mut protected_ctx, &mut protected_headers)
                    .await,
                PluginResult::Reject {
                    status_code: 409,
                    ..
                }
            ),
            "{label} budget shortened the completion barrier to inflight_ttl_seconds"
        );

        // The key becomes executable only after the barrier's own authoritative
        // max(ttl, inflight_ttl) deadline.
        request_deduplication_expire_execution_barriers_for_test(&plugin);
        let mut expired_ctx = new_ctx("POST", "/api");
        let mut expired_headers = HashMap::from([("idempotency-key".to_string(), key.clone())]);
        assert!(
            matches!(
                plugin
                    .before_proxy(&mut expired_ctx, &mut expired_headers)
                    .await,
                PluginResult::Continue
            ),
            "{label} barrier did not expire at its own retention deadline"
        );
    }
}

/// A response-byte admission skip must not shorten an external operation's
/// protection when the replay TTL is shorter than the in-flight lease.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn oversized_external_operation_barrier_outlives_short_replay_ttl() {
    let _policy = pinned_policy_guard();
    for (label, config) in [
        (
            "entry",
            json!({
                "ttl_seconds": 1,
                "inflight_ttl_seconds": 60,
                "max_entry_size_bytes": 1,
                "max_total_size_bytes": 8192
            }),
        ),
        (
            "total",
            json!({
                "ttl_seconds": 1,
                "inflight_ttl_seconds": 60,
                "max_entry_size_bytes": 8192,
                "max_total_size_bytes": 1
            }),
        ),
    ] {
        let plugin = make_plugin(config);
        let key = format!("long-lease-{label}");
        let mut owner_ctx = new_ctx("POST", "/api");
        let mut owner_headers = HashMap::from([("idempotency-key".to_string(), key.clone())]);
        assert!(matches!(
            plugin
                .before_proxy(&mut owner_ctx, &mut owner_headers)
                .await,
            PluginResult::Continue
        ));
        owner_ctx.metadata.insert(
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
            "true".to_string(),
        );
        assert!(matches!(
            plugin
                .on_final_response_body(&mut owner_ctx, 200, &HashMap::new(), b"executed")
                .await,
            PluginResult::Continue
        ));

        tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;

        let mut retry_ctx = new_ctx("POST", "/api");
        let mut retry_headers = HashMap::from([("idempotency-key".to_string(), key)]);
        assert!(
            matches!(
                plugin
                    .before_proxy(&mut retry_ctx, &mut retry_headers)
                    .await,
                PluginResult::Reject {
                    status_code: 409,
                    ..
                }
            ),
            "{label} size-skip barrier expired at ttl_seconds instead of inflight_ttl_seconds"
        );
    }
}

/// Total-capacity skip overflow must also retain the in-flight lease when replay
/// TTL is shorter than `inflight_ttl_seconds`.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn total_capacity_barrier_overflow_outlives_short_replay_ttl() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entries": 1,
        "ttl_seconds": 1,
        "inflight_ttl_seconds": 60,
        "max_entry_size_bytes": 8192,
        "max_total_size_bytes": 1
    }));

    for key in ["total-overflow-a", "total-overflow-b"] {
        let mut owner_ctx = new_ctx("POST", "/api");
        let mut owner_headers = HashMap::from([("idempotency-key".to_string(), key.to_string())]);
        assert!(matches!(
            plugin
                .before_proxy(&mut owner_ctx, &mut owner_headers)
                .await,
            PluginResult::Continue
        ));
        owner_ctx.metadata.insert(
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
            "true".to_string(),
        );
        assert!(matches!(
            plugin
                .on_final_response_body(&mut owner_ctx, 200, &HashMap::new(), b"executed")
                .await,
            PluginResult::Continue
        ));
    }

    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;

    let mut blocked_ctx = new_ctx("POST", "/api");
    let mut blocked_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "total-overflow-c".to_string(),
    )]);
    match plugin
        .before_proxy(&mut blocked_ctx, &mut blocked_headers)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            assert!(body.contains("execution-barrier capacity"));
        }
        other => {
            panic!("total-capacity barrier overflow must fail closed past ttl_seconds: {other:?}")
        }
    }
}

/// Per-key execution barriers are hard-capped. Additional completed operations
/// collapse into one fixed process-global refusal deadline rather than growing
/// attacker-influenced key storage or failing open.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn execution_barrier_capacity_overflow_is_bounded_and_fail_closed() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entries": 1,
        "ttl_seconds": 60,
        "inflight_ttl_seconds": 1,
        "max_entry_size_bytes": 1
    }));

    for key in ["barrier-cap-a", "barrier-cap-b"] {
        let mut ctx = new_ctx("POST", "/api");
        let mut headers = HashMap::from([("idempotency-key".to_string(), key.to_string())]);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        ctx.metadata.insert(
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
            "true".to_string(),
        );
        plugin
            .on_response_committed(&mut ctx, 200, &HashMap::new(), b"done")
            .await;
    }

    // Only the first per-key barrier persists. The second remains a raw lease
    // only until its ordinary in-flight expiry; the fixed global deadline is
    // the durable fail-closed protection.
    request_deduplication_expire_inflight_entries_for_test(&plugin);
    let mut blocked_ctx = new_ctx("POST", "/api");
    let mut blocked_headers =
        HashMap::from([("idempotency-key".to_string(), "barrier-cap-c".to_string())]);
    match plugin
        .before_proxy(&mut blocked_ctx, &mut blocked_headers)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            assert!(body.contains("execution-barrier capacity"));
        }
        _ => panic!("execution-barrier overflow must fail closed"),
    }
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(1),
        "overflow must not retain an additional long-lived per-key barrier"
    );
    assert_eq!(assert_completed_size_exact(&plugin), 0);

    request_deduplication_expire_execution_barriers_for_test(&plugin);
    let mut expired_ctx = new_ctx("POST", "/api");
    assert!(matches!(
        plugin
            .before_proxy(&mut expired_ctx, &mut blocked_headers)
            .await,
        PluginResult::Continue
    ));
}

/// A stale terminal hook must not publish over or clear the successor that
/// acquired after the execution barrier's authoritative deadline.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn expired_execution_barrier_stale_owner_cannot_touch_successor() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 60,
        "inflight_ttl_seconds": 1,
        "max_entry_size_bytes": 1
    }));
    let mut original_ctx = new_ctx("POST", "/api");
    let mut original_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "barrier-stale-owner".to_string(),
    )]);
    assert!(matches!(
        plugin
            .before_proxy(&mut original_ctx, &mut original_headers)
            .await,
        PluginResult::Continue
    ));
    let (logical_key, fingerprint) =
        request_identity(&plugin, &original_ctx).expect("owner identity");
    original_ctx.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    plugin
        .on_response_committed(&mut original_ctx, 200, &HashMap::new(), b"done")
        .await;

    request_deduplication_expire_execution_barriers_for_test(&plugin);
    let mut successor_ctx = new_ctx("POST", "/api");
    let mut successor_headers = original_headers.clone();
    assert!(matches!(
        plugin
            .before_proxy(&mut successor_ctx, &mut successor_headers)
            .await,
        PluginResult::Continue
    ));

    let mut stale_ctx = new_ctx("POST", "/api");
    request_deduplication_set_request_state_for_test(
        &plugin,
        &mut stale_ctx,
        &logical_key,
        &fingerprint,
        "stale-owner-token",
        None,
    );
    stale_ctx.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    plugin
        .on_response_committed(&mut stale_ctx, 200, &HashMap::new(), b"stale")
        .await;

    let mut duplicate_ctx = new_ctx("POST", "/api");
    let mut duplicate_headers = original_headers;
    assert!(
        matches!(
            plugin
                .before_proxy(&mut duplicate_ctx, &mut duplicate_headers)
                .await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "stale barrier owner cleared or published over its successor"
    );
}

/// Capacity eviction must inherit the protected completion's original
/// retention clock. Starting a fresh in-flight clock at eviction would shorten
/// a `ttl_seconds > inflight_ttl_seconds` completion under later pressure.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn protected_completion_eviction_preserves_original_barrier_deadline() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entries": 1,
        "ttl_seconds": 60,
        "inflight_ttl_seconds": 1
    }));

    let mut protected_ctx = new_ctx("POST", "/api");
    let mut protected_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "evicted-protected-completion".to_string(),
    )]);
    assert!(matches!(
        plugin
            .before_proxy(&mut protected_ctx, &mut protected_headers)
            .await,
        PluginResult::Continue
    ));
    protected_ctx.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    plugin
        .on_response_committed(&mut protected_ctx, 200, &HashMap::new(), b"done")
        .await;
    assert!(assert_completed_size_exact(&plugin) > 0);

    // A later ordinary completion creates pressure. The protected completion
    // becomes a fixed-size barrier; trimming continues to remove the ordinary
    // replay because barrier conversion releases bytes but not a map slot.
    let mut pressure_ctx = new_ctx("POST", "/pressure");
    let mut pressure_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "ordinary-pressure".to_string(),
    )]);
    assert!(matches!(
        plugin
            .before_proxy(&mut pressure_ctx, &mut pressure_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut pressure_ctx).await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(assert_completed_size_exact(&plugin), 0);

    request_deduplication_expire_inflight_entries_for_test(&plugin);
    let mut still_protected_ctx = new_ctx("POST", "/api");
    let mut still_protected_headers = protected_headers.clone();
    assert!(
        matches!(
            plugin
                .before_proxy(&mut still_protected_ctx, &mut still_protected_headers)
                .await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "capacity eviction shortened ttl_seconds to a fresh inflight_ttl_seconds lease"
    );

    request_deduplication_expire_execution_barriers_for_test(&plugin);
    let mut expired_ctx = new_ctx("POST", "/api");
    assert!(
        matches!(
            plugin
                .before_proxy(&mut expired_ctx, &mut protected_headers)
                .await,
            PluginResult::Continue
        ),
        "evicted barrier did not expire at the protected completion deadline"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_remote_502_is_stored_at_response_commit() {
    let _policy = pinned_policy_guard();
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(502).set_body_string("executed-once"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers = HashMap::new();
    first_headers.insert("idempotency-key".to_string(), "side-effect-key".to_string());
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut first_ctx, &mut first_headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };
    assert_eq!(status, 502);
    assert!(dedup.requires_response_committed_hook());
    dedup
        .on_response_committed(&mut first_ctx, status, &response_headers, &body)
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::new();
    retry_headers.insert("idempotency-key".to_string(), "side-effect-key".to_string());
    match dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 502);
            assert_eq!(&body[..], b"executed-once");
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("retry must replay without invoking again, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// Assert an idempotency key is still owned by a durable, non-executable
/// completion after its in-flight lease was expired.
///
/// The refusal may be the fixed non-replayable barrier, or the policy-mismatch
/// refusal a stored completion produces when the live policy moved or cannot be
/// established. Both are 409 barriers; what must never happen is admission of a
/// fresh execution, or handing back the externally executed response as a replay.
fn assert_barrier_refusal(result: PluginResult, context: &str) {
    let (status_code, body) = match result {
        PluginResult::Reject {
            status_code, body, ..
        } => (status_code, Bytes::from(body)),
        PluginResult::RejectBinary {
            status_code, body, ..
        } => (status_code, body),
        other => panic!("{context}; got {other:?}"),
    };
    assert_eq!(status_code, 409, "{context}");
    let body = String::from_utf8_lossy(&body);
    assert!(
        !body.contains("charged-once"),
        "{context}; the externally executed representation must not be replayed: {body}"
    );
    assert!(
        !body.contains("already in progress"),
        "{context}; the barrier must be a durable completion, not a surviving in-flight lease: \
         {body}"
    );
}

/// Terminate-mode serverless invocation whose committed response is refused for
/// replay because the request straddled a response-side gate publication.
///
/// GHSA-8cr6-rw38-7j59: the function already ran, so giving up only the replay
/// would leave the raw `inflight_ttl_seconds` lease as the sole protection and
/// make the billable operation executable again the moment it expired. The
/// committed hook must convert that exact ownership into the durable
/// non-replayable 409 execution barrier instead.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn serverless_commit_straddling_a_policy_publication_publishes_a_durable_barrier() {
    use ferrum_edge::modes::mesh::config::{MeshRuntimeOverlay, RuntimeValue};
    use ferrum_edge::plugins::response_transformer::runtime_overlay;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("charged-once"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "straddled-side-effect".to_string(),
    )]);
    // Pins this request's response-policy stamp.
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };
    assert_eq!(status, 200);

    // A response-side gate publication lands after the function executed and
    // before the response is committed: the representation straddles it, so it
    // belongs to no provable policy and cannot be retained as a replay.
    let mut fields = HashMap::new();
    fields.insert(
        "ferrum.response_transformer.redaction.enabled".to_string(),
        RuntimeValue::Bool(true),
    );
    runtime_overlay::apply_overlay(&MeshRuntimeOverlay { fields });

    dedup
        .on_response_committed(&mut ctx, status, &response_headers, &body)
        .await;

    // The barrier must not be the bounded in-flight lease.
    request_deduplication_expire_inflight_entries_for_test(&dedup);

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "straddled-side-effect".to_string(),
    )]);
    // A durable completion now owns the key. Whether it is refused as the fixed
    // non-replayable barrier or as a completion stored under a policy the retry
    // no longer shares, it is a 409 refusal rather than a fresh execution, and it
    // never hands back the real function response.
    assert_barrier_refusal(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        "a committed serverless side effect whose response straddled a policy publication must \
         leave a durable execution barrier, not become executable again",
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the protected operation must not be re-executed"
    );
    runtime_overlay::reset_for_test();
}

/// Same barrier requirement for the other refusal shape: the effective static
/// response-presentation policy could not be established at all (no plugin-cache
/// view, or a `ResponsePresentationPolicy::Dynamic` plugin on the proxy), so the
/// provenance is incomplete and the committed response is not replayable.
#[tokio::test]
async fn serverless_commit_without_provable_policy_publishes_a_durable_barrier() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("charged-once"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Incomplete provenance: no effective presentation-policy digest.
    let mut ctx = policy_bound_ctx(None);
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "dynamic-policy-side-effect".to_string(),
    )]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };

    dedup
        .on_response_committed(&mut ctx, status, &response_headers, &body)
        .await;
    request_deduplication_expire_inflight_entries_for_test(&dedup);

    let mut retry_ctx = policy_bound_ctx(None);
    let mut retry_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "dynamic-policy-side-effect".to_string(),
    )]);
    assert_barrier_refusal(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        "a committed serverless side effect with unprovable replay provenance must leave a \
         durable execution barrier",
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the protected operation must not be re-executed"
    );
}

/// The control for the two barrier tests above: a serverless response with
/// stable, complete policy provenance must still be published as an ordinary
/// replayable completion. Barrier conversion is the exception, not a blanket
/// downgrade of every externally executed response.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // `test_lock()` must span plugin awaits to serialize overlay state
async fn serverless_commit_with_provable_policy_stays_replayable() {
    use ferrum_edge::plugins::response_transformer::runtime_overlay;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("charged-once"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::from([(
        "idempotency-key".to_string(),
        "provable-side-effect".to_string(),
    )]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };

    // No policy publication between invocation and commit.
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, &body)
        .await;
    request_deduplication_expire_inflight_entries_for_test(&dedup);

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "provable-side-effect".to_string(),
    )]);
    match dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(&body[..], b"charged-once");
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("a provable serverless completion must stay replayable, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    runtime_overlay::reset_for_test();
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_completion_is_owned_by_every_dedup_instance() {
    let _policy = pinned_policy_guard();
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_string("one-side-effect"))
        .mount(&server)
        .await;

    let first = make_plugin(json!({"header_name": "idempotency-key-a"}));
    let second = make_plugin(json!({"header_name": "idempotency-key-b"}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::from([
        ("idempotency-key-a".to_string(), "owner-a".to_string()),
        ("idempotency-key-b".to_string(), "owner-b".to_string()),
    ]);
    for plugin in [&first, &second] {
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
    }

    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };
    assert_eq!(status, 503);

    // The ordinary final-body phase must leave both owners pending until the
    // settled committed terminal response is available.
    for plugin in [&first, &second] {
        assert!(matches!(
            plugin
                .on_final_response_body(&mut ctx, status, &response_headers, &body)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(plugin.tracked_keys_count(), Some(1));
    }

    // Each committed hook consumes only its own provenance and publishes into
    // its own cache. The first hook must not clear the second owner's marker.
    first
        .on_response_committed(&mut ctx, status, &response_headers, &body)
        .await;
    second
        .on_response_committed(&mut ctx, status, &response_headers, &body)
        .await;

    for (plugin, header_name, key) in [
        (&first, "idempotency-key-a", "owner-a"),
        (&second, "idempotency-key-b", "owner-b"),
    ] {
        let mut retry_ctx = new_ctx("POST", "/api");
        let mut retry_headers = HashMap::from([
            ("idempotency-key-a".to_string(), "owner-a".to_string()),
            ("idempotency-key-b".to_string(), "owner-b".to_string()),
        ]);
        assert_eq!(
            retry_headers.get(header_name).map(String::as_str),
            Some(key)
        );
        match plugin
            .before_proxy(&mut retry_ctx, &mut retry_headers)
            .await
        {
            PluginResult::RejectBinary {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 503);
                assert_eq!(&body[..], b"one-side-effect");
            }
            other => panic!("instance {header_name} did not retain its replay: {other:?}"),
        }
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_ambiguous_query_releases_every_dedup_owner() {
    let _policy = pinned_policy_guard();
    let first = make_plugin(json!({}));
    let second = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://function.example/invoke",
            "mode": "terminate",
            "forward_query_params": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = new_ctx("POST", "/api");
    ctx.set_raw_query_string("role=user&role=admin".to_string());
    let mut headers = HashMap::from([("idempotency-key".to_string(), "correctable".to_string())]);
    for dedup in [&first, &second] {
        assert!(matches!(
            dedup.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
    }
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("ambiguous query must reject before invocation, got {other:?}"),
        };
    assert!(body.contains("duplicate_query_parameter"));
    for dedup in [&first, &second] {
        dedup
            .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
            .await;
    }

    for dedup in [&first, &second] {
        let mut retry_ctx = new_ctx("POST", "/api");
        retry_ctx.set_raw_query_string("role=user&role=admin".to_string());
        let mut retry_headers =
            HashMap::from([("idempotency-key".to_string(), "correctable".to_string())]);
        assert!(matches!(
            dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
            PluginResult::Continue
        ));
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_encoded_body_releases_dedup_owner() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://function.example/invoke",
            "mode": "terminate",
            "forward_body": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let compressed = gzip_body(b"opaque");
    let mut ctx = new_ctx("POST", "/api");
    ctx.request_body_bytes = Some(Bytes::copy_from_slice(&compressed));
    let mut headers = HashMap::from([
        ("idempotency-key".to_string(), "encoded".to_string()),
        ("content-encoding".to_string(), "gzip".to_string()),
        ("content-length".to_string(), compressed.len().to_string()),
    ]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("encoded body must reject before invocation, got {other:?}"),
        };
    assert!(body.contains("encoded_request_body_unsupported"));
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    retry_ctx.request_body_bytes = Some(Bytes::from(compressed.clone()));
    let mut retry_headers = HashMap::from([
        ("idempotency-key".to_string(), "encoded".to_string()),
        ("content-encoding".to_string(), "gzip".to_string()),
        ("content-length".to_string(), compressed.len().to_string()),
    ]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_origin_encoded_marker_releases_dedup_owner() {
    let _policy = pinned_policy_guard();
    // A header-only request_transformer that stripped Content-Encoding leaves
    // the live header map identity-clean, but the init-time marker preserves the
    // original non-identity coding, so the serverless egress still fails closed —
    // and because nothing external ran, the dedup in-flight lock is released.
    const ORIGIN_ENCODED_REQUEST_METADATA_KEY: &str = "ferrum:origin_encoded_request";

    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://function.example/invoke",
            "mode": "terminate",
            "forward_body": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = new_ctx("POST", "/api");
    ctx.request_body_bytes = Some(Bytes::from_static(b"opaque-compressed"));
    ctx.metadata.insert(
        ORIGIN_ENCODED_REQUEST_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    // No content-encoding on the live map — the transformer removed it.
    let mut headers = HashMap::from([("idempotency-key".to_string(), "stripped".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("stripped-but-original encoding must reject, got {other:?}"),
        };
    assert!(body.contains("encoded_request_body_unsupported"));
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    retry_ctx.request_body_bytes = Some(Bytes::from_static(b"opaque-compressed"));
    let mut retry_headers =
        HashMap::from([("idempotency-key".to_string(), "stripped".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_ambiguous_query_releases_dedup_owner() {
    let _policy = pinned_policy_guard();
    // A governed query ambiguity (`+`) fails closed before any external call,
    // so the dedup in-flight lock is released for an identical retry.
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://function.example/invoke",
            "mode": "terminate",
            "forward_query_params": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = new_ctx("POST", "/api");
    ctx.set_raw_query_string("name=alice+bob".to_string());
    let mut headers = HashMap::from([("idempotency-key".to_string(), "ambiguous".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("ambiguous query must reject, got {other:?}"),
        };
    assert!(body.contains("ambiguous_query_encoding"));
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    retry_ctx.set_raw_query_string("name=alice+bob".to_string());
    let mut retry_headers =
        HashMap::from([("idempotency-key".to_string(), "ambiguous".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_pre_wire_invocation_failure_releases_dedup_owner() {
    let _policy = pinned_policy_guard();
    // A proven pre-wire transport failure (connection refused: nothing reached
    // the function) must release the dedup in-flight lock rather than retain the
    // anticipatory side-effect marker, so an identical retry is not blocked/
    // replayed until inflight_ttl for an operation that never ran.
    let closed_addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // Listener dropped above — the port is now refused.

    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("http://{closed_addr}/invoke"),
            "mode": "terminate",
            "timeout_ms": 2000
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::from([("idempotency-key".to_string(), "pre-wire".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("pre-wire failure must reject, got {other:?}"),
        };
    assert!(body.contains("invocation_failed"));
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers =
        HashMap::from([("idempotency-key".to_string(), "pre-wire".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_serverless_literal_ip_egress_denial_releases_dedup_owner() {
    let _policy = pinned_policy_guard();
    let policy = BackendEgressPolicy::from_env(BackendAllowIps::Both, "", "", true).unwrap();
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "http://169.254.169.254/invoke",
            "allow_plaintext": true,
            "mode": "terminate"
        }),
        PluginHttpClient::default_with_backend_allow_ips(policy),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers =
        HashMap::from([("idempotency-key".to_string(), "literal-denial".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("literal-IP denial must reject pre-wire, got {other:?}"),
        };
    assert!(body.contains("invocation_failed"));
    dedup
        .on_response_committed(&mut ctx, status, &response_headers, body.as_bytes())
        .await;

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers =
        HashMap::from([("idempotency-key".to_string(), "literal-denial".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Continue
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn terminal_replay_survives_active_capacity_then_becomes_tombstone() {
    let _policy = pinned_policy_guard();
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("side-effect-result"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({
        "max_entries": 1,
        // Two concurrent operations must both be admitted while the completed
        // entry target stays at one; `max_inflight_entries` defaults to
        // `max_entries` and is the hard live-marker ceiling.
        "max_inflight_entries": 2,
        "ttl_seconds": 300,
        "inflight_ttl_seconds": 300
    }));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "terminal-a".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut first_ctx, &mut first_headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected terminal serverless response, got {other:?}"),
        };

    // A distinct active request saturates max_entries before the terminal
    // response publishes. The owned completion must remain replayable instead
    // of being selected as the only capacity-eviction candidate.
    let mut second_ctx = new_ctx("POST", "/other");
    let mut second_headers =
        HashMap::from([("idempotency-key".to_string(), "ordinary-b".to_string())]);
    assert!(matches!(
        dedup
            .before_proxy(&mut second_ctx, &mut second_headers)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, status, &response_headers, &body)
            .await,
        PluginResult::Continue
    ));
    dedup
        .on_response_committed(&mut first_ctx, status, &response_headers, &body)
        .await;

    let mut replay_ctx = new_ctx("POST", "/api");
    let mut replay_headers =
        HashMap::from([("idempotency-key".to_string(), "terminal-a".to_string())]);
    match dedup
        .before_proxy(&mut replay_ctx, &mut replay_headers)
        .await
    {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(&body[..], b"side-effect-result");
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("owned completion was not replayable under active pressure: {other:?}"),
    }

    // Once the other request completes, strict capacity can no longer retain
    // both responses. Evicting the protected terminal replay must leave an
    // fixed-size execution barrier with the completion's original retention,
    // so a later Redis outage/lock expiry cannot allow the external side effect
    // to execute again.
    complete_response(&dedup, &mut second_ctx).await;
    let mut tombstone_ctx = new_ctx("POST", "/api");
    let mut tombstone_headers =
        HashMap::from([("idempotency-key".to_string(), "terminal-a".to_string())]);
    assert!(matches!(
        dedup
            .before_proxy(&mut tombstone_ctx, &mut tombstone_headers)
            .await,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn oversized_terminal_serverless_response_retains_inflight_protection() {
    let _policy = pinned_policy_guard();
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 128]))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({"max_entry_size_bytes": 32}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "oversized-key".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    let (status, response_headers, body) =
        match finalized_egress(&serverless, &mut first_ctx, &mut first_headers).await {
            PluginResult::RejectBinary {
                status_code,
                headers,
                body,
            } => (status_code, headers, body),
            other => panic!("expected oversized terminal response, got {other:?}"),
        };
    dedup
        .on_response_committed(&mut first_ctx, status, &response_headers, &body)
        .await;
    assert_eq!(dedup.tracked_keys_count(), Some(1));

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers =
        HashMap::from([("idempotency-key".to_string(), "oversized-key".to_string())]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn oversized_buffered_fallback_retains_uncertain_serverless_protection() {
    let _policy = pinned_policy_guard();
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(600).set_body_string("invalid status"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({"max_entry_size_bytes": 32}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate",
            "on_error": "continue"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut first_ctx = new_ctx("POST", "/api");
    let mut first_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "oversized-fallback-key".to_string(),
    )]);
    assert!(matches!(
        dedup.before_proxy(&mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        finalized_egress(&serverless, &mut first_ctx, &mut first_headers).await,
        PluginResult::Continue
    ));

    let backend_body = vec![b'y'; 128];
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, 200, &HashMap::new(), &backend_body)
            .await,
        PluginResult::Continue
    ));
    dedup
        .on_response_committed(&mut first_ctx, 200, &HashMap::new(), &backend_body)
        .await;
    assert_eq!(dedup.tracked_keys_count(), Some(1));

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "oversized-fallback-key".to_string(),
    )]);
    assert!(matches!(
        dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn multiple_instances_release_only_their_own_inflight_ownership() {
    let _policy = pinned_policy_guard();
    let first = make_plugin(json!({"header_name": "Idempotency-Key"}));
    let second = make_plugin(json!({"header_name": "Idempotency-Key"}));
    let mut ctx = body_ctx("POST", "/api", br#"{"value":1}"#);
    let mut headers = keyed_headers("shared-key", "example.test", 11);

    assert!(matches!(
        first.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    ctx.metadata.insert(
        "ferrum:release_dedup_inflight_on_commit".to_string(),
        "true".to_string(),
    );
    first
        .on_response_committed(&mut ctx, 503, &HashMap::new(), b"rejected")
        .await;

    let mut first_retry_ctx = body_ctx("POST", "/api", br#"{"value":1}"#);
    let mut first_retry_headers = keyed_headers("shared-key", "example.test", 11);
    assert!(matches!(
        first
            .before_proxy(&mut first_retry_ctx, &mut first_retry_headers)
            .await,
        PluginResult::Continue
    ));

    let mut second_retry_ctx = body_ctx("POST", "/api", br#"{"value":1}"#);
    let mut second_retry_headers = keyed_headers("shared-key", "example.test", 11);
    assert!(matches!(
        second
            .before_proxy(&mut second_retry_ctx, &mut second_retry_headers)
            .await,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));

    second
        .on_response_committed(&mut ctx, 503, &HashMap::new(), b"rejected")
        .await;
}

/// Two proxy-scoped instances with distinct headers must each complete and
/// release their own ownership. Before #2378, shared request-metadata slots
/// meant the earlier instance retained a stale in-flight marker after a
/// successful response.
async fn two_instances_buffered_completion_releases_independently(
    first: RequestDeduplication,
    second: RequestDeduplication,
) {
    let body = br#"{"order":1}"#;
    let mut ctx = body_ctx("POST", "/orders", body);
    let mut headers = dual_keyed_headers("key-a", "key-b", "orders.example", body.len());
    mark_both_fresh(&first, &second, &mut ctx, &mut headers).await;
    assert_eq!(first.tracked_keys_count(), Some(1));
    assert_eq!(second.tracked_keys_count(), Some(1));

    complete_response(&first, &mut ctx).await;
    assert!(
        request_identity(&first, &ctx).is_none(),
        "first instance must consume only its own completion state"
    );
    assert!(
        request_identity(&second, &ctx).is_some(),
        "second instance must retain its ownership after the first completes"
    );
    complete_response(&second, &mut ctx).await;
    assert!(request_identity(&second, &ctx).is_none());
    assert_eq!(first.tracked_keys_count(), Some(1));
    assert_eq!(second.tracked_keys_count(), Some(1));

    let mut retry_a = body_ctx("POST", "/orders", body);
    let mut retry_a_headers = dual_keyed_headers("key-a", "key-b", "orders.example", body.len());
    match first.before_proxy(&mut retry_a, &mut retry_a_headers).await {
        PluginResult::RejectBinary {
            status_code,
            headers: response_headers,
            ..
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(
                response_headers
                    .get("x-idempotent-replayed")
                    .map(String::as_str),
                Some("true"),
                "repeated key A must observe completed replay, not a stale 409"
            );
        }
        other => panic!("expected completed replay for key A, got {other:?}"),
    }

    let mut retry_b = body_ctx("POST", "/orders", body);
    let mut retry_b_headers = dual_keyed_headers("key-a", "key-b", "orders.example", body.len());
    match second
        .before_proxy(&mut retry_b, &mut retry_b_headers)
        .await
    {
        PluginResult::RejectBinary {
            status_code,
            headers: response_headers,
            ..
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(
                response_headers
                    .get("x-idempotent-replayed")
                    .map(String::as_str),
                Some("true"),
                "repeated key B must observe completed replay, not a stale 409"
            );
        }
        other => panic!("expected completed replay for key B, got {other:?}"),
    }
}

#[tokio::test]
async fn two_instances_distinct_headers_local_buffered_completion_releases_independently() {
    two_instances_buffered_completion_releases_independently(
        make_local_sibling("Idempotency-Key", "dedup-a"),
        make_local_sibling("X-Operation-Key", "dedup-b"),
    )
    .await;
}

#[tokio::test]
async fn two_instances_distinct_headers_redis_prefixed_buffered_completion_releases_independently()
{
    two_instances_buffered_completion_releases_independently(
        make_redis_sibling("Idempotency-Key", "dedup-a", "orders:dedup:a"),
        make_redis_sibling("X-Operation-Key", "dedup-b", "orders:dedup:b"),
    )
    .await;
}

async fn two_instances_streamed_completion_releases_independently(
    first: RequestDeduplication,
    second: RequestDeduplication,
) {
    let mut ctx = new_ctx("POST", "/orders");
    let mut headers = dual_keyed_headers("stream-a", "stream-b", "orders.example", 0);
    mark_both_fresh(&first, &second, &mut ctx, &mut headers).await;
    assert!(first.should_buffer_response_body(&ctx));
    assert!(second.should_buffer_response_body(&ctx));
    assert!(!first.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new()
    ));
    assert!(!second.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new()
    ));

    first
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(16))
        .await;
    assert!(
        request_identity(&first, &ctx).is_none(),
        "clean stream end must release only the first instance's ownership"
    );
    assert!(request_identity(&second, &ctx).is_some());
    assert_eq!(first.tracked_keys_count(), Some(0));
    assert_eq!(second.tracked_keys_count(), Some(1));

    second
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(16))
        .await;
    assert!(request_identity(&second, &ctx).is_none());
    assert_eq!(second.tracked_keys_count(), Some(0));

    let mut retry_a = new_ctx("POST", "/orders");
    let mut retry_a_headers = dual_keyed_headers("stream-a", "stream-b", "orders.example", 0);
    assert!(
        matches!(
            first.before_proxy(&mut retry_a, &mut retry_a_headers).await,
            PluginResult::Continue
        ),
        "clean streamed completion must not leave a stale in-flight conflict for key A"
    );

    let mut retry_b = new_ctx("POST", "/orders");
    let mut retry_b_headers = dual_keyed_headers("stream-a", "stream-b", "orders.example", 0);
    assert!(
        matches!(
            second
                .before_proxy(&mut retry_b, &mut retry_b_headers)
                .await,
            PluginResult::Continue
        ),
        "clean streamed completion must not leave a stale in-flight conflict for key B"
    );
}

#[tokio::test]
async fn two_instances_distinct_headers_local_streamed_completion_releases_independently() {
    two_instances_streamed_completion_releases_independently(
        make_local_sibling("Idempotency-Key", "dedup-a"),
        make_local_sibling("X-Operation-Key", "dedup-b"),
    )
    .await;
}

#[tokio::test]
async fn two_instances_distinct_headers_redis_prefixed_streamed_completion_releases_independently()
{
    two_instances_streamed_completion_releases_independently(
        make_redis_sibling("Idempotency-Key", "dedup-a", "orders:dedup:a"),
        make_redis_sibling("X-Operation-Key", "dedup-b", "orders:dedup:b"),
    )
    .await;
}

async fn two_instances_interrupted_stream_retains_independently(
    first: RequestDeduplication,
    second: RequestDeduplication,
) {
    let mut ctx = new_ctx("POST", "/orders");
    let mut headers = dual_keyed_headers("hold-a", "hold-b", "orders.example", 0);
    mark_both_fresh(&first, &second, &mut ctx, &mut headers).await;

    first
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(8))
        .await;
    assert!(
        request_identity(&first, &ctx).is_some(),
        "interrupted stream must retain first-instance ownership until TTL"
    );
    assert!(
        request_identity(&second, &ctx).is_some(),
        "first instance's interrupted stream must not consume the second instance's state"
    );
    assert_eq!(first.tracked_keys_count(), Some(1));
    assert_eq!(second.tracked_keys_count(), Some(1));

    second
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(8))
        .await;
    assert!(request_identity(&second, &ctx).is_some());
    assert_eq!(second.tracked_keys_count(), Some(1));

    let mut retry_a = new_ctx("POST", "/orders");
    let mut retry_a_headers = dual_keyed_headers("hold-a", "hold-b", "orders.example", 0);
    assert!(
        matches!(
            first.before_proxy(&mut retry_a, &mut retry_a_headers).await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "interrupted stream for key A must keep blocking retries until TTL"
    );

    let mut retry_b = new_ctx("POST", "/orders");
    let mut retry_b_headers = dual_keyed_headers("hold-a", "hold-b", "orders.example", 0);
    assert!(
        matches!(
            second
                .before_proxy(&mut retry_b, &mut retry_b_headers)
                .await,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "interrupted stream for key B must keep blocking retries until TTL"
    );
}

#[tokio::test]
async fn two_instances_distinct_headers_local_interrupted_stream_retains_independently() {
    two_instances_interrupted_stream_retains_independently(
        make_local_sibling("Idempotency-Key", "dedup-a"),
        make_local_sibling("X-Operation-Key", "dedup-b"),
    )
    .await;
}

#[tokio::test]
async fn two_instances_distinct_headers_redis_prefixed_interrupted_stream_retains_independently() {
    two_instances_interrupted_stream_retains_independently(
        make_redis_sibling("Idempotency-Key", "dedup-a", "orders:dedup:a"),
        make_redis_sibling("X-Operation-Key", "dedup-b", "orders:dedup:b"),
    )
    .await;
}

#[tokio::test]
async fn test_concurrent_duplicate_returns_conflict() {
    let config = json!({});
    let plugin = make_plugin(config);

    // First request marks key as in-flight
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "inflight-key".to_string());

    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    // Second request with same key while first is still in-flight
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "inflight-key".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409);
            assert!(body.contains("already in progress"));
        }
        _ => panic!("Expected 409 Conflict"),
    }
}

#[tokio::test]
async fn test_concurrent_first_requests_only_one_reaches_backend() {
    let plugin = Arc::new(make_plugin(json!({})));
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::new();

    for _ in 0..16 {
        let plugin = Arc::clone(&plugin);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let mut ctx = new_ctx("POST", "/api");
            let mut headers = HashMap::new();
            headers.insert("idempotency-key".to_string(), "race-key".to_string());

            barrier.wait().await;
            plugin.before_proxy(&mut ctx, &mut headers).await
        }));
    }

    let mut continues = 0;
    let mut conflicts = 0;
    for handle in handles {
        match handle.await.unwrap() {
            PluginResult::Continue => continues += 1,
            PluginResult::Reject {
                status_code: 409, ..
            } => conflicts += 1,
            other => panic!("unexpected result: {other:?}"),
        }
    }

    assert_eq!(continues, 1);
    assert_eq!(conflicts, 15);
}

#[tokio::test]
async fn test_different_keys_independent() {
    let config = json!({});
    let plugin = make_plugin(config);

    // First request
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "key-a".to_string());

    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    // Different key — should also pass
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "key-b".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_put_method_deduplicates() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("PUT", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "put-key".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx).is_some());
}

#[tokio::test]
async fn test_custom_applicable_methods() {
    let config = json!({
        "applicable_methods": ["DELETE"]
    });
    let plugin = make_plugin(config);

    // POST should pass through (not in applicable_methods)
    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "key-1".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx).is_none());

    // DELETE should be deduplication-eligible
    let mut ctx2 = new_ctx("DELETE", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "key-2".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx2).is_some());
}

#[test]
fn test_requires_response_body_buffering() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert!(plugin.requires_response_body_buffering());
}

#[tokio::test]
async fn test_response_buffering_only_for_fresh_dedup_keys() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut get_ctx = new_ctx("GET", "/api");
    let mut get_headers = HashMap::new();
    get_headers.insert("idempotency-key".to_string(), "get-key".to_string());
    let result = plugin.before_proxy(&mut get_ctx, &mut get_headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!plugin.should_buffer_response_body(&get_ctx));

    let mut keyless_post_ctx = new_ctx("POST", "/api");
    let mut keyless_post_headers = HashMap::new();
    let result = plugin
        .before_proxy(&mut keyless_post_ctx, &mut keyless_post_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!plugin.should_buffer_response_body(&keyless_post_ctx));

    let mut keyed_post_ctx = new_ctx("POST", "/api");
    let mut keyed_post_headers = HashMap::new();
    keyed_post_headers.insert("idempotency-key".to_string(), "post-key".to_string());
    let result = plugin
        .before_proxy(&mut keyed_post_ctx, &mut keyed_post_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(plugin.should_buffer_response_body(&keyed_post_ctx));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_response_buffering_releases_event_stream_content_type() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "stream-key".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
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

/// A keyed request whose response is streamed as `text/event-stream` is handed
/// to the client incrementally, so `on_final_response_body` (which transitions
/// the `InFlight` marker to a cached `Completed` entry) never runs. On a clean
/// stream completion the marker stays in-flight for the lifetime of the stream,
/// then `on_response_stream_terminated` releases it without storing a replay
/// body — so the next matching key re-executes instead of eating a stale 409
/// for the rest of `inflight_ttl_seconds`.
#[tokio::test]
async fn test_streamed_event_stream_releases_inflight_marker_on_clean_completion() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    // The fresh key is marked in-flight and stays that way for the stream.
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert!(request_identity(&plugin, &ctx).is_some());

    // The SSE response is streamed (not buffered), confirmed by the content-type
    // refinement declining to buffer it.
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &HashMap::new()
    ));

    // A duplicate request arriving while the stream is still active must be
    // rejected with 409 — the in-flight lock is exactly the protection this
    // plugin promises for the still-running request.
    let mut dup_ctx = new_ctx("POST", "/api");
    let mut dup_headers = HashMap::new();
    dup_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin.before_proxy(&mut dup_ctx, &mut dup_headers).await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "duplicate during an active streamed SSE response must 409, got {result:?}"
    );

    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(32))
        .await;
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(0),
        "a cleanly completed streamed SSE response must release the in-flight marker instead of waiting for TTL"
    );

    let mut after_ctx = new_ctx("POST", "/api");
    let mut after_headers = HashMap::new();
    after_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin
        .before_proxy(&mut after_ctx, &mut after_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "duplicate after a cleanly completed streamed SSE response should re-execute, not get stale 409 or cached replay; got {result:?}"
    );
}

/// A terminate-mode function can execute externally and then fail before a
/// usable response is available. With `on_error: continue`, a streamed backend
/// response has no replay body to publish, so even clean stream completion must
/// retain the in-flight marker until TTL rather than re-executing the uncertain
/// function side effect on an immediate retry.
#[tokio::test]
async fn test_streamed_fallback_retains_marker_after_uncertain_serverless_side_effect() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(600).set_body_string("invalid status"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate",
            "on_error": "continue"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "serverless-stream-key".to_string(),
    );
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        finalized_egress(&serverless, &mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    dedup
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(32))
        .await;
    assert_eq!(
        dedup.tracked_keys_count(),
        Some(1),
        "an uncertain serverless side effect must retain a completion for the streamed fallback"
    );

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "serverless-stream-key".to_string(),
    );
    // GHSA-8cr6-rw38-7j59: the streamed fallback publishes a durable
    // non-replayable tombstone rather than a bare in-flight marker, so the
    // retry is refused for the completed-response TTL instead of becoming
    // executable again the moment `inflight_ttl_seconds` elapses.
    match dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409);
            assert!(
                String::from_utf8_lossy(&body).contains("cannot be replayed safely"),
                "unexpected tombstone body"
            );
        }
        other => panic!("expected a non-replayable completion tombstone, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// GHSA-8cr6-rw38-7j59: an interrupted stream (client disconnect) behind a
/// terminate-mode serverless invocation must also leave a durable completion,
/// not merely an in-flight marker that expires into a fresh execution.
#[tokio::test]
async fn interrupted_stream_after_serverless_side_effect_publishes_durable_tombstone() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(600).set_body_string("invalid status"))
        .mount(&server)
        .await;
    let dedup = make_plugin(json!({}));
    let serverless = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/mutate", server.uri()),
            "mode": "terminate",
            "on_error": "continue"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "serverless-interrupted-key".to_string(),
    );
    assert!(matches!(
        dedup.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        finalized_egress(&serverless, &mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    dedup
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(8))
        .await;

    // The completion outlives the in-flight lease: expiring in-flight markers
    // must not resurrect an executable key.
    request_deduplication_expire_inflight_entries_for_test(&dedup);

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "serverless-interrupted-key".to_string(),
    );
    match dedup.before_proxy(&mut retry_ctx, &mut retry_headers).await {
        PluginResult::RejectBinary { status_code, .. } => assert_eq!(status_code, 409),
        other => panic!("expected a non-replayable completion tombstone, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// An interrupted streamed SSE response — client disconnect or mid-stream error,
/// i.e. `!body_completed` — delivered no full response to the client and is the
/// case most likely to be retried with the same idempotency key. Releasing the
/// marker there would let that retry re-execute a side-effecting backend
/// operation with no replay/tombstone protection, so the marker is retained
/// until `inflight_ttl_seconds` and duplicates keep receiving 409.
#[tokio::test]
async fn test_streamed_event_stream_retains_inflight_marker_on_client_disconnect() {
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plugin.tracked_keys_count(), Some(1));

    // The client stopped consuming mid-stream (Drop safety net): the body never
    // completed, so the marker must survive to block an immediate retry.
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(32))
        .await;
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(1),
        "an interrupted streamed SSE response must keep the in-flight marker until TTL so a same-key retry cannot re-execute"
    );

    let mut after_ctx = new_ctx("POST", "/api");
    let mut after_headers = HashMap::new();
    after_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin
        .before_proxy(&mut after_ctx, &mut after_headers)
        .await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "duplicate after an interrupted streamed SSE response must stay blocked until TTL, got {result:?}"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_stale_stream_end_does_not_clear_successor_inflight_marker() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "inflight_ttl_seconds": 1
    }));

    let mut original_ctx = new_ctx("POST", "/api");
    let mut original_headers = HashMap::new();
    original_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin
        .before_proxy(&mut original_ctx, &mut original_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));

    request_deduplication_expire_inflight_entries_for_test(&plugin);

    let mut successor_ctx = new_ctx("POST", "/api");
    let mut successor_headers = HashMap::new();
    successor_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin
        .before_proxy(&mut successor_ctx, &mut successor_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "successor should replace the stale in-flight marker, got {result:?}"
    );
    assert_eq!(plugin.tracked_keys_count(), Some(1));

    plugin
        .on_response_stream_terminated(&mut original_ctx, 200, &BodyOutcome::success(32))
        .await;

    let mut duplicate_ctx = new_ctx("POST", "/api");
    let mut duplicate_headers = HashMap::new();
    duplicate_headers.insert("idempotency-key".to_string(), "sse-key".to_string());
    let result = plugin
        .before_proxy(&mut duplicate_ctx, &mut duplicate_headers)
        .await;
    assert!(
        matches!(
            result,
            PluginResult::Reject {
                status_code: 409,
                ..
            }
        ),
        "late stream-end from the stale owner must not clear the successor marker; got {result:?}"
    );

    plugin
        .on_response_stream_terminated(&mut successor_ctx, 200, &BodyOutcome::success(32))
        .await;
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(0),
        "the successor's own clean completion releases its marker via token-matched removal"
    );
}

/// A buffered (non-SSE) keyed response keeps the marker in-flight through the
/// header phase and transitions it to a cached `Completed` entry via
/// `on_final_response_body`, which only runs on the buffered path.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_buffered_response_transitions_inflight_to_completed() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert("idempotency-key".to_string(), "json-key".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert!(request_identity(&plugin, &ctx).is_some());

    // A JSON response is buffered (the content-type refinement still votes to
    // buffer), so `on_final_response_body` runs and caches it.
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &HashMap::new()
    ));
    let response_headers = HashMap::new();
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &response_headers, b"{}")
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plugin.tracked_keys_count(), Some(1));
}

#[test]
fn test_tracked_keys_count() {
    let config = json!({});
    let plugin = make_plugin(config);
    assert_eq!(plugin.tracked_keys_count(), Some(0));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_completion_clears_inflight_then_replays() {
    let _policy = pinned_policy_guard();
    // Verify normal lifecycle: in-flight → completed → replay works correctly
    // and does not return 409 Conflict after the response is captured.
    let config = json!({});
    let plugin = make_plugin(config);

    // First request marks key as in-flight
    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "lifecycle-key".to_string());
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    // Capture response — converts InFlight → Completed
    let response_headers = HashMap::new();
    let body = b"completion body";
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, body)
        .await;

    // Now duplicate request should REPLAY, not get 409 Conflict
    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "lifecycle-key".to_string());
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(&body[..], b"completion body");
        }
        _ => panic!(
            "Expected RejectBinary replay after completion, got {:?}",
            result
        ),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_response_below_entry_limit_is_retained() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 2048,
        "max_total_size_bytes": 8192
    }));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert(
        "idempotency-key".to_string(),
        "below-entry-limit".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, b"small retained response").await;
    assert!(assert_completed_size_exact(&plugin) > 0);

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert(
        "idempotency-key".to_string(),
        "below-entry-limit".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(
        result,
        PluginResult::RejectBinary {
            status_code: 200,
            ..
        }
    ));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_oversized_response_is_not_retained_and_clears_inflight() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 1,
        "max_total_size_bytes": 8192
    }));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "oversized-entry".to_string());
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, b"too large").await;

    assert_eq!(plugin.tracked_keys_count(), Some(0));
    assert_eq!(assert_completed_size_exact(&plugin), 0);

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "oversized-entry".to_string());
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "oversized completion must clear in-flight state so the next request can execute"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_total_retained_bytes_cap_skips_new_completion() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 2048,
        "max_total_size_bytes": 768
    }));
    let body = vec![b'a'; 500];

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "total-cap-a".to_string());
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, &body).await;
    let first_size = assert_completed_size_exact(&plugin);
    assert!(
        first_size <= 768,
        "first entry should fit under the configured total cap, got {first_size}"
    );

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "total-cap-b".to_string());
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx2, &body).await;

    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(assert_completed_size_exact(&plugin), first_size);

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::new();
    retry_headers.insert("idempotency-key".to_string(), "total-cap-b".to_string());
    let result = plugin
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "total-cap skip must clear the skipped key's in-flight marker"
    );

    assert!(
        request_deduplication_redis_payload_for_test(
            &plugin,
            200,
            HashMap::new(),
            &body,
            TEST_PRESENTATION_DIGEST,
        )
        .is_some(),
        "a local total-cap skip must still be small enough for Redis publication"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_unowned_redis_total_cap_skip_clears_inflight() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1,
        "on_redis_unavailable": "local_only",
        "max_entry_size_bytes": 2048,
        "max_total_size_bytes": 768
    }));
    let body = vec![b'a'; 500];

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert(
        "idempotency-key".to_string(),
        "redis-total-cap-a".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, &body).await;
    let first_size = assert_completed_size_exact(&plugin);
    assert!(
        first_size <= 768,
        "first entry should fit under the configured total cap, got {first_size}"
    );

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert(
        "idempotency-key".to_string(),
        "redis-total-cap-b".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx2, &body).await;

    assert_eq!(assert_completed_size_exact(&plugin), first_size);
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        0,
        "unowned total-cap skip must clear the in-flight marker and counter"
    );

    let mut retry_ctx = new_ctx("POST", "/api");
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "redis-total-cap-b".to_string(),
    );
    let result = plugin
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "completed request must not wedge its own idempotency key when Redis is configured but unowned"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_unowned_redis_entry_too_large_skip_clears_inflight() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1,
        "on_redis_unavailable": "local_only",
        "max_entry_size_bytes": 1,
        "max_total_size_bytes": 8192
    }));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert(
        "idempotency-key".to_string(),
        "redis-entry-too-large".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, b"too large").await;

    assert_eq!(plugin.tracked_keys_count(), Some(0));
    assert_eq!(assert_completed_size_exact(&plugin), 0);
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        0
    );

    let mut ctx2 = new_ctx("POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert(
        "idempotency-key".to_string(),
        "redis-entry-too-large".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "entry-too-large completion must clear in-flight state even when Redis is configured but unowned"
    );
}

#[tokio::test]
async fn test_inflight_marker_carries_timestamp() {
    // Smoke test: confirm InFlight marker can be inserted multiple times for
    // distinct keys without panic and tracked_keys_count reflects the inserts.
    // Stale-marker eviction uses `inflight_ttl_seconds` (defaults to
    // `ttl_seconds`); a full timing test would slow CI.
    let config = json!({});
    let plugin = make_plugin(config);

    for i in 0..5 {
        let mut ctx = new_ctx("POST", "/api");
        let mut headers = HashMap::new();
        headers.insert(
            "idempotency-key".to_string(),
            format!("inflight-marker-{i}"),
        );
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(result, PluginResult::Continue));
    }

    // All 5 distinct keys should be tracked
    assert_eq!(plugin.tracked_keys_count(), Some(5));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_completed_entries_evict_over_capacity_on_insert() {
    let _policy = pinned_policy_guard();
    let config = json!({
        "ttl_seconds": 300,
        "max_entries": 2
    });
    let plugin = make_plugin(config);

    for i in 0..3 {
        let mut ctx = new_ctx("POST", "/api");
        let mut headers = HashMap::new();
        headers.insert("idempotency-key".to_string(), format!("completed-{i}"));
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(result, PluginResult::Continue));

        let response_headers = HashMap::new();
        let result = plugin
            .on_final_response_body(&mut ctx, 200, &response_headers, b"cached")
            .await;
        assert!(matches!(result, PluginResult::Continue));
    }

    assert_eq!(plugin.tracked_keys_count(), Some(2));
    assert!(assert_completed_size_exact(&plugin) > 0);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_expired_completed_entries_release_retained_bytes() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_entry_size_bytes": 2048,
        "max_total_size_bytes": 8192
    }));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "expires-size".to_string());
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response_with_body(&plugin, &mut ctx1, b"expires").await;
    assert!(assert_completed_size_exact(&plugin) > 0);

    request_deduplication_expire_completed_entries_for_test(&plugin);

    let mut cleanup_ctx = new_ctx("POST", "/api");
    let mut cleanup_headers = HashMap::new();
    cleanup_headers.insert("idempotency-key".to_string(), "cleanup-trigger".to_string());
    let result = plugin
        .before_proxy(&mut cleanup_ctx, &mut cleanup_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(assert_completed_size_exact(&plugin), 0);
}

async fn admit_keyed(plugin: &RequestDeduplication, key: &str) -> (RequestContext, PluginResult) {
    let mut ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::from([("idempotency-key".to_string(), key.to_string())]);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (ctx, result)
}

async fn admit_fresh(plugin: &RequestDeduplication, key: &str) -> RequestContext {
    let (ctx, result) = admit_keyed(plugin, key).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "{key} must be admitted, got {result:?}"
    );
    ctx
}

/// Complete an external operation: its replay is protected, or replaced by an
/// execution barrier when `body` cannot be retained.
async fn complete_external_operation(
    plugin: &RequestDeduplication,
    ctx: &mut RequestContext,
    body: &[u8],
) {
    ctx.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    complete_response_with_body(plugin, ctx, body).await;
}

/// End a request that never reached a backend, which releases its marker.
async fn release_marker(plugin: &RequestDeduplication, ctx: &mut RequestContext) {
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    complete_response_with_body(plugin, ctx, b"synthetic").await;
}

fn make_generation(config_id: &str, config: serde_json::Value) -> RequestDeduplication {
    request_deduplication_with_policy_identity_for_test(
        &config,
        PluginHttpClient::default(),
        "expiry-index-tests",
        config_id,
    )
    .expect("request_deduplication generation must construct")
}

fn assert_replayed_body(result: PluginResult, expected: &[u8]) {
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 200);
            assert!(&body[..] == expected, "the stored body must be replayed");
        }
        other => panic!("expected the stored response, got {other:?}"),
    }
}

/// The most cleanup work one request may do for entries that are in nobody's way.
const CLEANUP_BATCH: usize = 64;

/// Repeat the request for `live_key`, which the cache already answers, until
/// cleanup has nothing left to do. Returns the most work one request did.
async fn finish_cleanup(plugin: &RequestDeduplication, live_key: &str) -> usize {
    let mut worst = 0;
    loop {
        let before = request_deduplication_cleanup_visits_for_test(plugin);
        let (_, result) = admit_keyed(plugin, live_key).await;
        assert!(
            !matches!(result, PluginResult::Continue),
            "{live_key} must stay protected during cleanup"
        );
        let work = request_deduplication_cleanup_visits_for_test(plugin) - before;
        if work == 0 {
            return worst;
        }
        worst = worst.max(work);
    }
}

/// Cleanup handles the entries that expired and no live one, a bounded number
/// per request, and later requests finish what one leaves.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn cleanup_visits_only_expired_entries_and_removes_them_all() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));
    for index in 0..200 {
        let mut ctx = admit_fresh(&plugin, &format!("completed-{index}")).await;
        complete_response(&plugin, &mut ctx).await;
    }
    for index in 0..50 {
        admit_fresh(&plugin, &format!("live-{index}")).await;
    }

    // Ageing the markers by less than their lease only makes cleanup due.
    request_deduplication_backdate_inflight_for_test(&plugin, std::time::Duration::from_secs(1));
    admit_fresh(&plugin, "nothing-expired").await;
    assert_eq!(request_deduplication_cleanup_visits_for_test(&plugin), 0);
    assert_eq!(plugin.tracked_keys_count(), Some(251));
    assert!(assert_completed_size_exact(&plugin) > 0);

    request_deduplication_expire_completed_entries_for_test(&plugin);
    admit_fresh(&plugin, "after-burst").await;
    assert_eq!(
        request_deduplication_cleanup_visits_for_test(&plugin),
        CLEANUP_BATCH
    );
    assert_eq!(plugin.tracked_keys_count(), Some(252 - CLEANUP_BATCH));
    assert_completed_size_exact(&plugin);
    assert!(finish_cleanup(&plugin, "after-burst").await <= CLEANUP_BATCH);
    assert_eq!(plugin.tracked_keys_count(), Some(52));
    assert_eq!(assert_completed_size_exact(&plugin), 0);

    let before = request_deduplication_cleanup_visits_for_test(&plugin);
    request_deduplication_expire_inflight_entries_for_test(&plugin);
    admit_fresh(&plugin, "after-markers").await;
    assert_eq!(
        request_deduplication_cleanup_visits_for_test(&plugin) - before,
        52
    );
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        1
    );
    assert_completed_size_exact(&plugin);
}

/// However many entries expire together, no request handles more than one batch,
/// and the burst is gone after a proportional number of requests.
#[tokio::test]
async fn an_expiry_burst_is_shared_between_requests() {
    const BURST: usize = 10_000;
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_inflight_entries": BURST
    }));
    for index in 0..BURST {
        admit_fresh(&plugin, &format!("burst-{index}")).await;
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    admit_fresh(&plugin, "after-burst").await;
    assert_eq!(
        request_deduplication_cleanup_visits_for_test(&plugin),
        CLEANUP_BATCH
    );
    assert_eq!(
        finish_cleanup(&plugin, "after-burst").await,
        CLEANUP_BATCH,
        "one request must not pay for the burst"
    );
    assert_eq!(
        request_deduplication_cleanup_visits_for_test(&plugin),
        BURST,
        "each expired entry must be handled once"
    );
    assert_eq!(plugin.tracked_keys_count(), Some(1));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        1
    );
    assert_completed_size_exact(&plugin);
}

/// A key retried while its burst is only partly cleaned up gets one new owner,
/// which neither the late old owner nor the rest of the cleanup can remove.
#[tokio::test]
async fn a_successor_survives_the_rest_of_the_cleanup() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));
    let mut owners = Vec::new();
    for index in 0..300 {
        // A cancelled request never reaches a terminal hook: its marker stays.
        owners.push(admit_fresh(&plugin, &format!("cancelled-{index}")).await);
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    for index in [0, 150, 299] {
        let key = format!("cancelled-{index}");
        admit_fresh(&plugin, &key).await;
        release_marker(&plugin, &mut owners[index]).await;
        match admit_keyed(&plugin, &key).await.1 {
            PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 409),
            other => panic!("the successor must still own {key}, got {other:?}"),
        }
        assert_completed_size_exact(&plugin);
    }
    finish_cleanup(&plugin, "cancelled-0").await;
    assert_eq!(plugin.tracked_keys_count(), Some(3));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        3
    );
    assert_completed_size_exact(&plugin);
}

/// Expired barriers that are still stored must not send a new external operation
/// to the process-wide refusal, also after a reload lowered `max_entries`.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn expired_barriers_leave_room_for_a_live_one() {
    const TOO_LARGE: &[u8] = &[b'x'; 2048];
    let _policy = pinned_policy_guard();
    let generation = |max_entries: usize| {
        make_generation(
            "expired-barriers",
            json!({
                "ttl_seconds": 300,
                "max_entries": max_entries,
                "max_inflight_entries": 200,
                "max_entry_size_bytes": 1024
            }),
        )
    };
    let before = generation(200);
    for index in 0..200 {
        let mut ctx = admit_fresh(&before, &format!("operation-{index}")).await;
        complete_external_operation(&before, &mut ctx, TOO_LARGE).await;
    }
    let after = generation(1);
    assert_eq!(after.tracked_keys_count(), Some(200));
    request_deduplication_expire_execution_barriers_for_test(&after);

    let mut ctx = admit_fresh(&after, "operation-new").await;
    complete_external_operation(&after, &mut ctx, TOO_LARGE).await;
    assert_eq!(after.tracked_keys_count(), Some(1));
    admit_fresh(&after, "unrelated").await;
    match admit_keyed(&after, "operation-new").await.1 {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 409),
        other => panic!("the new operation must be protected, got {other:?}"),
    }
    assert_completed_size_exact(&after);
}

/// A response larger than the whole byte budget is refused without removing
/// anything; one that fits removes only what stands in its way.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn a_completion_reclaims_only_the_bytes_it_needs() {
    const MAX_TOTAL: usize = 200_000;
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_total_size_bytes": MAX_TOTAL
    }));
    for index in 0..300 {
        let mut ctx = admit_fresh(&plugin, &format!("small-{index}")).await;
        complete_response_with_body(&plugin, &mut ctx, &[b's'; 160]).await;
    }
    let mut impossible = admit_fresh(&plugin, "impossible").await;
    let mut fitting = admit_fresh(&plugin, "fitting").await;
    request_deduplication_expire_completed_entries_for_test(&plugin);

    complete_response_with_body(&plugin, &mut impossible, &vec![b'i'; MAX_TOTAL + 1]).await;
    assert_eq!(request_deduplication_cleanup_visits_for_test(&plugin), 0);

    // One byte more than what is free needs one expired entry.
    let small = assert_completed_size_exact(&plugin) / 300;
    let free = MAX_TOTAL - small * 300;
    let body = vec![b'f'; free - (small - 160) + 1];
    complete_response_with_body(&plugin, &mut fitting, &body).await;
    assert_eq!(request_deduplication_cleanup_visits_for_test(&plugin), 1);
    assert!(assert_completed_size_exact(&plugin) <= MAX_TOTAL);
    assert_replayed_body(admit_keyed(&plugin, "fitting").await.1, &body);
}

/// Eviction that a bounded cleanup still owes must not cost a completion its
/// replay: it is finished before the byte budget refuses one.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn owed_eviction_is_finished_before_a_completion_is_refused() {
    const MAX_TOTAL: usize = 60_000;
    let _policy = pinned_policy_guard();
    let before = make_generation("owed-eviction", json!({ "ttl_seconds": 300 }));
    for index in 0..200 {
        let mut ctx = admit_fresh(&before, &format!("small-{index}")).await;
        complete_response_with_body(&before, &mut ctx, &[b's'; 160]).await;
    }
    let after = make_generation(
        "owed-eviction",
        json!({
            "ttl_seconds": 300,
            "max_entries": 10,
            "max_total_size_bytes": MAX_TOTAL
        }),
    );
    // Only makes cleanup due.
    request_deduplication_backdate_inflight_for_test(&after, std::time::Duration::from_secs(1));
    let mut ctx = admit_fresh(&after, "large").await;
    assert_eq!(
        after.tracked_keys_count(),
        Some(201 - CLEANUP_BATCH),
        "the cleanup must stop part-way"
    );
    let large = vec![b'l'; 40_000];
    assert!(assert_completed_size_exact(&after) + large.len() > MAX_TOTAL);

    complete_response_with_body(&after, &mut ctx, &large).await;
    assert_eq!(after.tracked_keys_count(), Some(10));
    assert!(assert_completed_size_exact(&after) <= MAX_TOTAL);
    assert_replayed_body(admit_keyed(&after, "large").await.1, &large);
}

/// Resolving the shared state of many policies prunes a bounded number of other
/// policies each time, and still drops every dead one in the end.
#[test]
fn shared_state_registry_work_stays_linear_in_policies() {
    const POLICIES: usize = 1_000;
    let (checks, held) = request_deduplication_registry_work_for_test(POLICIES);
    assert!(
        checks <= 6 * POLICIES,
        "{checks} liveness checks for {} resolutions",
        2 * POLICIES
    );
    assert_eq!(held, 1, "dead policies must not accumulate");
}

/// While a cleanup is stopped between finding an entry and removing it, new keys
/// are still admitted, whatever index stripe or cache shard they fall in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_keys_are_admitted_while_a_cleanup_runs() {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 300,
        "max_inflight_entries": 4_096
    })));
    for index in 0..300 {
        admit_fresh(&plugin, &format!("stale-{index}")).await;
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let (resumed_tx, resumed_rx) = tokio::sync::oneshot::channel();
    request_deduplication_set_cleanup_hook_for_test(
        &plugin,
        Box::new(move || {
            let _ = paused_tx.send(());
            // Gives up in the end, so that a regression fails instead of hanging.
            let _ = resumed_tx.send(resume_rx.recv_timeout(WAIT).is_ok());
        }),
    );
    let cleaner = {
        let plugin = Arc::clone(&plugin);
        tokio::spawn(async move {
            admit_fresh(&plugin, "cleaner").await;
        })
    };
    paused_rx.await.expect("the cleanup must reach the hook");

    for index in 0..1_000 {
        admit_fresh(&plugin, &format!("meanwhile-{index}")).await;
    }
    // The receiver is gone when the hook already gave up.
    let _ = resume_tx.send(());
    assert!(
        resumed_rx.await.expect("the hook must finish"),
        "admissions waited for the running cleanup"
    );
    cleaner.await.expect("cleanup task");
    finish_cleanup(&plugin, "cleaner").await;

    assert_eq!(plugin.tracked_keys_count(), Some(1_001));
    assert_completed_size_exact(&plugin);
}

/// Workers inserting, replacing and removing the same few keys leave the index
/// equal to the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn contended_insert_replace_and_remove_keep_the_index_exact() {
    let _policy = pinned_policy_guard();
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 300,
        "max_entries": 4,
        "max_inflight_entries": 64
    })));
    let barrier = Arc::new(Barrier::new(8));
    let mut tasks = Vec::new();
    for worker in 0..8 {
        let plugin = Arc::clone(&plugin);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            for index in 0..200 {
                // Eight shared keys and a target of four entries keep eviction,
                // completion and release busy on the same slots.
                let (mut ctx, result) =
                    admit_keyed(&plugin, &format!("shared-{}", index % 8)).await;
                if !matches!(result, PluginResult::Continue) {
                    continue;
                }
                if (index + worker) % 3 == 0 {
                    release_marker(&plugin, &mut ctx).await;
                } else {
                    complete_response(&plugin, &mut ctx).await;
                }
            }
        }));
    }
    for task in tasks {
        task.await.expect("worker task");
    }

    assert_completed_size_exact(&plugin);
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        0
    );
}

/// After an expiry burst, concurrent completions that fit the byte budget
/// together must both be retained: losing one would let its retry execute again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn concurrent_completions_after_an_expiry_burst_are_both_replayable() {
    const MAX_TOTAL: usize = 100_000;
    let _policy = pinned_policy_guard();
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 300,
        "max_total_size_bytes": MAX_TOTAL
    })));
    // More than the two admissions below clean up, so that the completions
    // themselves must reclaim the rest.
    for index in 0..240 {
        let mut ctx = admit_fresh(&plugin, &format!("small-{index}")).await;
        complete_response_with_body(&plugin, &mut ctx, &[b's'; 160]).await;
    }
    let large = vec![b'l'; 45_000];
    assert!(
        assert_completed_size_exact(&plugin) + large.len() > MAX_TOTAL,
        "the expired entries must hold bytes the large completions need"
    );
    request_deduplication_expire_completed_entries_for_test(&plugin);

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for key in ["large-a", "large-b"] {
        let mut ctx = admit_fresh(&plugin, key).await;
        let plugin = Arc::clone(&plugin);
        let barrier = Arc::clone(&barrier);
        let large = large.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            complete_response_with_body(&plugin, &mut ctx, &large).await;
        }));
    }
    for task in tasks {
        task.await.expect("completion task");
    }

    assert!(assert_completed_size_exact(&plugin) <= MAX_TOTAL);
    for key in ["large-a", "large-b"] {
        assert_replayed_body(admit_keyed(&plugin, key).await.1, &large);
    }
}

/// Expired markers a bounded cleanup left behind must not hold entry capacity,
/// or a live completion would be evicted in their place.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn expired_markers_never_cost_a_live_completion_its_slot() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_entries": 2,
        "max_inflight_entries": 200
    }));
    for index in 0..129 {
        admit_fresh(&plugin, &format!("abandoned-{index}")).await;
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    let mut live_ctx = admit_fresh(&plugin, "live").await;
    admit_fresh(&plugin, "next").await;
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(3),
        "one expired marker must be left when the completion evicts"
    );
    complete_response(&plugin, &mut live_ctx).await;

    assert_eq!(plugin.tracked_keys_count(), Some(2));
    assert_replayed(admit_keyed(&plugin, "live").await.1);
    assert_completed_size_exact(&plugin);
}

/// A reload that lowers `max_inflight_entries` applies to keys whose old
/// markers expired: retrying them must not run more requests than the new limit.
#[tokio::test]
async fn expired_markers_do_not_bypass_a_lowered_inflight_ceiling() {
    let generation = |max_inflight: usize| {
        make_generation(
            "lowered-ceiling",
            json!({ "ttl_seconds": 300, "max_inflight_entries": max_inflight }),
        )
    };
    let before = generation(130);
    for index in 0..130 {
        admit_fresh(&before, &format!("stale-{index}")).await;
    }
    let after = generation(1);
    assert_eq!(after.tracked_keys_count(), Some(130));
    request_deduplication_expire_inflight_entries_for_test(&after);

    admit_fresh(&after, "stale-128").await;
    match admit_keyed(&after, "stale-129").await.1 {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503, "{body}");
            assert!(body.contains("in-flight capacity"), "{body}");
        }
        other => panic!("the lowered ceiling must refuse a second request, got {other:?}"),
    }
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&after),
        1
    );
    assert_completed_size_exact(&after);
}

/// The only protected completion stays replayable while it competes with
/// active work, also while cleanup continues and at the next interval.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn the_sole_protected_replay_survives_an_expiry_burst() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "max_entries": 1,
        "max_inflight_entries": 200
    }));
    for index in 0..129 {
        admit_fresh(&plugin, &format!("abandoned-{index}")).await;
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    let mut protected_ctx = admit_fresh(&plugin, "protected").await;
    admit_fresh(&plugin, "active").await;
    complete_external_operation(&plugin, &mut protected_ctx, b"executed").await;

    assert_replayed_body(admit_keyed(&plugin, "protected").await.1, b"executed");
    assert_eq!(plugin.tracked_keys_count(), Some(2));
    // Ageing the active marker by less than its lease only makes cleanup due.
    request_deduplication_backdate_inflight_for_test(&plugin, std::time::Duration::from_secs(1));
    assert_replayed_body(admit_keyed(&plugin, "protected").await.1, b"executed");
    assert_completed_size_exact(&plugin);
}

/// Every local transition moves the expiry index together with the cache:
/// insert, complete, skip, release, barrier, takeover of each expired variant,
/// eviction to a barrier, eviction, and expiry. The generations share one state.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn the_expiry_index_matches_the_cache_after_every_transition() {
    const TOO_LARGE: &[u8] = &[b'x'; 2048];
    let _policy = pinned_policy_guard();
    let generation = |ttl: u64, max_entries: usize| {
        make_generation(
            "every-transition",
            json!({
                "ttl_seconds": ttl,
                "inflight_ttl_seconds": ttl,
                "max_entries": max_entries,
                "max_inflight_entries": 64,
                "max_entry_size_bytes": 1024
            }),
        )
    };

    let short = generation(2, 64);
    let mut ctx = admit_fresh(&short, "completed").await;
    assert_completed_size_exact(&short);
    complete_response(&short, &mut ctx).await;
    assert!(assert_completed_size_exact(&short) > 0);
    let mut ctx = admit_fresh(&short, "skipped").await;
    complete_response_with_body(&short, &mut ctx, TOO_LARGE).await;
    assert_completed_size_exact(&short);
    let mut ctx = admit_fresh(&short, "released").await;
    release_marker(&short, &mut ctx).await;
    assert_completed_size_exact(&short);
    let mut ctx = admit_fresh(&short, "barrier").await;
    complete_external_operation(&short, &mut ctx, TOO_LARGE).await;
    assert_completed_size_exact(&short);
    admit_fresh(&short, "abandoned").await;
    assert_completed_size_exact(&short);
    assert_eq!(short.tracked_keys_count(), Some(3));

    // The longer lease of this generation also spaces its cleanups further
    // apart, so the expired entries are still there to be taken over.
    let long = generation(300, 64);
    tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
    let visits = request_deduplication_cleanup_visits_for_test(&long);
    for key in ["completed", "barrier", "abandoned"] {
        admit_fresh(&long, key).await;
        assert_completed_size_exact(&long);
    }
    assert_eq!(
        request_deduplication_cleanup_visits_for_test(&long),
        visits,
        "the expired entries must be taken over, not cleaned up"
    );
    assert_eq!(long.tracked_keys_count(), Some(3));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&long),
        3
    );

    // The second completion exceeds the target: the protected one becomes a
    // barrier, which frees no slot, so the ordinary one is evicted as well.
    let tight = generation(300, 4);
    let mut ctx = admit_fresh(&tight, "protected").await;
    complete_external_operation(&tight, &mut ctx, b"executed").await;
    assert!(assert_completed_size_exact(&tight) > 0);
    let mut ctx = admit_fresh(&tight, "ordinary").await;
    complete_response(&tight, &mut ctx).await;
    assert_eq!(assert_completed_size_exact(&tight), 0);
    assert_eq!(tight.tracked_keys_count(), Some(4));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&tight),
        3
    );

    request_deduplication_expire_inflight_entries_for_test(&tight);
    admit_fresh(&tight, "after-markers").await;
    assert_completed_size_exact(&tight);
    assert_eq!(tight.tracked_keys_count(), Some(2));
    request_deduplication_expire_execution_barriers_for_test(&tight);
    admit_fresh(&tight, "after-barrier").await;
    assert_completed_size_exact(&tight);
    assert_eq!(tight.tracked_keys_count(), Some(2));
}

/// The same transitions racing with a cleanup on separate workers leave the
/// index and every counter exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn concurrent_transitions_keep_the_expiry_index_and_counters_exact() {
    const TOO_LARGE: &[u8] = &[b'x'; 2048];
    let _policy = pinned_policy_guard();
    let plugin = Arc::new(make_plugin(json!({
        "ttl_seconds": 300,
        "max_entries": 100,
        "max_inflight_entries": 1024,
        "max_entry_size_bytes": 1024
    })));
    for index in 0..300 {
        admit_fresh(&plugin, &format!("stale-{index}")).await;
    }
    request_deduplication_expire_inflight_entries_for_test(&plugin);

    let barrier = Arc::new(Barrier::new(8));
    let mut tasks = Vec::new();
    for worker in 0..8 {
        let plugin = Arc::clone(&plugin);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            for index in 0..40 {
                // Half of the keys race the cleanup for a stale marker.
                let key = if index % 2 == 0 {
                    format!("stale-{}", worker * 20 + index / 2)
                } else {
                    format!("fresh-{worker}-{index}")
                };
                let mut ctx = admit_fresh(&plugin, &key).await;
                match index % 5 {
                    0 => complete_response(&plugin, &mut ctx).await,
                    1 => complete_response_with_body(&plugin, &mut ctx, TOO_LARGE).await,
                    2 => complete_external_operation(&plugin, &mut ctx, TOO_LARGE).await,
                    3 => release_marker(&plugin, &mut ctx).await,
                    _ => {}
                }
            }
        }));
    }
    for task in tasks {
        task.await.expect("worker task");
    }
    // Requests that found the accounting lock taken left their pass undone.
    finish_cleanup(&plugin, "stale-2").await;

    assert_completed_size_exact(&plugin);
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        64,
        "every abandoned live marker stays and every stale one goes"
    );
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        128,
        "64 live markers and 64 execution barriers"
    );
}

#[tokio::test]
async fn test_active_inflight_entries_survive_capacity_pressure() {
    // Live markers may exceed the completed-entry target (`max_entries`) up to
    // the separate hard `max_inflight_entries` ceiling.
    let config = json!({
        "ttl_seconds": 300,
        "max_entries": 2,
        "max_inflight_entries": 3
    });
    let plugin = make_plugin(config);

    for i in 0..3 {
        let mut ctx = new_ctx("POST", "/api");
        let mut headers = HashMap::new();
        headers.insert("idempotency-key".to_string(), format!("inflight-{i}"));
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(result, PluginResult::Continue));
    }

    assert_eq!(plugin.tracked_keys_count(), Some(3));

    let mut duplicate_ctx = new_ctx("POST", "/api");
    let mut duplicate_headers = HashMap::new();
    duplicate_headers.insert("idempotency-key".to_string(), "inflight-0".to_string());
    let result = plugin
        .before_proxy(&mut duplicate_ctx, &mut duplicate_headers)
        .await;

    match result {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 409),
        other => panic!("Expected duplicate in-flight request to be rejected, got {other:?}"),
    }
}

/// request_deduplication-SOL-2: an interrupted streamed response keeps its
/// in-flight marker until `inflight_ttl_seconds`, so a client that resets
/// fresh-key requests could otherwise grow retained markers without bound.
/// Admission reserves a live slot before inserting; at the ceiling a NEW key is
/// refused with 503 while already-tracked keys still conflict, and expiry
/// reclaims the slots.
#[tokio::test]
async fn new_keys_are_refused_once_live_inflight_capacity_is_saturated() {
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "inflight_ttl_seconds": 300,
        "max_entries": 2
    }));

    for key in ["interrupted-a", "interrupted-b"] {
        let mut ctx = new_ctx("POST", "/stream");
        let mut headers = HashMap::from([("idempotency-key".to_string(), key.to_string())]);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        // The client reset the SSE response after its first bytes.
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(16))
            .await;
    }
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        2
    );
    assert_eq!(plugin.tracked_keys_count(), Some(2));

    for attempt in 0..4 {
        let mut ctx = new_ctx("POST", "/stream");
        let mut headers = HashMap::from([(
            "idempotency-key".to_string(),
            format!("fresh-over-capacity-{attempt}"),
        )]);
        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 503, "{body}");
                assert!(body.contains("in-flight capacity"), "{body}");
            }
            other => panic!("a new key past the live in-flight ceiling must be refused: {other:?}"),
        }
        assert!(
            request_identity(&plugin, &ctx).is_none(),
            "a refused request must not own any completion state"
        );
    }
    assert_eq!(
        plugin.tracked_keys_count(),
        Some(2),
        "refused keys must not allocate retained state"
    );
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        2
    );

    // Existing keys keep their protection: the interrupted operation is still
    // refused rather than evicted to admit new work.
    let mut duplicate_ctx = new_ctx("POST", "/stream");
    let mut duplicate_headers =
        HashMap::from([("idempotency-key".to_string(), "interrupted-a".to_string())]);
    match plugin
        .before_proxy(&mut duplicate_ctx, &mut duplicate_headers)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409, "{body}");
            assert!(body.contains("already in progress"), "{body}");
        }
        other => panic!("an existing key must still conflict at capacity: {other:?}"),
    }

    // Lease expiry reclaims the slots through the ordinary cleanup scan.
    request_deduplication_expire_inflight_entries_for_test(&plugin);
    let mut reclaimed_ctx = new_ctx("POST", "/stream");
    let mut reclaimed_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "fresh-after-expiry".to_string(),
    )]);
    assert!(matches!(
        plugin
            .before_proxy(&mut reclaimed_ctx, &mut reclaimed_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        1
    );
}

/// PR6818-SOL-1: the live ceiling is enforced by one CAS on one exact counter,
/// so many distinct new keys racing on separate workers admit exactly the
/// ceiling, refuse the rest, and return the counter to zero once released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_new_keys_admit_exactly_the_live_inflight_ceiling() {
    const CEILING: usize = 4;
    const CONTENDERS: usize = 32;
    let plugin = Arc::new(make_plugin(json!({ "max_inflight_entries": CEILING })));
    let start = Arc::new(Barrier::new(CONTENDERS));
    let mut tasks = Vec::with_capacity(CONTENDERS);
    for index in 0..CONTENDERS {
        let plugin = Arc::clone(&plugin);
        let start = Arc::clone(&start);
        tasks.push(tokio::spawn(async move {
            let mut ctx = new_ctx("POST", "/concurrent");
            let mut headers =
                HashMap::from([("idempotency-key".to_string(), format!("concurrent-{index}"))]);
            start.wait().await;
            let result = plugin.before_proxy(&mut ctx, &mut headers).await;
            let admitted = match result {
                PluginResult::Continue => true,
                PluginResult::Reject {
                    status_code: 503,
                    ref body,
                    ..
                } if body.contains("in-flight capacity") => false,
                other => panic!("unexpected admission result: {other:?}"),
            };
            (admitted, ctx)
        }));
    }

    let mut admitted = Vec::new();
    let mut refused = 0usize;
    for task in tasks {
        let (was_admitted, ctx) = task.await.expect("admission task");
        if was_admitted {
            admitted.push(ctx);
        } else {
            refused += 1;
        }
    }
    assert_eq!(
        admitted.len(),
        CEILING,
        "exactly the ceiling must be admitted"
    );
    assert_eq!(refused, CONTENDERS - CEILING);
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        CEILING
    );

    for mut ctx in admitted {
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(1))
            .await;
    }
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        0,
        "every release must return its slot exactly"
    );
}

/// Execution barriers have their own `max_entries` budget: converting an
/// owner's marker into a barrier frees its live slot for new work.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn execution_barriers_do_not_consume_live_inflight_slots() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 60,
        "max_inflight_entries": 1,
        "max_entry_size_bytes": 1
    }));

    let mut owner = new_ctx("POST", "/api");
    let mut owner_headers =
        HashMap::from([("idempotency-key".to_string(), "barrier-owner".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));
    owner.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    plugin
        .on_response_committed(&mut owner, 200, &HashMap::new(), b"done")
        .await;
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        0,
        "the barrier must not hold a live slot"
    );
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        1
    );

    let mut fresh = new_ctx("POST", "/api");
    let mut fresh_headers =
        HashMap::from([("idempotency-key".to_string(), "after-barrier".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut fresh, &mut fresh_headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        request_deduplication_live_inflight_count_snapshot_for_test(&plugin),
        1
    );

    let mut duplicate = new_ctx("POST", "/api");
    let mut duplicate_headers =
        HashMap::from([("idempotency-key".to_string(), "barrier-owner".to_string())]);
    assert!(matches!(
        plugin
            .before_proxy(&mut duplicate, &mut duplicate_headers)
            .await,
        PluginResult::Reject {
            status_code: 409,
            ..
        }
    ));
}

/// A clean completion frees its live slot immediately, so the ceiling bounds
/// concurrent and retained markers rather than throughput.
#[tokio::test]
async fn released_inflight_slots_admit_new_keys() {
    let plugin = make_plugin(json!({ "max_inflight_entries": 1 }));

    let mut first_ctx = new_ctx("POST", "/stream");
    let mut first_headers =
        HashMap::from([("idempotency-key".to_string(), "slot-first".to_string())]);
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));

    let mut blocked_ctx = new_ctx("POST", "/stream");
    let mut blocked_headers =
        HashMap::from([("idempotency-key".to_string(), "slot-second".to_string())]);
    assert!(matches!(
        plugin
            .before_proxy(&mut blocked_ctx, &mut blocked_headers)
            .await,
        PluginResult::Reject {
            status_code: 503,
            ..
        }
    ));

    plugin
        .on_response_stream_terminated(&mut first_ctx, 200, &BodyOutcome::success(64))
        .await;
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        0
    );

    let mut admitted_ctx = new_ctx("POST", "/stream");
    let mut admitted_headers =
        HashMap::from([("idempotency-key".to_string(), "slot-second".to_string())]);
    assert!(matches!(
        plugin
            .before_proxy(&mut admitted_ctx, &mut admitted_headers)
            .await,
        PluginResult::Continue
    ));
}

/// A cached response with `Set-Cookie: session=A` from the first client must
/// NOT be replayed verbatim to a second client sharing the same idempotency
/// key. Without sanitization, the second client would receive the first
/// client's session cookie — a direct session-hijack vector when
/// `scope_by_consumer=false` or for anonymous traffic. Replay must still
/// surface the `x-idempotent-replayed: true` marker so operators can tell a
/// replay apart from a fresh response.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_replay_strips_set_cookie_session_hijack_protection() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    // First client: cache a response carrying a session cookie.
    let mut ctx1 = new_ctx("POST", "/api/checkout");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "shared-key".to_string());
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    response_headers.insert(
        "Set-Cookie".to_string(),
        "session=USER_A_SESSION_TOKEN; HttpOnly; Secure".to_string(),
    );
    response_headers.insert("set-cookie2".to_string(), "legacy=USER_A".to_string());
    let body = b"{\"order_id\": 42}";
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, body)
        .await;

    // Second client (anonymous, same idempotency key): must NOT receive
    // user A's Set-Cookie even though replay returns user A's body.
    // Same canonical caller: the anonymous replay partition binds the
    // gateway-resolved peer address, so this test isolates response-header
    // stripping rather than cross-caller replay.
    let mut ctx2 = new_ctx_from("127.0.0.1", "POST", "/api/checkout");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "shared-key".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 200);
            // Critical: session-bearing headers must be stripped on replay.
            assert!(
                !headers.contains_key("Set-Cookie"),
                "Set-Cookie must be stripped from replayed response (session hijack vector)"
            );
            assert!(
                !headers.contains_key("set-cookie2"),
                "set-cookie2 must be stripped from replayed response"
            );
            // Replay marker still added so operators / clients can detect a replay.
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
            // Body and safe headers still flow through.
            assert_eq!(&body[..], b"{\"order_id\": 42}");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        other => panic!("Expected RejectBinary replay, got {:?}", other),
    }
}

/// Authorization, www-authenticate, and per-request trace IDs must be
/// stripped on replay. The original request's `Authorization: Bearer <leaked>`
/// being echoed back to a different consumer is an information-disclosure
/// vector, and replaying the original `traceparent` would splice every cache
/// hit into the original transaction's trace.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_replay_strips_authorization_and_trace_headers() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "auth-key".to_string());
    let _ = plugin.before_proxy(&mut ctx1, &mut headers1).await;

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "Authorization".to_string(),
        "Bearer leaked-token".to_string(),
    );
    response_headers.insert(
        "WWW-Authenticate".to_string(),
        "Bearer realm=\"api\"".to_string(),
    );
    response_headers.insert("X-Request-Id".to_string(), "req-original-12345".to_string());
    response_headers.insert(
        "traceparent".to_string(),
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string(),
    );
    response_headers.insert("X-RateLimit-Remaining".to_string(), "42".to_string());
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, b"{}")
        .await;

    // Same canonical caller (see the anonymous replay partition above); this
    // test isolates response-header stripping, not cross-caller replay.
    let mut ctx2 = new_ctx_from("127.0.0.1", "POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "auth-key".to_string());

    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary { headers, .. } => {
            // Sensitive headers stripped (case-insensitive check).
            assert!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("Authorization")),
                "Authorization must be stripped (info-disclosure vector)"
            );
            assert!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("WWW-Authenticate"))
            );
            assert!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("X-Request-Id")),
                "Per-request trace IDs must be stripped"
            );
            assert!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("traceparent"))
            );
            assert!(
                !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("X-RateLimit-Remaining")),
                "Rate-limit counters must be stripped"
            );
            // Replay marker still present.
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
            // Safe headers retained.
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        other => panic!("Expected RejectBinary replay, got {:?}", other),
    }
}

/// `Set-Cookie` set on a different case (case-insensitive HTTP header
/// matching) must still be stripped on replay. Backends emit cookies under
/// many casings (`Set-Cookie`, `set-cookie`, `SET-COOKIE`); a case-sensitive
/// strip would silently leak sessions.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_replay_strips_set_cookie_case_insensitively() {
    let _policy = pinned_policy_guard();
    let config = json!({});
    let plugin = make_plugin(config);

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "case-key".to_string());
    let _ = plugin.before_proxy(&mut ctx1, &mut headers1).await;

    let mut response_headers = HashMap::new();
    // Mixed casings — all must be stripped.
    response_headers.insert("set-cookie".to_string(), "session=A".to_string());
    response_headers.insert("Set-Cookie".to_string(), "session=B".to_string());
    response_headers.insert("SET-COOKIE".to_string(), "session=C".to_string());
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, b"{}")
        .await;

    // Same canonical caller (see the anonymous replay partition above); this
    // test isolates response-header stripping, not cross-caller replay.
    let mut ctx2 = new_ctx_from("127.0.0.1", "POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "case-key".to_string());
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers.keys().any(|k| k.eq_ignore_ascii_case("set-cookie")),
                "All casings of Set-Cookie must be stripped"
            );
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        other => panic!("Expected RejectBinary replay, got {:?}", other),
    }
}

/// The non-`X-` IETF-draft rate-limit family (`RateLimit` combined field and
/// split `RateLimit-*` fields, including `RateLimit-Policy`) describes the
/// original response's quota. It must be stripped on store so a replay does
/// not report a stale budget to the retrying client.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_replay_strips_ietf_ratelimit_headers() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut ctx1 = new_ctx("POST", "/api");
    let mut headers1 = HashMap::new();
    headers1.insert("idempotency-key".to_string(), "ietf-rl-key".to_string());
    let _ = plugin.before_proxy(&mut ctx1, &mut headers1).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("RateLimit-Remaining".to_string(), "0".to_string());
    response_headers.insert("RateLimit-Reset".to_string(), "60".to_string());
    response_headers.insert("RateLimit".to_string(), "\"api\";r=0;t=60".to_string());
    response_headers.insert("RateLimit-Policy".to_string(), "\"api\";q=100".to_string());
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    let _ = plugin
        .on_final_response_body(&mut ctx1, 200, &response_headers, b"{}")
        .await;

    let mut ctx2 = new_ctx_from("127.0.0.1", "POST", "/api");
    let mut headers2 = HashMap::new();
    headers2.insert("idempotency-key".to_string(), "ietf-rl-key".to_string());
    match plugin.before_proxy(&mut ctx2, &mut headers2).await {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers
                    .keys()
                    .any(|k| k.to_ascii_lowercase().starts_with("ratelimit")),
                "IETF rate-limit headers must not be replayed: {headers:?}"
            );
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("Expected RejectBinary replay, got {:?}", other),
    }
}

/// A completion persisted before the current header policy (so its stored
/// headers still carry quota counters) must be re-sanitized on replay rather
/// than trusted as stored.
#[test]
fn test_replay_resanitizes_ratelimit_headers_from_persisted_entry() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));
    let mut ctx = new_ctx("POST", "/api");

    let stored = HashMap::from([
        ("RateLimit-Remaining".to_string(), "0".to_string()),
        ("ratelimit-reset".to_string(), "60".to_string()),
        ("rAtElImIt".to_string(), "\"api\";r=0;t=60".to_string()),
        ("RateLimit-Policy".to_string(), "\"api\";q=100".to_string()),
        ("X-RateLimit-Remaining".to_string(), "0".to_string()),
        ("Set-Cookie".to_string(), "session=stored".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("x-app-version".to_string(), "7".to_string()),
    ]);
    let result = request_deduplication_replay_stored_response_for_test(
        &plugin, &mut ctx, 201, stored, b"{}",
    );
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 201);
            let mut names: Vec<&str> = headers.keys().map(String::as_str).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                ["content-type", "x-app-version", "x-idempotent-replayed"],
                "replay must strip every stored quota header and keep ordinary headers"
            );
        }
        other => panic!("Expected RejectBinary replay, got {:?}", other),
    }
}

#[tokio::test]
async fn test_keyed_applicable_methods_buffer_request_body_for_fingerprint() {
    let plugin = make_plugin(json!({}));

    let mut keyed_post = body_ctx("POST", "/api", b"{\"a\":1}");
    keyed_post.headers = keyed_headers("body-key", "api.example", 7);
    assert!(plugin.should_buffer_request_body(&keyed_post));

    // Issue #5071: this phase precedes every `before_proxy` hook, so a keyless
    // applicable request must still be prebuffered — an earlier admitted
    // header transform may be about to supply the key, and the fingerprint
    // fails closed with 400 if the bytes are gone by then.
    let keyless_without_declared_body = new_ctx("POST", "/api");
    assert!(plugin.should_buffer_request_body(&keyless_without_declared_body));

    let mut keyless_declared_body = new_ctx("POST", "/api");
    keyless_declared_body
        .headers
        .insert("content-length".to_string(), "7".to_string());
    assert!(plugin.should_buffer_request_body(&keyless_declared_body));

    let required_keyless = new_ctx("POST", "/api");
    let required_plugin = make_plugin(json!({
        "enforce_required": true
    }));
    assert!(required_plugin.should_buffer_request_body(&required_keyless));

    let mut keyed_get = new_ctx("GET", "/api");
    keyed_get.headers = keyed_headers("body-key", "api.example", 0);
    assert!(!plugin.should_buffer_request_body(&keyed_get));
}

#[tokio::test]
async fn test_keyed_idempotency_header_can_fingerprint_prebuffered_body() {
    let plugin = make_plugin(json!({}));

    let mut ctx = body_ctx("POST", "/api", b"{\"a\":1}");
    ctx.headers
        .insert("content-length".to_string(), "7".to_string());
    ctx.headers
        .insert("idempotency-key".to_string(), "transformed-key".to_string());
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "declared-body applicable requests must prebuffer before earlier plugins can add the key"
    );

    let mut headers = keyed_headers("transformed-key", "api.example", 7);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_identity(&plugin, &ctx).is_some());
}

#[tokio::test]
async fn test_keyed_idempotency_header_buffers_implicit_http2_body() {
    let plugin = make_plugin(json!({}));

    let mut ctx = new_ctx("POST", "/api");
    ctx.headers.insert(
        "idempotency-key".to_string(),
        "implicit-body-key".to_string(),
    );
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "keyed HTTP/2 and HTTP/3 POST bodies may arrive without length or transfer headers"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_identical_request_bodies_replay_cached_response() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut ctx1 = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut headers1 = keyed_headers("same-body", "api.example", 11);
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));
    complete_response(&plugin, &mut ctx1).await;

    let mut ctx2 = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut headers2 = keyed_headers("same-body", "api.example", 11);
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(&body[..], b"{\"ok\":true}");
        }
        other => panic!("Expected replay for identical body, got {other:?}"),
    }
}

#[tokio::test]
async fn test_reused_key_different_method_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("method-key", "api.example", 11);
    let mut second_ctx = body_ctx("PUT", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("method-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_authority_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("authority-key", "api.example", 11);
    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("authority-key", "other.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_authority_case_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("authority-case-key", "API.example", 11);
    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("authority-case-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_raw_path_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders/1", b"{\"order\":1}");
    let mut first_headers = keyed_headers("path-key", "api.example", 11);
    let mut second_ctx = body_ctx("POST", "/api/orders/2", b"{\"order\":1}");
    let mut second_headers = keyed_headers("path-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_raw_query_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    first_ctx.set_raw_query_string("a=1&a=2".to_string());
    let mut first_headers = keyed_headers("query-key", "api.example", 11);
    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    second_ctx.set_raw_query_string("a=2&a=1".to_string());
    let mut second_headers = keyed_headers("query-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_outbound_query_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    first_ctx.set_raw_query_string("tenant=client".to_string());
    first_ctx.publish_transformed_query(
        "tenant=blue".to_string(),
        HashMap::from([("tenant".to_string(), "blue".to_string())]),
    );
    let mut first_headers = keyed_headers("outbound-query-key", "api.example", 11);

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    second_ctx.set_raw_query_string("tenant=client".to_string());
    second_ctx.publish_transformed_query(
        "tenant=green".to_string(),
        HashMap::from([("tenant".to_string(), "green".to_string())]),
    );
    let mut second_headers = keyed_headers("outbound-query-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_reused_key_different_route_affecting_header_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("route-header-key", "api.example", 11);
    first_headers.insert("x-canary".to_string(), "blue".to_string());
    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("route-header-key", "api.example", 11);
    second_headers.insert("x-canary".to_string(), "green".to_string());

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_reused_key_different_client_trace_headers_replays() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("synthetic-key", "api.example", 11);
    first_headers.insert(
        "traceparent".to_string(),
        "00-11111111111111111111111111111111-2222222222222222-01".to_string(),
    );
    first_headers.insert("x-request-id".to_string(), "request-a".to_string());
    first_headers.insert("tracestate".to_string(), "vendor=trace-a".to_string());
    first_headers.insert("X-Correlation-ID".to_string(), "correlation-a".to_string());
    first_headers.insert("correlation-id".to_string(), "legacy-a".to_string());
    first_headers.insert("X-Trace-ID".to_string(), "generic-a".to_string());
    first_headers.insert(
        "X-Amzn-Trace-Id".to_string(),
        "Root=1-11111111-111111111111111111111111".to_string(),
    );
    first_headers.insert(
        "B3".to_string(),
        "1111111111111111-2222222222222222-1".to_string(),
    );
    first_headers.insert("X-B3-TraceId".to_string(), "1111111111111111".to_string());
    first_headers.insert("x-b3-spanid".to_string(), "2222222222222222".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("synthetic-key", "api.example", 11);
    second_headers.insert(
        "traceparent".to_string(),
        "00-33333333333333333333333333333333-4444444444444444-01".to_string(),
    );
    second_headers.insert("x-request-id".to_string(), "request-b".to_string());
    second_headers.insert("TraceState".to_string(), "vendor=trace-b".to_string());
    second_headers.insert("x-correlation-id".to_string(), "correlation-b".to_string());
    second_headers.insert("Correlation-Id".to_string(), "legacy-b".to_string());
    second_headers.insert("x-trace-id".to_string(), "generic-b".to_string());
    second_headers.insert(
        "x-amzn-trace-id".to_string(),
        "Root=1-33333333-333333333333333333333333".to_string(),
    );
    second_headers.insert(
        "b3".to_string(),
        "3333333333333333-4444444444444444-0".to_string(),
    );
    second_headers.insert("x-b3-traceid".to_string(), "3333333333333333".to_string());
    second_headers.insert("X-B3-SpanId".to_string(), "4444444444444444".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(matches!(result, PluginResult::RejectBinary { .. }));
}

/// A rotated credential for one display subject is a *different authorization
/// context* and must not replay (GHSA-w27g-65rf-h7xm).
///
/// This previously replayed: credential headers were excluded from the
/// fingerprint whenever `scope_by_consumer` had resolved an identity, so two
/// tokens that render as one `sub` — with different scopes, audiences, or
/// tenancy claims — produced an identical fingerprint. Credential material is
/// now bound as digests in *both* the mandatory caller partition of the logical
/// key and the request fingerprint, while the raw secret still never enters a
/// key. The caller partition is the outer boundary, so the rotated credential
/// claims its own operation rather than conflicting with the stored one — which
/// is the stronger outcome: it neither replays nor reports another caller's key
/// as taken.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_scoped_credential_rotation_cannot_replay() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    first_ctx.authenticated_identity = Some("consumer-1".to_string());
    let mut first_headers = keyed_headers("credential-rotation-key", "api.example", 11);
    first_headers.insert("authorization".to_string(), "Bearer old-token".to_string());
    first_headers.insert("cookie".to_string(), "session=old".to_string());
    first_headers.insert("x-api-key".to_string(), "old-api-key".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    second_ctx.authenticated_identity = Some("consumer-1".to_string());
    let mut second_headers = keyed_headers("credential-rotation-key", "api.example", 11);
    second_headers.insert("authorization".to_string(), "Bearer new-token".to_string());
    second_headers.insert("cookie".to_string(), "session=new".to_string());
    second_headers.insert("x-api-key".to_string(), "new-api-key".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a rotated credential must not replay the stored response"
    );

    // The unchanged credential context still replays.
    let mut same_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    same_ctx.authenticated_identity = Some("consumer-1".to_string());
    let mut same_headers = keyed_headers("credential-rotation-key", "api.example", 11);
    same_headers.insert("authorization".to_string(), "Bearer old-token".to_string());
    same_headers.insert("cookie".to_string(), "session=old".to_string());
    same_headers.insert("x-api-key".to_string(), "old-api-key".to_string());
    assert!(matches!(
        plugin.before_proxy(&mut same_ctx, &mut same_headers).await,
        PluginResult::RejectBinary { .. }
    ));
}

/// Same boundary with `scope_by_consumer` disabled: the display identity leaves
/// the key, but the credential digests in the caller partition remain.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_unscoped_credential_rotation_cannot_replay() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "scope_by_consumer": false
    }));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    first_ctx.authenticated_identity = Some("consumer-1".to_string());
    let mut first_headers = keyed_headers("unscoped-credential-key", "api.example", 11);
    first_headers.insert("authorization".to_string(), "Bearer old-token".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    second_ctx.authenticated_identity = Some("consumer-1".to_string());
    let mut second_headers = keyed_headers("unscoped-credential-key", "api.example", 11);
    second_headers.insert("authorization".to_string(), "Bearer new-token".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a rotated credential must not replay the stored response"
    );
}

/// Same boundary for a caller Ferrum never authenticated: the presented
/// credential headers are still the caller's authorization context.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_anonymous_credential_rotation_cannot_replay() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("anonymous-credential-key", "api.example", 11);
    first_headers.insert("authorization".to_string(), "Bearer old-token".to_string());
    first_headers.insert("cookie".to_string(), "session=old".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("anonymous-credential-key", "api.example", 11);
    second_headers.insert("authorization".to_string(), "Bearer new-token".to_string());
    second_headers.insert("cookie".to_string(), "session=new".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a rotated credential must not replay the stored response"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_reused_key_different_connection_listed_header_returns_409() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("connection-key", "api.example", 11);
    first_headers.insert("connection".to_string(), "x-debug-route".to_string());
    first_headers.insert("x-debug-route".to_string(), "blue".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("connection-key", "api.example", 11);
    second_headers.insert("connection".to_string(), "x-debug-route".to_string());
    second_headers.insert("x-debug-route".to_string(), "green".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert_fingerprint_conflict(result);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_reused_key_different_content_length_replays() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));

    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("content-length-key", "api.example", 11);
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut second_headers = keyed_headers("content-length-key", "api.example", 11);
    second_headers.insert("content-length".to_string(), "999".to_string());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(matches!(result, PluginResult::RejectBinary { .. }));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_reused_key_equivalent_gzip_body_replays() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));
    let logical_body = br#"{"order":1}"#;
    let compressed_body = gzip_body(logical_body);

    let mut first_ctx = new_ctx("POST", "/api/orders");
    first_ctx.request_body_bytes = Some(Bytes::from(compressed_body.clone()));
    let mut first_headers = keyed_headers("gzip-body-key", "api.example", compressed_body.len());
    first_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", logical_body);
    let mut second_headers = keyed_headers("gzip-body-key", "api.example", logical_body.len());

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert!(matches!(result, PluginResult::RejectBinary { .. }));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_large_gzip_body_uses_wire_fingerprint_fallback() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));
    let logical_body = vec![b'a'; 1024 * 1024 + 1];
    let compressed_body = gzip_body(&logical_body);

    let mut first_ctx = new_ctx("POST", "/api/orders");
    first_ctx.request_body_bytes = Some(Bytes::from(compressed_body.clone()));
    let mut first_headers =
        keyed_headers("large-gzip-body-key", "api.example", compressed_body.len());
    first_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = new_ctx("POST", "/api/orders");
    second_ctx.request_body_bytes = Some(Bytes::from(logical_body));
    let mut second_headers = keyed_headers("large-gzip-body-key", "api.example", 1024 * 1024 + 1);

    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert_fingerprint_conflict(result);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_unsupported_content_encoding_stays_in_fingerprint() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));
    let body = b"same wire bytes";

    let mut first_ctx = body_ctx("POST", "/api/orders", body);
    let mut first_headers = keyed_headers("unsupported-encoding-key", "api.example", body.len());
    first_headers.insert("content-encoding".to_string(), "deflate".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", body);
    let mut second_headers = keyed_headers("unsupported-encoding-key", "api.example", body.len());
    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert_fingerprint_conflict(result);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn test_malformed_supported_content_encoding_stays_in_fingerprint() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({}));
    let body = b"not actually gzip";

    let mut first_ctx = body_ctx("POST", "/api/orders", body);
    let mut first_headers = keyed_headers("malformed-encoding-key", "api.example", body.len());
    first_headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert!(matches!(
        plugin
            .before_proxy(&mut first_ctx, &mut first_headers)
            .await,
        PluginResult::Continue
    ));
    complete_response(&plugin, &mut first_ctx).await;

    let mut second_ctx = body_ctx("POST", "/api/orders", body);
    let mut second_headers = keyed_headers("malformed-encoding-key", "api.example", body.len());
    let result = plugin
        .before_proxy(&mut second_ctx, &mut second_headers)
        .await;
    assert_fingerprint_conflict(result);
}

#[tokio::test]
async fn test_brotli_large_window_encoding_is_refused_for_fingerprinting() {
    let plugin = make_plugin(json!({}));
    let body: &'static [u8] = &[0x11, 0x1e, 0, 0, 0, 0, 0, 0];
    let mut ctx = body_ctx("POST", "/api/orders", body);
    let mut headers = keyed_headers("large-window-br-key", "api.example", body.len());
    headers.insert("content-encoding".to_string(), "br".to_string());

    match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("encoding"));
        }
        other => panic!("expected invalid Brotli to be refused, got {other:?}"),
    }
}

#[tokio::test]
async fn test_reused_key_different_body_returns_409() {
    let mut first_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    let mut first_headers = keyed_headers("body-key", "api.example", 11);
    let mut second_ctx = body_ctx("POST", "/api/orders", b"{\"order\":2}");
    let mut second_headers = keyed_headers("body-key", "api.example", 11);

    assert_reused_key_for_different_request_conflicts(
        &mut first_ctx,
        &mut first_headers,
        &mut second_ctx,
        &mut second_headers,
    )
    .await;
}

#[tokio::test]
async fn test_declared_body_unavailable_rejects_fingerprinting() {
    let plugin = make_plugin(json!({}));
    let mut ctx = new_ctx("POST", "/api/orders");
    let mut headers = keyed_headers("missing-body", "api.example", 12);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("Request body unavailable"));
        }
        other => panic!("Expected body-unavailable reject, got {other:?}"),
    }
}

#[test]
fn test_legacy_redis_cached_response_without_fingerprint_is_rejected() {
    let legacy = br#"{"status_code":201,"headers":{},"body":[]}"#;

    assert!(!request_deduplication_redis_cached_response_payload_is_valid(legacy));
}

/// A record written before replay provenance existed carries no policy binding
/// at all, so it can never be shown compatible with the live presentation
/// policy. It must be refused, not defaulted into a match.
#[test]
fn test_redis_cached_response_without_policy_provenance_is_rejected() {
    let legacy = br#"{"fingerprint":"sha256-test","status_code":201,"headers":{},"body":[123,34,111,107,34,58,116,114,117,101,125]}"#;

    assert!(!request_deduplication_redis_cached_response_payload_is_valid(legacy));
}

/// Provenance that is present but not a decodable pair of 32-byte digests is
/// equally unusable and fails closed the same way.
#[test]
fn test_redis_cached_response_with_malformed_policy_provenance_is_rejected() {
    let short_gate = br#"{"fingerprint":"sha256-test","response_policy":{"gate":"abcd","presentation":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},"status_code":201,"headers":{},"body":"e30="}"#;
    assert!(!request_deduplication_redis_cached_response_payload_is_valid(short_gate));

    let non_hex_presentation = br#"{"fingerprint":"sha256-test","response_policy":{"gate":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","presentation":"zzzz2233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},"status_code":201,"headers":{},"body":"e30="}"#;
    assert!(!request_deduplication_redis_cached_response_payload_is_valid(non_hex_presentation));

    let half_present = br#"{"fingerprint":"sha256-test","response_policy":{"gate":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"},"status_code":201,"headers":{},"body":"e30="}"#;
    assert!(!request_deduplication_redis_cached_response_payload_is_valid(half_present));
}

/// The body field is the base64 string the serializer writes. A JSON byte
/// array is not a shape any writer produces (issue #7115), so even with
/// complete provenance such a record is refused; the same record with a base64
/// body is admitted.
#[test]
fn test_redis_cached_response_body_must_be_base64() {
    let byte_array_body = br#"{"fingerprint":"sha256-test","response_policy":{"gate":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","presentation":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"},"status_code":201,"headers":{},"body":[123,34,111,107,34,58,116,114,117,101,125]}"#;
    assert!(!request_deduplication_redis_cached_response_payload_is_valid(byte_array_body));

    let base64_body = br#"{"fingerprint":"sha256-test","response_policy":{"gate":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","presentation":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"},"status_code":201,"headers":{},"body":"eyJvayI6dHJ1ZX0="}"#;
    assert!(request_deduplication_redis_cached_response_payload_is_valid(base64_body));
}

/// Current-version operation records have a strict state-dependent shape.
/// Missing fences, impossible field combinations, and a replay whose inner
/// fingerprint disagrees with its owning record are unknown writer state and
/// must fail closed rather than being interpreted optimistically.
#[test]
fn redis_operation_record_rejects_malformed_current_version_shapes() {
    let fingerprint = "sha256-request-a";
    let valid_replay = json!({
        "fingerprint": fingerprint,
        "response_policy": {
            "gate": "00".repeat(32),
            "presentation": "11".repeat(32)
        },
        "status_code": 201,
        "headers": {},
        "body": "e30="
    });

    for valid in [
        json!({
            "record_version": 1,
            "state": "inflight",
            "fingerprint": fingerprint,
            "owner_token": "owner-a"
        }),
        json!({
            "record_version": 1,
            "state": "completed",
            "fingerprint": fingerprint
        }),
        json!({
            "record_version": 1,
            "state": "completed",
            "fingerprint": fingerprint,
            "replay": valid_replay.clone()
        }),
    ] {
        let bytes = serde_json::to_vec(&valid).expect("record JSON");
        assert!(
            request_deduplication_redis_record_payload_is_valid(&bytes),
            "valid current record rejected: {valid}"
        );
    }

    for malformed in [
        json!({
            "record_version": 1,
            "state": "inflight",
            "fingerprint": fingerprint
        }),
        json!({
            "record_version": 1,
            "state": "inflight",
            "fingerprint": fingerprint,
            "owner_token": ""
        }),
        json!({
            "record_version": 1,
            "state": "inflight",
            "fingerprint": fingerprint,
            "owner_token": "owner-a",
            "replay": valid_replay.clone()
        }),
        json!({
            "record_version": 1,
            "state": "completed",
            "fingerprint": fingerprint,
            "owner_token": "stale-owner"
        }),
        json!({
            "record_version": 1,
            "state": "completed",
            "fingerprint": fingerprint,
            "replay": {
                "fingerprint": "sha256-request-b",
                "response_policy": {
                    "gate": "00".repeat(32),
                    "presentation": "11".repeat(32)
                },
                "status_code": 201,
                "headers": {},
                "body": "e30="
            }
        }),
    ] {
        let bytes = serde_json::to_vec(&malformed).expect("record JSON");
        assert!(
            !request_deduplication_redis_record_payload_is_valid(&bytes),
            "malformed current record accepted: {malformed}"
        );
    }
}

/// Issue #7152: the published completed record embeds the admitted replay
/// payload verbatim instead of rebuilding and re-serializing the response. The
/// record must still read back as a valid current record whose replay is that
/// exact payload, and the tombstone keeps its shape.
#[test]
fn completed_redis_record_embeds_the_admitted_payload_verbatim() {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let plugin = make_plugin(json!({ "max_entry_size_bytes": 4096 }));
    let payload = request_deduplication_redis_payload_for_test(
        &plugin,
        201,
        headers,
        b"{\"ok\":true}",
        TEST_PRESENTATION_DIGEST,
    )
    .expect("small Redis payload should be admitted");

    let record = request_deduplication_completed_redis_record_for_test(
        "test-fingerprint",
        Some(payload.clone()),
    )
    .expect("completed record serializes");
    assert!(request_deduplication_redis_record_payload_is_valid(&record));
    let parsed: serde_json::Value = serde_json::from_slice(&record).expect("record JSON");
    assert_eq!(parsed["record_version"], 1);
    assert_eq!(parsed["state"], "completed");
    assert_eq!(parsed["fingerprint"], "test-fingerprint");
    assert!(parsed.get("owner_token").is_none());
    let members: HashMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_slice(&record).expect("record members");
    assert_eq!(
        members["replay"].get().as_bytes(),
        payload.as_slice(),
        "the replay member must be the admitted payload byte for byte"
    );

    let tombstone = request_deduplication_completed_redis_record_for_test("test-fingerprint", None)
        .expect("tombstone serializes");
    assert_eq!(
        tombstone,
        br#"{"record_version":1,"state":"completed","fingerprint":"test-fingerprint"}"#
    );
    assert!(request_deduplication_redis_record_payload_is_valid(
        &tombstone
    ));
}

#[test]
fn test_redis_payload_admission_respects_entry_size_limit() {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 2048
    }));
    let payload = request_deduplication_redis_payload_for_test(
        &plugin,
        201,
        headers.clone(),
        b"{\"ok\":true}",
        TEST_PRESENTATION_DIGEST,
    )
    .expect("small Redis payload should be admitted");
    assert!(request_deduplication_redis_cached_response_payload_is_valid(&payload));

    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 1
    }));
    assert!(
        request_deduplication_redis_payload_for_test(
            &plugin,
            201,
            headers,
            b"{\"ok\":true}",
            TEST_PRESENTATION_DIGEST,
        )
        .is_none(),
        "oversized responses must not be serialized for Redis storage"
    );
}

#[test]
fn test_redis_payload_uses_compact_body_encoding_before_size_check() {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );

    let max_entry_size_bytes = 256 * 1024;
    let plugin = make_plugin(json!({
        "max_entry_size_bytes": max_entry_size_bytes
    }));
    let body = vec![0xab; 160 * 1024];
    let payload = request_deduplication_redis_payload_for_test(
        &plugin,
        201,
        headers,
        &body,
        TEST_PRESENTATION_DIGEST,
    )
    .expect("compact Redis payload should be admitted under the entry limit");
    let payload_json: serde_json::Value =
        serde_json::from_slice(&payload).expect("payload should be JSON");

    assert!(
        payload_json
            .get("body")
            .is_some_and(serde_json::Value::is_string),
        "Redis response bodies must serialize as compact base64 strings"
    );
    assert!(
        payload.len() <= max_entry_size_bytes,
        "compact Redis payload should remain under the configured entry cap"
    );
    assert!(request_deduplication_redis_cached_response_payload_is_valid(&payload));
}

#[test]
fn test_redis_payload_admission_rejects_serialized_payload_over_entry_limit() {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );

    let plugin = make_plugin(json!({
        "max_entry_size_bytes": 1024 * 1024
    }));
    let body = vec![0xab; 800 * 1024];
    assert!(
        request_deduplication_redis_payload_for_test(
            &plugin,
            201,
            headers,
            &body,
            TEST_PRESENTATION_DIGEST,
        )
        .is_none(),
        "Redis payloads must be rejected when serialized storage exceeds the entry cap"
    );
}

#[tokio::test]
async fn test_delimiter_containing_identities_and_keys_do_not_collide() {
    let plugin = make_plugin(json!({
        "scope_by_consumer": true
    }));

    let mut ctx1 = body_ctx("POST", "/api/orders", b"{}");
    ctx1.authenticated_identity = Some("alice:tenant".to_string());
    let mut headers1 = keyed_headers("key", "api.example", 2);
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut ctx2 = body_ctx("POST", "/api/orders", b"{}");
    ctx2.authenticated_identity = Some("alice".to_string());
    let mut headers2 = keyed_headers("tenant:key", "api.example", 2);
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));

    let (key1, _) = request_identity(&plugin, &ctx1).unwrap();
    let (key2, _) = request_identity(&plugin, &ctx2).unwrap();
    assert_ne!(key1, key2);
    assert!(!key1.contains("alice"));
    assert!(!key1.contains("key"));
    assert!(!key2.contains("tenant"));
}

#[tokio::test]
async fn test_peer_spiffe_id_scopes_logical_key() {
    let plugin = make_plugin(json!({}));

    let mut ctx1 = body_ctx("POST", "/api/orders", b"{}");
    ctx1.peer_spiffe_id = Some(
        ferrum_edge::identity::SpiffeId::new("spiffe://mesh.local/ns/blue/sa/default")
            .expect("valid SPIFFE ID"),
    );
    let mut headers1 = keyed_headers("mesh-key", "api.example", 2);
    let result = plugin.before_proxy(&mut ctx1, &mut headers1).await;
    assert!(matches!(result, PluginResult::Continue));

    let mut ctx2 = body_ctx("POST", "/api/orders", b"{}");
    ctx2.peer_spiffe_id = Some(
        ferrum_edge::identity::SpiffeId::new("spiffe://mesh.local/ns/green/sa/default")
            .expect("valid SPIFFE ID"),
    );
    let mut headers2 = keyed_headers("mesh-key", "api.example", 2);
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    assert!(matches!(result, PluginResult::Continue));

    let (key1, _) = request_identity(&plugin, &ctx1).unwrap();
    let (key2, _) = request_identity(&plugin, &ctx2).unwrap();
    assert_ne!(key1, key2);
    assert!(!key1.contains("blue"));
    assert!(!key2.contains("green"));
}

#[tokio::test]
async fn test_fingerprints_and_logical_keys_do_not_expose_secrets() {
    let plugin = make_plugin(json!({}));
    let mut ctx = body_ctx("POST", "/api/orders", b"super-secret-body");
    ctx.authenticated_identity = Some("identity-secret".to_string());
    let mut headers = keyed_headers("secret-idempotency-key", "api.example", 17);
    headers.insert(
        "authorization".to_string(),
        "Bearer request-secret-token".to_string(),
    );
    headers.insert("cookie".to_string(), "session=request-secret".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));

    let (logical_key, fingerprint) = request_identity(&plugin, &ctx).unwrap();
    assert!(logical_key.starts_with("v7:"));
    assert!(fingerprint.starts_with("sha256-"));
    for secret in [
        "super-secret-body",
        "secret-idempotency-key",
        "identity-secret",
        "request-secret-token",
        "request-secret",
    ] {
        assert!(!logical_key.contains(secret));
        assert!(!fingerprint.contains(secret));
    }
}

#[tokio::test]
async fn stable_plugin_config_identity_partitions_distributed_logical_keys() {
    let config = json!({});
    // Same stable plugin-config id on two gateways must share Redis identity
    // (cross-gateway companion contract). Distinct ids — including across
    // scopes that happen to share a proxy association — must stay partitioned.
    let first_gateway = request_deduplication_with_instance_id_for_test(
        &config,
        PluginHttpClient::default(),
        "dedup-primary",
    )
    .unwrap();
    let second_gateway = request_deduplication_with_instance_id_for_test(
        &config,
        PluginHttpClient::default(),
        "dedup-primary",
    )
    .unwrap();
    let sibling_instance = request_deduplication_with_instance_id_for_test(
        &config,
        PluginHttpClient::default(),
        "dedup-secondary",
    )
    .unwrap();
    let proxy_group_sibling = request_deduplication_with_instance_id_for_test(
        &config,
        PluginHttpClient::default(),
        "dedup-proxy-group",
    )
    .unwrap();
    let global_sibling = request_deduplication_with_instance_id_for_test(
        &config,
        PluginHttpClient::default(),
        "dedup-global",
    )
    .unwrap();

    let mut identities = Vec::new();
    for plugin in [
        &first_gateway,
        &second_gateway,
        &sibling_instance,
        &proxy_group_sibling,
        &global_sibling,
    ] {
        let mut ctx = body_ctx("POST", "/api/orders", b"{}");
        let mut headers = keyed_headers("shared-key", "api.example", 2);
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        identities.push(request_identity(plugin, &ctx).unwrap());
    }

    assert_eq!(
        identities[0], identities[1],
        "the same plugin_config_id must share Redis identity across gateways"
    );
    assert_ne!(
        identities[0].0, identities[2].0,
        "sibling plugin instances must not share completed or in-flight Redis keys"
    );
    assert_ne!(
        identities[0].0, identities[3].0,
        "proxy_group-scoped config identity must remain isolated from peer instances"
    );
    assert_ne!(
        identities[0].0, identities[4].0,
        "global-scoped config identity must remain isolated from peer instances"
    );
    assert_eq!(
        identities[0].1, identities[2].1,
        "plugin instance partitioning must not alter request fingerprints"
    );
}

#[tokio::test]
async fn test_local_and_redis_modes_compute_identical_request_identity() {
    let local_plugin = make_plugin(json!({}));
    let redis_plugin = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1,
        "on_redis_unavailable": "local_only"
    }));

    let mut local_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    local_ctx.set_raw_query_string("expand=items".to_string());
    let mut local_headers = keyed_headers("shared-key", "api.example", 11);
    let local_result = local_plugin
        .before_proxy(&mut local_ctx, &mut local_headers)
        .await;
    assert!(matches!(local_result, PluginResult::Continue));

    let mut redis_ctx = body_ctx("POST", "/api/orders", b"{\"order\":1}");
    redis_ctx.set_raw_query_string("expand=items".to_string());
    let mut redis_headers = keyed_headers("shared-key", "api.example", 11);
    let redis_result = redis_plugin
        .before_proxy(&mut redis_ctx, &mut redis_headers)
        .await;
    assert!(matches!(redis_result, PluginResult::Continue));

    assert_eq!(
        request_identity(&local_plugin, &local_ctx).map(|identity| identity.0),
        request_identity(&redis_plugin, &redis_ctx).map(|identity| identity.0)
    );
    assert_eq!(
        request_identity(&local_plugin, &local_ctx).map(|identity| identity.1),
        request_identity(&redis_plugin, &redis_ctx).map(|identity| identity.1)
    );
}

// ---------------------------------------------------------------------------
// Replay-partition contract (GHSA-w27g-65rf-h7xm)
// ---------------------------------------------------------------------------

/// Drive one dedup lifecycle: `before_proxy` then store the completion.
async fn dedup_cycle(
    plugin: &RequestDeduplication,
    ctx: &mut RequestContext,
    body: &[u8],
) -> PluginResult {
    let mut headers = ctx.headers.clone();
    let result = plugin.before_proxy(ctx, &mut headers).await;
    if matches!(result, PluginResult::Continue) {
        plugin
            .on_final_response_body(ctx, 200, &HashMap::new(), body)
            .await;
    }
    result
}

fn dedup_ctx(client_ip: &str, key: &str) -> RequestContext {
    let mut ctx = new_ctx_from(client_ip, "POST", "/orders");
    ctx.headers
        .insert("idempotency-key".to_string(), key.to_string());
    ctx
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_isolates_same_subject_different_credential_scope() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 60 }));

    let mut narrow = dedup_ctx("127.0.0.1", "order-1");
    narrow.authenticated_identity = Some("alice@example.com".to_string());
    narrow.headers.insert(
        "authorization".to_string(),
        "Bearer scope-read-only".to_string(),
    );
    assert!(matches!(
        dedup_cycle(&plugin, &mut narrow, b"narrow-result").await,
        PluginResult::Continue
    ));

    // Same idempotency key, same display subject, different credential scope.
    let mut broad = dedup_ctx("127.0.0.1", "order-1");
    broad.authenticated_identity = Some("alice@example.com".to_string());
    broad.headers.insert(
        "authorization".to_string(),
        "Bearer scope-read-write-admin".to_string(),
    );
    let mut broad_headers = broad.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut broad, &mut broad_headers).await,
            PluginResult::Continue
        ),
        "a different credential scope must not replay the earlier result"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_isolates_anonymous_callers_by_canonical_address() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 60 }));

    let mut first = dedup_ctx("203.0.113.7", "order-2");
    assert!(matches!(
        dedup_cycle(&plugin, &mut first, b"first-result").await,
        PluginResult::Continue
    ));

    let mut second = dedup_ctx("198.51.100.9", "order-2");
    let mut second_headers = second.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut second, &mut second_headers).await,
            PluginResult::Continue
        ),
        "an anonymous caller at a different canonical address must not replay"
    );

    // The original caller still replays.
    let mut same = dedup_ctx("203.0.113.7", "order-2");
    let mut same_headers = same.headers.clone();
    let replay = plugin.before_proxy(&mut same, &mut same_headers).await;
    assert!(
        matches!(replay, PluginResult::RejectBinary { .. }),
        "the same canonical caller must still replay its own result"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_anonymous_caller_scope_shared_is_an_explicit_opt_out() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 60,
        "anonymous_caller_scope": "shared"
    }));

    let mut first = dedup_ctx("203.0.113.7", "order-3");
    assert!(matches!(
        dedup_cycle(&plugin, &mut first, b"shared-result").await,
        PluginResult::Continue
    ));

    let mut second = dedup_ctx("198.51.100.9", "order-3");
    let mut second_headers = second.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut second, &mut second_headers).await,
            PluginResult::RejectBinary { .. }
        ),
        "the explicit shared attestation must let anonymous callers share"
    );

    assert!(
        RequestDeduplication::new(
            &json!({ "anonymous_caller_scope": "everyone" }),
            PluginHttpClient::default()
        )
        .is_err(),
        "an unknown anonymous_caller_scope must fail closed"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_isolates_effective_route_destination() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 60 }));

    let mut tenant_a = dedup_ctx("127.0.0.1", "order-4");
    tenant_a.route_override_upstream_id = Some("tenant-a".to_string());
    assert!(matches!(
        dedup_cycle(&plugin, &mut tenant_a, b"tenant-a-result").await,
        PluginResult::Continue
    ));

    let mut tenant_b = dedup_ctx("127.0.0.1", "order-4");
    tenant_b.route_override_upstream_id = Some("tenant-b".to_string());
    let mut tenant_b_headers = tenant_b.headers.clone();
    assert!(
        matches!(
            plugin
                .before_proxy(&mut tenant_b, &mut tenant_b_headers)
                .await,
            PluginResult::Continue
        ),
        "a different effective destination must not replay"
    );
}

/// Route response-header policy as `mesh_route_dispatch` publishes it for the
/// matched rule: one `add x-policy: <value>` rule.
fn route_response_policy(value: &str) -> Option<Arc<Vec<RouteHeaderTransformRule>>> {
    Some(Arc::new(vec![RouteHeaderTransformRule {
        operation: RouteHeaderTransformOp::Add,
        key: "x-policy".to_string(),
        value: Some(value.to_string()),
    }]))
}

/// request_deduplication-SOL-1: a route's response-header policy changes how
/// a result is presented, not which operation the backend executes. Reloading
/// only that policy must not address a fresh logical key — that would execute
/// a completed non-idempotent operation a second time. An unchanged policy
/// still replays; a changed one is refused with 409 by the fingerprint.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn route_response_header_only_reload_conflicts_instead_of_reexecuting() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));

    let mut original = dedup_ctx("127.0.0.1", "payment-route-policy");
    original.route_override_upstream_id = Some("payments".to_string());
    original.route_override_response_transform = route_response_policy("v1");
    assert!(matches!(
        dedup_cycle(&plugin, &mut original, b"{\"charged\":100}").await,
        PluginResult::Continue
    ));

    let mut unchanged = dedup_ctx("127.0.0.1", "payment-route-policy");
    unchanged.route_override_upstream_id = Some("payments".to_string());
    unchanged.route_override_response_transform = route_response_policy("v1");
    let mut unchanged_headers = unchanged.headers.clone();
    match plugin
        .before_proxy(&mut unchanged, &mut unchanged_headers)
        .await
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"{\"charged\":100}"),
        other => panic!("an unchanged route response policy must replay: {other:?}"),
    }

    let mut reloaded = dedup_ctx("127.0.0.1", "payment-route-policy");
    reloaded.route_override_upstream_id = Some("payments".to_string());
    reloaded.route_override_response_transform = route_response_policy("v2");
    let mut reloaded_headers = reloaded.headers.clone();
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut reloaded, &mut reloaded_headers)
            .await,
    );
    assert!(
        request_identity(&plugin, &reloaded).is_none(),
        "a response-policy-only reload must never acquire fresh ownership"
    );

    // Dropping the route response policy entirely is the same presentation-only
    // change and must not execute the operation again either.
    let mut removed = dedup_ctx("127.0.0.1", "payment-route-policy");
    removed.route_override_upstream_id = Some("payments".to_string());
    let mut removed_headers = removed.headers.clone();
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut removed, &mut removed_headers)
            .await,
    );
}

/// The execution destination is still bound: the same response policy in
/// front of a different upstream is a different operation.
#[tokio::test]
async fn route_response_policy_does_not_merge_distinct_execution_destinations() {
    let plugin = make_plugin(json!({ "ttl_seconds": 300 }));

    let mut first = dedup_ctx("127.0.0.1", "payment-destination");
    first.route_override_upstream_id = Some("payments-a".to_string());
    first.route_override_response_transform = route_response_policy("v1");
    let mut first_headers = first.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut first, &mut first_headers).await,
        PluginResult::Continue
    ));

    let mut second = dedup_ctx("127.0.0.1", "payment-destination");
    second.route_override_upstream_id = Some("payments-b".to_string());
    second.route_override_response_transform = route_response_policy("v1");
    let mut second_headers = second.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut second, &mut second_headers).await,
        PluginResult::Continue
    ));
    let (first_key, _) = request_identity(&plugin, &first).expect("first ownership");
    let (second_key, _) = request_identity(&plugin, &second).expect("second ownership");
    assert_ne!(first_key, second_key);
}

fn consumer_principal(id: &str, username: &str) -> Arc<ferrum_edge::config::types::Consumer> {
    let mut consumer = super::plugin_utils::create_test_consumer();
    consumer.id = id.to_string();
    consumer.username = username.to_string();
    Arc::new(consumer)
}

fn principal_ctx(
    client_ip: &str,
    key: &str,
    consumer: Option<&Arc<ferrum_edge::config::types::Consumer>>,
    token: &str,
) -> RequestContext {
    let mut ctx = dedup_ctx(client_ip, key);
    ctx.identified_consumer = consumer.cloned();
    if consumer.is_some() {
        ctx.auth_method = Some("jwt_auth");
    }
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    ctx
}

/// request_deduplication-CLAUDE-1 (M1): with the opt-in
/// `caller_partition: authenticated_identity`, a retry by the same verified
/// principal survives a token refresh and an address change, which the
/// default credential partition treats as a different caller.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_replays_across_credential_rotation() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let alice = consumer_principal("consumer-alice", "alice");

    let mut original = principal_ctx("203.0.113.7", "rotation-order", Some(&alice), "old-token");
    assert!(matches!(
        dedup_cycle(&plugin, &mut original, b"{\"order\":\"created\"}").await,
        PluginResult::Continue
    ));

    let mut rotated = principal_ctx("198.51.100.9", "rotation-order", Some(&alice), "new-token");
    let mut rotated_headers = rotated.headers.clone();
    match plugin
        .before_proxy(&mut rotated, &mut rotated_headers)
        .await
    {
        PluginResult::RejectBinary { body, headers, .. } => {
            assert_eq!(&body[..], b"{\"order\":\"created\"}");
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true")
            );
        }
        other => panic!("the same verified principal must replay after rotation: {other:?}"),
    }

    // A different verified principal never shares the operation.
    let bob = consumer_principal("consumer-bob", "bob");
    let mut other = principal_ctx("203.0.113.7", "rotation-order", Some(&bob), "old-token");
    let mut other_headers = other.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut other, &mut other_headers).await,
            PluginResult::Continue
        ),
        "a different principal must not replay another principal's operation"
    );
}

/// The default stays credential-scoped, and the opt-in falls back to it for a
/// request without a gateway-verified principal (a bare identity string that
/// no authentication boundary committed is not one).
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn credential_partition_remains_default_and_fallback() {
    let _policy = pinned_policy_guard();
    let alice = consumer_principal("consumer-alice", "alice");

    let default_plugin = make_plugin(json!({ "ttl_seconds": 300 }));
    let mut original = principal_ctx("203.0.113.7", "default-order", Some(&alice), "old-token");
    assert!(matches!(
        dedup_cycle(&default_plugin, &mut original, b"created").await,
        PluginResult::Continue
    ));
    let mut rotated = principal_ctx("203.0.113.7", "default-order", Some(&alice), "new-token");
    let mut rotated_headers = rotated.headers.clone();
    assert!(
        matches!(
            default_plugin
                .before_proxy(&mut rotated, &mut rotated_headers)
                .await,
            PluginResult::Continue
        ),
        "the default credential partition must keep a rotated token isolated"
    );

    let opt_in = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let mut unverified = principal_ctx("203.0.113.7", "fallback-order", None, "old-token");
    unverified.authenticated_identity = Some("alice".to_string());
    assert!(matches!(
        dedup_cycle(&opt_in, &mut unverified, b"created").await,
        PluginResult::Continue
    ));
    let mut unverified_rotated = principal_ctx("203.0.113.7", "fallback-order", None, "new-token");
    unverified_rotated.authenticated_identity = Some("alice".to_string());
    let mut unverified_headers = unverified_rotated.headers.clone();
    assert!(
        matches!(
            opt_in
                .before_proxy(&mut unverified_rotated, &mut unverified_headers)
                .await,
            PluginResult::Continue
        ),
        "without a verified principal the opt-in must fall back to the credential partition"
    );
}

/// A verified-principal request whose credential is carried in a configured
/// query location, as `jwt_auth` `token_lookup: query:access_token` marks it.
fn query_principal_ctx(
    key: &str,
    consumer: &Arc<ferrum_edge::config::types::Consumer>,
    token: &str,
    amount: u32,
) -> RequestContext {
    query_principal_ctx_named(key, consumer, "access_token", token, amount)
}

/// [`query_principal_ctx`] with an explicit credential parameter name. The
/// name is used verbatim on the wire and in `query_params`, which is how the
/// gateway materializes a name without percent escapes (a literal `+` stays a
/// `+`).
fn query_principal_ctx_named(
    key: &str,
    consumer: &Arc<ferrum_edge::config::types::Consumer>,
    param: &str,
    token: &str,
    amount: u32,
) -> RequestContext {
    let mut ctx = dedup_ctx("127.0.0.1", key);
    ctx.identified_consumer = Some(Arc::clone(consumer));
    ctx.auth_method = Some("jwt_auth");
    ctx.set_raw_query_string(format!("{param}={token}&amount={amount}"));
    ctx.query_params
        .insert(param.to_string(), token.to_string());
    ctx.query_params
        .insert("amount".to_string(), amount.to_string());
    mark_query_credential_for_test(&mut ctx, param);
    ctx
}

/// PR6818-SOL-2: a refreshed query-parameter credential of the same verified
/// principal replays under `caller_partition: authenticated_identity`, while a
/// changed non-credential query pair still conflicts and another principal
/// stays isolated.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_presence_binds_query_credentials() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let alice = consumer_principal("consumer-alice", "alice");

    let mut original = query_principal_ctx("query-rotation", &alice, "jwt-a", 100);
    assert!(matches!(
        dedup_cycle(&plugin, &mut original, b"query-created").await,
        PluginResult::Continue
    ));

    let mut refreshed = query_principal_ctx("query-rotation", &alice, "jwt-b", 100);
    let mut refreshed_headers = refreshed.headers.clone();
    match plugin
        .before_proxy(&mut refreshed, &mut refreshed_headers)
        .await
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"query-created"),
        other => panic!("a refreshed query credential must replay: {other:?}"),
    }

    let mut changed = query_principal_ctx("query-rotation", &alice, "jwt-b", 200);
    let mut changed_headers = changed.headers.clone();
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut changed, &mut changed_headers)
            .await,
    );

    let bob = consumer_principal("consumer-bob", "bob");
    let mut other = query_principal_ctx("query-rotation", &bob, "jwt-a", 100);
    let mut other_headers = other.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut other, &mut other_headers).await,
        PluginResult::Continue
    ));
}

/// PR6818-SOL-3: credential query names are matched with the gateway's own
/// percent-decoding, which keeps a literal `+`, so a `token_lookup:
/// query:access+token` credential is presence-bound too.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_matches_literal_plus_query_credential_names() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let alice = consumer_principal("consumer-alice", "alice");

    let mut original =
        query_principal_ctx_named("plus-rotation", &alice, "access+token", "jwt-a", 100);
    assert!(matches!(
        dedup_cycle(&plugin, &mut original, b"plus-created").await,
        PluginResult::Continue
    ));

    let mut refreshed =
        query_principal_ctx_named("plus-rotation", &alice, "access+token", "jwt-b", 100);
    let mut refreshed_headers = refreshed.headers.clone();
    match plugin
        .before_proxy(&mut refreshed, &mut refreshed_headers)
        .await
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"plus-created"),
        other => panic!("a refreshed `access+token` credential must replay: {other:?}"),
    }

    let mut changed =
        query_principal_ctx_named("plus-rotation", &alice, "access+token", "jwt-b", 200);
    let mut changed_headers = changed.headers.clone();
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut changed, &mut changed_headers)
            .await,
    );
}

/// Renames a query credential and a credential header to ordinary names, as
/// an admitted `request_transformer` at priority 3000 may before deduplication.
fn credential_renaming_transformer() -> RequestTransformer {
    RequestTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "query", "key": "access_token", "new_key": "backend_token"},
            {"operation": "rename", "target": "header", "key": "authorization", "new_key": "x-backend-token"}
        ]
    }))
    .expect("credential-renaming request_transformer config")
}

/// Run the real transformer, then deduplication, over one verified-principal
/// request whose credential travels in both the query and `Authorization`.
async fn renamed_principal_request(
    dedup: &RequestDeduplication,
    transformer: &RequestTransformer,
    consumer: &Arc<ferrum_edge::config::types::Consumer>,
    token: &str,
    amount: u32,
) -> (PluginResult, RequestContext) {
    let mut ctx = query_principal_ctx("renamed-rotation", consumer, token, amount);
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    let mut headers = ctx.headers.clone();
    assert!(matches!(
        transformer.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        headers.contains_key("x-backend-token") && !headers.contains_key("authorization"),
        "the transformer must have renamed the credential header"
    );
    assert!(
        ctx.outbound_query_string().is_some_and(
            |query| query.contains("backend_token=") && !query.contains("access_token=")
        ),
        "the transformer must have renamed the credential query parameter"
    );
    let result = dedup.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

/// PR6818-SOL-2 (round 2): a credential that an earlier `request_transformer`
/// renamed to an ordinary header or query name keeps its presence-only
/// classification, so a refreshed credential of the same principal still
/// replays; a changed business parameter conflicts and another principal stays
/// isolated.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_follows_credential_renames() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let transformer = credential_renaming_transformer();
    let alice = consumer_principal("consumer-alice", "alice");

    let (first, mut first_ctx) =
        renamed_principal_request(&dedup, &transformer, &alice, "jwt-a", 100).await;
    assert!(matches!(first, PluginResult::Continue));
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, 200, &HashMap::new(), b"renamed-created")
            .await,
        PluginResult::Continue
    ));

    match renamed_principal_request(&dedup, &transformer, &alice, "jwt-b", 100)
        .await
        .0
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"renamed-created"),
        other => panic!("a refreshed renamed credential must replay: {other:?}"),
    }

    assert_fingerprint_conflict(
        renamed_principal_request(&dedup, &transformer, &alice, "jwt-b", 200)
            .await
            .0,
    );

    let bob = consumer_principal("consumer-bob", "bob");
    assert!(matches!(
        renamed_principal_request(&dedup, &transformer, &bob, "jwt-a", 100)
            .await
            .0,
        PluginResult::Continue
    ));
}

/// PR6818-SOL-4: the credential classification follows the CURRENT holder.
/// A chain that parks the credential on an intermediate name, moves it on, and
/// then renames business data onto that intermediate name must leave the
/// business value bound: changing it conflicts, while a refreshed credential of
/// the same principal still replays.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_rebinds_names_reused_after_a_credential_rename() {
    let _policy = pinned_policy_guard();
    let dedup = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let transformer = RequestTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "authorization", "new_key": "x-stage"},
            {"operation": "rename", "target": "header", "key": "x-stage", "new_key": "x-backend-token"},
            {"operation": "rename", "target": "header", "key": "x-business", "new_key": "x-stage"}
        ]
    }))
    .expect("chained rename request_transformer config");
    let alice = consumer_principal("consumer-alice", "alice");

    let dedup_ref = &dedup;
    let transformer_ref = &transformer;
    let alice_ref = &alice;
    let run = move |token: &'static str, business: &'static str| async move {
        let mut ctx = principal_ctx("127.0.0.1", "chained-rename-order", Some(alice_ref), token);
        ctx.headers
            .insert("x-business".to_string(), business.to_string());
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            transformer_ref.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert_eq!(headers.get("x-stage").map(String::as_str), Some(business));
        assert!(headers.contains_key("x-backend-token"));
        let result = dedup_ref.before_proxy(&mut ctx, &mut headers).await;
        (result, ctx)
    };

    let (first, mut first_ctx) = run("token-a", "selector-a").await;
    assert!(matches!(first, PluginResult::Continue));
    assert!(matches!(
        dedup
            .on_final_response_body(&mut first_ctx, 200, &HashMap::new(), b"chained-created")
            .await,
        PluginResult::Continue
    ));

    match run("token-b", "selector-a").await.0 {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"chained-created"),
        other => panic!("a refreshed credential on its final name must replay: {other:?}"),
    }

    assert_fingerprint_conflict(run("token-b", "selector-b").await.0);
}

/// Issue #6884: reusing an original built-in or configured credential name
/// must not re-seed credential provenance, either at that name or after a
/// third rename moves the business value to an ordinary selector name.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_value_binds_reused_original_credential_names() {
    let _policy = pinned_policy_guard();
    let alice = consumer_principal("consumer-alice", "alice");
    for credential_name in ["authorization", "x-custom-credential"] {
        for move_business_again in [false, true] {
            let dedup = make_plugin(json!({
                "ttl_seconds": 300,
                "caller_partition": "authenticated_identity"
            }));
            let mut rules = vec![
                json!({"operation": "rename", "target": "header", "key": credential_name, "new_key": "x-backend-token"}),
                json!({"operation": "rename", "target": "header", "key": "x-business", "new_key": credential_name}),
            ];
            if move_business_again {
                rules.push(json!({"operation": "rename", "target": "header", "key": credential_name, "new_key": "x-selector"}));
            }
            let transformer = RequestTransformer::new(&json!({"rules": rules}))
                .expect("original credential-name reuse transformer");
            let business_destination = if move_business_again {
                "x-selector"
            } else {
                credential_name
            };
            let dedup_ref = &dedup;
            let transformer_ref = &transformer;
            let alice_ref = &alice;
            let run = move |token: &'static str, business: &'static str| async move {
                let mut ctx =
                    principal_ctx("127.0.0.1", "original-name-reuse", Some(alice_ref), token);
                if credential_name != "authorization" {
                    ctx.headers.remove("authorization");
                    ctx.headers
                        .insert(credential_name.to_string(), format!("Bearer {token}"));
                    // The route's configured inventory is case-insensitive.
                    set_request_headers_to_redact_for_test(
                        &mut ctx,
                        vec![credential_name.to_ascii_uppercase()],
                    );
                }
                ctx.headers
                    .insert("x-business".to_string(), business.to_string());
                let mut headers = ctx.headers.clone();
                assert!(matches!(
                    transformer_ref.before_proxy(&mut ctx, &mut headers).await,
                    PluginResult::Continue
                ));
                assert_eq!(
                    headers.get(business_destination).map(String::as_str),
                    Some(business)
                );
                assert_eq!(
                    headers.get("x-backend-token"),
                    Some(&format!("Bearer {token}"))
                );
                let result = dedup_ref.before_proxy(&mut ctx, &mut headers).await;
                (result, ctx)
            };

            let (first, mut first_ctx) = run("token-a", "selector-a").await;
            assert!(matches!(first, PluginResult::Continue));
            assert!(matches!(
                dedup
                    .on_final_response_body(&mut first_ctx, 200, &HashMap::new(), b"created")
                    .await,
                PluginResult::Continue
            ));
            match run("token-b", "selector-a").await.0 {
                PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"created"),
                other => panic!("a refreshed credential must replay: {other:?}"),
            }
            assert_fingerprint_conflict(run("token-b", "selector-b").await.0);
        }
    }
}

/// Issue #6884: query rename preserves pre-existing destination pairs. Their
/// business values must stay bound even when a credential joins the same name,
/// including percent-encoded aliases and a subsequent rename of both pairs.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_value_binds_query_rename_collisions() {
    let _policy = pinned_policy_guard();
    let alice = consumer_principal("consumer-alice", "alice");
    for business_name in ["backend_token", "back%65nd_token"] {
        for chained in [false, true] {
            let dedup = make_plugin(json!({
                "ttl_seconds": 300,
                "caller_partition": "authenticated_identity"
            }));
            let mut rules = vec![
                json!({"operation": "rename", "target": "query", "key": "access_token", "new_key": "backend_token"}),
            ];
            if chained {
                rules.push(json!({"operation": "rename", "target": "query", "key": "backend_token", "new_key": "final_token"}));
            }
            let transformer = RequestTransformer::new(&json!({"rules": rules}))
                .expect("query collision transformer");
            let dedup_ref = &dedup;
            let transformer_ref = &transformer;
            let alice_ref = &alice;
            let run = move |token: &'static str, business: &'static str| async move {
                let mut ctx = query_principal_ctx("query-rename-collision", alice_ref, token, 100);
                ctx.set_raw_query_string(format!(
                    "access_token={token}&amount=100&{business_name}={business}"
                ));
                ctx.query_params
                    .insert("backend_token".to_string(), business.to_string());
                let mut headers = ctx.headers.clone();
                assert!(matches!(
                    transformer_ref.before_proxy(&mut ctx, &mut headers).await,
                    PluginResult::Continue
                ));
                let query = ctx.outbound_query_string().expect("transformed query");
                assert!(query.contains(&format!("={token}")));
                assert!(query.contains(&format!("={business}")));
                assert_eq!(query.split('&').count(), 3);
                let result = dedup_ref.before_proxy(&mut ctx, &mut headers).await;
                (result, ctx)
            };

            let (first, mut first_ctx) = run("token-a", "selector-a").await;
            assert!(matches!(first, PluginResult::Continue));
            assert!(matches!(
                dedup
                    .on_final_response_body(&mut first_ctx, 200, &HashMap::new(), b"created")
                    .await,
                PluginResult::Continue
            ));
            match run("token-a", "selector-a").await.0 {
                PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"created"),
                other => panic!("an unchanged colliding query must replay: {other:?}"),
            }
            assert_fingerprint_conflict(run("token-a", "selector-b").await.0);
            // Without per-pair provenance a rotation must also conflict: do
            // not relax every value under a name shared with business data.
            assert_fingerprint_conflict(run("token-b", "selector-a").await.0);
        }
    }
}

/// PR6818-MUSE-2: a re-signed retry (fresh `Authorization` signature, `Date`,
/// `x-amz-date`, and `x-amz-content-sha256`) of the same verified principal
/// replays under the opt-in, while any other changed header still conflicts.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn authenticated_identity_partition_presence_binds_signature_context_headers() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 300,
        "caller_partition": "authenticated_identity"
    }));
    let alice = consumer_principal("consumer-alice", "alice");
    let signed = |signature: &str, date: &str, tenant: &str| {
        let mut ctx = principal_ctx("127.0.0.1", "signed-order", Some(&alice), signature);
        for (name, value) in [
            ("date", date),
            ("x-amz-date", date),
            ("x-amz-content-sha256", signature),
            ("amz-sdk-invocation-id", signature),
            ("amz-sdk-request", date),
            ("x-tenant", tenant),
        ] {
            ctx.headers.insert(name.to_string(), value.to_string());
        }
        ctx
    };

    let mut original = signed("sig-1", "Mon, 05 Oct 2026 10:00:00 GMT", "acme");
    assert!(matches!(
        dedup_cycle(&plugin, &mut original, b"signed-created").await,
        PluginResult::Continue
    ));

    let mut resigned = signed("sig-2", "Mon, 05 Oct 2026 10:00:07 GMT", "acme");
    let mut resigned_headers = resigned.headers.clone();
    match plugin
        .before_proxy(&mut resigned, &mut resigned_headers)
        .await
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"signed-created"),
        other => panic!("a re-signed retry of the same principal must replay: {other:?}"),
    }

    let mut other_tenant = signed("sig-3", "Mon, 05 Oct 2026 10:00:09 GMT", "globex");
    let mut other_tenant_headers = other_tenant.headers.clone();
    assert_fingerprint_conflict(
        plugin
            .before_proxy(&mut other_tenant, &mut other_tenant_headers)
            .await,
    );
}

#[test]
fn caller_partition_accepts_only_the_documented_values() {
    for value in ["credential", "authenticated_identity"] {
        RequestDeduplication::new(
            &json!({ "caller_partition": value }),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|e| panic!("caller_partition {value:?} must be accepted: {e}"));
    }
    const SENTINEL: &str = "sentinel-caller-partition-7c1e";
    for config in [
        json!({ "caller_partition": SENTINEL }),
        json!({ "caller_partition": "AUTHENTICATED_IDENTITY" }),
        json!({ "caller_partition": null }),
        json!({ "caller_partition": true }),
    ] {
        let Err(error) = RequestDeduplication::new(&config, PluginHttpClient::default()) else {
            panic!("caller_partition {config} must be rejected");
        };
        assert!(error.contains("`caller_partition`"), "{error}");
        assert!(
            !error.contains(SENTINEL),
            "diagnostic must be value-redacted: {error}"
        );
    }
}

/// request_deduplication-CLAUDE-4 (M4): an earlier plugin can leave two
/// case-variant spellings of the idempotency header. Selecting either one by
/// map iteration order would let a retry key on the other value; the request
/// is refused deterministically instead.
#[tokio::test]
async fn conflicting_case_variant_idempotency_headers_are_refused() {
    let plugin = make_plugin(json!({}));
    for attempt in 0..16 {
        let mut ctx = new_ctx("POST", "/orders");
        let mut headers = HashMap::from([
            ("idempotency-key".to_string(), "value-a".to_string()),
            ("Idempotency-Key".to_string(), "value-b".to_string()),
        ]);
        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 400, "attempt {attempt}: {body}");
                assert!(body.contains("Conflicting values"), "{body}");
                assert!(!body.contains("value-a") && !body.contains("value-b"));
            }
            other => panic!("attempt {attempt}: ambiguous key must be refused: {other:?}"),
        }
        assert!(request_identity(&plugin, &ctx).is_none());
    }

    // Duplicate spellings that agree are one distinct value, not ambiguity.
    let mut agreeing_ctx = new_ctx("POST", "/orders");
    let mut agreeing_headers = HashMap::from([
        ("idempotency-key".to_string(), "same-value".to_string()),
        ("Idempotency-Key".to_string(), "same-value".to_string()),
    ]);
    assert!(matches!(
        plugin
            .before_proxy(&mut agreeing_ctx, &mut agreeing_headers)
            .await,
        PluginResult::Continue
    ));
    assert!(request_identity(&plugin, &agreeing_ctx).is_some());
}

/// The authority and framing headers the fingerprint reads by name get the
/// same deterministic refusal.
#[tokio::test]
async fn conflicting_case_variant_fingerprint_headers_are_refused() {
    let plugin = make_plugin(json!({}));
    for (name, upper, first, second) in [
        ("host", "Host", "a.example", "b.example"),
        ("content-encoding", "Content-Encoding", "gzip", "identity"),
    ] {
        let mut ctx = new_ctx("POST", "/orders");
        let mut headers = HashMap::from([
            ("idempotency-key".to_string(), format!("framing-{name}")),
            (name.to_string(), first.to_string()),
            (upper.to_string(), second.to_string()),
        ]);
        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 400, "{name}: {body}");
                assert!(body.contains("case-variant"), "{name}: {body}");
            }
            other => panic!("{name}: ambiguous fingerprint header must be refused: {other:?}"),
        }
        assert!(request_identity(&plugin, &ctx).is_none());
    }
}

/// request_deduplication-CLAUDE-3 (M3): the retained body is now materialized
/// before the accounting lock is taken. Ownership is still re-validated under
/// the lock, so an owner whose lease was taken over in between publishes
/// nothing and leaves the successor untouched.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn completion_materialized_outside_the_lock_still_refuses_a_stale_owner() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 300, "inflight_ttl_seconds": 300 }));

    let mut owner = dedup_ctx("127.0.0.1", "materialized-stale-owner");
    let mut owner_headers = owner.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));

    request_deduplication_expire_inflight_entries_for_test(&plugin);
    let mut successor = dedup_ctx("127.0.0.1", "materialized-stale-owner");
    let mut successor_headers = successor.headers.clone();
    assert!(matches!(
        plugin
            .before_proxy(&mut successor, &mut successor_headers)
            .await,
        PluginResult::Continue
    ));

    // The stale owner finishes with a large body after losing ownership.
    let stale_body = vec![b's'; 64 * 1024];
    assert!(matches!(
        plugin
            .on_final_response_body(&mut owner, 200, &HashMap::new(), &stale_body)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        assert_completed_size_exact(&plugin),
        0,
        "a stale owner must not publish its pre-materialized body"
    );

    let mut duplicate = dedup_ctx("127.0.0.1", "materialized-stale-owner");
    let mut duplicate_headers = duplicate.headers.clone();
    match plugin
        .before_proxy(&mut duplicate, &mut duplicate_headers)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409, "{body}");
            assert!(body.contains("already in progress"), "{body}");
        }
        other => panic!("the successor's in-flight ownership must survive: {other:?}"),
    }

    // The successor's own completion is retained and replays its bytes.
    assert!(matches!(
        plugin
            .on_final_response_body(&mut successor, 200, &HashMap::new(), b"successor")
            .await,
        PluginResult::Continue
    ));
    let mut replay = dedup_ctx("127.0.0.1", "materialized-stale-owner");
    let mut replay_headers = replay.headers.clone();
    match plugin.before_proxy(&mut replay, &mut replay_headers).await {
        PluginResult::RejectBinary { body, .. } => assert_eq!(&body[..], b"successor"),
        other => panic!("the successor completion must replay: {other:?}"),
    }
}

/// The origin receives Ferrum's regenerated forwarding identity for an
/// authenticated caller too, so an idempotent operation claimed from one
/// address must not be replayable from another.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_isolates_authenticated_callers_by_canonical_address() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({ "ttl_seconds": 60 }));

    let mut office = dedup_ctx("203.0.113.7", "order-addr-1");
    office.authenticated_identity = Some("alice@example.com".to_string());
    office.headers.insert(
        "authorization".to_string(),
        "Bearer alice-token".to_string(),
    );
    assert!(matches!(
        dedup_cycle(&plugin, &mut office, b"office-result").await,
        PluginResult::Continue
    ));

    let mut cafe = dedup_ctx("198.51.100.9", "order-addr-1");
    cafe.authenticated_identity = Some("alice@example.com".to_string());
    cafe.headers.insert(
        "authorization".to_string(),
        "Bearer alice-token".to_string(),
    );
    let mut cafe_headers = cafe.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut cafe, &mut cafe_headers).await,
            PluginResult::Continue
        ),
        "one authenticated caller at two canonical addresses must not replay"
    );
}

/// `anonymous_caller_scope: shared` attests about anonymous callers only.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn dedup_shared_anonymous_scope_does_not_relax_authenticated_callers() {
    let _policy = pinned_policy_guard();
    let plugin = make_plugin(json!({
        "ttl_seconds": 60,
        "anonymous_caller_scope": "shared"
    }));

    let mut office = dedup_ctx("203.0.113.7", "order-addr-2");
    office.authenticated_identity = Some("alice@example.com".to_string());
    office.headers.insert(
        "authorization".to_string(),
        "Bearer alice-token".to_string(),
    );
    assert!(matches!(
        dedup_cycle(&plugin, &mut office, b"office-result").await,
        PluginResult::Continue
    ));

    let mut cafe = dedup_ctx("198.51.100.9", "order-addr-2");
    cafe.authenticated_identity = Some("alice@example.com".to_string());
    cafe.headers.insert(
        "authorization".to_string(),
        "Bearer alice-token".to_string(),
    );
    let mut cafe_headers = cafe.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut cafe, &mut cafe_headers).await,
            PluginResult::Continue
        ),
        "the shared attestation covers anonymous callers only"
    );
}

#[tokio::test]
async fn dedup_config_admits_anonymous_caller_scope_key() {
    for value in [
        "caller_address",
        "caller-address",
        "shared",
        " SHARED ",
        " Caller-Address ",
        "\u{85}SHARED\u{85}",
    ] {
        assert!(
            RequestDeduplication::new(
                &json!({ "anonymous_caller_scope": value }),
                PluginHttpClient::default()
            )
            .is_ok(),
            "anonymous_caller_scope must accept {value:?}"
        );
    }
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"header_name": true}),
            "`header_name`",
            "must be a string",
        ),
        (
            json!({"on_redis_unavailable": token}),
            "`config.on_redis_unavailable`",
            "require `sync_mode=redis` (did you mean to set `sync_mode`?)",
        ),
        (
            json!({
                "sync_mode": "redis",
                "redis_url": "redis://redis.example.test:6379/0",
                "on_redis_unavailable": token
            }),
            "`on_redis_unavailable`",
            "must be exactly `fail_closed` or `local_only`",
        ),
        (
            json!({"ttl_seconds": false}),
            "`ttl_seconds`",
            "must be an integer",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("request_deduplication", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

#[test]
fn composition_diagnostics_withhold_proxy_and_plugin_ids() {
    for (plugin_name, dynamic_config) in [
        ("mcp_gateway", json!({"enabled": true})),
        (
            "a2a_gateway",
            json!({"discovery": {
                "trust_forwarded_headers": true,
                "allowed_public_origins": ["https://agents.example.com"]
            }}),
        ),
    ] {
        let config: ferrum_edge::config::types::GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "'\"`UNREGISTERED_PROXY_ID\\tail",
                "backend_host": "localhost",
                "backend_port": 8080
            }],
            "plugin_configs": [{
                "id": "'\"`UNREGISTERED_DEDUP_ID\\tail",
                "plugin_name": "request_deduplication",
                "scope": "global",
                "config": {}
            }, {
                "id": "'\"`UNREGISTERED_DYNAMIC_ID\\tail",
                "plugin_name": plugin_name,
                "scope": "global",
                "config": dynamic_config
            }]
        }))
        .expect("composition fixture must deserialize");
        let errors = ferrum_edge::plugins::request_deduplication::validate_composition(&config)
            .expect_err("dynamic presentation must remain incompatible with deduplication");
        assert_eq!(errors.len(), 1);
        let rendered =
            ferrum_edge::startup::render_startup_error(anyhow::anyhow!(errors.join("; ")), &[]);
        assert!(rendered.contains("cannot be composed with"), "{rendered}");
        assert!(rendered.contains(&format!("`{plugin_name}`")), "{rendered}");
        assert!(rendered.contains("replay"), "{rendered}");
        assert!(!rendered.contains("UNREGISTERED_"), "{rendered}");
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
        let error = RequestDeduplication::new(&config, PluginHttpClient::default())
            .err()
            .expect("unknown anonymous caller scope must reject construction");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("request_deduplication: unknown `anonymous_caller_scope` value"),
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

// ── Pending Redis publication must not expose a local replay (issue #6312) ──

/// `INFO` payload that passes both connect screens a retention authority runs:
/// not a Cluster, and a non-evicting memory policy.
const SCRIPTED_REDIS_INFO: &str =
    "# Cluster\r\ncluster_enabled:0\r\n# Memory\r\nmaxmemory:0\r\nmaxmemory_policy:noeviction\r\n";

/// Shared keyspace and `EXEC` gate of [`spawn_scripted_dedup_redis`].
struct ScriptedDedupRedisState {
    values: std::sync::Mutex<HashMap<String, String>>,
    /// How many upcoming `EXEC`s are held until [`ScriptedDedupRedis::release_exec`].
    holds_remaining: std::sync::atomic::AtomicUsize,
    exec_arrived: tokio::sync::mpsc::UnboundedSender<()>,
    release_exec: tokio::sync::Notify,
}

impl ScriptedDedupRedisState {
    fn get(&self, key: &str) -> Option<String> {
        self.values
            .lock()
            .expect("scripted redis keyspace")
            .get(key)
            .cloned()
    }

    /// Apply one non-transactional command (or one queued transaction member).
    fn apply(&self, args: &[String]) -> Vec<u8> {
        let command = args
            .first()
            .map(|command| command.to_ascii_uppercase())
            .unwrap_or_default();
        let mut values = self.values.lock().expect("scripted redis keyspace");
        match command.as_str() {
            "PING" => b"+PONG\r\n".to_vec(),
            "INFO" => resp_bulk(SCRIPTED_REDIS_INFO),
            "GET" => match values.get(&args[1]) {
                Some(value) => resp_bulk(value),
                None => b"$-1\r\n".to_vec(),
            },
            // The bounded record read and ownership compare (issue #6622).
            "EXISTS" => format!(":{}\r\n", usize::from(values.contains_key(&args[1]))).into_bytes(),
            "STRLEN" => {
                format!(":{}\r\n", values.get(&args[1]).map_or(0, String::len)).into_bytes()
            }
            "GETRANGE" => {
                let value = values.get(&args[1]).cloned().unwrap_or_default();
                let start: usize = args[2].parse().unwrap_or(0);
                let end: usize = args[3].parse().unwrap_or(0);
                let end = end.min(value.len().saturating_sub(1));
                if value.is_empty() || start > end {
                    resp_bulk("")
                } else {
                    resp_bulk(&value[start..=end])
                }
            }
            "SET" => {
                let nx = args[3..]
                    .iter()
                    .any(|option| option.eq_ignore_ascii_case("NX"));
                if nx && values.contains_key(&args[1]) {
                    return b"$-1\r\n".to_vec();
                }
                values.insert(args[1].clone(), args[2].clone());
                b"+OK\r\n".to_vec()
            }
            "DEL" => {
                let removed = values.remove(&args[1]).is_some();
                format!(":{}\r\n", usize::from(removed)).into_bytes()
            }
            // Connection setup (`CLIENT SETINFO`, ...) and anything else.
            _ => b"+OK\r\n".to_vec(),
        }
    }
}

fn resp_bulk(value: &str) -> Vec<u8> {
    format!("${}\r\n{value}\r\n", value.len()).into_bytes()
}

fn parse_scripted_resp_command(buf: &[u8]) -> Option<(Vec<String>, usize)> {
    fn read_line(buf: &[u8], from: usize) -> Option<(&[u8], usize)> {
        let rest = buf.get(from..)?;
        let idx = rest.windows(2).position(|w| w == b"\r\n")?;
        Some((&rest[..idx], from + idx + 2))
    }

    if *buf.first()? != b'*' {
        return None;
    }
    let (count_line, mut cursor) = read_line(buf, 1)?;
    let argc: usize = std::str::from_utf8(count_line).ok()?.parse().ok()?;
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        if *buf.get(cursor)? != b'$' {
            return None;
        }
        let (len_line, after_len) = read_line(buf, cursor + 1)?;
        let len: usize = std::str::from_utf8(len_line).ok()?.parse().ok()?;
        let end = after_len.checked_add(len)?;
        let payload = buf.get(after_len..end)?;
        if buf.get(end..end + 2)? != b"\r\n" {
            return None;
        }
        args.push(String::from_utf8_lossy(payload).to_string());
        cursor = end + 2;
    }
    Some((args, cursor))
}

/// Minimal single-endpoint RESP server with a real string keyspace and real
/// `WATCH` / `MULTI` / `EXEC` semantics: queued commands answer `+QUEUED`, and
/// an `EXEC` whose watched key changed since `WATCH` aborts with a nil array,
/// exactly the fence `set_bytes_with_expire_if_value_matches` relies on.
struct ScriptedDedupRedis {
    port: u16,
    state: Arc<ScriptedDedupRedisState>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl ScriptedDedupRedis {
    fn release_exec(&self) {
        self.state.release_exec.notify_one();
    }

    /// Replace the single stored in-flight record with a live successor's: the
    /// same request fingerprint under a different owner token, as written by a
    /// gateway that acquired the key after the original lease expired.
    fn install_live_successor(&self) {
        let mut values = self.state.values.lock().expect("scripted redis keyspace");
        assert_eq!(values.len(), 1, "exactly one operation record");
        let record = values.values_mut().next().expect("operation record");
        let mut parsed: serde_json::Value = serde_json::from_str(record).expect("record is JSON");
        assert_eq!(parsed["state"], "inflight");
        parsed["owner_token"] = json!("live-successor-owner-token");
        *record = parsed.to_string();
    }

    fn single_record(&self) -> serde_json::Value {
        let values = self.state.values.lock().expect("scripted redis keyspace");
        assert_eq!(values.len(), 1, "exactly one operation record");
        let record = values.values().next().expect("operation record");
        serde_json::from_str(record).expect("record is JSON")
    }

    fn clear(&self) {
        self.state
            .values
            .lock()
            .expect("scripted redis keyspace")
            .clear();
    }
}

impl Drop for ScriptedDedupRedis {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

async fn spawn_scripted_dedup_redis(
    held_execs: usize,
) -> (ScriptedDedupRedis, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted redis");
    let port = listener.local_addr().expect("local_addr").port();
    let (exec_arrived, exec_arrivals) = tokio::sync::mpsc::unbounded_channel();
    let state = Arc::new(ScriptedDedupRedisState {
        values: std::sync::Mutex::new(HashMap::new()),
        holds_remaining: std::sync::atomic::AtomicUsize::new(held_execs),
        exec_arrived,
        release_exec: tokio::sync::Notify::new(),
    });
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    tokio::spawn(serve_scripted_dedup_redis(stream, Arc::clone(&accept_state)));
                }
            }
        }
    });
    (
        ScriptedDedupRedis {
            port,
            state,
            shutdown: Some(shutdown_tx),
        },
        exec_arrivals,
    )
}

async fn serve_scripted_dedup_redis(
    mut stream: tokio::net::TcpStream,
    state: Arc<ScriptedDedupRedisState>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; 16 * 1024];
    let mut pending: Vec<u8> = Vec::new();
    let mut watched: Option<(String, Option<String>)> = None;
    let mut queued: Option<Vec<Vec<String>>> = None;
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        pending.extend_from_slice(&buf[..n]);
        while let Some((args, consumed)) = parse_scripted_resp_command(&pending) {
            pending.drain(..consumed);
            let command = args
                .first()
                .map(|command| command.to_ascii_uppercase())
                .unwrap_or_default();
            let reply = match command.as_str() {
                "EXEC" => {
                    let commands = queued.take().unwrap_or_default();
                    let held = state
                        .holds_remaining
                        .try_update(
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                            |remaining| remaining.checked_sub(1),
                        )
                        .is_ok();
                    if held {
                        let _ = state.exec_arrived.send(());
                        state.release_exec.notified().await;
                    }
                    let aborted = watched
                        .take()
                        .is_some_and(|(key, snapshot)| state.get(&key) != snapshot);
                    if aborted {
                        b"*-1\r\n".to_vec()
                    } else {
                        let mut reply = format!("*{}\r\n", commands.len()).into_bytes();
                        for command in &commands {
                            reply.extend_from_slice(&state.apply(command));
                        }
                        reply
                    }
                }
                _ if queued.is_some() => {
                    queued.as_mut().expect("open transaction").push(args);
                    b"+QUEUED\r\n".to_vec()
                }
                "MULTI" => {
                    queued = Some(Vec::new());
                    b"+OK\r\n".to_vec()
                }
                "WATCH" => {
                    let key = args[1].clone();
                    let snapshot = state.get(&key);
                    watched = Some((key, snapshot));
                    b"+OK\r\n".to_vec()
                }
                "UNWATCH" => {
                    watched = None;
                    b"+OK\r\n".to_vec()
                }
                _ => state.apply(&args),
            };
            if stream.write_all(&reply).await.is_err() {
                return;
            }
        }
    }
}

fn scripted_redis_dedup_plugin(port: u16) -> RequestDeduplication {
    make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": format!("redis://127.0.0.1:{port}/0"),
        "redis_connect_timeout_seconds": 5,
        // One pooled slot, so the retry reuses the owner's screened socket.
        "redis_pool_size": 1,
        // No background recovery dial during the test.
        "redis_health_check_interval_seconds": 3600
    }))
}

fn pending_publication_request() -> (RequestContext, HashMap<String, String>) {
    let ctx = new_ctx("POST", "/api");
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "pending-publication-key".to_string(),
    );
    (ctx, headers)
}

async fn wait_for_held_exec(exec_arrivals: &mut tokio::sync::mpsc::UnboundedReceiver<()>) {
    tokio::time::timeout(std::time::Duration::from_secs(10), exec_arrivals.recv())
        .await
        .expect("the fenced publication must reach EXEC")
        .expect("scripted redis stays alive");
}

fn assert_in_progress_conflict(result: PluginResult, context: &str) {
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 409, "{context}: {body}");
            assert!(body.contains("already in progress"), "{context}: {body}");
        }
        PluginResult::RejectBinary { .. } => panic!("{context}: replayed before settlement"),
        other => panic!("{context}: expected a 409 in-progress conflict, got {other:?}"),
    }
}

fn assert_completed_replay(result: PluginResult, context: &str) {
    match result {
        PluginResult::RejectBinary {
            status_code,
            headers,
            body,
            ..
        } => {
            assert_eq!(status_code, 201, "{context}");
            assert_eq!(
                headers.get("x-idempotent-replayed").map(String::as_str),
                Some("true"),
                "{context}"
            );
            assert_eq!(&body[..], b"{\"ok\":true}", "{context}");
        }
        other => panic!("{context}: expected the completed replay, got {other:?}"),
    }
}

/// Issue #6312: a stale owner's completion is inserted locally before its
/// fenced Redis publication returns. While that verdict is pending, a matching
/// retry that observes the Redis in-flight record — here a LIVE SUCCESSOR's,
/// same fingerprint, different owner token — must not be answered from the
/// local completion. Once the fence rejects the stale owner, the completion is
/// discarded and the successor's record is untouched.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn pending_redis_publication_is_not_replayed_to_a_matching_retry() {
    let _policy = pinned_policy_guard();
    let (server, mut exec_arrivals) = spawn_scripted_dedup_redis(1).await;
    let plugin = scripted_redis_dedup_plugin(server.port);

    let (mut owner, mut owner_headers) = pending_publication_request();
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));
    assert!(
        request_identity(&plugin, &owner).is_some(),
        "the owner must hold Redis and local in-flight ownership"
    );
    assert_eq!(server.single_record()["state"], "inflight");

    let publish = complete_response(&plugin, &mut owner);
    let observe = async {
        wait_for_held_exec(&mut exec_arrivals).await;
        // The owner's lease expired and a successor acquired the key with the
        // same request fingerprint; the stale owner's EXEC is still in flight.
        server.install_live_successor();
        let (mut retry, mut retry_headers) = pending_publication_request();
        let during_pending = plugin.before_proxy(&mut retry, &mut retry_headers).await;
        server.release_exec();
        during_pending
    };
    let ((), during_pending) = tokio::join!(publish, observe);
    assert_in_progress_conflict(
        during_pending,
        "a matching retry during the pending publication",
    );

    // The fence refused the stale owner: its record write never landed and its
    // non-authoritative local completion was discarded.
    let record = server.single_record();
    assert_eq!(record["state"], "inflight");
    assert_eq!(record["owner_token"], "live-successor-owner-token");
    assert_eq!(
        assert_completed_size_exact(&plugin),
        0,
        "a NotOwner verdict must discard the stale owner's local completion"
    );
    let (mut retry, mut retry_headers) = pending_publication_request();
    assert_in_progress_conflict(
        plugin.before_proxy(&mut retry, &mut retry_headers).await,
        "a matching retry after the stale owner was refused",
    );
}

/// Control for issue #6312: the same pending window refuses replay, but a
/// publication the fence ACCEPTS promotes the completion. The retry then
/// replays from Redis, and — with the Redis record gone — from the now
/// authoritative local completion.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn settled_redis_publication_makes_the_local_completion_replayable() {
    let _policy = pinned_policy_guard();
    let (server, mut exec_arrivals) = spawn_scripted_dedup_redis(1).await;
    let plugin = scripted_redis_dedup_plugin(server.port);

    let (mut owner, mut owner_headers) = pending_publication_request();
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));

    let publish = complete_response(&plugin, &mut owner);
    let observe = async {
        wait_for_held_exec(&mut exec_arrivals).await;
        let (mut retry, mut retry_headers) = pending_publication_request();
        let during_pending = plugin.before_proxy(&mut retry, &mut retry_headers).await;
        server.release_exec();
        during_pending
    };
    let ((), during_pending) = tokio::join!(publish, observe);
    assert_in_progress_conflict(
        during_pending,
        "a matching retry during the pending publication",
    );

    let record = server.single_record();
    assert_eq!(record["state"], "completed");
    assert!(
        record["replay"].is_object(),
        "the owner publishes a replayable record"
    );
    let (mut retry, mut retry_headers) = pending_publication_request();
    assert_completed_replay(
        plugin.before_proxy(&mut retry, &mut retry_headers).await,
        "a retry after publication replays the Redis record",
    );

    // Lose the Redis record: only the settled local completion can answer now.
    server.clear();
    let (mut retry, mut retry_headers) = pending_publication_request();
    assert_completed_replay(
        plugin.before_proxy(&mut retry, &mut retry_headers).await,
        "a settled local completion replays once its publication was accepted",
    );
}

// ── A cancelled publication must not reopen an operation that already ran ──

/// Redis-owned plugin whose completed TTL far outlives its in-flight lease.
fn cancelled_publication_dedup_plugin(port: u16) -> RequestDeduplication {
    make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": format!("redis://127.0.0.1:{port}/0"),
        "redis_connect_timeout_seconds": 5,
        "redis_pool_size": 1,
        "redis_health_check_interval_seconds": 3600,
        "ttl_seconds": 300,
        "inflight_ttl_seconds": 10
    }))
}

/// Complete a Redis-owned operation, then cancel its publication while the
/// fenced `EXEC` is held: the publisher's future is dropped before the
/// compare-and-set runs, so no verdict ever settles the local completion.
async fn complete_and_cancel_publication(
    plugin: &RequestDeduplication,
    exec_arrivals: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
    external_operation: bool,
) {
    let (mut owner, mut owner_headers) = pending_publication_request();
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));
    if external_operation {
        owner.metadata.insert(
            EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
            "true".to_string(),
        );
    }
    let mut publish = Box::pin(complete_response(plugin, &mut owner));
    tokio::select! {
        () = &mut publish => panic!("the fenced publication must still be awaiting EXEC"),
        () = wait_for_held_exec(exec_arrivals) => {}
    }
    drop(publish);
}

/// Let the owner's Redis lease expire and age the cancelled publication's
/// unsettled local completion by `age` without it ever settling.
fn lapse_redis_lease_and_age_pending_completion(
    server: &ScriptedDedupRedis,
    plugin: &RequestDeduplication,
    age: std::time::Duration,
) {
    use ferrum_edge::_test_support::request_deduplication_backdate_pending_publication_for_test;

    // The fenced write never executed: Redis still holds the owner's lease.
    assert_eq!(server.single_record()["state"], "inflight");
    // The scripted keyspace has no TTLs, so expire the lease by removing it.
    server.clear();
    request_deduplication_backdate_pending_publication_for_test(plugin, age);
}

/// Past the ten-second in-flight lease, well inside the 300s completed TTL.
const PAST_INFLIGHT_LEASE: std::time::Duration = std::time::Duration::from_secs(11);
/// Past the 300s completed TTL.
const PAST_COMPLETED_TTL: std::time::Duration = std::time::Duration::from_secs(301);

/// Two matching retries are refused as in progress without taking ownership.
async fn assert_retries_refused_without_ownership(plugin: &RequestDeduplication, window: &str) {
    for attempt in ["first", "second"] {
        let (mut retry, mut retry_headers) = pending_publication_request();
        let context = format!("{attempt} matching retry {window}");
        assert_in_progress_conflict(
            plugin.before_proxy(&mut retry, &mut retry_headers).await,
            &context,
        );
        assert!(
            request_identity(plugin, &retry).is_none(),
            "{context}: the retry must not take ownership of the completed operation"
        );
    }
}

/// Issue #6312 follow-up: hiding a pending completion's replay must not shorten
/// the protection of an external operation that already executed. With
/// `ttl_seconds=300` and `inflight_ttl_seconds=10`, cancelling the publication
/// before its fenced Redis write and letting both leases lapse must still leave
/// a token-matched execution barrier: a matching retry that re-acquires Redis
/// ownership is refused as in progress instead of executing again.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn cancelled_publication_keeps_a_completed_external_operation_blocked() {
    let _policy = pinned_policy_guard();
    let (server, mut exec_arrivals) = spawn_scripted_dedup_redis(1).await;
    let plugin = cancelled_publication_dedup_plugin(server.port);

    complete_and_cancel_publication(&plugin, &mut exec_arrivals, true).await;
    lapse_redis_lease_and_age_pending_completion(&server, &plugin, PAST_INFLIGHT_LEASE);

    assert_retries_refused_without_ownership(&plugin, "inside the 300s protection window").await;
    assert!(
        assert_completed_size_exact(&plugin) > 0,
        "the unsettled external-operation completion must stay retained"
    );
}

/// The same protection covers an ordinary backend response, not only a marked
/// external operation: a buffered POST that returned 201 already executed, so
/// cancelling its publication and letting both leases lapse must still refuse a
/// matching retry until the original 300s completed deadline. Only after that
/// deadline is the key re-admitted.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn cancelled_publication_keeps_a_completed_backend_response_blocked_until_its_ttl() {
    use ferrum_edge::_test_support::request_deduplication_backdate_pending_publication_for_test;

    let _policy = pinned_policy_guard();
    let (server, mut exec_arrivals) = spawn_scripted_dedup_redis(1).await;
    let plugin = cancelled_publication_dedup_plugin(server.port);

    complete_and_cancel_publication(&plugin, &mut exec_arrivals, false).await;
    lapse_redis_lease_and_age_pending_completion(&server, &plugin, PAST_INFLIGHT_LEASE);

    assert_retries_refused_without_ownership(&plugin, "inside the 300s completed TTL").await;
    assert!(
        assert_completed_size_exact(&plugin) > 0,
        "the unsettled backend completion must stay retained until its TTL"
    );

    // Past the completed deadline the protection ends and a retry is admitted.
    request_deduplication_backdate_pending_publication_for_test(&plugin, PAST_COMPLETED_TTL);
    let (mut retry, mut retry_headers) = pending_publication_request();
    let result = plugin.before_proxy(&mut retry, &mut retry_headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a retry after the completed TTL must be admitted; got {result:?}"
    );
    assert!(request_identity(&plugin, &retry).is_some());
}

/// Control: genuinely unfinished work records no completion, so it keeps the
/// lease-bounded expiry. An owner that never completed refuses a matching retry
/// while its lease is live and re-admits it once both leases have lapsed.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the policy guard must span plugin awaits to serialize overlay state
async fn unfinished_work_without_a_completion_expires_with_the_inflight_lease() {
    let _policy = pinned_policy_guard();
    let (server, _exec_arrivals) = spawn_scripted_dedup_redis(1).await;
    let plugin = cancelled_publication_dedup_plugin(server.port);

    let (mut owner, mut owner_headers) = pending_publication_request();
    assert!(matches!(
        plugin.before_proxy(&mut owner, &mut owner_headers).await,
        PluginResult::Continue
    ));
    assert!(request_identity(&plugin, &owner).is_some());

    let (mut retry, mut retry_headers) = pending_publication_request();
    assert_in_progress_conflict(
        plugin.before_proxy(&mut retry, &mut retry_headers).await,
        "a matching retry while the unfinished owner's lease is live",
    );

    // The owner never completes: its Redis lease expires and the local
    // in-flight lease lapses.
    assert_eq!(server.single_record()["state"], "inflight");
    server.clear();
    request_deduplication_expire_inflight_entries_for_test(&plugin);
    assert_eq!(
        assert_completed_size_exact(&plugin),
        0,
        "unfinished work never records a completion"
    );

    let (mut retry, mut retry_headers) = pending_publication_request();
    let result = plugin.before_proxy(&mut retry, &mut retry_headers).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "unfinished work must re-admit after its lease; got {result:?}"
    );
    assert!(request_identity(&plugin, &retry).is_some());
    drop(owner);
}

/// request_deduplication-SOL-2, Redis mode: a new key acquires the distributed
/// record before the local live-slot reservation. When that reservation fails,
/// the acquired ownership is released so peers are not blocked by an
/// operation that never ran, and the refusal is a deterministic 503.
#[tokio::test]
async fn redis_capacity_refusal_releases_the_acquired_distributed_ownership() {
    let (server, _exec_arrivals) = spawn_scripted_dedup_redis(0).await;
    let plugin = make_plugin(json!({
        "sync_mode": "redis",
        "redis_url": format!("redis://127.0.0.1:{}/0", server.port),
        "redis_connect_timeout_seconds": 5,
        "redis_pool_size": 1,
        "redis_health_check_interval_seconds": 3600,
        "max_inflight_entries": 1
    }));

    let mut holder = new_ctx("POST", "/api");
    let mut holder_headers =
        HashMap::from([("idempotency-key".to_string(), "capacity-holder".to_string())]);
    assert!(matches!(
        plugin.before_proxy(&mut holder, &mut holder_headers).await,
        PluginResult::Continue
    ));
    assert_eq!(server.single_record()["state"], "inflight");

    let mut refused = new_ctx("POST", "/api");
    let mut refused_headers = HashMap::from([(
        "idempotency-key".to_string(),
        "capacity-refused".to_string(),
    )]);
    match plugin
        .before_proxy(&mut refused, &mut refused_headers)
        .await
    {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503, "{body}");
            assert!(body.contains("in-flight capacity"), "{body}");
        }
        other => panic!("a new key past the live ceiling must be refused: {other:?}"),
    }
    assert!(request_identity(&plugin, &refused).is_none());

    // Only the holder's record remains: the refused key's SET NX was released.
    let record = server.single_record();
    assert_eq!(record["state"], "inflight");
    assert_eq!(
        request_deduplication_inflight_count_snapshot_for_test(&plugin),
        1
    );
}
