//! Tests for ai_rate_limiter plugin

use base64::Engine;
use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, PluginResult, ProxyProtocol, RequestContext,
    ai_rate_limiter::AiRateLimiter,
};
use ferrum_edge::proxy::client_ip::{TrustedProxies, resolve_client_ip};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::plugin_utils::{assert_continue, assert_reject, create_test_context};
use ferrum_edge::time_compat::UtcTimestamp;

/// Mirror of the crate-internal `crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY`
/// (which is `pub(crate)` and not reachable from this external test crate). The
/// proxy sets this metadata key in `ctx.metadata` while replaying a synthetic
/// short-circuit body through the response-body hooks; `ai_rate_limiter` uses its
/// presence — NOT any response header — to exempt synthetic bodies from token
/// charging. Tests that simulate a synthetic body set it directly. Kept in sync
/// with the source constant (a drift would surface as a failing skip assertion).
const SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY: &str = "ferrum:synthetic_short_circuit";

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
        let error = AiRateLimiter::new(
            &json!({"token_limit": 100, "expose_headerz": payload, (key): payload}),
            PluginHttpClient::default(),
        )
        .err()
        .expect("unknown keys must reject admission");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("ai_rate_limiter: `config`:"),
            "{rendered}"
        );
        assert!(
            rendered.contains("unknown configuration key(s)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("did you mean `expose_headers`?"),
            "{rendered}"
        );
        for supplied in ["918273", "expose_headerz", "payloadKey", "payloadValue"] {
            assert!(!rendered.contains(supplied), "{rendered}");
        }
    }
}

#[test]
fn rendered_window_bound_retains_plugin_field_reason_and_declared_maximum() {
    use ferrum_edge::plugins::utils::rate_limit::MAX_RATE_LIMIT_WINDOW_SECONDS;

    let error = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 987654321}),
        PluginHttpClient::default(),
    )
    .err()
    .expect("over-limit window must reject admission");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    assert!(rendered.starts_with("ai_rate_limiter:"), "{rendered}");
    assert!(
        rendered.contains(&format!(
            "`window_seconds` must be <= {MAX_RATE_LIMIT_WINDOW_SECONDS} seconds"
        )),
        "{rendered}"
    );
    assert!(!rendered.contains("987654321"), "{rendered}");
}

#[test]
fn rendered_backend_policy_errors_retain_plugin_field_reason_and_choices() {
    for (policy, reason) in [
        (json!("suppliedPolicy918273"), "must be exactly"),
        (json!("918273"), "must be exactly"),
        (
            json!("'suppliedPolicy918273\"\\\n`suppliedTail918273`"),
            "must be exactly",
        ),
        (
            json!({"payloadKey918273": "payloadValue918273"}),
            "must be a string",
        ),
        (json!([918273]), "must be a string"),
        (json!(918273), "must be a string"),
    ] {
        let error = AiRateLimiter::new(
            &json!({"token_limit": 100, "redis_failure_policy": policy}),
            PluginHttpClient::default(),
        )
        .err()
        .expect("invalid Redis policy must reject admission even in local mode");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for expected in [
            "ai_rate_limiter:",
            "`redis_failure_policy`",
            reason,
            "`fail_closed`",
            "`local_fallback`",
        ] {
            assert!(rendered.contains(expected), "{rendered}");
        }
        assert!(!rendered.contains("918273"), "{rendered}");
    }
}

#[test]
fn rendered_backend_identity_errors_retain_plugin_category_without_ids_or_namespaces() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, PoolConfig};
    use ferrum_edge::dns::{DnsCache, DnsConfig};

    for supplied in [
        "suppliedIdentity918273/",
        "918273/",
        "'suppliedIdentity918273\"\\\n`suppliedTail918273`",
    ] {
        let client = PluginHttpClient::new(
            &PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            1000,
            0,
            100,
            false,
            None,
            Arc::new(Vec::new()),
            supplied,
            BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both),
            Arc::new(Vec::new()),
            0,
        );
        for (http_client, config_id, category) in [
            (
                PluginHttpClient::default(),
                supplied,
                "invalid plugin config id",
            ),
            (client, "valid-policy", "invalid Redis namespace"),
        ] {
            let error = AiRateLimiter::new_with_config_id(
                &json!({"token_limit": 100}),
                http_client,
                config_id,
            )
            .err()
            .expect("malformed backend identity must reject admission");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.starts_with("ai_rate_limiter:"), "{rendered}");
            assert!(rendered.contains(category), "{rendered}");
            assert!(rendered.contains("must start with"), "{rendered}");
            assert!(!rendered.contains("918273"), "{rendered}");
        }
    }
}

/// Every reservation-lifecycle metadata key `ai_rate_limiter` writes is scoped
/// to the limiter INSTANCE (`<base>#<instance id>`) so two composed budgets on
/// one proxy cannot overwrite or suppress each other (GHSA-wh4p-pmxm-3784).
/// Tests that own a single limiter resolve an entry by its base name; tests that
/// compose two limiters use `AiRateLimiter::metadata_key_for_test` instead.
fn scoped_meta<'a>(ctx: &'a RequestContext, base: &str) -> Option<&'a String> {
    let prefix = format!("{base}#");
    ctx.metadata
        .iter()
        .find(|(key, _)| key.starts_with(&prefix))
        .map(|(_, value)| value)
}

fn has_scoped_meta(ctx: &RequestContext, base: &str) -> bool {
    scoped_meta(ctx, base).is_some()
}

/// Mark `ctx` the way `before_proxy` marks a request THIS instance classified
/// as an AI call.
///
/// Since issue #5319 every response hook re-checks that classification before
/// charging or releasing — a non-AI response is neither billed nor released,
/// whatever its body or transport looks like — so a test that drives the
/// response half directly with a bare `create_test_context()` (a `GET /test`
/// with no request body) must supply the marker the request half would have
/// written. Tests that build a real AI request body reserve through
/// `ai_request_ctx` + `before_proxy` and need nothing here.
fn mark_ai_request(plugin: &AiRateLimiter, ctx: &mut RequestContext) {
    ctx.metadata.insert(
        plugin.metadata_key_for_test("ai_ratelimit_request"),
        "true".to_string(),
    );
}

fn json_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "application/json".to_string());
    h
}

fn ctx_with_content_type(method: &str, content_type: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        method.to_string(),
        "/chat".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), content_type.to_string());
    ctx
}

fn ctx_without_content_type(method: &str) -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        method.to_string(),
        "/chat".to_string(),
    )
}

fn openai_response(prompt: u64, completion: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "usage": {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion
        }
    }))
    .unwrap()
}

// ─── Plugin basics ──────────────────────────────────────────────────────

#[tokio::test]
async fn test_plugin_name_and_priority() {
    let plugin =
        AiRateLimiter::new(&json!({"token_limit": 1000}), PluginHttpClient::default()).unwrap();
    assert_eq!(plugin.name(), "ai_rate_limiter");
    assert_eq!(plugin.priority(), 4200);
    // GHSA-8f27-23x9-f825: the accounting lifecycle is HTTP JSON/SSE only, so
    // the plugin must not advertise (and must not be attachable to) native gRPC.
    assert_eq!(plugin.supported_protocols(), &[ProxyProtocol::Http]);
    assert!(!plugin.supported_protocols().contains(&ProxyProtocol::Grpc));
    // Config-time upper bound stays true: a JSON usage document still needs the
    // collected body.
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.requires_response_stream_hooks());

    // GHSA-q2r2-6r7h-f69x: buffering is no longer unconditional. A request this
    // instance never classified as an AI call is not buffered at all, whatever
    // its method or content type.
    for ctx in [
        ctx_with_content_type("POST", "application/json"),
        ctx_with_content_type("POST", "multipart/form-data; boundary=abc"),
        ctx_with_content_type("POST", "text/plain"),
        ctx_without_content_type("POST"),
        ctx_with_content_type("GET", "application/json"),
    ] {
        assert!(
            !plugin.should_buffer_response_body(&ctx),
            "an unclassified request must not pin its response onto the buffered path"
        );
    }

    // Once classified (the marker `before_proxy` writes), the response is
    // buffered — but only for the JSON representation that carries a usage
    // document, and only on success. The method is still irrelevant: PR #956
    // established that non-POST AI responses (e.g. GET chat-history endpoints)
    // must not skip token-budget accounting.
    for method in ["POST", "GET"] {
        let mut ctx = ctx_with_content_type(method, "application/json");
        ctx.metadata.insert(
            plugin.metadata_key_for_test("ai_ratelimit_request"),
            "true".to_string(),
        );
        assert!(plugin.should_buffer_response_body(&ctx));
        let headers = HashMap::new();
        assert!(plugin.should_buffer_response_body_for_content_type(
            &ctx,
            Some("application/json"),
            200,
            &headers
        ));
        for released in [
            "text/event-stream",
            "application/vnd.amazon.eventstream",
            "text/plain",
            "application/grpc-web+json",
        ] {
            assert!(
                !plugin.should_buffer_response_body_for_content_type(
                    &ctx,
                    Some(released),
                    200,
                    &headers
                ),
                "{released} must be released to the streaming path"
            );
        }
        assert!(
            !plugin.should_buffer_response_body_for_content_type(
                &ctx,
                Some("application/json"),
                500,
                &headers
            ),
            "a non-2xx release is a status-only decision and needs no body"
        );
    }
}

#[tokio::test]
async fn unreserved_stream_is_rejected_before_headers_are_committed() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .unwrap(),
    );
    let mut request_headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut request_headers).await);
    assert_eq!(reserved_tokens(&ctx), 0);

    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);
    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn compressed_unreserved_stream_default_charge_estimate_rejects_at_after_proxy() {
    // Second security arm: default `on_unmetered_response: charge_estimate` still
    // rejects a usage-less 2xx when the compressed Case B candidate never
    // produced a safe pre-request estimate. The markers come from `before_proxy`
    // on a realistic POST JSON + Content-Encoding fixture, not from test setup.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "compressed streaming prompt");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "compressed request is not pre-reserved"
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "compressed POST JSON must be marked through before_proxy"
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"),
        "Case B compressed candidate must carry the compressed marker"
    );

    let mut response_headers = sse_headers();
    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn non_ai_unreserved_stream_continues_at_after_proxy() {
    // Blast-radius boundary: the pre-commit guard keys off `request_was_ai_call`,
    // so an ordinary non-AI request with a streaming/non-JSON 2xx must continue
    // at `after_proxy` even under the strictest `on_unmetered_response: reject`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a non-AI request must not be marked"
    );
    assert_eq!(reserved_tokens(&ctx), 0);

    let mut response_headers = sse_headers();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );

    let mut plain_stream_headers = HashMap::new();
    plain_stream_headers.insert("content-type".to_string(), "text/plain".to_string());
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut plain_stream_headers)
            .await,
    );
}

// ─── Basic flow ─────────────────────────────────────────────────────────

#[tokio::test]
async fn test_first_request_passes() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_provider_is_case_insensitive() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip",
            "provider": " OpenAI "
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let body = openai_response(80, 30);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    let (mut ctx2, mut headers2) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );
}

#[tokio::test]
async fn test_token_accumulation_and_limit() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 200,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // First request passes
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // Record 150 tokens
    let mut resp_headers = json_headers();
    let body = openai_response(100, 50);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Second request passes (150 < 200)
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);

    // Record another 100 tokens (total now 250)
    let body2 = openai_response(60, 40);
    mark_ai_request(&plugin, &mut ctx2);
    plugin
        .on_response_body(&mut ctx2, 200, &mut resp_headers, &body2)
        .await;

    // Third request should be rejected (250 >= 200) and exported by the
    // aggregate limiter metric.
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();
    let before = registry.rate_limit_exceeded.load(Ordering::Relaxed);
    let (mut ctx3, mut headers3) = budget_probe();
    let result = plugin.before_proxy(&mut ctx3, &mut headers3).await;
    assert_reject(result, Some(429));
    assert!(registry.rate_limit_exceeded.load(Ordering::Relaxed) > before);
}

// ─── Sliding window eviction ─────────────────────────────────────────────

#[tokio::test]
async fn test_sliding_window_eviction() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 1,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Use up the limit
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let mut resp_headers = json_headers();
    let body = openai_response(80, 30); // 110 tokens
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Should be rejected now
    let (mut ctx2, mut headers2) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );

    // Wait for window to expire
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // Should pass now (window expired)
    let (mut ctx3, mut headers3) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx3, &mut headers3).await);
}

// ─── Consumer-based limiting ──────────────────────────────────────────────

#[tokio::test]
async fn test_different_consumers_independent() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "consumer"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    // Consumer A uses 150 tokens
    let mut ctx_a = create_test_context();
    ctx_a.identified_consumer = Some(Arc::new(super::plugin_utils::create_test_consumer()));
    let mut headers_a = HashMap::new();
    plugin.before_proxy(&mut ctx_a, &mut headers_a).await;
    let body = openai_response(100, 50);
    mark_ai_request(&plugin, &mut ctx_a);
    plugin
        .on_response_body(&mut ctx_a, 200, &mut resp_headers, &body)
        .await;

    // Consumer A should be rejected
    let (mut ctx_a2, mut headers_a2) = budget_probe();
    ctx_a2.identified_consumer = ctx_a.identified_consumer.clone();
    assert_reject(
        plugin.before_proxy(&mut ctx_a2, &mut headers_a2).await,
        Some(429),
    );

    // Consumer B (different IP) should still pass
    let (mut ctx_b, mut headers_b) = budget_probe();
    ctx_b.client_ip = "10.0.0.2".to_string();
    ctx_b.identified_consumer = None;
    assert_continue(plugin.before_proxy(&mut ctx_b, &mut headers_b).await);
}

// ─── Count modes ──────────────────────────────────────────────────────────

#[tokio::test]
async fn test_count_mode_prompt_tokens() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    // 50 prompt + 500 completion = only 50 counted
    let body = openai_response(50, 500);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Should still pass (50 < 100)
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

#[tokio::test]
async fn test_count_mode_completion_tokens() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    // 500 prompt + 50 completion = only 50 counted
    let body = openai_response(500, 50);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Should still pass (50 < 100)
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

// ─── Provider formats ─────────────────────────────────────────────────────

#[tokio::test]
async fn test_anthropic_format() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let body = serde_json::to_vec(&json!({
        "usage": {"input_tokens": 80, "output_tokens": 40}
    }))
    .unwrap();
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // 120 total > 100 limit
    let (mut ctx2, mut headers2) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );
}

#[tokio::test]
async fn test_google_format() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let body = serde_json::to_vec(&json!({
        "usageMetadata": {
            "promptTokenCount": 60,
            "candidatesTokenCount": 50,
            "totalTokenCount": 110
        }
    }))
    .unwrap();
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // 110 > 100
    let (mut ctx2, mut headers2) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );
}

// ─── Edge cases ────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_non_json_response_not_counted() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "text/plain".to_string());
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, b"not json")
        .await;

    // No tokens counted — should still pass
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

#[tokio::test]
async fn test_non_2xx_response_not_counted() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    // 500 error with tokens — should NOT count
    let body = openai_response(500, 500);
    plugin
        .on_response_body(&mut ctx, 500, &mut resp_headers, &body)
        .await;

    // Should still pass
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

#[tokio::test]
async fn test_empty_body_not_counted() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, b"")
        .await;

    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

#[tokio::test]
async fn test_zero_tokens_counted_but_no_usage() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let body = openai_response(0, 0);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // 0 tokens used — still within limit
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
}

// ─── Expose headers ──────────────────────────────────────────────────────

#[tokio::test]
async fn test_expose_headers() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let (mut ctx, mut headers) = budget_probe();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    assert_eq!(scoped_meta(&ctx, "ai_ratelimit_limit").unwrap(), "1000");
    assert_eq!(scoped_meta(&ctx, "ai_ratelimit_remaining").unwrap(), "1000");
    assert_eq!(scoped_meta(&ctx, "ai_ratelimit_window").unwrap(), "60");
    assert_eq!(scoped_meta(&ctx, "ai_ratelimit_usage").unwrap(), "0");

    // after_proxy should inject headers
    let mut response_headers = json_headers();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_eq!(
        response_headers.get("x-ai-ratelimit-limit").unwrap(),
        "1000"
    );
}

#[tokio::test]
async fn test_expose_headers_on_rejection() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 50,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    // Record 100 tokens
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let body = openai_response(60, 40);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Should be rejected with headers
    let (mut ctx2, mut headers2) = budget_probe();
    let result = plugin.before_proxy(&mut ctx2, &mut headers2).await;
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(headers.get("x-ai-ratelimit-limit").unwrap(), "50");
            assert_eq!(headers.get("x-ai-ratelimit-remaining").unwrap(), "0");
        }
        _ => panic!("Expected Reject"),
    }
}

#[tokio::test]
async fn test_consumer_fallback_to_ip() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "consumer"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    // No consumer set — should use IP as key
    let mut ctx = create_test_context();
    ctx.identified_consumer = None;
    ctx.authenticated_identity = None;
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let body = openai_response(80, 30);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;

    // Same IP should be rejected
    let (mut ctx2, mut headers2) = budget_probe();
    ctx2.identified_consumer = None;
    ctx2.authenticated_identity = None;
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );
}

// ─── Metadata optimization ──────────────────────────────────────────────

#[tokio::test]
async fn test_reads_tokens_from_ai_token_metrics_metadata() {
    // When ai_token_metrics runs first (priority 4070), it writes token counts
    // to ctx.metadata. ai_rate_limiter (priority 4200) should read from
    // metadata instead of re-parsing the response body.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut resp_headers = json_headers();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    // Simulate ai_token_metrics having written metadata
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "150".to_string());
    ctx.metadata
        .insert("ai_prompt_tokens".to_string(), "100".to_string());
    ctx.metadata
        .insert("ai_completion_tokens".to_string(), "50".to_string());

    // Pass an empty body — the plugin should read from metadata, not body
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, b"")
        .await;

    // Should have recorded 150 tokens from metadata → next request rejected
    let (mut ctx2, mut headers2) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx2, &mut headers2).await,
        Some(429),
    );
}

// ─── Config validation (rejects unknown enum values) ───────────────────

#[test]
fn test_invalid_count_mode_rejected() {
    let err = AiRateLimiter::new(
        &json!({"token_limit": 100, "count_mode": "completion_token"}),
        PluginHttpClient::default(),
    )
    .err()
    .unwrap();
    assert!(err.contains("count_mode"), "got: {err}");
}

#[test]
fn test_invalid_limit_by_rejected() {
    let err = AiRateLimiter::new(
        &json!({"token_limit": 100, "limit_by": "consumr"}),
        PluginHttpClient::default(),
    )
    .err()
    .unwrap();
    assert!(err.contains("limit_by"), "got: {err}");
}

#[test]
fn test_valid_count_mode_accepted() {
    for mode in ["prompt_tokens", "completion_tokens", "total_tokens"] {
        AiRateLimiter::new(
            &json!({"token_limit": 100, "count_mode": mode}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|e| panic!("count_mode '{mode}' should be valid: {e}"));
    }
}

#[test]
fn test_valid_limit_by_accepted() {
    for value in ["consumer", "ip"] {
        AiRateLimiter::new(
            &json!({"token_limit": 100, "limit_by": value}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|e| panic!("limit_by '{value}' should be valid: {e}"));
    }
}

#[test]
fn test_valid_on_unmetered_response_accepted() {
    for value in ["reject", "charge_estimate", "warn"] {
        AiRateLimiter::new(
            &json!({"token_limit": 100, "on_unmetered_response": value}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|e| panic!("on_unmetered_response '{value}' should be valid: {e}"));
    }
}

#[test]
fn test_token_limit_is_required_with_no_default() {
    // Contract (#2263): runtime requires `token_limit`; omitting it must fail
    // rather than silently applying a documented 100000 default.
    let err = AiRateLimiter::new(&json!({}), PluginHttpClient::default())
        .err()
        .expect("empty ai_rate_limiter config must fail without token_limit");
    assert!(
        err.contains("token_limit"),
        "missing token_limit must surface in the error: {err}"
    );

    let err = AiRateLimiter::new(&json!({"window_seconds": 60}), PluginHttpClient::default())
        .err()
        .expect("window_seconds alone must not satisfy construction");
    assert!(
        err.contains("token_limit"),
        "optional fields must not mask missing token_limit: {err}"
    );

    AiRateLimiter::new(&json!({"token_limit": 100000}), PluginHttpClient::default())
        .expect("explicit token_limit must construct");
}

#[test]
fn test_invalid_config_shapes_rejected() {
    for (config, needle) in [
        (json!(null), "config must be an object"),
        (json!({}), "token_limit"),
        (json!({"token_limit": "100"}), "token_limit"),
        (
            json!({"token_limit": 100, "window_seconds": "60"}),
            "window_seconds",
        ),
        (
            json!({"token_limit": 100, "expose_headers": "true"}),
            "expose_headers",
        ),
        (json!({"token_limit": 100, "provider": ""}), "provider"),
        (
            json!({"token_limit": 100, "provider": "unknown"}),
            "provider",
        ),
        (
            json!({"token_limit": 100, "on_unmetered_response": "ignore"}),
            "on_unmetered_response",
        ),
        (
            json!({"token_limit": 100, "sync_mode": "database"}),
            "`sync_mode` must be exactly `local` or `redis`",
        ),
    ] {
        let err = AiRateLimiter::new(&config, PluginHttpClient::default())
            .err()
            .unwrap();
        assert!(err.contains(needle), "needle={needle}, got: {err}");
    }
}

// ─── Anthropic SSE token merging (partial state) ───────────────────────

#[tokio::test]
async fn test_anthropic_sse_only_message_delta_records_completion_tokens() {
    // SSE stream with ONLY a message_delta event (no message_start). The
    // previous behavior dropped the entire token count because total_tokens
    // remained None. The fix recovers from partial state by treating the
    // available count as the total.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "provider": "anthropic"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    let res = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(res);

    let sse = b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":750}}\n\n";
    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, sse)
        .await;

    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);

    let sse2 = b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":300}}\n\n";
    mark_ai_request(&plugin, &mut ctx2);
    plugin
        .on_response_body(&mut ctx2, 200, &mut resp_headers, sse2)
        .await;

    // 750 + 300 = 1050 → exceeds 1000 → next request must be rejected.
    let (mut ctx3, mut headers3) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx3, &mut headers3).await,
        Some(429),
    );
}

// ─── Cohere v2 SSE token recording ─────────────────────────────────────

#[tokio::test]
async fn test_cohere_v2_sse_message_end_records_tokens() {
    // Cohere v2 SSE: counts arrive on the terminal `message-end` event
    // under `delta.usage.tokens.*`. Auto-detection must classify the
    // hyphenated event types as Cohere (previously swallowed as Anthropic),
    // and the rate-limiter must read the nested counts so token-based
    // throttling works for Cohere v2 streaming clients.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 60, "provider": "auto"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let sse = concat!(
        "data: {\"type\":\"message-start\",\"id\":\"abc\"}\n\n",
        "data: {\"type\":\"message-end\",\"delta\":{\"finish_reason\":\"COMPLETE\",\"usage\":{\"tokens\":{\"input_tokens\":40,\"output_tokens\":35}}}}\n\n",
    )
    .as_bytes();
    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, sse)
        .await;

    // 75 tokens recorded — second request fits (75 + 25 ≤ 100), a 26-token
    // follow-up would exceed.
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);

    let sse2 = b"data: {\"type\":\"message-end\",\"delta\":{\"finish_reason\":\"COMPLETE\",\"usage\":{\"tokens\":{\"input_tokens\":15,\"output_tokens\":15}}}}\n\n";
    mark_ai_request(&plugin, &mut ctx2);
    plugin
        .on_response_body(&mut ctx2, 200, &mut resp_headers, sse2)
        .await;

    let (mut ctx3, mut headers3) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut ctx3, &mut headers3).await,
        Some(429),
    );
}

// ─── TokenWindow running-sum invariant ─────────────────────────────────

#[tokio::test]
async fn test_window_running_sum_matches_after_eviction() {
    // Record some tokens, sleep past the window, record more, then verify
    // the visible "remaining" budget reflects only the unexpired portion.
    // Verifies the running-sum bookkeeping handles eviction correctly.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 200,
            "window_seconds": 1,
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut resp_headers = HashMap::new();
    resp_headers.insert("content-type".to_string(), "application/json".to_string());

    let body100 = openai_response(50, 50);
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body100)
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let body50 = openai_response(20, 30);
    plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body50)
        .await;

    // Next call should see remaining = 200 - 50 = 150.
    let (mut ctx2, mut headers2) = budget_probe();
    assert_continue(plugin.before_proxy(&mut ctx2, &mut headers2).await);
    let remaining = scoped_meta(&ctx2, "ai_ratelimit_remaining")
        .map(|v| v.parse::<u64>().unwrap_or(0))
        .unwrap_or(0);
    assert_eq!(
        remaining, 150,
        "expected remaining=150 after expired entry evicted, got {remaining}"
    );
}

// ─── tracked_keys_count observability ──────────────────────────────────

#[tokio::test]
async fn test_tracked_keys_count_grows_with_distinct_keys() {
    // tracked_keys_count() exposes the local-mode rate-limit DashMap size
    // for observability (matches rate_limiting and ai_semantic_cache).
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    assert_eq!(plugin.tracked_keys_count(), Some(0));

    // First IP creates a key.
    let (mut ctx_a, mut headers_a) = budget_probe();
    ctx_a.client_ip = "10.0.0.1".to_string();
    plugin.before_proxy(&mut ctx_a, &mut headers_a).await;
    assert_eq!(plugin.tracked_keys_count(), Some(1));

    // Second IP creates a second key.
    let (mut ctx_b, mut headers_b) = budget_probe();
    ctx_b.client_ip = "10.0.0.2".to_string();
    plugin.before_proxy(&mut ctx_b, &mut headers_b).await;
    assert_eq!(plugin.tracked_keys_count(), Some(2));

    // Repeated request from the first IP reuses the existing key.
    let (mut ctx_a_again, mut headers_a_again) = budget_probe();
    ctx_a_again.client_ip = "10.0.0.1".to_string();
    plugin
        .before_proxy(&mut ctx_a_again, &mut headers_a_again)
        .await;
    assert_eq!(plugin.tracked_keys_count(), Some(2));
}

#[tokio::test]
async fn test_tracked_keys_count_uses_canonical_ingress_identity() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let (mut native, mut native_headers) = budget_probe();
    native.client_ip = "192.0.2.10".to_string();
    plugin.before_proxy(&mut native, &mut native_headers).await;

    let (mut mapped, mut mapped_headers) = budget_probe();
    let no_trust = TrustedProxies::parse_strict("", "test").expect("empty trust list is valid");
    mapped.client_ip = resolve_client_ip("::ffff:192.0.2.10", None, &no_trust);
    plugin.before_proxy(&mut mapped, &mut mapped_headers).await;

    assert_eq!(plugin.tracked_keys_count(), Some(1));
}

// ─── SSE token accounting: absent vs zero (#53, #54) ───────────────────

fn sse_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "text/event-stream".to_string());
    h
}

fn ai_request_ctx(max_tokens: u64, prompt: &str) -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens
        }))
        .unwrap(),
    );
    ctx
}

fn reserved_tokens(ctx: &RequestContext) -> u64 {
    scoped_meta(ctx, "ai_ratelimit_reserved_tokens")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
}

/// A budget probe: a JSON `POST` whose body is still content-coded, which
/// `before_proxy` treats as an uninspectable AI candidate. It consults the
/// budget exactly as an AI call with no estimate does (and reserves nothing).
///
/// Out-of-scope traffic such as a bare `GET` no longer consults the token
/// budget at all (ai_rate_limiter-MUSE-4), so tests that assert admission
/// (`429`, exposed usage, tracked keys) probe with this instead.
fn budget_probe() -> (RequestContext, HashMap<String, String>) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    (ctx, headers)
}

/// Read the current-window usage the limiter would charge, by issuing a
/// follow-up budget probe and reading the exposed `ai_ratelimit_usage`.
async fn observed_usage(plugin: &AiRateLimiter) -> u64 {
    let (mut ctx, mut headers) = budget_probe();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    scoped_meta(&ctx, "ai_ratelimit_usage")
        .map(|v| v.parse::<u64>().unwrap_or(0))
        .unwrap_or(0)
}

#[tokio::test]
async fn test_sse_with_usage_block_still_recorded() {
    // Non-regression for #54: absent selected counters must not be coerced to
    // zero when a usage block IS present. A streamed OpenAI-style response that
    // reports prompt_tokens must still be charged in prompt_tokens mode.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;

    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\
               data: {\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":8,\"total_tokens\":50}}\n\n\
               data: [DONE]\n\n";
    mark_ai_request(&plugin, &mut ctx);
    plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), sse.as_bytes())
        .await;

    assert_eq!(
        observed_usage(&plugin).await,
        42,
        "prompt_tokens from the SSE usage block should be charged"
    );
}

#[tokio::test]
async fn streaming_without_usage_charged_or_rejected() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "total_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "hello");
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve estimated tokens");

    // Content-only deltas, no usage block anywhere.
    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"he\"}}]}\n\n\
               data: {\"choices\":[{\"delta\":{\"content\":\"llo\"}}]}\n\n\
               data: [DONE]\n\n";
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), sse.as_bytes())
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "default enforce behavior should keep the reservation for unmetered SSE"
    );
}

#[tokio::test]
async fn unmetered_2xx_is_not_free_in_enforce_mode() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "count this prompt");
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve estimated tokens");

    // Valid JSON, but no usage block the extractor understands.
    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "an unmetered 2xx should keep the estimated reservation by default"
    );
}

#[tokio::test]
async fn compressed_request_skips_pre_reservation_and_reconciles_actual_usage() {
    // Codex P2: for a POST JSON request with a non-identity `Content-Encoding`,
    // `ctx.metadata["request_body"]` still holds the COMPRESSED wire bytes at
    // `before_proxy` time (request decompression runs later, in
    // `transform_request_body`). Estimating against those bytes would yield a
    // wrong/tiny pre-reservation that under-reserves the budget. The plugin must
    // therefore SKIP the estimate-based pre-reservation for compressed requests
    // (falling back to the no-reservation `CheckBudget` path) and rely on
    // reconciliation to charge actual usage afterward.
    //
    // The two concerns below are deliberately split across SEPARATE limiter
    // instances. `limit_by: "ip"` derives the rate key from the client IP, and
    // every `create_test_context()` shares `127.0.0.1`, so a single instance
    // would accumulate the control request's (unreconciled) pre-reservation onto
    // the same key that the compressed-reconcile assertion reads back via the
    // cumulative `observed_usage`. A fresh instance gives the 55 assertion its
    // own zeroed counter, so it reflects ONLY the compressed request's usage.

    // Control concern: an uncompressed JSON POST still reserves estimated tokens.
    // This is asserted via the PER-REQUEST `ai_ratelimit_reserved_tokens` marker
    // (which does not accumulate across requests), and on its own limiter so its
    // reservation can never leak into the reconciliation assertion below.
    let control_plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut uncompressed = ai_request_ctx(120, "count this prompt please");
    let mut uncompressed_headers = json_headers();
    control_plugin
        .before_proxy(&mut uncompressed, &mut uncompressed_headers)
        .await;
    assert!(
        reserved_tokens(&uncompressed) > 0,
        "an uncompressed JSON POST should still reserve estimated tokens"
    );

    // Reconciliation concern: a FRESH limiter instance handles only the
    // compressed request, so its in-memory counter starts at zero and the
    // cumulative `observed_usage` reflects exactly the reconciled actual usage.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            // `observed_usage` reads `ai_ratelimit_usage` from metadata, which the
            // limiter only writes when `expose_headers` is set (see `store_metadata`).
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Compressed: a non-identity `Content-Encoding` on the request. `before_proxy`
    // reads the encoding from the `headers` PARAMETER (not `ctx.headers`),
    // matching the production phase where the handler may `mem::take` headers out
    // of `ctx`. No body-derived pre-reservation is made.
    let mut compressed = ai_request_ctx(120, "count this prompt please");
    let mut compressed_headers = json_headers();
    compressed_headers.insert("content-encoding".to_string(), "gzip".to_string());
    let result = plugin
        .before_proxy(&mut compressed, &mut compressed_headers)
        .await;
    assert_continue(result);
    assert_eq!(
        reserved_tokens(&compressed),
        0,
        "a compressed request must NOT produce a body-derived pre-reservation"
    );
    assert!(
        !has_scoped_meta(&compressed, "ai_ratelimit_reserved_tokens"),
        "compressed request should skip pre-reservation entirely (no reserved-tokens marker)"
    );
    assert!(
        has_scoped_meta(&compressed, "ai_ratelimit_request"),
        "compressed POST JSON must stay subject to unmetered-response policy"
    );

    // Reconciliation still charges the ACTUAL provider-reported usage afterward,
    // so the compressed request is debited correctly even without a reservation.
    // No control traffic touched this instance's key, so cumulative usage == 55.
    let body = openai_response(40, 15);
    let reconcile = plugin
        .on_response_body(&mut compressed, 200, &mut json_headers(), &body)
        .await;
    assert_continue(reconcile);
    assert_eq!(
        observed_usage(&plugin).await,
        55,
        "reconciliation should charge actual usage (40 + 15) for the compressed request"
    );
}

#[tokio::test]
async fn compressed_unmetered_2xx_reject_mode_returns_502() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "compressed reject-mode prompt");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "compressed request is not pre-reserved"
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "compressed POST JSON must be marked so reject mode cannot be bypassed"
    );

    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn compressed_unmetered_2xx_default_charge_estimate_rejects_without_estimate() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "compressed default-mode prompt");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "br".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "compressed request is not pre-reserved"
    );

    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn normalized_compressed_ai_request_is_pre_reserved_from_plaintext() {
    // Case A normal path: the shared pre-before_proxy normalization already
    // stripped Content-Encoding, recorded its trusted marker, and refreshed the
    // request-body metadata to plaintext. The limiter must classify and reserve
    // from that plaintext immediately rather than deferring and opening a
    // concurrency oversubscription window.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "decompressed ai prompt");
    // compression has already decompressed: content-encoding gone, trusted
    // metadata set (clients cannot forge `ctx.metadata`).
    ctx.metadata.insert(
        "compression:request_encoding".to_string(),
        "gzip".to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        reserved_tokens(&ctx) > 0,
        "a normalized compressed AI request must reserve from plaintext"
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "normalized plaintext must be classified in before_proxy"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_deferred_compressed_classify"),
        "the normal normalized path must not defer classification"
    );

    // on_final receives the now-decompressed body — a genuine AI request.
    let decompressed = serde_json::to_vec(&json!({
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), &decompressed)
            .await,
    );
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));

    // A usage-less 2xx keeps the safe plaintext estimate under the default
    // charge_estimate policy rather than rejecting for lack of an estimate.
    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);
}

#[tokio::test]
async fn compressed_decompressed_non_ai_request_not_marked() {
    // Case A + #1949 Finding-1: a decompressed NON-AI JSON body must NOT be
    // marked, so an ordinary successful JSON response on a shared proxy is never
    // falsely rejected under the unmetered policy. `reject` mode makes a false
    // positive observable as a 502.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    // Trusted compression metadata marks the body as decompressed (Case A).
    ctx.metadata.insert(
        "compression:request_encoding".to_string(),
        "gzip".to_string(),
    );
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({"foo": "bar", "hello": "world"}).to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_deferred_compressed_classify"),
        "normalized non-AI plaintext is classified immediately without deferral"
    );

    // on_final receives a decompressed body that is NOT an AI request.
    let decompressed = serde_json::to_vec(&json!({"foo": "bar", "hello": "world"})).unwrap();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), &decompressed)
            .await,
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a decompressed NON-AI body must NOT be marked (no false positive)"
    );

    // The usage-less 2xx must pass through — this request was never an AI call.
    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

#[tokio::test]
async fn compressed_decode_fallback_without_text_view_defers_to_on_final() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata.insert(
        "compression:request_encoding".to_string(),
        "gzip".to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(reserved_tokens(&ctx), 0);
    assert!(has_scoped_meta(
        &ctx,
        "ai_ratelimit_deferred_compressed_classify"
    ));

    let decompressed = serde_json::to_vec(&json!({
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &decompressed)
            .await,
    );
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"));
    assert!(!has_scoped_meta(
        &ctx,
        "ai_ratelimit_deferred_compressed_classify"
    ));
}

#[tokio::test]
async fn spoofed_original_encoding_header_without_compression_still_reserves() {
    // #1949 round-2 P1 regression: the deferred (Case A) path must be driven by
    // the compression-owned `compression:request_encoding` metadata, NOT the
    // client-settable `x-ferrum-original-content-encoding` header. Without a
    // co-located `compression` plugin, a client could forge that header on a
    // normal uncompressed AI POST; if trusted, the request would be deferred with
    // reserved_tokens=0 and skip up-front token-limit enforcement.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "normal uncompressed ai prompt");
    let mut headers = json_headers();
    // Forged header, but NO trusted compression metadata (no compression plugin ran).
    headers.insert(
        "x-ferrum-original-content-encoding".to_string(),
        "gzip".to_string(),
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        reserved_tokens(&ctx) > 0,
        "a normal AI POST must be estimated + pre-reserved even with a forged \
         x-ferrum-original-content-encoding header"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_deferred_compressed_classify"),
        "a forged client header must not trigger the deferred path"
    );
}

#[tokio::test]
async fn compressed_framed_grpc_json_not_marked() {
    // #1949 round-2 P2 regression: a framed gRPC / gRPC-Web body with a `+json`
    // media type is length-prefixed frames, not a bare JSON document, so it must
    // NOT be marked a compressed AI candidate — otherwise a normal gRPC 2xx with
    // no LLM usage would be turned into a 502 under reject/charge_estimate.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web+json".to_string(),
    );
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a framed gRPC body must not be marked an AI candidate"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_deferred_compressed_classify"),
        "a framed gRPC body must not be deferred"
    );

    // A usage-less 2xx must pass through — it was never an AI call.
    let body = serde_json::to_vec(&json!({"id": "x"})).unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
}

#[tokio::test]
async fn identity_content_encoding_still_pre_reserves() {
    // `identity` (and an empty/whitespace list) is NOT compression — those
    // requests are estimable and must keep the normal estimate-based
    // pre-reservation. Guards against `has_non_identity_content_encoding`
    // over-matching on the `is_empty()` / `identity` tokens.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    // A single `identity` token is not compression -> still pre-reserves.
    let mut ctx = ai_request_ctx(120, "count this prompt please");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "identity".to_string());
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(
        reserved_tokens(&ctx) > 0,
        "an `identity` content-encoding is not compressed and must still pre-reserve"
    );

    // An empty `Content-Encoding` value yields only empty tokens (filtered by
    // the `!token.is_empty()` guard) -> not treated as compression.
    let mut empty_ctx = ai_request_ctx(120, "count this prompt please");
    let mut empty_headers = json_headers();
    empty_headers.insert("content-encoding".to_string(), "  ,  ".to_string());
    plugin
        .before_proxy(&mut empty_ctx, &mut empty_headers)
        .await;
    assert!(
        reserved_tokens(&empty_ctx) > 0,
        "an empty/whitespace `Content-Encoding` list is not compression and must still pre-reserve"
    );
}

#[tokio::test]
async fn comma_listed_compression_encoding_skips_pre_reservation() {
    // A comma-separated `Content-Encoding` list whose later token is a real
    // compression codec (e.g. `identity, gzip`) MUST be treated as compressed:
    // the body is not estimable at this phase, so pre-reservation is skipped and
    // reconciliation backstops. Exercises the multi-token branch of
    // `has_non_identity_content_encoding`.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "count this prompt please");
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "identity, gzip".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "a comma-listed compression codec must skip the body-derived pre-reservation"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_reserved_tokens"),
        "comma-listed compression should skip pre-reservation entirely (no reserved-tokens marker)"
    );
}

#[tokio::test]
async fn concurrent_requests_cannot_oversubscribe_budget() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 150,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx_a = ai_request_ctx(100, "first");
    let mut ctx_b = ai_request_ctx(100, "second");
    let mut headers_a = HashMap::new();
    let mut headers_b = HashMap::new();

    let (result_a, result_b) = tokio::join!(
        plugin.before_proxy(&mut ctx_a, &mut headers_a),
        plugin.before_proxy(&mut ctx_b, &mut headers_b)
    );

    let allowed = u8::from(matches!(&result_a, PluginResult::Continue))
        + u8::from(matches!(&result_b, PluginResult::Continue));
    let rejected = u8::from(matches!(&result_a, PluginResult::Reject { .. }))
        + u8::from(matches!(&result_b, PluginResult::Reject { .. }));
    assert_eq!(allowed, 1, "only one reservation should fit in the budget");
    assert_eq!(rejected, 1, "the oversubscribing reservation should reject");
}

#[tokio::test]
async fn federation_metadata_still_records_actual_usage() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(300, "federated prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 40);

    ctx.metadata
        .insert("ai_federation_provider".to_string(), "primary".to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "40".to_string());
    ctx.metadata
        .insert("ai_prompt_tokens".to_string(), "15".to_string());
    ctx.metadata
        .insert("ai_completion_tokens".to_string(), "25".to_string());

    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        40,
        "federation actual usage should reconcile the pre-request reservation"
    );
}

// ─── Reconciliation of unmetered 2xx by on_unmetered_response mode ──────

#[tokio::test]
async fn unmetered_2xx_warn_mode_releases_reservation() {
    // on_unmetered_response = "warn": a 2xx with no resolvable usage must
    // RELEASE the pre-request reservation (delta = 0 - reserved) so the window
    // returns to zero. This drives the `OnUnmeteredResponse::Warn` arm of
    // `reconcile_usage` plus the negative-delta `adjust_usage` plugin path.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "warn",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "warn-mode prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 0, "request should reserve tokens");

    // Valid JSON 2xx with no usage block the extractor understands.
    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "warn mode must release the reservation for an unmetered 2xx"
    );
}

#[tokio::test]
async fn unmetered_2xx_reject_mode_returns_502() {
    // on_unmetered_response = "reject": a 2xx with no resolvable usage must be
    // rejected with 502. Drives the `OnUnmeteredResponse::Reject` arm of
    // `reconcile_usage` and the `reject_unmetered()` builder. The reservation
    // is intentionally KEPT (rejection means the budget stays charged until the
    // window/TTL expires).
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "reject-mode prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(502));

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "reject mode keeps the reservation charged"
    );
}

#[tokio::test]
async fn non_ai_2xx_is_not_rejected_in_reject_mode() {
    // Regression: `on_unmetered_response: "reject"` must NOT turn a non-AI 2xx
    // into a 502. The plugin forces full response buffering, so `on_response_body`
    // runs for EVERY buffered 2xx regardless of content type; without gating the
    // policy on the AI-request marker, a GET / empty-body / non-JSON / non-LLM
    // request on the same proxy would be rejected with a proxy-wide blast radius.
    // `before_proxy` sets the `ai_ratelimit_request` marker only when it parsed a
    // JSON request body and ran the estimate, so a context with no `request_body`
    // is never marked and must fall straight through.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // No `request_body` metadata => not an AI request, no marker.
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a request with no parseable JSON body must not be marked as an AI call"
    );

    // An empty-body 200 (e.g. a 204-style success) — the very shape the blast
    // radius would have rejected — must continue, not 502.
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), b"")
            .await,
    );

    // A non-JSON 2xx on the same proxy must also continue.
    let mut html_headers = HashMap::new();
    html_headers.insert("content-type".to_string(), "text/html".to_string());
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut html_headers, b"<html>ok</html>")
            .await,
    );
}

#[tokio::test]
async fn completion_tokens_mode_ai_request_still_subject_to_reject_policy() {
    // The marker — not `reserved_tokens > 0` — is the gate: `completion_tokens`
    // mode reserves 0 for a valid AI request that omits an output cap, but it is
    // still an AI call and must remain subject to `on_unmetered_response: reject`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // AI request body but no max_tokens => completion_tokens estimate is 0.
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "no output cap"}]
        }))
        .unwrap(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "completion_tokens mode with no max_* reserves nothing"
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a parseable AI request body must be marked even when it reserves 0"
    );

    // An unmetered 2xx for this AI request must still be rejected per policy.
    let body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn non_2xx_releases_pre_request_reservation() {
    // A non-2xx response after a reservation must release the full reservation
    // via `reconcile_usage(.., None, ..)` regardless of on_unmetered_response.
    // Drives the non-2xx branch of `on_response_body` -> `reconcile_usage` with
    // a real (non-zero) reservation, exercising the negative-delta release.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(150, "this prompt will 500");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 0, "request should reserve tokens");

    // Backend 500 — even with a usage block present, a non-2xx releases the
    // reservation and charges nothing.
    let body = openai_response(500, 500);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 500, &mut json_headers(), &body)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a non-2xx must release the reservation"
    );
}

#[tokio::test]
async fn actual_usage_above_reservation_charges_extra() {
    // Reconciliation where actual > reserved must charge the positive delta so
    // the window reflects true consumption. Exercises the `Some(actual_tokens)`
    // arm of `reconcile_usage` with a positive `reservation_delta` flowing into
    // the plugin's `adjust_usage`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(50, "short");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    // Actual response reports far more than the estimate.
    let body = openai_response(400, 600); // 1000 total tokens
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        1000,
        "actual usage above the reservation must be charged in full"
    );
}

#[tokio::test]
async fn gateway_rejection_releases_reservation_in_after_proxy() {
    // When a downstream plugin rejects the request after this plugin reserved
    // tokens, the gateway sets `ferrum:rejection_response=true`. `after_proxy`
    // must then release the reservation via `should_release_gateway_rejection`
    // -> `reconcile_usage(.., 500, None, "gateway_rejection")`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "gateway will reject this");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 0, "request should reserve tokens");

    // Simulate a gateway-side rejection of the proxied request.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());

    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a gateway rejection must release the reservation"
    );
}

/// Docs lock for the reservation-lifecycle table in `docs/plugins.md`.
///
/// Root's exact-head review blocked merge while docs still claimed ordinary
/// reject-replay / client-disconnect paths "never reconcile". These outcomes
/// are what the docs now promise; keep the table and this test in sync.
#[tokio::test]
async fn reservation_lifecycle_docs_match_observable_terminal_outcomes() {
    fn fresh_limiter(on_unmetered_response: &str) -> AiRateLimiter {
        AiRateLimiter::new(
            &json!({
                "token_limit": 10_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "on_unmetered_response": on_unmetered_response,
                "expose_headers": true
            }),
            PluginHttpClient::default(),
        )
        .unwrap()
    }

    // 1) Genuine pre-provider gateway rejection → release.
    {
        let plugin = fresh_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(180, "pre-provider reject");
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(reserved_tokens(&ctx) > 0);
        ctx.metadata
            .insert("ferrum:rejection_response".to_string(), "true".to_string());
        assert_continue(plugin.after_proxy(&mut ctx, 502, &mut HashMap::new()).await);
        assert_eq!(
            observed_usage(&plugin).await,
            0,
            "pre-provider gateway rejection must release"
        );
    }

    // 2) Genuine non-2xx backend → after_proxy release (body/stream later no-op).
    {
        let plugin = fresh_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(180, "backend 503");
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(reserved_tokens(&ctx) > 0);
        assert_continue(plugin.after_proxy(&mut ctx, 503, &mut HashMap::new()).await);
        assert_eq!(
            observed_usage(&plugin).await,
            0,
            "non-2xx backend must release from after_proxy"
        );
        // Re-running the buffered non-2xx body path must not double-release.
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 503, &mut json_headers(), b"{}")
                .await,
        );
        assert_eq!(observed_usage(&plugin).await, 0);
    }

    // 3) Provider-consumed 2xx later rejected by a body-policy / after_proxy
    //    reject-replay → keep charged.
    {
        let plugin = fresh_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(180, "guardrail rejects consumed 2xx");
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let reserved = reserved_tokens(&ctx);
        assert!(reserved > 0);
        assert_continue(plugin.after_proxy(&mut ctx, 200, &mut HashMap::new()).await);
        ctx.metadata
            .insert("ferrum:rejection_response".to_string(), "true".to_string());
        assert_continue(plugin.after_proxy(&mut ctx, 403, &mut HashMap::new()).await);
        assert_eq!(
            observed_usage(&plugin).await,
            reserved,
            "provider-consumed 2xx later rejected must stay charged"
        );
    }

    // 4) Client disconnect mid-stream → terminal hook reconciles (keeps estimate
    //    under charge_estimate when no authoritative usage arrived).
    {
        let plugin = Arc::new(fresh_limiter("charge_estimate"));
        let mut ctx = ai_request_ctx(180, "client disconnect mid-stream");
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let reserved = reserved_tokens(&ctx);
        assert!(reserved > 0);
        let partial = sse_frame(json!({"choices": [{"delta": {"content": "hi"}}]}));
        drive_stream(
            &plugin,
            &mut ctx,
            200,
            "text/event-stream",
            &[&partial],
            BodyOutcome::client_disconnect(partial.len() as u64),
        )
        .await;
        assert_eq!(
            observed_usage(&plugin).await,
            reserved,
            "client disconnect must resolve via the terminal stream hook"
        );
    }

    // 5) Streamed unmetered reject cannot free the reservation on reject-replay.
    {
        let reject_plugin = Arc::new(fresh_limiter("reject"));
        let mut ctx = ai_request_ctx(180, "streamed reject keep-charged");
        let mut headers = HashMap::new();
        assert_continue(reject_plugin.before_proxy(&mut ctx, &mut headers).await);
        let reserved = reserved_tokens(&ctx);
        assert!(reserved > 0);
        let partial = sse_frame(json!({"choices": [{"delta": {"content": "hi"}}]}));
        drive_stream(
            &reject_plugin,
            &mut ctx,
            200,
            "text/event-stream",
            &[&partial],
            BodyOutcome::success(partial.len() as u64),
        )
        .await;
        assert_eq!(observed_usage(&reject_plugin).await, reserved);
        ctx.metadata
            .insert("ferrum:rejection_response".to_string(), "true".to_string());
        assert_continue(
            reject_plugin
                .after_proxy(&mut ctx, 502, &mut HashMap::new())
                .await,
        );
        assert_eq!(
            observed_usage(&reject_plugin).await,
            reserved,
            "streamed reject keep-charged must survive gateway reject-replay"
        );
    }
}

#[tokio::test]
async fn response_body_plugin_reject_keeps_reservation_after_2xx_backend() {
    // codex P2: when the backend returned a successful (2xx) response but a
    // later response-body plugin (e.g. ai_response_guard, priority 4075 < 4200)
    // rejects the body, `ai_rate_limiter`'s `on_response_body` is skipped and its
    // `after_proxy` re-runs inside the rejection. The provider call DID consume
    // tokens, so the reservation must be kept — not released as if it were a
    // gateway rejection.
    //
    // We reproduce the production ordering: a genuine `after_proxy` run with the
    // 2xx backend status (records the backend status), then the rejection re-run
    // with `ferrum:rejection_response=true`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "guard will reject the 2xx body");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    // Genuine after_proxy run: backend served 200, no rejection marker yet.
    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );

    // A later response-body plugin rejects: the proxy sets the rejection marker
    // and re-runs after_proxy with the rejection status.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    let mut reject_headers = HashMap::new();
    assert_continue(plugin.after_proxy(&mut ctx, 403, &mut reject_headers).await);

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "a 2xx backend whose body a later plugin rejected must keep the reservation charged"
    );
}

#[tokio::test]
async fn earlier_after_proxy_plugin_reject_keeps_reservation_after_2xx_backend() {
    // codex P2 (newest): when a LOWER-priority after_proxy plugin rejects a 2xx
    // backend response BEFORE `ai_rate_limiter` runs (e.g. `response_size_limiting`
    // at 3490 < ai_rate_limiter at 4200), this plugin's *genuine* after_proxy pass
    // never runs, so it cannot record the backend status itself. The proxy's
    // `run_after_proxy_hooks` records the real backend status into
    // `ai_ratelimit_backend_status` BEFORE the after_proxy loop, so the rejection
    // re-run still sees a 2xx backend and KEEPS the reservation (tokens were
    // consumed by the provider). This reproduces that metadata state: the genuine
    // pass is intentionally skipped; only the proxy-recorded backend status and
    // the rejection re-run happen.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "earlier after_proxy plugin will reject the 2xx");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    // `run_after_proxy_hooks` records the genuine backend status before the loop.
    // (Gated in production on the reservation marker, which is present here.)
    ctx.metadata
        .insert("ai_ratelimit_backend_status".to_string(), "200".to_string());

    // A lower-priority after_proxy plugin rejected the 2xx, so ai_rate_limiter's
    // genuine pass is skipped and it only re-runs inside the rejection. The
    // proxy sets the rejection marker and re-runs after_proxy with the reject
    // status (e.g. 413 from response_size_limiting).
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    let mut reject_headers = HashMap::new();
    assert_continue(plugin.after_proxy(&mut ctx, 413, &mut reject_headers).await);

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "a 2xx backend that an EARLIER after_proxy plugin rejected must keep the reservation charged"
    );
}

#[tokio::test]
async fn reject_mode_does_not_release_on_gateway_rejection() {
    // `should_release_gateway_rejection` must NOT fire when the configured
    // unmetered action is `reject` (the reservation deliberately stays charged).
    // Here we record an unmetered-action marker of "reject" and assert the
    // after_proxy gateway-rejection branch is skipped. Covers the negative arm
    // of `should_release_gateway_rejection`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "reject keeps the charge");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    ctx.metadata.insert(
        plugin.metadata_key_for_test("ai_ratelimit_unmetered_action"),
        "reject".to_string(),
    );

    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "reject mode must keep the reservation even on gateway rejection"
    );
}

#[tokio::test]
async fn non_2xx_release_then_gateway_rejection_reconciles_exactly_once() {
    // Regression for the Redis double-release: a non-2xx backend releases the
    // reservation in `on_response_body`, and then a *later* response-body plugin's
    // rejection re-runs `after_proxy` in rejection context, where
    // `should_release_gateway_rejection` fires AGAIN for the same non-2xx backend.
    // Both paths funnel through `reconcile_usage`, so without an idempotency marker
    // the reservation is released twice. The local `TokenUsageWindow` self-dedups
    // via `reservation_id` (the second release finds no matching entry → negative
    // delta no-op), but the Redis backend has no per-entry id: it just subtracts
    // `reserved` from the shared window, so a double-release double-subtracts and
    // under-counts the consumer's own budget, permitting oversubscription.
    //
    // `reconcile_usage` now sets `ai_ratelimit_reservation_reconciled` on the first
    // pass and short-circuits to `Continue` on any later pass, so the reservation
    // is reconciled EXACTLY ONCE across both backends. This twin exercises the
    // marker gate on the in-memory limiter; the assertions below would also catch
    // the Redis double-subtract (which would drive the shared window below the
    // single-release value).
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "non-2xx then a later plugin rejects");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");
    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "the pre-request reservation should be charged to the window"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_reservation_reconciled"),
        "the reservation must not be marked reconciled before any response phase"
    );

    // Phase 1 — `on_response_body` with a non-2xx backend releases the full
    // reservation (RELEASE #1) and marks the reservation reconciled.
    let body = openai_response(500, 500);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 500, &mut json_headers(), &body)
            .await,
    );
    assert!(
        has_scoped_meta(&ctx, "ai_ratelimit_reservation_reconciled"),
        "the non-2xx release must mark the reservation reconciled"
    );
    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "the non-2xx response should release the reservation exactly once"
    );

    // Phase 2 — a later response-body plugin rejected, so the proxy sets the
    // rejection marker and re-runs `after_proxy`. `should_release_gateway_rejection`
    // would fire here (non-2xx backend, rejection, reserved > 0, not reject-mode),
    // but the idempotency marker makes the second `reconcile_usage` a no-op
    // (RELEASE #2 is suppressed). On Redis this is exactly the double-subtract that
    // would otherwise corrupt the shared window.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    let mut reject_headers = HashMap::new();
    assert_continue(plugin.after_proxy(&mut ctx, 500, &mut reject_headers).await);

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "the reservation must be released exactly once, not twice"
    );

    // A fresh request must still see the full budget — the window was debited by
    // exactly one reservation's worth, never below zero / under-counted (the Redis
    // double-subtract symptom).
    let mut next_ctx = ai_request_ctx(200, "follow-up after single release");
    let mut next_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut next_ctx, &mut next_headers).await);
    assert_eq!(
        observed_usage(&plugin).await,
        reserved_tokens(&next_ctx),
        "after a single release the window must reflect only the new reservation, \
         proving no double-subtract drove the counter below the single-release value"
    );
}

#[tokio::test]
async fn federation_unmetered_reject_returns_502_from_after_proxy_in_isolation() {
    // DOCUMENTED LIMITATION (codex P1): this asserts only the *isolated* return
    // value of `after_proxy`. It does NOT prove the reject reaches the client on
    // the federation path. In production `ai_federation` delivers the provider
    // response as a `before_proxy` `RejectBinary`, so `ai_rate_limiter`'s
    // `after_proxy` runs via the proxy's `apply_after_proxy_hooks_to_rejection`
    // helper, which intentionally *ignores* after-proxy-on-reject `Reject`
    // results (it is already committed to emitting a rejection response and only
    // logs a warning). Therefore `on_unmetered_response: "reject"` is effectively
    // a no-op for federated 2xx responses missing usage metadata — they are still
    // returned to the client. This is called out in docs/plugins.md; honoring the
    // reject would require restructuring the proxy rejection pipeline so an
    // after-proxy hook can replace an in-flight rejection, which is deferred.
    //
    // The assertion below pins the *plugin-local* contract (reconciliation
    // returns a 502 reject) so the policy decision itself stays covered; the
    // production swallowing is the documented gap, not a bug in this function.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "federated, no usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // Federation marker set, but no ai_total_tokens metadata.
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "primary".to_string());

    let mut response_headers = HashMap::new();
    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_reject(result, Some(502));
}

// ─── Absent-vs-zero usage contract (GHSA-h8m9-8vrh-m626) ───────────────

fn openai_response_without_usage() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [{"message": {"content": "hello"}}]
    }))
    .unwrap()
}

async fn assert_fixed_provider_unmetered_rejects(count_mode: &str, body: Vec<u8>, provider: &str) {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": count_mode,
            "provider": provider,
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "fixed-provider absent usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 0, "request should reserve tokens");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn fixed_openai_completion_mode_rejects_absent_usage() {
    assert_fixed_provider_unmetered_rejects(
        "completion_tokens",
        openai_response_without_usage(),
        "openai",
    )
    .await;
}

#[tokio::test]
async fn fixed_openai_prompt_mode_rejects_absent_usage() {
    assert_fixed_provider_unmetered_rejects(
        "prompt_tokens",
        openai_response_without_usage(),
        "openai",
    )
    .await;
}

#[tokio::test]
async fn fixed_openai_completion_mode_rejects_empty_usage_object() {
    let body = serde_json::to_vec(&json!({
        "usage": {},
        "choices": [{"message": {"content": "hello"}}]
    }))
    .unwrap();
    assert_fixed_provider_unmetered_rejects("completion_tokens", body, "openai").await;
}

#[tokio::test]
async fn fixed_openai_completion_mode_rejects_missing_selected_counter() {
    let body = serde_json::to_vec(&json!({
        "usage": {"prompt_tokens": 40},
        "choices": [{"message": {"content": "hello"}}]
    }))
    .unwrap();
    assert_fixed_provider_unmetered_rejects("completion_tokens", body, "openai").await;
}

#[tokio::test]
async fn fixed_openai_completion_mode_honors_explicit_zero() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "provider": "openai",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "explicit zero completion");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve tokens");

    let body = serde_json::to_vec(&json!({
        "usage": {"prompt_tokens": 40, "completion_tokens": 0}
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "explicit zero completion must be treated as metered usage, not unmetered"
    );
}

#[tokio::test]
async fn auto_provider_completion_mode_rejects_absent_usage() {
    assert_fixed_provider_unmetered_rejects(
        "completion_tokens",
        openai_response_without_usage(),
        "auto",
    )
    .await;
}

#[tokio::test]
async fn auto_provider_rejects_missing_selected_counter_after_detection() {
    let body = serde_json::to_vec(&json!({
        "usage": {"prompt_tokens": 40},
        "choices": [{"message": {"content": "hello"}}]
    }))
    .unwrap();
    assert_fixed_provider_unmetered_rejects("completion_tokens", body, "auto").await;
}

#[tokio::test]
async fn fixed_provider_warn_mode_releases_absent_usage() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "provider": "openai",
            "on_unmetered_response": "warn",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "warn absent usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(reserved_tokens(&ctx) > 0);

    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                &openai_response_without_usage(),
            )
            .await,
    );
    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "warn mode must release the reservation when the selected counter is absent"
    );
}

#[tokio::test]
async fn fixed_provider_charge_estimate_keeps_absent_usage_reservation() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "provider": "openai",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "charge estimate absent usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0);

    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                &openai_response_without_usage(),
            )
            .await,
    );
    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "charge_estimate must keep the reservation when the selected counter is absent"
    );
}

#[tokio::test]
async fn fixed_provider_total_mode_still_charges_explicit_total_usage() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "total_tokens",
            "provider": "openai",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "explicit total usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let body = serde_json::to_vec(&json!({
        "usage": {"total_tokens": 88}
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );
    assert_eq!(
        observed_usage(&plugin).await,
        88,
        "total_tokens mode must still charge an explicit provider total"
    );
}

#[tokio::test]
async fn fixed_provider_sse_completion_mode_rejects_absent_usage() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "provider": "openai",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "sse absent usage");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\
               data: [DONE]\n\n";
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), sse.as_bytes())
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn federation_metadata_missing_selected_counter_is_unmetered() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "federated missing completion");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "primary".to_string());
    ctx.metadata
        .insert("ai_prompt_tokens".to_string(), "30".to_string());

    let mut response_headers = HashMap::new();
    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_reject(result, Some(502));
}

// ─── Pre-request estimation by count_mode and prompt shape ──────────────

#[tokio::test]
async fn completion_count_mode_estimates_from_max_tokens_only() {
    // With count_mode = "completion_tokens" the pre-reservation estimate comes
    // solely from the requested completion budget (max_tokens family), not the
    // prompt text. A large max_tokens that exceeds the limit must deny up front.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Tiny prompt but a max_tokens of 500 > limit 100 → the reservation alone
    // exceeds the limit, so it can never be admitted: non-retryable 400.
    let mut ctx = ai_request_ctx(500, "hi");
    let mut headers = HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn completion_count_mode_uses_max_output_tokens_field() {
    // `requested_output_tokens` takes the max across max_tokens /
    // max_completion_tokens / max_output_tokens. A request using only
    // max_output_tokens must still produce a non-zero reservation.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "input": "anything",
            "max_output_tokens": 250
        }))
        .unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        250,
        "completion_tokens mode reserves max_output_tokens"
    );
}

/// Completion-mode reservation for one raw JSON request body.
async fn completion_tokens_reserved_for_raw_body(body: &str) -> u64 {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000_000,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    reserved_tokens(&ctx)
}

#[tokio::test]
async fn completion_count_mode_reads_caps_the_way_ai_request_guard_does() {
    // Issue #7135: every cap `ai_request_guard` evaluates must also be reserved,
    // otherwise a request the guard judged as a large completion reserves 0 here.
    // Integral floats, exponents, and quoted integers are caps to the guard
    // (and to the providers), as are all four Gemini ProtoJSON spellings.
    for (body, expected) in [
        (
            r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":1e5}"#,
            100_000,
        ),
        (
            r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":4096.0}"#,
            4096,
        ),
        (
            r#"{"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":"2048"}"#,
            2048,
        ),
        (
            r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":300}}"#,
            300,
        ),
        (
            r#"{"contents":[{"parts":[{"text":"hi"}]}],"generationConfig":{"max_output_tokens":301}}"#,
            301,
        ),
        (
            r#"{"contents":[{"parts":[{"text":"hi"}]}],"generation_config":{"maxOutputTokens":302}}"#,
            302,
        ),
        (
            r#"{"contents":[{"parts":[{"text":"hi"}]}],"generation_config":{"max_output_tokens":303}}"#,
            303,
        ),
    ] {
        assert_eq!(
            completion_tokens_reserved_for_raw_body(body).await,
            expected,
            "cap in {body} must be reserved"
        );
    }

    // Values the guard rejects as invalid are not caps here either.
    for body in [
        r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":-5}"#,
        r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":12.5}"#,
        r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":"lots"}"#,
        r#"{"messages":[{"role":"user","content":"hi"}],"max_tokens":true}"#,
    ] {
        assert_eq!(
            completion_tokens_reserved_for_raw_body(body).await,
            0,
            "invalid cap in {body} must not be reserved"
        );
    }
}

#[tokio::test]
async fn prompt_estimate_excludes_every_gemini_cap_spelling() {
    // The prompt walk excludes caps at exactly the paths the completion
    // reservation reads, including the mixed Gemini spellings (#7135).
    let base = prompt_tokens_reserved(json!({
        "contents": [{"parts": [{"text": "abcd"}]}],
        "generationConfig": {"temperature": 0},
        "generation_config": {"temperature": 0}
    }))
    .await;
    let with_caps = prompt_tokens_reserved(json!({
        "contents": [{"parts": [{"text": "abcd"}]}],
        "generationConfig": {"temperature": 0, "max_output_tokens": 999_999_999},
        "generation_config": {"temperature": 0, "maxOutputTokens": 999_999_999}
    }))
    .await;
    assert_eq!(
        with_caps, base,
        "mixed-spelling Gemini caps must stay excluded from the prompt estimate"
    );
}

// Build a POST JSON request whose ONLY recognized prompt field is a single
// `prompt` string (plus a token-cap field that must stay excluded).
fn ai_prompt_field_ctx(prompt: &str, max_tokens: u64) -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "prompt": prompt,
            "max_tokens": max_tokens
        }))
        .unwrap(),
    );
    ctx
}

#[tokio::test]
async fn prompt_count_mode_estimates_from_prompt_text() {
    // With count_mode = "prompt_tokens" the estimate is derived from prompt
    // character count (chars / 4, rounded up) over the prompt value and its
    // member name, ignoring the max_tokens completion budget.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Member name `prompt` (6) + 40-char value = 46 -> ceil(46/4) = 12.
    // max_tokens is present but must be ignored in prompt_tokens mode.
    let prompt = "0123456789012345678901234567890123456789"; // 40 chars
    let mut ctx = ai_prompt_field_ctx(prompt, 900);
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        12,
        "prompt_tokens mode estimates from prompt value + member name"
    );
}

#[tokio::test]
async fn total_count_mode_sums_prompt_and_completion() {
    // Default total_tokens mode sums the prompt estimate and the requested
    // completion budget. Covers the `_ =>` arm of
    // `estimate_request_tokens_from_json`.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Member name `prompt` (6) + 40-char value = 46 -> 12 prompt tokens; max_tokens 64.
    let prompt = "0123456789012345678901234567890123456789"; // 40 chars
    let mut ctx = ai_prompt_field_ctx(prompt, 64);
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        76,
        "total mode sums prompt (12) + completion (64)"
    );
}

#[tokio::test]
async fn prompt_estimate_covers_system_prompt_input_and_tools_fields() {
    // Whole-body prompt walk accumulates string values and object member names
    // under system/prompt/input/contents/tools together into the reservation.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    // String values: 4 chars × 5 fields = 20.
    // Member names: system(6)+prompt(6)+input(5)+contents(8)+tools(5)+name(4) = 34.
    // Total 54 chars -> ceil(54/4) = 14 tokens.
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "system": "0123",
            "prompt": "4567",
            "input": "89ab",
            "contents": "cdef",
            "tools": [{"name": "ghij"}]
        }))
        .unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        14,
        "prompt estimate must sum system+prompt+input+contents+tools values and keys"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_ai_marker_outside_common_prompt_containers() {
    // An LLM-shaped body whose only string text sits under an AI marker that is
    // not a common prompt container (Responses continuation `previous_response_id`)
    // must still reserve via the whole-body walk (value + member name).
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    // Member name `previous_response_id` (20) + value (7) = 27 -> ceil(27/4) = 7.
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({"previous_response_id": "yyyyyyy"})).unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        7,
        "estimate must count AI-marker values and their member names"
    );
}

#[tokio::test]
async fn large_base64_image_does_not_falsely_deny_vision_request() {
    // claude #1 / codex multimodal finding: a base64 image embedded in an OpenAI
    // vision request (`image_url.url` = data URL) must NOT be counted as prompt
    // characters. Previously a ~1 MB image (~1.37 M base64 chars ≈ 340k "tokens")
    // would deny the request with a 429 *before* it was proxied — and a pre-proxy
    // reject never reconciles, so the bogus estimate would never be corrected.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // ~1.4 MB of base64 payload — vastly larger than the 10k token budget if it
    // were (wrongly) counted as text.
    let huge_b64 = "A".repeat(1_400_000);
    let data_url = format!("data:image/jpeg;base64,{huge_b64}");

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "What is in this image?"},
                    {"type": "image_url", "image_url": {"url": data_url}}
                ]
            }]
        }))
        .unwrap(),
    );

    let mut headers = HashMap::new();
    // Must NOT be denied: the 1.4 MB base64 payload is excluded, so the estimate
    // stays a tiny function of the surrounding text/marker strings — far below
    // the 10k budget. (Asserting a bounded estimate rather than an exact count
    // keeps the test robust to how key/value strings around the image are
    // tallied; the point is that base64 bytes do not enter the estimate.)
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(
        reserved > 0 && reserved < 100,
        "base64 image bytes must be excluded; estimate was {reserved}, expected a small text-only count"
    );
}

#[tokio::test]
async fn anthropic_base64_image_source_excluded_from_estimate() {
    // Anthropic vision shape: a content part `{"type":"image","source":{"type":
    // "base64","data":"..."}}`. The `source` subtree (and the base64 `data`)
    // must be skipped so it can't inflate the estimate.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let huge_b64 = "Z".repeat(900_000);

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "model": "claude-3-5-sonnet",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "abcd"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": huge_b64}}
                ]
            }]
        }))
        .unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(
        reserved > 0 && reserved < 100,
        "Anthropic base64 image source must be excluded; estimate was {reserved}"
    );
}

#[tokio::test]
async fn inline_data_url_in_text_field_is_counted() {
    // Path-context fix: a well-formed `data:` URL in an ordinary text-bearing
    // field (not a recognized multimodal leaf) is billed prompt text and must
    // reserve. The pre-09514f4b / shape-only walk counted it as zero.
    // Length 48 (= 0 mod 4) keeps the chars/4 token delta exact vs empty.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let data_url = format!("data:text/plain,{}", "X".repeat(32)); // 16+32=48
    assert_eq!(data_url.chars().count(), 48);

    let mut empty_ctx = create_test_context();
    empty_ctx.method = "POST".to_string();
    empty_ctx
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    empty_ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({ "prompt": "" })).unwrap(),
    );
    let mut empty_headers = HashMap::new();
    assert_continue(
        plugin
            .before_proxy(&mut empty_ctx, &mut empty_headers)
            .await,
    );
    let empty_reserved = reserved_tokens(&empty_ctx);

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({ "prompt": data_url })).unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert_eq!(
        reserved - empty_reserved,
        12,
        "48-char data:text/plain literal in prompt must reserve ceil(48/4)=12"
    );
}

#[tokio::test]
async fn prose_starting_with_data_prefix_is_counted_not_treated_as_data_url() {
    // Regression: `is_data_url` must require real RFC 2397 structure
    // (`data:[<mediatype>][;base64],<payload>`), not merely a `data:` prefix.
    // Ordinary prose like "data: my notes" starts with `data:` but has whitespace
    // in (and no `,` terminating) the header, so it is prose and MUST be counted —
    // otherwise a chat message that happens to begin with "data:" would silently
    // drop from the estimate.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Member name `prompt` (6) + 40-char prose = 46 -> ceil(46/4) = 12 tokens.
    // The leading space after the colon and the absence of a header `,`
    // disqualify it as a data URL.
    let prose = "data: my notes about the quarterly plan!"; // 40 chars
    assert_eq!(prose.chars().count(), 40);

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({ "prompt": prose })).unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        12,
        "prose beginning with 'data:' must be counted as prompt characters"
    );
}

// ─── Fail-closed whole-body prompt reservation (GHSA-2r5g-438w-85hr) ──────────
//
// Pre-dispatch estimation walks billable string values, visited object member
// names, and JSON scalar literals once so a present recognized field cannot
// suppress unknown (or known) billed siblings, tool/function schema property
// names cannot be omitted, and coincidental reserved spellings (`max_tokens`,
// `image_url`, `source`, …) cannot hide schema prose. Exclusions are
// path/context aware (exact token-cap paths; multimodal leaves inside
// recognized content blocks only). Exact token deltas isolate value or
// member-name text by keeping the compared key structure identical in the
// baseline (empty string / empty property name). These tests drive the public
// `before_proxy` surface in `prompt_tokens` mode.

/// Reserved prompt-token estimate for `body` under an isolated
/// `prompt_tokens`-mode limiter with a budget far above any test request.
async fn prompt_tokens_reserved(body: serde_json::Value) -> u64 {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body).unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    reserved_tokens(&ctx)
}

/// 32-character billed text keeps `div_ceil(4)` deltas exact regardless of the
/// baseline remainder when only that text (or a same-length member name) changes.
const PROMPT_DELTA_32: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn prompt_estimate_sums_responses_instructions_with_input() {
    // OpenAI Responses: a tiny `input` must not suppress a large `instructions`
    // sibling — both are billed prompt text and both must reserve. Baseline keeps
    // the `instructions` key so the delta isolates the 32-char value (member name
    // already counted on both sides).
    let input_only = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": "abcd",
        "instructions": ""
    }))
    .await;
    let with_instructions = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": "abcd",
        "instructions": PROMPT_DELTA_32
    }))
    .await;

    assert!(
        with_instructions > input_only,
        "Responses instructions must be reserved alongside input"
    );
    assert_eq!(
        with_instructions - input_only,
        8,
        "instructions delta must be exactly ceil(32/4)=8 tokens"
    );
}

#[tokio::test]
async fn prompt_estimate_sums_gemini_system_instruction_with_contents() {
    // Gemini: tiny `contents` must not suppress `systemInstruction`.
    let contents_only = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {"parts": [{"text": ""}]}
    }))
    .await;
    let with_system = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {"parts": [{"text": PROMPT_DELTA_32}]}
    }))
    .await;

    assert!(with_system > contents_only);
    assert_eq!(with_system - contents_only, 8);
}

#[tokio::test]
async fn prompt_estimate_sums_gemini_system_instruction_snake_alias() {
    // Both Gemini casings are billed siblings; snake_case must reserve too.
    let contents_only = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "system_instruction": {"parts": [{"text": ""}]}
    }))
    .await;
    let with_system = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "system_instruction": {"parts": [{"text": PROMPT_DELTA_32}]}
    }))
    .await;

    assert_eq!(with_system - contents_only, 8);
}

#[tokio::test]
async fn prompt_estimate_sums_cohere_preamble_and_documents_with_message() {
    // Cohere v1: `message` must not suppress `preamble` or `documents`.
    let message_only = prompt_tokens_reserved(json!({
        "model": "command-r",
        "message": "abcd",
        "preamble": "",
        "documents": [{"text": ""}]
    }))
    .await;
    let with_siblings = prompt_tokens_reserved(json!({
        "model": "command-r",
        "message": "abcd",
        "preamble": "0123456789abcdef", // 16 chars
        "documents": [{"text": "0123456789abcdef"}] // 16 chars
    }))
    .await;

    assert_eq!(
        with_siblings - message_only,
        8,
        "preamble+documents (32 chars) must add ceil(32/4)=8 tokens"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_titan_input_text_and_bedrock_system() {
    // Titan `inputText` value delta is isolated against an empty same-key baseline.
    assert_eq!(
        prompt_tokens_reserved(json!({ "inputText": PROMPT_DELTA_32 })).await
            - prompt_tokens_reserved(json!({ "inputText": "" })).await,
        8
    );

    // TGI `inputs` likewise reserves alongside another textual sibling (`tools`)
    // — the recognized tools field must not hide the inputs prompt.
    let tools_only = prompt_tokens_reserved(json!({
        "inputs": "",
        "tools": [{"name": "abcd"}]
    }))
    .await;
    let with_inputs = prompt_tokens_reserved(json!({
        "inputs": PROMPT_DELTA_32,
        "tools": [{"name": "abcd"}]
    }))
    .await;
    assert_eq!(with_inputs - tools_only, 8);

    // Bedrock Converse-style: top-level `system` alongside `messages`.
    let messages_only = prompt_tokens_reserved(json!({
        "model": "anthropic.claude-3-sonnet",
        "system": [{"text": ""}],
        "messages": [{"role": "user", "content": [{"text": "abcd"}]}]
    }))
    .await;
    let with_system = prompt_tokens_reserved(json!({
        "model": "anthropic.claude-3-sonnet",
        "system": [{"text": PROMPT_DELTA_32}],
        "messages": [{"role": "user", "content": [{"text": "abcd"}]}]
    }))
    .await;
    assert_eq!(with_system - messages_only, 8);
}

#[tokio::test]
async fn prompt_estimate_counts_tools_alongside_messages_without_dropping_siblings() {
    let messages_only = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "description": ""
            }
        }]
    }))
    .await;
    let with_tools = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "description": PROMPT_DELTA_32
            }
        }]
    }))
    .await;

    assert_eq!(
        with_tools - messages_only,
        8,
        "tool schema description must reserve exactly ceil(32/4)=8 alongside messages"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_nested_tool_schema_property_names() {
    // Root review: string-value-only walks omit JSON Schema property names that
    // providers bill. Identical string values with an empty vs 32-char property
    // name under `parameters.properties` must differ by exactly 8 tokens — the
    // old omission yields delta 0.
    let empty_prop = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "": {
                            "type": "string",
                            "description": "x"
                        }
                    }
                }
            }
        }]
    }))
    .await;
    let named_prop = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "0123456789abcdef0123456789abcdef": {
                            "type": "string",
                            "description": "x"
                        }
                    }
                }
            }
        }]
    }))
    .await;

    assert!(
        named_prop > empty_prop,
        "schema property names must increase the reservation (got named={named_prop}, empty={empty_prop})"
    );
    assert_eq!(
        named_prop - empty_prop,
        8,
        "nested schema property-name delta must be exactly ceil(32/4)=8 tokens"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_nested_schema_keys_under_provider_siblings() {
    // Nested `properties` / `$defs`-style keys under a Gemini systemInstruction
    // sibling must reserve; baseline keeps the same object shape with an empty
    // property name so only the 32-char member name contributes to the delta.
    let empty_name = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {
            "parts": [{
                "text": "use schema",
                "tool_schema": {
                    "type": "object",
                    "properties": {
                        "": {"type": "number"}
                    }
                }
            }]
        }
    }))
    .await;
    let named = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {
            "parts": [{
                "text": "use schema",
                "tool_schema": {
                    "type": "object",
                    "properties": {
                        "0123456789abcdef0123456789abcdef": {"type": "number"}
                    }
                }
            }]
        }
    }))
    .await;

    assert_eq!(
        named - empty_name,
        8,
        "nested provider-sibling schema property names must reserve ceil(32/4)=8"
    );
}

#[tokio::test]
async fn prompt_estimate_does_not_double_count_alias_pair_as_nested_duplicate() {
    // When both Gemini casings carry DISTINCT text, both contribute (conservative).
    // Baseline already carries an empty snake_case sibling so the delta isolates
    // the 32-char value (member names cancel).
    let single = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {"parts": [{"text": PROMPT_DELTA_32}]},
        "system_instruction": {"parts": [{"text": ""}]}
    }))
    .await;
    let both_same = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [{"text": "abcd"}]}],
        "systemInstruction": {"parts": [{"text": PROMPT_DELTA_32}]},
        "system_instruction": {"parts": [{"text": PROMPT_DELTA_32}]}
    }))
    .await;

    // Both aliases present ⇒ both counted (over-reserve), never under-count.
    assert!(
        both_same > single,
        "distinct alias keys must each contribute when both are present"
    );
    assert_eq!(both_same - single, 8);
}

#[tokio::test]
async fn prompt_estimate_excludes_multimodal_bytes_while_counting_text_siblings() {
    // Vision request with Responses instructions: image bytes stay excluded,
    // but instructions + input text still reserve.
    let huge_b64 = "A".repeat(800_000);
    let reserved = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "instructions": PROMPT_DELTA_32,
        "input": [{
            "type": "message",
            "role": "user",
            "content": [
                {"type": "input_text", "text": "abcd"},
                {"type": "input_image", "image_url": format!("data:image/jpeg;base64,{huge_b64}")}
            ]
        }]
    }))
    .await;

    assert!(
        reserved > 0 && reserved < 100,
        "multimodal binary must be excluded while text siblings still reserve; got {reserved}"
    );
}

#[tokio::test]
async fn prompt_estimate_excludes_binary_payload_leaves_but_counts_siblings() {
    // Recognized multimodal leaves exclude only the URL/base64 payload; member
    // names and unexpected textual siblings still reserve. A top-level `prompt`
    // data URL (not a multimodal leaf) also counts — the old path-independent
    // skip would hide both.
    let huge_b64 = "A".repeat(200_000);
    let empty_siblings = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd"},
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{huge_b64}"),
                "description": ""
            }},
            {"type": "input_audio", "input_audio": {
                "data": huge_b64.clone(),
                "transcript": ""
            }}
        ]}]
    }))
    .await;
    let with_siblings = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd"},
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{huge_b64}"),
                "description": PROMPT_DELTA_32
            }},
            {"type": "input_audio", "input_audio": {
                "data": huge_b64.clone(),
                "transcript": PROMPT_DELTA_32
            }}
        ]}]
    }))
    .await;

    assert_eq!(
        with_siblings - empty_siblings,
        16,
        "description+transcript siblings must reserve ceil(64/4)=16; \
         whole-object binary skips yield delta 0"
    );
    assert!(
        empty_siblings < 120,
        "binary payloads must stay excluded; got {empty_siblings}"
    );

    // Collision-shaped / text-field data URL must count (old walk → delta 0).
    let empty_prompt = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "prompt": "data:text/plain,"
    }))
    .await;
    let data_prompt = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "prompt": format!("data:text/plain,{PROMPT_DELTA_32}")
    }))
    .await;
    assert_eq!(
        data_prompt - empty_prompt,
        8,
        "data: URL outside a multimodal leaf must count at full width"
    );
}

#[tokio::test]
async fn prompt_estimate_excludes_binary_source_but_counts_text_document_source() {
    let huge_b64 = "C".repeat(100_000);
    let messages = json!([{"role": "user", "content": [{"type": "text", "text": "abcd"}]}]);
    let binary_no_sibling = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{
            "role": "user",
            "content": [{
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/png",
                    "data": huge_b64.clone(),
                    "description": ""
                }
            }]
        }]
    }))
    .await;
    let binary_with_sibling = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{
            "role": "user",
            "content": [{
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/png",
                    "data": huge_b64,
                    "description": PROMPT_DELTA_32
                }
            }]
        }]
    }))
    .await;
    assert!(
        binary_no_sibling < 80,
        "binary Anthropic source payload must stay excluded; got {binary_no_sibling}"
    );
    assert_eq!(
        binary_with_sibling - binary_no_sibling,
        8,
        "unexpected textual sibling under a real Anthropic binary source must \
         reserve ceil(32/4)=8; whole-subtree skips yield delta 0"
    );

    let text_source_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": messages.clone(),
        "document": {
            "source": {
                "type": "text",
                "media_type": "text/plain",
                "data": ""
            }
        }
    }))
    .await;
    let text_source = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": messages,
        "document": {
            "source": {
                "type": "text",
                "media_type": "text/plain",
                "data": PROMPT_DELTA_32
            }
        }
    }))
    .await;

    assert_eq!(
        text_source - text_source_empty,
        8,
        "text document source prose must reserve ceil(32/4)=8"
    );
}

#[tokio::test]
async fn prompt_estimate_excludes_token_cap_member_names() {
    // Exact-path token-cap keys are control fields: neither their names nor
    // numeric values enter the prompt estimate. Baselines keep the same
    // container keys so only the excluded numeric fields differ.
    let base = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "generationConfig": {"temperature": 0},
        "parameters": {"temperature": 0},
        "textGenerationConfig": {"temperature": 0}
    }))
    .await;
    let with_caps = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "max_completion_tokens": 999999,
        "max_output_tokens": 999999,
        "max_new_tokens": 999999,
        "maxOutputTokens": 999999,
        "maxTokens": 999999,
        "max_tokens_to_sample": 999999,
        "generationConfig": {"temperature": 0, "maxOutputTokens": 999999},
        "parameters": {"temperature": 0, "max_new_tokens": 999999},
        "textGenerationConfig": {"temperature": 0, "maxTokenCount": 999999}
    }))
    .await;

    assert_eq!(
        with_caps, base,
        "exact-path token-cap member names must not change the prompt reservation"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_tool_schema_property_named_max_tokens() {
    // Root review: name-only TOKEN_CAP_KEYS skips hid billed schema subtrees
    // under `parameters.properties.max_tokens`. A schema-shaped object must
    // reserve its description; a numeric top-level cap must still be excluded.
    let empty_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_tokens": {
                            "type": "integer",
                            "description": ""
                        }
                    }
                }
            }
        }]
    }))
    .await;
    let with_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_tokens": {
                            "type": "integer",
                            "description": PROMPT_DELTA_32
                        }
                    }
                }
            }
        }]
    }))
    .await;

    assert_eq!(
        with_desc - empty_desc,
        8,
        "schema property max_tokens description must reserve ceil(32/4)=8; \
         name-only skips yield delta 0"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_tool_schema_properties_named_binary_reserved_keys() {
    // Root review: name-only BINARY_CONTENT_KEYS skips hid schema properties
    // named `image_url` / `input_audio`. Schema-shaped objects must reserve
    // their descriptions; real multimodal payloads must stay excluded.
    let empty_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "image_url": {
                            "type": "string",
                            "description": ""
                        },
                        "input_audio": {
                            "type": "string",
                            "description": ""
                        }
                    }
                }
            }
        }]
    }))
    .await;
    let with_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "image_url": {
                            "type": "string",
                            "description": PROMPT_DELTA_32
                        },
                        "input_audio": {
                            "type": "string",
                            "description": PROMPT_DELTA_32
                        }
                    }
                }
            }
        }]
    }))
    .await;

    assert_eq!(
        with_desc - empty_desc,
        16,
        "schema properties image_url+input_audio descriptions must reserve \
         ceil(64/4)=16; name-only skips yield delta 0"
    );

    // Real vision payload under the same spelling must remain excluded.
    let huge_b64 = "A".repeat(200_000);
    let with_real_image = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd"},
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{huge_b64}")
            }}
        ]}]
    }))
    .await;
    assert!(
        with_real_image < 80,
        "real image_url data-URL payload must stay excluded; got {with_real_image}"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_schema_shaped_source_with_type_string() {
    // Root review: treating every non-`type:"text"` `source` as binary discarded
    // ordinary schema objects such as `{"type":"string","description":"..."}`.
    let empty_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source": {
                            "type": "string",
                            "description": ""
                        }
                    }
                }
            }
        }]
    }))
    .await;
    let with_desc = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "lookup",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source": {
                            "type": "string",
                            "description": PROMPT_DELTA_32
                        }
                    }
                }
            }
        }]
    }))
    .await;

    assert_eq!(
        with_desc - empty_desc,
        8,
        "schema source type:string description must reserve ceil(32/4)=8; \
         blanket non-text source skips yield delta 0"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_data_url_instructions_literal() {
    // Reproduction: OpenAI Responses `instructions` holding a valid
    // `data:text/plain,<literal>` is billed prompt text. Path-independent
    // `is_data_url` exclusion (09514f4) counted it as zero.
    // Keep the `data:text/plain,` prefix on both sides so only the 32-char
    // payload contributes → exact ceil(32/4)=8 token delta.
    let empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": "abcd",
        "instructions": "data:text/plain,"
    }))
    .await;
    let with = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": "abcd",
        "instructions": format!("data:text/plain,{PROMPT_DELTA_32}")
    }))
    .await;

    assert_eq!(
        with - empty,
        8,
        "data:text/plain instructions literal must produce exact ceil(32/4)=8 delta"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_nested_numeric_caps_outside_exact_paths() {
    // Direct numeric members with reserved spellings at an unrelated nested path
    // are billed; recognized root / provider-container caps stay symmetrically
    // present and excluded. Path-independent TOKEN_CAP_KEYS (09514f4) skipped
    // any-depth Numbers under those names → delta 0. Changing a nested object
    // property's `default` does not exercise the collision (09514f4 already
    // counted object-shaped values under those keys).
    let empty_nested = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "generationConfig": {"maxOutputTokens": 999999},
        "metadata": {
            "max_tokens": 0,
            "maxOutputTokens": 0
        }
    }))
    .await;
    let nested_caps = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "generationConfig": {"maxOutputTokens": 999999},
        "metadata": {
            "max_tokens": 10000,
            "maxOutputTokens": 10000
        }
    }))
    .await;

    // Two nested numbers: `0` (1 digit) → `10000` (5 digits) = +4 chars each →
    // +8 chars → ceil(8/4)=2 tokens. Any-depth numeric skips yield delta 0.
    assert_eq!(
        nested_caps - empty_nested,
        2,
        "nested metadata numeric max_tokens/maxOutputTokens must contribute; \
         exact-path caps remain excluded"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_collision_shaped_source_outside_content_block() {
    // `source:{type:"url", description:<long>}` outside a real Anthropic content
    // block must count. Old any-depth binary-source skip hid the description.
    let empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "metadata": {
            "source": {
                "type": "url",
                "description": ""
            }
        }
    }))
    .await;
    let with = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "metadata": {
            "source": {
                "type": "url",
                "description": PROMPT_DELTA_32
            }
        }
    }))
    .await;

    assert_eq!(
        with - empty,
        8,
        "collision-shaped source outside a content block must reserve ceil(32/4)=8"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_collision_shaped_binary_keys_outside_content_parts() {
    // Long alphanumeric / prose values placed *directly* under reserved
    // multimodal spellings outside content parts must count. Old any-depth
    // BINARY_CONTENT_KEYS + base64 heuristic (09514f4) skipped those members
    // entirely → delta 0. Nested schema `default` changes do not exercise the
    // collision (09514f4 already counted object-shaped schema properties).
    let long_alnum = "A".repeat(64); // above MIN_BASE64_PAYLOAD_LEN, alphabet-only
    let empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "metadata": {
            "image_url": "",
            "inline_data": ""
        }
    }))
    .await;
    let with = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "metadata": {
            "image_url": long_alnum.clone(),
            "inline_data": long_alnum
        }
    }))
    .await;

    assert_eq!(
        with - empty,
        (64u64 * 2).div_ceil(4),
        "collision-shaped image_url/inline_data strings outside content parts must count"
    );

    // Real Gemini inline_data leaf stays excluded; unexpected sibling counts.
    let huge = "B".repeat(100_000);
    let gemini_empty = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [
            {"text": "abcd"},
            {"inline_data": {"mime_type": "image/png", "data": huge.clone(), "note": ""}}
        ]}]
    }))
    .await;
    let gemini_sibling = prompt_tokens_reserved(json!({
        "model": "gemini-2.0-flash",
        "contents": [{"role": "user", "parts": [
            {"text": "abcd"},
            {"inline_data": {
                "mime_type": "image/png",
                "data": huge,
                "note": PROMPT_DELTA_32
            }}
        ]}]
    }))
    .await;
    assert!(
        gemini_empty < 120,
        "real Gemini inline_data payload must stay excluded; got {gemini_empty}"
    );
    assert_eq!(
        gemini_sibling - gemini_empty,
        8,
        "textual sibling under real Gemini inline_data must reserve ceil(32/4)=8"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_wrong_family_content_part_binary_collisions() {
    // Provider-agnostic ContentPart exclusion (179d) skipped reserved binary
    // keys without checking part `type` / family. Wrong-family collisions must
    // count fail-closed; legitimate shapes stay leaf-only excluded.
    let long_alnum = "A".repeat(64);
    let huge = "B".repeat(100_000);

    // OpenAI/Anthropic text part + image_url long alnum / URL must count.
    let text_img_empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd", "image_url": ""}
        ]}]
    }))
    .await;
    let text_img = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd", "image_url": long_alnum.clone()}
        ]}]
    }))
    .await;
    assert_eq!(
        text_img - text_img_empty,
        16,
        "text part image_url alphanumeric collision must reserve ceil(64/4)=16"
    );

    let text_url_empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd", "image_url": "https://example.com/"}
        ]}]
    }))
    .await;
    let text_url = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd",
             "image_url": format!("https://example.com/{PROMPT_DELTA_32}")}
        ]}]
    }))
    .await;
    assert_eq!(
        text_url - text_url_empty,
        8,
        "text part image_url URL collision must reserve ceil(32/4)=8"
    );

    // Text part with Anthropic-shaped binary source must count the data leaf.
    let text_src_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "text",
            "text": "abcd",
            "source": {"type": "base64", "media_type": "image/png", "data": ""}
        }]}]
    }))
    .await;
    let text_src = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "text",
            "text": "abcd",
            "source": {
                "type": "base64",
                "media_type": "image/png",
                "data": PROMPT_DELTA_32
            }
        }]}]
    }))
    .await;
    assert_eq!(
        text_src - text_src_empty,
        8,
        "text part source.data must count; only image/document blocks exclude"
    );

    // inline_data on an OpenAI message part (wrong family) must count.
    let oa_inline_empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [{
            "type": "text",
            "text": "abcd",
            "inline_data": {"mime_type": "image/png", "data": ""}
        }]}]
    }))
    .await;
    let oa_inline = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [{
            "type": "text",
            "text": "abcd",
            "inline_data": {"mime_type": "image/png", "data": long_alnum.clone()}
        }]}]
    }))
    .await;
    assert_eq!(
        oa_inline - oa_inline_empty,
        16,
        "OpenAI message-part inline_data must count (Gemini contents.parts only)"
    );

    // Legitimate OpenAI Chat image_url part stays bounded; sibling counts.
    let real_img_empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd"},
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{huge}"),
                "caption": ""
            }}
        ]}]
    }))
    .await;
    let real_img = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "abcd"},
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{huge}"),
                "caption": PROMPT_DELTA_32
            }}
        ]}]
    }))
    .await;
    assert!(
        real_img_empty < 120,
        "real OpenAI image_url payload must stay excluded; got {real_img_empty}"
    );
    assert_eq!(real_img - real_img_empty, 8);

    // Legitimate Responses input_image stays bounded.
    let resp_empty = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": [{
            "type": "message",
            "role": "user",
            "content": [
                {"type": "input_text", "text": "abcd"},
                {"type": "input_image", "image_url": format!("data:image/png;base64,{huge}"),
                 "detail": ""}
            ]
        }]
    }))
    .await;
    let resp = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "input": [{
            "type": "message",
            "role": "user",
            "content": [
                {"type": "input_text", "text": "abcd"},
                {"type": "input_image", "image_url": format!("data:image/png;base64,{huge}"),
                 "detail": PROMPT_DELTA_32}
            ]
        }]
    }))
    .await;
    assert!(
        resp_empty < 120,
        "real Responses input_image payload must stay excluded; got {resp_empty}"
    );
    assert_eq!(resp - resp_empty, 8);

    // Legitimate Anthropic image source stays bounded; sibling counts.
    let anth_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": "image/png",
                "data": huge.clone(),
                "note": ""
            }
        }]}]
    }))
    .await;
    let anth = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": "image/png",
                "data": huge,
                "note": PROMPT_DELTA_32
            }
        }]}]
    }))
    .await;
    assert!(
        anth_empty < 120,
        "real Anthropic image source payload must stay excluded; got {anth_empty}"
    );
    assert_eq!(anth - anth_empty, 8);
}

#[tokio::test]
async fn prompt_estimate_counts_malformed_anthropic_source_payload_leaves() {
    // Anthropic `source` leaves share the OpenAI/Responses/Gemini payload-shape
    // gate: a block that declares a binary `source.type` but whose leaf carries
    // prose (no `data:` / `http(s)` prefix, not base64-shaped) is MALFORMED and
    // must count fail-closed, so a reserved spelling alone cannot drop unbounded
    // billed text. Baselines keep the same keys so each delta isolates the value.
    let prose = "not a payload just ordinary text"; // 32 chars; spaces => not base64
    assert_eq!(prose.chars().count(), 32);

    // `type: "base64"` with prose at `data` must count at full width.
    let b64_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": ""}
        }]}]
    }))
    .await;
    let b64_prose = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": prose}
        }]}]
    }))
    .await;
    assert_eq!(
        b64_prose - b64_empty,
        8,
        "prose under a base64-declared Anthropic source must reserve ceil(32/4)=8"
    );

    // `type: "url"` with prose at `url` must count at full width.
    let url_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "url", "url": ""}
        }]}]
    }))
    .await;
    let url_prose = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "url", "url": prose}
        }]}]
    }))
    .await;
    assert_eq!(
        url_prose - url_empty,
        8,
        "prose under a url-declared Anthropic source must reserve ceil(32/4)=8"
    );

    // `type: "file"` with prose at `file_id` / `data` / `url` must count.
    let file_empty = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "document",
            "source": {"type": "file", "file_id": "", "data": "", "url": ""}
        }]}]
    }))
    .await;
    let file_prose = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "document",
            "source": {"type": "file", "file_id": prose, "data": prose, "url": prose}
        }]}]
    }))
    .await;
    assert_eq!(
        file_prose - file_empty,
        24,
        "prose under a file-declared Anthropic source must reserve ceil(96/4)=24"
    );

    // Genuine binary payloads at the same leaves stay excluded: growing them by
    // 32 chars must not move the reservation at all.
    let real_b64_short = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "A".repeat(100_000)}
        }]}]
    }))
    .await;
    let real_b64_long = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": "A".repeat(100_032)}
        }]}]
    }))
    .await;
    assert_eq!(
        real_b64_long, real_b64_short,
        "real base64 Anthropic source payloads must stay excluded"
    );
    assert!(
        real_b64_short < 80,
        "real base64 Anthropic source payload must stay excluded; got {real_b64_short}"
    );

    let real_url_short = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "url", "url": "https://e.test/"}
        }]}]
    }))
    .await;
    let real_url_long = prompt_tokens_reserved(json!({
        "model": "claude-3",
        "messages": [{"role": "user", "content": [{
            "type": "image",
            "source": {"type": "url", "url": format!("https://e.test/{PROMPT_DELTA_32}")}
        }]}]
    }))
    .await;
    assert_eq!(
        real_url_long, real_url_short,
        "real https Anthropic source URLs must stay excluded"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_non_u64_token_caps_at_exact_paths() {
    // Exclusion shares the reading of `requested_output_tokens`: negative and
    // fractional numbers at exact cap paths are not recognized controls and must
    // count fail-closed (name + literal). Unsigned caps remain excluded.
    let short = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": -1,
        "max_completion_tokens": -1
    }))
    .await;
    let long = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": -10001,
        "max_completion_tokens": -10001
    }))
    .await;
    // Two literals: "-1" (2) → "-10001" (6) = +4 chars each → +8 → 2 tokens.
    // Any-Number exclusion (179d) yielded delta 0.
    assert_eq!(
        long - short,
        2,
        "negative exact-path caps must count at literal width"
    );

    let frac_short = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "generationConfig": {"maxOutputTokens": -1.5},
        "parameters": {"max_new_tokens": -1.5}
    }))
    .await;
    let frac_long = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "generationConfig": {"maxOutputTokens": -10001.5},
        "parameters": {"max_new_tokens": -10001.5}
    }))
    .await;
    // "-1.5" (4) → "-10001.5" (8) = +4 chars each → +8 → 2 tokens.
    assert_eq!(
        frac_long - frac_short,
        2,
        "fractional exact-path caps must count at literal width"
    );

    // Unsigned controls at the same paths stay fully excluded (name + value).
    let base = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "generationConfig": {"temperature": 0},
        "parameters": {"temperature": 0}
    }))
    .await;
    let with_u64 = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "generationConfig": {"temperature": 0, "maxOutputTokens": 999999},
        "parameters": {"temperature": 0, "max_new_tokens": 999999}
    }))
    .await;
    assert_eq!(
        with_u64, base,
        "unsigned exact-path caps must remain excluded from the prompt estimate"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_schema_scalar_literals_without_token_cap_overcharge() {
    // Schema numbers/bools/`null` appear in the serialized prompt; omitting them
    // at scale under-reserves. Count JSON literal widths, but keep numeric
    // token-cap controls excluded.
    //
    // Eight enum integers: `0` (1 digit) vs `10000` (5 digits) → +4 chars each
    // → +32 chars total → exactly ceil(32/4)=8 tokens regardless of baseline
    // remainder. Name-only / scalar-ignoring walks yield delta 0.
    let short_enum = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "n": {
                            "type": "integer",
                            "enum": [0, 0, 0, 0, 0, 0, 0, 0]
                        }
                    },
                    "additionalProperties": false
                }
            }
        }]
    }))
    .await;
    let long_enum = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 999999,
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "n": {
                            "type": "integer",
                            "enum": [10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000]
                        }
                    },
                    "additionalProperties": false
                }
            }
        }]
    }))
    .await;

    assert_eq!(
        long_enum - short_enum,
        8,
        "schema numeric enum literal width must reserve ceil(32/4)=8; \
         ignored scalars yield delta 0"
    );

    // Bool literals: `false` (5) vs `true` (4) across eight defaults → +8 chars
    // → exactly 2 tokens.
    let all_true = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 42,
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "a": {"type": "boolean", "default": true},
                        "b": {"type": "boolean", "default": true},
                        "c": {"type": "boolean", "default": true},
                        "d": {"type": "boolean", "default": true},
                        "e": {"type": "boolean", "default": true},
                        "f": {"type": "boolean", "default": true},
                        "g": {"type": "boolean", "default": true},
                        "h": {"type": "boolean", "default": true}
                    }
                }
            }
        }]
    }))
    .await;
    let all_false = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "max_tokens": 42,
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "a": {"type": "boolean", "default": false},
                        "b": {"type": "boolean", "default": false},
                        "c": {"type": "boolean", "default": false},
                        "d": {"type": "boolean", "default": false},
                        "e": {"type": "boolean", "default": false},
                        "f": {"type": "boolean", "default": false},
                        "g": {"type": "boolean", "default": false},
                        "h": {"type": "boolean", "default": false}
                    }
                }
            }
        }]
    }))
    .await;

    assert_eq!(
        all_false - all_true,
        2,
        "eight false vs true defaults must reserve ceil(8/4)=2 from literal width"
    );

    // Numeric top-level caps in the bodies above must stay excluded (finite
    // estimates; unbounded cap digits would dominate if counted).
    assert!(
        long_enum < 200,
        "scalar counting must not reintroduce token-cap overcharge; got {long_enum}"
    );
}

#[tokio::test]
async fn concurrent_reserved_name_schema_requests_cannot_oversubscribe() {
    // Long descriptions under schema properties that reuse reserved spellings
    // (`max_tokens`, `image_url`, `source`) must reserve enough that concurrent
    // twins cannot both fit — name-only exclusion would admit both.
    let desc = "D".repeat(600); // 600 chars -> 150 tokens from one description alone
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 200,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 999999,
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_tokens": {
                            "type": "integer",
                            "description": desc.clone()
                        },
                        "image_url": {
                            "type": "string",
                            "description": "x"
                        },
                        "source": {
                            "type": "string",
                            "description": "y"
                        }
                    }
                }
            }
        }]
    });

    let make_ctx = || {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            serde_json::to_string(&body).unwrap(),
        );
        ctx
    };

    let mut ctx_a = make_ctx();
    let mut ctx_b = make_ctx();
    let mut headers_a = HashMap::new();
    let mut headers_b = HashMap::new();

    let (result_a, result_b) = tokio::join!(
        plugin.before_proxy(&mut ctx_a, &mut headers_a),
        plugin.before_proxy(&mut ctx_b, &mut headers_b)
    );

    let allowed = u8::from(matches!(&result_a, PluginResult::Continue))
        + u8::from(matches!(&result_b, PluginResult::Continue));
    let rejected = u8::from(matches!(&result_a, PluginResult::Reject { .. }))
        + u8::from(matches!(&result_b, PluginResult::Reject { .. }));

    assert_eq!(
        allowed, 1,
        "only one reserved-name schema-heavy reservation should fit"
    );
    assert_eq!(
        rejected, 1,
        "the second reserved-name schema-heavy request must be rejected"
    );
}

#[tokio::test]
async fn concurrent_sibling_heavy_requests_cannot_oversubscribe_on_omitted_instructions() {
    // Reproduction-shaped: tiny input + large instructions must reserve enough
    // that a second concurrent twin cannot also fit in a tight budget.
    let instructions = "X".repeat(400); // 400 chars -> 100 prompt tokens
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 120,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let body = json!({
        "model": "gpt-4o",
        "input": "hi",
        "instructions": instructions
    });

    let make_ctx = || {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            serde_json::to_string(&body).unwrap(),
        );
        ctx
    };

    let mut ctx_a = make_ctx();
    let mut ctx_b = make_ctx();
    let mut headers_a = HashMap::new();
    let mut headers_b = HashMap::new();

    let (result_a, result_b) = tokio::join!(
        plugin.before_proxy(&mut ctx_a, &mut headers_a),
        plugin.before_proxy(&mut ctx_b, &mut headers_b)
    );

    let allowed = u8::from(matches!(&result_a, PluginResult::Continue))
        + u8::from(matches!(&result_b, PluginResult::Continue));
    let rejected = u8::from(matches!(&result_a, PluginResult::Reject { .. }))
        + u8::from(matches!(&result_b, PluginResult::Reject { .. }));

    // If instructions were omitted, each request would reserve ~1 token and both
    // would fit. Fail-closed whole-body counting makes only one fit.
    assert_eq!(allowed, 1, "only one sibling-heavy reservation should fit");
    assert_eq!(
        rejected, 1,
        "the second sibling-heavy request must be rejected"
    );
}

#[tokio::test]
async fn concurrent_schema_property_heavy_requests_cannot_oversubscribe() {
    // Long nested schema property names alone must reserve enough that two
    // concurrent twins cannot both fit — proves member-name accounting is live
    // on the admission path (string-value-only walks would admit both).
    let prop = "P".repeat(600); // 600-char property name -> 150 tokens from the name alone
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 200,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let body = json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "f",
                "parameters": {
                    "type": "object",
                    "properties": {
                        prop: {"type": "string"}
                    }
                }
            }
        }]
    });

    let make_ctx = || {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            serde_json::to_string(&body).unwrap(),
        );
        ctx
    };

    let mut ctx_a = make_ctx();
    let mut ctx_b = make_ctx();
    let mut headers_a = HashMap::new();
    let mut headers_b = HashMap::new();

    let (result_a, result_b) = tokio::join!(
        plugin.before_proxy(&mut ctx_a, &mut headers_a),
        plugin.before_proxy(&mut ctx_b, &mut headers_b)
    );

    let allowed = u8::from(matches!(&result_a, PluginResult::Continue))
        + u8::from(matches!(&result_b, PluginResult::Continue));
    let rejected = u8::from(matches!(&result_a, PluginResult::Reject { .. }))
        + u8::from(matches!(&result_b, PluginResult::Reject { .. }));

    assert_eq!(allowed, 1, "only one schema-heavy reservation should fit");
    assert_eq!(
        rejected, 1,
        "the second schema-heavy request must be rejected"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_unknown_textual_sibling_alongside_recognized_field() {
    // GHSA-2r5g-438w-85hr root finding: a non-empty recognized prompt field must
    // not hide provider-native billed text under an unknown top-level sibling.
    // Baseline keeps the sibling key so the delta isolates the 32-char value.
    let recognized_only = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "provider_native_prompt_extension": ""
    }))
    .await;
    let with_unknown = prompt_tokens_reserved(json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "abcd"}],
        "provider_native_prompt_extension": PROMPT_DELTA_32
    }))
    .await;

    assert!(
        with_unknown > recognized_only,
        "unknown textual sibling must increase the reservation when a recognized \
         field is already non-empty (got {with_unknown}, recognized-only {recognized_only})"
    );
    assert_eq!(
        with_unknown - recognized_only,
        8,
        "unknown sibling delta must be exactly ceil(32/4)=8 tokens"
    );
}

#[tokio::test]
async fn no_request_body_metadata_skips_reservation() {
    // `estimate_request_tokens` returns 0 when there is no buffered
    // `request_body`, so `before_proxy` falls back to the legacy CheckBudget
    // path and records no reservation. Covers the early-return guard.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "no request_body metadata means no pre-reservation"
    );
}

#[tokio::test]
async fn invalid_request_body_json_skips_reservation() {
    // A non-JSON `request_body` makes `estimate_request_tokens` return 0 (the
    // `serde_json::from_str` failure branch), so no reservation is taken.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata
        .insert("request_body".to_string(), "not valid json {".to_string());

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "invalid request body JSON means no pre-reservation"
    );
}

#[tokio::test]
async fn buffers_every_uncompressed_post_regardless_of_label() {
    // ai_rate_limiter-MUSE-3: the client-supplied `Content-Type` cannot decide
    // whether a body is classified — a lenient upstream parses a JSON chat body
    // labelled `text/plain` or unlabelled exactly like `application/json`. Every
    // uncompressed POST is buffered so `before_proxy` classifies the bytes.
    let plugin =
        AiRateLimiter::new(&json!({"token_limit": 1000}), PluginHttpClient::default()).unwrap();

    assert!(plugin.requires_request_body_before_before_proxy());
    assert!(plugin.should_buffer_request_body(&ctx_with_content_type("POST", "application/json")));
    assert!(plugin.should_buffer_request_body(&ctx_with_content_type(
        "POST",
        "application/json; charset=utf-8"
    )));
    assert!(plugin.should_buffer_request_body(&ctx_with_content_type("POST", "text/plain")));
    assert!(plugin.should_buffer_request_body(&ctx_without_content_type("POST")));
    assert!(!plugin.should_buffer_request_body(&ctx_with_content_type("GET", "application/json")));
    assert!(!plugin.should_buffer_request_body(&ctx_with_content_type("POST", "application/grpc")));
}

// ─── Federation token recording idempotency ──────────────────────────────

#[tokio::test]
async fn test_federation_tokens_recorded_once_when_after_proxy_runs_twice() {
    // Regression: when ai_federation emits a synthetic 2xx body and a response
    // guardrail rejects it, `after_proxy` runs twice for the SAME request —
    // first via `finalize_reject_response_with_after_proxy_hooks` (the initial
    // RejectBinary{200} short-circuit) and again via
    // `apply_after_proxy_hooks_to_rejection` after the synthetic body hook
    // (`on_response_body`) rejects. `record_usage` is additive, so without the
    // idempotency guard the consumer would be charged twice for one synthetic
    // response and could be pushed over the limit by a *blocked* response.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    // Simulate ai_federation having populated provider + token metadata on the
    // synthetic response (count_mode defaults to total_tokens → ai_total_tokens).
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "openai".to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "600".to_string());

    // First after_proxy run records the tokens once.
    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    // The idempotency flag is now scoped per limiter instance, so its key
    // carries a budget-derived suffix (prefix:limit_by:window:limit:mode:provider).
    let recorded_flag = ctx
        .metadata
        .iter()
        .find(|(k, _)| k.starts_with("ai_ratelimit_federation_tokens_recorded"));
    assert_eq!(
        recorded_flag.map(|(_, v)| v.as_str()),
        Some("true"),
        "first after_proxy run should mark federation tokens as recorded"
    );

    // Second after_proxy run (response-guardrail rejection re-runs the hooks)
    // must be a no-op for recording.
    let mut response_headers2 = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers2)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        600,
        "federation tokens must be charged exactly once even when after_proxy \
         runs twice for a blocked synthetic response"
    );
}

#[tokio::test]
async fn test_federation_flag_is_scoped_per_limiter_instance() {
    // Regression: when a proxy has multiple ai_rate_limiter instances with
    // distinct budgets (e.g. a per-consumer and a per-IP limiter), a single
    // global idempotency flag let the first instance's recording suppress the
    // others, so only the first budget was charged for an ai_federation
    // response. The flag is now scoped per limiter instance so EACH budget
    // records the federation tokens exactly once.
    // `expose_headers` is required for `observed_usage` to read the recorded
    // window total back out of `ai_ratelimit_usage` metadata (it is only stored
    // when headers are exposed).
    let consumer_limiter = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "consumer",
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let ip_limiter = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // One request, shared ctx: ai_federation populated provider + token metadata.
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "openai".to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "500".to_string());

    // Both limiters run after_proxy over the same request (same ctx.metadata).
    let mut h1 = HashMap::new();
    assert_continue(consumer_limiter.after_proxy(&mut ctx, 200, &mut h1).await);
    let mut h2 = HashMap::new();
    assert_continue(ip_limiter.after_proxy(&mut ctx, 200, &mut h2).await);

    // Each independent budget must have recorded the federation tokens once.
    assert_eq!(
        observed_usage(&consumer_limiter).await,
        500,
        "the consumer-scoped limiter must charge the federation tokens"
    );
    assert_eq!(
        observed_usage(&ip_limiter).await,
        500,
        "the ip-scoped limiter must ALSO charge the federation tokens — the \
         first limiter's idempotency flag must not suppress it"
    );
}

#[tokio::test]
async fn test_two_byte_identical_instances_each_charge_federation_tokens() {
    // codex finding #2: the federation idempotency flag must be scoped per
    // PLUGIN INSTANCE, not per budget-config fingerprint. Two `ai_rate_limiter`
    // instances with byte-for-byte identical budget config can still be
    // intentionally SEPARATE budgets (e.g. distinct `sync_mode`/`redis_key_prefix`
    // backends, or simply two local instances). With the OLD config-derived flag
    // key both shared one flag: the first to run set it and the second SKIPPED
    // `record_usage`, under-counting its own window on `ai_federation` traffic.
    // The per-instance id key fixes this — each owns a distinct flag and records
    // independently. (The existing test above used different `limit_by` values, so
    // it could not catch the identical-config collision.)
    let make = || {
        AiRateLimiter::new(
            &json!({
                "token_limit": 10_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "count_mode": "total_tokens",
                "provider": "auto",
                "expose_headers": true,
            }),
            PluginHttpClient::default(),
        )
        .unwrap()
    };
    let limiter_a = make();
    let limiter_b = make();

    // One request, shared ctx: ai_federation populated provider + token metadata.
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "openai".to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "500".to_string());

    // Both limiters run after_proxy over the same request (same ctx.metadata),
    // exactly as two instances on one proxy would.
    let mut h1 = HashMap::new();
    assert_continue(limiter_a.after_proxy(&mut ctx, 200, &mut h1).await);
    let mut h2 = HashMap::new();
    assert_continue(limiter_b.after_proxy(&mut ctx, 200, &mut h2).await);

    assert_eq!(
        observed_usage(&limiter_a).await,
        500,
        "the first identical-config instance must charge the federation tokens"
    );
    assert_eq!(
        observed_usage(&limiter_b).await,
        500,
        "the second identical-config instance must ALSO charge the federation \
         tokens — its flag is per-instance, so the first instance's flag cannot \
         suppress it"
    );

    // Both instances stamped their OWN distinct idempotency flag onto the shared
    // ctx (two keys, not one), proving the per-instance scoping.
    let flag_keys: Vec<&String> = ctx
        .metadata
        .keys()
        .filter(|k| k.starts_with("ai_ratelimit_federation_tokens_recorded"))
        .collect();
    assert_eq!(
        flag_keys.len(),
        2,
        "each instance must set its own per-instance federation idempotency flag \
         (got {flag_keys:?})"
    );
}

#[tokio::test]
async fn test_on_response_body_does_not_charge_federation_tokens() {
    // `after_proxy` is the SOLE federation charger. On the synthetic
    // short-circuit reject path the body hooks (`on_response_body`) run FIRST
    // and the reject `after_proxy` hook runs once afterwards. If
    // `on_response_body` also charged the federation tokens, the consumer would
    // be double-charged for one synthetic response. This test exercises that
    // production order: `on_response_body` must record NOTHING for a federation
    // response, and the subsequent `after_proxy` must record the tokens exactly
    // once. `expose_headers` is required for `observed_usage` to read the window.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // ai_federation populated provider + token metadata on the synthetic 2xx.
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "openai".to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "300".to_string());

    // The synthetic body even carries a usage block that WOULD be charged for a
    // non-federation response — proving the skip is driven by the federation
    // marker, not by an unparseable body.
    let body = openai_response(100, 200);
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);
    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "on_response_body must NOT charge federation tokens — after_proxy is the \
         sole federation charger"
    );
    // The federation idempotency flag must NOT be set yet: `on_response_body`
    // no longer touches it, so `after_proxy` is free to do the one recording.
    assert!(
        !ctx.metadata
            .keys()
            .any(|k| k.starts_with("ai_ratelimit_federation_tokens_recorded")),
        "on_response_body must not set the federation idempotency flag"
    );

    // Now the reject `after_proxy` hook runs (as it does last on the synthetic
    // path) and records the federation tokens exactly once.
    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    assert_eq!(
        observed_usage(&plugin).await,
        300,
        "after_proxy must charge the federation tokens exactly once"
    );
}

#[tokio::test]
async fn test_cache_hit_is_not_charged_against_token_budget() {
    // Regression: ai_semantic_cache cache hits are served from cache and never
    // reach the upstream model, so they consume no provider tokens. Synthetic
    // cache-hit bodies flow through on_response_body (the response-body guardrail
    // path) with the internal synthetic short-circuit marker set; without a guard
    // the cached body's tokens would be charged against the window, silently
    // shrinking the effective budget.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // The proxy stamps the synthetic short-circuit marker before replaying the
    // cache-hit body through the response hooks. (ai_semantic_cache also sets
    // `ai_cache_status: HIT`, but the exemption is driven by the unspoofable
    // synthetic marker, not by that producer-specific metadata.)
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    ctx.metadata
        .insert("ai_cache_status".to_string(), "HIT".to_string());

    // A cached OpenAI-style body that DOES carry a usage block — proving the
    // skip is driven by the synthetic marker, not by an unparseable body.
    let body = serde_json::to_vec(&json!({
        "id": "x",
        "object": "chat.completion",
        "usage": {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300}
    }))
    .unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a cache HIT must not consume the token budget (no model call occurred)"
    );
}

#[tokio::test]
async fn test_response_caching_hit_is_not_charged_against_token_budget() {
    // Regression: `response_caching` HITs are served from the generic response
    // cache and never reach the upstream model. Their synthetic bodies flow
    // through `on_response_body` via the `RejectBinary` short-circuit with the
    // internal synthetic marker set, so without an exemption an OpenAI-shaped
    // cached body with a `usage` block would be charged against the window on
    // every cache hit.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // The proxy stamps the synthetic marker before replaying the cached body.
    // (`response_caching` also sets `cache_status: HIT`, but the exemption is
    // driven by the unspoofable synthetic marker, not by that metadata.)
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    ctx.metadata
        .insert("cache_status".to_string(), "HIT".to_string());

    let body = serde_json::to_vec(&json!({
        "id": "x",
        "object": "chat.completion",
        "usage": {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300}
    }))
    .unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a response_caching HIT must not consume the token budget (no model call occurred)"
    );
}

#[tokio::test]
async fn test_request_deduplication_replay_is_not_charged_against_token_budget() {
    // Regression: `request_deduplication` replays a stored response for a
    // repeated idempotency key. The replayed body never came from the backend, so
    // its tokens (charged when the response was first produced) must not be
    // charged again. The replay flows through `on_response_body` via the
    // `RejectBinary` short-circuit with the internal synthetic marker set; the
    // exemption is driven by that marker, NOT by the public
    // `x-idempotent-replayed` response header — a header a backend could spoof to
    // dodge a real charge (see codex finding #4).
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // The proxy stamps the synthetic marker before replaying the stored body.
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );

    // `request_deduplication` also stamps `x-idempotent-replayed: true`, but we
    // deliberately rely on the marker, not the header, for the exemption.
    let mut resp_headers = json_headers();
    resp_headers.insert("x-idempotent-replayed".to_string(), "true".to_string());

    let body = serde_json::to_vec(&json!({
        "id": "x",
        "object": "chat.completion",
        "usage": {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300}
    }))
    .unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a request_deduplication replay must not re-consume the token budget"
    );
}

#[tokio::test]
async fn test_replay_response_header_alone_does_not_skip_charging() {
    // codex finding #4: the replay exemption must NOT be satisfied by a public
    // response header. A FRESH backend (or a `response_transformer` rewrite) that
    // emits `x-idempotent-replayed: true` (or any cache-status header) on a real
    // 2xx model response with a `usage` block must STILL be charged — the header
    // is spoofable, the internal synthetic marker is not. With no synthetic
    // marker present, the header is ignored and the real response is charged.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;

    // A genuine backend response that spoofs the replay header — but carries NO
    // synthetic short-circuit marker.
    let mut resp_headers = json_headers();
    resp_headers.insert("x-idempotent-replayed".to_string(), "true".to_string());

    let body = openai_response(100, 200);
    mark_ai_request(&plugin, &mut ctx);
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut resp_headers, &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        300,
        "a fresh 2xx response that spoofs x-idempotent-replayed (no synthetic \
         marker) must STILL be charged — the exemption is marker-driven, not \
         header-driven"
    );
}

#[tokio::test]
async fn test_response_mock_synthetic_body_is_not_charged() {
    // codex finding #1: a NON-cache synthetic 2xx (e.g. `response_mock`,
    // `serverless_function`, `request_termination`) can return an OpenAI-shaped
    // body with a `usage` block. It flows through `on_response_body` carrying the
    // internal synthetic marker but NO cache/replay marker. The OLD guard only
    // exempted cache/replay producers, so it fell through and charged tokens for
    // a request that never reached any model. The marker-driven guard now exempts
    // it: no upstream model call occurred, so nothing is charged.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // The proxy stamps the synthetic marker for ANY synthetic short-circuit body,
    // including `response_mock` — with NO cache/replay metadata or header.
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );

    // A canned OpenAI-style mock body with a usage block.
    let body = serde_json::to_vec(&json!({
        "id": "mock",
        "object": "chat.completion",
        "usage": {"prompt_tokens": 100, "completion_tokens": 200, "total_tokens": 300}
    }))
    .unwrap();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a response_mock / serverless / termination synthetic 2xx must NOT be \
         charged — no upstream model call occurred"
    );
}

#[tokio::test]
async fn test_fresh_response_is_still_charged_despite_replay_exemption() {
    // Guard for the synthetic exemption being too broad: a FRESH backend response
    // (no synthetic short-circuit marker) MUST still be charged against the
    // window. Only synthetic short-circuit bodies are exempt; a real backend
    // response — even one that happens to carry cache-status metadata such as a
    // `response_caching` MISS — has no marker and is charged.
    // `expose_headers` is required for `observed_usage` to read the recorded
    // window total back out of `ai_ratelimit_usage` metadata (it is only stored
    // when headers are exposed). The synthetic exemption tests above assert a
    // usage of 0, which `observed_usage` returns regardless of `expose_headers`,
    // so they do not need it — but this test asserts a NON-zero charge actually
    // landed, so it must expose headers to observe it.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 10_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    plugin.before_proxy(&mut ctx, &mut HashMap::new()).await;
    // A `response_caching` MISS is a fresh response and must be charged — it
    // carries no synthetic marker, so the cache-status metadata is irrelevant.
    ctx.metadata
        .insert("cache_status".to_string(), "MISS".to_string());

    let body = openai_response(100, 200);
    mark_ai_request(&plugin, &mut ctx);
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
        .await;
    assert_continue(result);

    assert_eq!(
        observed_usage(&plugin).await,
        300,
        "a fresh (non-cached, non-replayed) response must still charge tokens"
    );
}

// ─── Follow-up (#1923): provider-native estimation, LLM-shape gating, and
//     federation reservation reconciliation ──────────────────────────────

#[tokio::test]
async fn completion_mode_reserves_provider_native_output_caps() {
    // Codex P2: the reservation estimator only read top-level OpenAI-style output
    // caps, so native Gemini/Bedrock/Titan/TGI requests reserved 0 in
    // `completion_tokens` mode and could oversubscribe the budget. The nested
    // provider containers must size the reservation.
    let cases: [(&str, serde_json::Value, u64); 4] = [
        (
            "gemini generationConfig.maxOutputTokens",
            json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}], "generationConfig": {"maxOutputTokens": 4096}}),
            4096,
        ),
        (
            "bedrock inferenceConfig.maxTokens",
            json!({"messages": [{"role": "user", "content": "hi"}], "inferenceConfig": {"maxTokens": 2048}}),
            2048,
        ),
        (
            "titan textGenerationConfig.maxTokenCount",
            json!({"inputText": "hi", "textGenerationConfig": {"maxTokenCount": 1024}}),
            1024,
        ),
        (
            "tgi parameters.max_new_tokens",
            json!({"inputs": "hi", "parameters": {"max_new_tokens": 512}}),
            512,
        ),
    ];

    for (label, body, want) in cases {
        let plugin = AiRateLimiter::new(
            &json!({
                "token_limit": 100_000,
                "window_seconds": 60,
                "count_mode": "completion_tokens",
                "limit_by": "ip"
            }),
            PluginHttpClient::default(),
        )
        .unwrap();
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            serde_json::to_string(&body).unwrap(),
        );
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(
            reserved_tokens(&ctx),
            want,
            "{label}: nested provider output cap must size the completion reservation"
        );
    }
}

#[tokio::test]
async fn prompt_mode_counts_text_document_source_but_skips_binary() {
    // Codex P2: `source` was a blanket skip, dropping the prose of an Anthropic
    // TEXT document block (`source:{type:"text",...,data:"<prose>"}`) — real input
    // the provider bills. A BINARY image/PDF source must still be skipped so a
    // base64 blob can't inflate the estimate.
    let text_doc = "x".repeat(4000); // ~1000 tokens at chars/4
    let plugin_text = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 60, "count_mode": "prompt_tokens", "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx_text = create_test_context();
    ctx_text.method = "POST".to_string();
    ctx_text
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx_text.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": text_doc}}
            ]}]
        }))
        .unwrap(),
    );
    let mut h_text = HashMap::new();
    assert_continue(plugin_text.before_proxy(&mut ctx_text, &mut h_text).await);
    assert!(
        reserved_tokens(&ctx_text) >= 1000,
        "text-document source prose must be counted (got {})",
        reserved_tokens(&ctx_text)
    );

    let big_b64 = "A".repeat(4000);
    let plugin_bin = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 60, "count_mode": "prompt_tokens", "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx_bin = create_test_context();
    ctx_bin.method = "POST".to_string();
    ctx_bin
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx_bin.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": big_b64}}
            ]}]
        }))
        .unwrap(),
    );
    let mut h_bin = HashMap::new();
    assert_continue(plugin_bin.before_proxy(&mut ctx_bin, &mut h_bin).await);
    assert!(
        reserved_tokens(&ctx_bin) < 100,
        "binary image source must not be counted as prompt text (got {})",
        reserved_tokens(&ctx_bin)
    );

    // A base64 source that merely declares a `text/*` media type is still encoded
    // bytes, not prose — it must be skipped (counting it would charge the inflated
    // base64 payload as prompt text). Only an explicit `type:"text"` source counts.
    let big_b64_text = "A".repeat(4000);
    let plugin_b64 = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 60, "count_mode": "prompt_tokens", "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx_b64 = create_test_context();
    ctx_b64.method = "POST".to_string();
    ctx_b64
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx_b64.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({
            "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": big_b64_text}}
            ]}]
        }))
        .unwrap(),
    );
    let mut h_b64 = HashMap::new();
    assert_continue(plugin_b64.before_proxy(&mut ctx_b64, &mut h_b64).await);
    assert!(
        reserved_tokens(&ctx_b64) < 100,
        "a base64 source with a text/* media type must NOT be counted (got {})",
        reserved_tokens(&ctx_b64)
    );
}

#[tokio::test]
async fn non_llm_json_post_is_not_treated_as_ai_request() {
    // Codex P2: any parseable JSON POST was marked an AI request, so on a shared
    // proxy an ordinary non-LLM payload was subjected to `on_unmetered_response`
    // (502 under `reject`). Only LLM-shaped bodies should carry the marker.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({"order_id": 42, "items": ["a", "b"]})).unwrap(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        reserved_tokens(&ctx),
        0,
        "non-LLM JSON must not reserve tokens"
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "non-LLM JSON must not be marked as an AI request"
    );

    // A usage-less 2xx for the non-AI request must NOT be turned into a 502.
    let body = serde_json::to_vec(&json!({"ok": true})).unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
    );

    // A bare generic `message` (no `model`) is NOT an LLM request — the exact
    // common shape that must not be turned into a 502 on a shared proxy.
    let mut msg_ctx = create_test_context();
    msg_ctx.method = "POST".to_string();
    msg_ctx
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    msg_ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({"message": "contact me"})).unwrap(),
    );
    let mut msg_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut msg_ctx, &mut msg_headers).await);
    assert!(
        !has_scoped_meta(&msg_ctx, "ai_ratelimit_request"),
        "a bare `message` without `model` must not be marked as an AI request"
    );

    // But the same generic field WITH a `model` (Cohere v2) IS an AI request.
    let mut cohere_ctx = create_test_context();
    cohere_ctx.method = "POST".to_string();
    cohere_ctx
        .headers
        .insert("content-type".to_string(), "application/json".to_string());
    cohere_ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({"model": "command-r", "message": "hi"})).unwrap(),
    );
    let mut cohere_headers = HashMap::new();
    assert_continue(
        plugin
            .before_proxy(&mut cohere_ctx, &mut cohere_headers)
            .await,
    );
    assert!(
        has_scoped_meta(&cohere_ctx, "ai_ratelimit_request"),
        "a `message` corroborated by `model` must be marked as an AI request"
    );

    // Contrast: an LLM-shaped request with a usage-less 2xx IS rejected.
    let mut ai_ctx = ai_request_ctx(50, "real prompt");
    let mut ai_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ai_ctx, &mut ai_headers).await);
    assert!(
        has_scoped_meta(&ai_ctx, "ai_ratelimit_request"),
        "an LLM-shaped request must be marked as an AI request"
    );
    let ai_body = serde_json::to_vec(&json!({"id": "x", "object": "thing"})).unwrap();
    assert_reject(
        plugin
            .on_response_body(&mut ai_ctx, 200, &mut json_headers(), &ai_body)
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn completion_request_without_a_prompt_is_treated_as_ai() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    for (body, ai) in [
        (json!({"input_prefix": "a", "input_suffix": "b"}), true),
        (json!({"model": "m", "suffix": "b"}), true),
        (json!({"suffix": "b", "template": "t"}), false),
    ] {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata
            .insert("request_body".to_string(), body.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
        assert_eq!(has_scoped_meta(&ctx, "ai_ratelimit_request"), ai, "{body}");
    }
}

#[tokio::test]
async fn responses_request_without_input_is_treated_as_ai() {
    // Codex P2: an OpenAI Responses request can be driven by `instructions` or
    // `previous_response_id` with no `input` field — a shape `ai_request_guard`
    // already accepts (`looks_like_responses`). The limiter must recognize it so
    // the reservation + `on_unmetered_response` policy still apply.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    for body in [
        json!({"model": "gpt-4o", "instructions": "be terse"}),
        json!({"model": "gpt-4o", "previous_response_id": "resp_123"}),
        json!({"previous_response_id": "resp_123"}), // strong marker on its own
    ] {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            serde_json::to_string(&body).unwrap(),
        );
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            has_scoped_meta(&ctx, "ai_ratelimit_request"),
            "Responses-without-input must be marked as an AI request: {body}"
        );
    }

    // A bare generic `instructions` without `model` is NOT an AI request (it
    // could be any non-LLM JSON), so it stays exempt from the unmetered policy.
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&json!({"instructions": "assemble the widget"})).unwrap(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "bare `instructions` without `model` must not be marked as an AI request"
    );
}

#[test]
fn compressed_request_is_not_pre_buffered() {
    // Codex P2: `before_proxy` forces `reserved_tokens = 0` for a compressed body
    // (it can't be estimated before decompression), so requesting full request
    // buffering for it just wastes memory/latency. This withdraws only THIS
    // plugin's buffering request; a co-located plugin can still force buffering.
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "uncompressed JSON POST should be buffered"
    );

    ctx.headers
        .insert("content-encoding".to_string(), "gzip".to_string());
    assert!(
        !plugin.should_buffer_request_body(&ctx),
        "compressed JSON POST must not be pre-buffered by ai_rate_limiter"
    );

    ctx.headers
        .insert("content-encoding".to_string(), "identity".to_string());
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "an `identity` content-encoding is not compressed and must still buffer"
    );
}

#[tokio::test]
async fn federation_usageless_response_kept_when_guard_rejects() {
    // Codex P2: with `ai_rate_limiter` priority-overridden before `ai_federation`
    // it pre-reserves for the federated call. A federation 2xx WITHOUT usage that
    // a response-body guardrail later rejects re-runs after_proxy with the 5xx
    // rejection status; reconciling against that 5xx would release the reservation
    // for a provider call that already consumed tokens (a paid call made free).
    // Reconciliation must use the ORIGINAL federation status (`ai_federation_status`)
    // and keep the reservation via the default `charge_estimate` policy.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(300, "federated prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "request should reserve estimated tokens");

    // ai_federation served a 2xx but reported NO usage; it recorded the provider
    // and the original synthetic status, but no `ai_total_tokens`.
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "primary".to_string());
    ctx.metadata
        .insert("ai_federation_status".to_string(), "200".to_string());

    // A response-body guardrail rejected the synthetic body: after_proxy re-runs
    // in rejection context with the 5xx status.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 502, &mut response_headers)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "a usage-less federation 2xx that is later guard-rejected must KEEP its \
         reservation, not be released by the rejection status"
    );
}

// ─── Azure OpenAI "On Your Data" role_information accounting ───────────────────
//
// Azure's "On Your Data" / extensions API attaches a per-data-source system
// instruction (`data_sources[].parameters.role_information`, or the legacy
// camelCase `dataSources[].parameters.roleInformation`). That text is sent to the
// model and billed as input. The whole-body walk counts string values and member
// names once alongside `messages` (no separate add path — that would double-count).
// These tests drive the public `before_proxy` surface in `prompt_tokens` mode and
// compare a same-shape baseline (empty instruction key) against the filled
// instruction so the reserved delta equals the instruction text.

/// A minimal Azure chat-completions request used by the delta comparisons below.
fn azure_base_messages() -> serde_json::Value {
    json!({
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "abcd"}]
    })
}

/// A 32-character instruction keeps token deltas exact under `div_ceil(4)`
/// regardless of the baseline's remainder.
const AZURE_INSTRUCTION_32: &str = "0123456789abcdef0123456789abcdef";

/// Reserved prompt-token estimate for `body` under a `prompt_tokens`-mode limiter
/// with a budget far above any test request, so the reservation always succeeds
/// and `ai_ratelimit_reserved_tokens` is written. A fresh limiter per call keeps
/// each estimate isolated from sliding-window accumulation.
async fn azure_reserved(body: serde_json::Value) -> u64 {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body).unwrap(),
    );

    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    reserved_tokens(&ctx)
}

#[tokio::test]
async fn prompt_estimate_counts_azure_on_your_data_role_information() {
    // Current chat-completions data plane: snake_case `data_sources` /
    // `role_information`. Baseline already carries an empty instruction key so
    // the delta isolates the instruction text (endpoint/index/key strings and
    // the member name cancel out).
    let instruction = AZURE_INSTRUCTION_32;
    let mut baseline = azure_base_messages();
    baseline["data_sources"] = json!([{
        "type": "azure_search",
        "parameters": {
            "endpoint": "https://example.search.windows.net",
            "index_name": "contoso-products-index-name-not-prompt-input",
            "authentication": {"type": "api_key", "key": "super-secret-key-not-prompt-input"},
            "role_information": ""
        }
    }]);
    let reserved_base = azure_reserved(baseline.clone()).await;

    let mut with = baseline;
    with["data_sources"][0]["parameters"]["role_information"] = json!(instruction);
    let reserved_with = azure_reserved(with).await;

    let instruction_tokens = (instruction.chars().count() as u64).div_ceil(4);
    assert!(
        reserved_with > reserved_base,
        "role_information instruction must be counted in the prompt estimate"
    );
    assert_eq!(
        reserved_with - reserved_base,
        instruction_tokens,
        "role_information must be counted once; delta isolates the instruction text"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_azure_extensions_api_role_information_camelcase() {
    // The original extensions API used camelCase for BOTH the outer array
    // (`dataSources`) and the inner field (`roleInformation`); both casings must be
    // recognized by the whole-body walk.
    let instruction = AZURE_INSTRUCTION_32;
    let mut baseline = azure_base_messages();
    baseline["dataSources"] = json!([{
        "type": "AzureCognitiveSearch",
        "parameters": {
            "endpoint": "https://example.search.windows.net",
            "indexName": "contoso-index",
            "roleInformation": ""
        }
    }]);
    let reserved_base = azure_reserved(baseline.clone()).await;

    let mut with = baseline;
    with["dataSources"][0]["parameters"]["roleInformation"] = json!(instruction);
    let reserved_with = azure_reserved(with).await;

    let instruction_tokens = (instruction.chars().count() as u64).div_ceil(4);
    assert!(reserved_with > reserved_base);
    assert_eq!(reserved_with - reserved_base, instruction_tokens);
}

#[tokio::test]
async fn prompt_estimate_does_not_short_circuit_on_empty_role_information() {
    // Distinct Azure role-information casings are distinct JSON keys, so an empty
    // `role_information` decoy cannot hide a real `roleInformation` sibling under
    // the whole-body walk (each string value / member name is visited independently).
    let instruction = AZURE_INSTRUCTION_32;
    let mut baseline = azure_base_messages();
    baseline["data_sources"] = json!([{
        "type": "azure_search",
        "parameters": {
            "role_information": "",
            "roleInformation": ""
        }
    }]);
    let reserved_base = azure_reserved(baseline.clone()).await;

    let mut with = baseline;
    with["data_sources"][0]["parameters"]["roleInformation"] = json!(instruction);
    let reserved_with = azure_reserved(with).await;

    let instruction_tokens = (instruction.chars().count() as u64).div_ceil(4);
    assert!(instruction_tokens > 0);
    assert_eq!(
        reserved_with - reserved_base,
        instruction_tokens,
        "an empty role_information decoy must not hide a real roleInformation sibling"
    );
}

#[tokio::test]
async fn prompt_estimate_counts_whitespace_role_information_without_hiding_sibling() {
    // Whitespace is literal prompt input (sent and billed), so a whitespace-only
    // value is counted as its characters rather than trimmed away — and, like the
    // empty-string case, it must not hide a real sibling in the other casing.
    let whitespace = "   "; // 3 chars: neither None nor empty.
    let instruction = AZURE_INSTRUCTION_32;
    let mut baseline = azure_base_messages();
    baseline["data_sources"] = json!([{
        "type": "azure_search",
        "parameters": {
            "role_information": whitespace,
            "roleInformation": ""
        }
    }]);
    let reserved_base = azure_reserved(baseline.clone()).await;

    let mut with = baseline;
    with["data_sources"][0]["parameters"]["roleInformation"] = json!(instruction);
    let reserved_with = azure_reserved(with).await;

    let added_chars = instruction.chars().count() as u64;
    assert!(
        reserved_with > reserved_base,
        "the real instruction must be counted alongside a whitespace decoy"
    );
    assert_eq!(reserved_with - reserved_base, added_chars.div_ceil(4));
}

#[tokio::test]
async fn prompt_estimate_counts_role_information_on_non_first_data_source() {
    // The instruction can live on any data source, not just the first; the
    // whole-body walk enumerates every entry in the array.
    let instruction = AZURE_INSTRUCTION_32;
    let mut baseline = azure_base_messages();
    baseline["data_sources"] = json!([
        {
            "type": "azure_search",
            "parameters": {"endpoint": "https://a.search.windows.net", "index_name": "first"}
        },
        {
            "type": "azure_search",
            "parameters": {
                "endpoint": "https://b.search.windows.net",
                "index_name": "second",
                "role_information": ""
            }
        }
    ]);
    let reserved_base = azure_reserved(baseline.clone()).await;

    let mut with = baseline;
    with["data_sources"][1]["parameters"]["role_information"] = json!(instruction);
    let reserved_with = azure_reserved(with).await;

    let instruction_tokens = (instruction.chars().count() as u64).div_ceil(4);
    assert!(
        reserved_with > reserved_base,
        "role_information on a non-first data source must be counted"
    );
    assert_eq!(reserved_with - reserved_base, instruction_tokens);
}

#[tokio::test]
async fn prompt_estimate_counts_inputs_prompt_with_role_information() {
    // TGI/HuggingFace `inputs` and Azure `role_information` are both string values
    // under the whole-body walk. Adding role_information must not drop or replace
    // the `inputs` prompt — both contribute, and neither is double-counted.
    let inputs = "a".repeat(400);
    let instruction = "Be terse.";

    let mut body = json!({ "inputs": inputs });
    let reserved_inputs_only = azure_reserved(body.clone()).await;
    assert!(
        reserved_inputs_only > 0,
        "the `inputs` prompt must be counted by the whole-body walk"
    );

    body["data_sources"] = json!([{
        "type": "azure_search",
        "parameters": { "role_information": instruction }
    }]);
    let reserved_with_role = azure_reserved(body).await;

    assert!(
        reserved_with_role >= reserved_inputs_only,
        "role_information must not drop the `inputs` prompt \
         (got {reserved_with_role}, inputs-only was {reserved_inputs_only})"
    );
}

// ─── #2261: exposed headers reflect post-reconcile bucket state ─────────

/// Drive the real production ordering for a successful buffered metered response:
/// `before_proxy` (reserve + admission metadata) → `after_proxy` (copy headers) →
/// `on_response_body` (reconcile actual usage + refresh client-visible headers).
async fn run_expose_header_lifecycle(
    plugin: &AiRateLimiter,
    max_tokens: u64,
    prompt: &str,
    actual_prompt: u64,
    actual_completion: u64,
) -> (RequestContext, HashMap<String, String>, u64) {
    let mut ctx = ai_request_ctx(max_tokens, prompt);
    let mut request_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut request_headers).await);

    let reserved = reserved_tokens(&ctx);
    assert!(
        reserved > 0,
        "lifecycle fixture must take a pre-request reservation"
    );
    let admission_usage = scoped_meta(&ctx, "ai_ratelimit_usage")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    assert_eq!(
        admission_usage, reserved,
        "admission metadata usage must equal the reservation estimate"
    );

    // The production hook only parses buffered JSON responses when the upstream
    // response declares a JSON-compatible media type. Keep this lifecycle fixture
    // faithful to a real OpenAI-style response so reconciliation sees `usage`.
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    let reserved_str = reserved.to_string();
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some(reserved_str.as_str()),
        "after_proxy must initially expose the admission estimate"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some(
            scoped_meta(&ctx, "ai_ratelimit_remaining")
                .unwrap()
                .as_str()
        )
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-limit")
            .map(String::as_str),
        Some("1000")
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-window")
            .map(String::as_str),
        Some("60")
    );

    let body = openai_response(actual_prompt, actual_completion);
    let actual_total = actual_prompt.saturating_add(actual_completion);
    assert_ne!(
        actual_total, reserved,
        "fixture must use actual usage different from the reservation estimate"
    );
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, &body)
            .await,
    );

    (ctx, response_headers, actual_total)
}

#[tokio::test]
async fn expose_headers_lifecycle_reflects_reconciled_usage_local() {
    // #2261: after_proxy copies admission estimate headers before on_response_body
    // reconciles. The final client-visible usage/remaining must describe the
    // bucket after actual provider usage lands — not the reservation snapshot.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let (ctx, response_headers, actual) =
        run_expose_header_lifecycle(&plugin, 200, "hello world", 4, 6).await;

    let actual_str = actual.to_string();
    let remaining_str = (1000 - actual).to_string();
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some(actual_str.as_str()),
        "final headers must expose reconciled usage, not the admission estimate"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some(remaining_str.as_str()),
        "final remaining must match the post-reconcile bucket"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-limit")
            .map(String::as_str),
        Some("1000"),
        "limit stays coherent across reconcile"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-window")
            .map(String::as_str),
        Some("60"),
        "window stays coherent across reconcile"
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_usage").map(String::as_str),
        Some(actual_str.as_str()),
        "metadata must refresh with the reconciled outcome"
    );
    assert_eq!(
        observed_usage(&plugin).await,
        actual,
        "internal window must charge actual usage after the lifecycle"
    );
}

#[tokio::test]
async fn expose_headers_lifecycle_reflects_reconciled_usage_redis_fallback() {
    // Redis-compatible path: sync_mode=redis with an unreachable broker falls
    // back to the local window. AdjustUsage still returns post-reconcile
    // usage/remaining, and the same before_proxy → after_proxy → on_response_body
    // ordering must refresh client-visible headers.
    //
    // GHSA-87rq-v4hx-8rcq: per-process fallback is now an explicit opt-in
    // (`redis_failure_policy: "local_fallback"`); the default refuses instead.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:1/0",
            "redis_failure_policy": "local_fallback",
            "redis_connect_timeout_seconds": 1,
            "redis_health_check_interval_seconds": 60,
            "redis_key_prefix": "ferrum:ai_rate_limiter:issue2261"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let (_ctx, response_headers, actual) =
        run_expose_header_lifecycle(&plugin, 180, "redis fallback prompt", 5, 5).await;

    let actual_str = actual.to_string();
    let remaining_str = (1000 - actual).to_string();
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some(actual_str.as_str()),
        "Redis-fallback lifecycle must expose reconciled usage on the final headers"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some(remaining_str.as_str())
    );
    assert_eq!(observed_usage(&plugin).await, actual);
}

#[tokio::test]
async fn expose_headers_lifecycle_positive_delta_charges_extra() {
    // Actual usage ABOVE the reservation (positive delta) must raise both the
    // internal window and the final exposed usage/remaining.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // completion_tokens mode reserves only max_tokens (50). Actual completion=80.
    let (ctx, response_headers, _actual) =
        run_expose_header_lifecycle(&plugin, 50, "short", 10, 80).await;
    assert_eq!(reserved_tokens(&ctx), 50);
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some("80")
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some("920")
    );
    assert_eq!(observed_usage(&plugin).await, 80);
}

#[tokio::test]
async fn expose_headers_non_2xx_release_refreshes_remaining() {
    // Non-2xx releases the reservation in after_proxy (status-only; must not
    // depend on collecting a body this plugin no longer pins). Final
    // usage/remaining must show the released bucket (zero charged). A later
    // on_response_body pass is an idempotent no-op that keeps those headers.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(100, "will fail");
    let mut request_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut request_headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0);

    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some("0"),
        "after_proxy non-2xx release must refresh usage to the post-release bucket"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some("1000"),
        "after_proxy non-2xx release must refresh remaining to the full budget"
    );
    assert_eq!(observed_usage(&plugin).await, 0);

    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                500,
                &mut response_headers,
                br#"{"error":"upstream"}"#,
            )
            .await,
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some("0"),
        "idempotent body pass must keep the post-release usage header"
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-remaining")
            .map(String::as_str),
        Some("1000")
    );
    assert_eq!(observed_usage(&plugin).await, 0);
}

// ── Fail-closed usage reconciliation (GHSA-87rq-v4hx-8rcq) ────────────────
//
// Admission reserves an *estimate*; the authoritative charge is the actual
// provider token count applied after the response. If centralized enforcement
// disappears between the two, terminal accounting falls back to local state.
// The buffered response still refuses with the generic 503 under `fail_closed`;
// committed streams and federated responses cannot be replaced but must still be
// charged.
//
// These drive the production failover seam — a real Redis-backed limiter
// pointed at an endpoint that is never listening — not a hand-built
// `RateLimitOutcome`.

/// Redis-mode config whose endpoint is never listening, so every centralized
/// operation fails and the configured `redis_failure_policy` decides.
fn unreachable_redis_ai_config(failure_policy: Option<&str>) -> serde_json::Value {
    let mut config = json!({
        "token_limit": 1000,
        "window_seconds": 60,
        "limit_by": "ip",
        "expose_headers": true,
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_connect_timeout_seconds": 1,
        // Long enough that no background recovery dial happens during a test.
        "redis_health_check_interval_seconds": 3600,
        "redis_key_prefix": "ferrum:ai_rate_limiter:ghsa87rq"
    });
    if let (Some(object), Some(policy)) = (config.as_object_mut(), failure_policy) {
        object.insert("redis_failure_policy".to_string(), json!(policy));
    }
    config
}

/// A context shaped like one admitted while the centralized store was still
/// healthy: a Redis-mode reservation (window index, no local reservation id) of
/// `reserved` tokens on a request `before_proxy` identified as an AI call.
///
/// Seeded rather than produced by `before_proxy` because the scenario under test
/// is Redis dying *after* admission — a `fail_closed` plugin whose store is
/// already unreachable refuses at admission and never reaches reconciliation at
/// all (see `fail_closed_admission_refuses_when_enforcement_is_unavailable`).
fn reconcilable_ai_ctx(plugin: &AiRateLimiter, reserved: u64) -> RequestContext {
    let mut ctx = ai_request_ctx(200, "hello reconcile");
    // Reservation state is instance-scoped, so the fixture must seed THIS
    // limiter's keys — a shared key would no longer be read at all.
    ctx.metadata.insert(
        plugin.metadata_key_for_test("ai_ratelimit_reserved_tokens"),
        reserved.to_string(),
    );
    ctx.metadata.insert(
        plugin.metadata_key_for_test("ai_ratelimit_reserved_window_index"),
        "42".to_string(),
    );
    ctx.metadata.insert(
        plugin.metadata_key_for_test("ai_ratelimit_request"),
        "true".to_string(),
    );
    ctx
}

/// Mark a context as carrying a federated provider response of `status` that
/// reported `tokens` total tokens.
fn mark_federated(ctx: &mut RequestContext, status: &str, tokens: &str) {
    ctx.metadata
        .insert("ai_federation_provider".to_string(), "openai".to_string());
    ctx.metadata
        .insert("ai_federation_status".to_string(), status.to_string());
    ctx.metadata
        .insert("ai_total_tokens".to_string(), tokens.to_string());
}

/// Assert a refusal is the generic enforcement-unavailable 503: no rate-limit
/// headers (this gateway has no authoritative counter to advertise) and no
/// endpoint, key, or credential disclosure in the body.
fn assert_generic_enforcement_unavailable(result: PluginResult) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            // A 503, not a 429: the caller is not over budget — the budget
            // cannot be evaluated at all.
            assert_eq!(status_code, 503);
            assert!(
                body.contains("temporarily unavailable"),
                "unexpected refusal body: {body}"
            );
            let lowered = body.to_ascii_lowercase();
            for secret in ["redis", "127.0.0.1", "ghsa87rq", "ferrum", "cluster"] {
                assert!(
                    !lowered.contains(secret),
                    "refusal must not disclose enforcement internals ({secret}): {body}"
                );
            }
            assert!(
                headers.is_empty(),
                "a fail-closed refusal must advertise no rate-limit headers: {headers:?}"
            );
        }
        other => panic!("expected a fail-closed refusal, got {other:?}"),
    }
}

/// The premise of the reconciliation tests: while centralized enforcement is
/// unavailable, admission itself refuses under the default policy.
#[tokio::test]
async fn fail_closed_admission_refuses_when_enforcement_is_unavailable() {
    let config = unreachable_redis_ai_config(None);
    let plugin = AiRateLimiter::new(&config, PluginHttpClient::default()).unwrap();

    let mut ctx = ai_request_ctx(200, "hello admission");
    let mut request_headers = HashMap::new();
    let admission = plugin.before_proxy(&mut ctx, &mut request_headers).await;
    assert_generic_enforcement_unavailable(admission);
}

/// Every `503` that the client receives for unavailable enforcement, at
/// admission or for a buffered response, counts once in
/// `ferrum_rate_limit_enforcement_unavailable_total`.
#[tokio::test]
async fn unavailable_enforcement_refusals_increment_their_own_metric() {
    use ferrum_edge::_test_support::ai_rate_limiter_with_metrics_registry_for_test;
    use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;

    // Only this plugin owns the registry, so no concurrent test can change the
    // counts.
    let registry = Arc::new(MetricsRegistry::new());
    let plugin = ai_rate_limiter_with_metrics_registry_for_test(
        &unreachable_redis_ai_config(None),
        Arc::clone(&registry),
    )
    .unwrap();
    let unavailable = || {
        registry
            .rate_limit_unavailable_denials
            .load(Ordering::Relaxed)
    };

    let mut admitted = ai_request_ctx(200, "hello metric");
    assert_generic_enforcement_unavailable(
        plugin
            .before_proxy(&mut admitted, &mut HashMap::new())
            .await,
    );
    assert_eq!(unavailable(), 1);

    let mut buffered = reconcilable_ai_ctx(&plugin, 120);
    assert_generic_enforcement_unavailable(
        plugin
            .on_response_body(
                &mut buffered,
                200,
                &mut json_headers(),
                &openai_response(40, 60),
            )
            .await,
    );
    assert_eq!(unavailable(), 2);
    assert_eq!(registry.rate_limit_exceeded.load(Ordering::Relaxed), 0);
}

/// The proxy keeps a federated provider response when the limiter refuses it
/// after the fact, so the client receives no `503` and none may be counted. The
/// usage is still charged locally.
#[tokio::test]
async fn delivered_federated_response_is_not_counted_as_a_refusal() {
    use ferrum_edge::_test_support::{
        ai_rate_limiter_with_metrics_registry_for_test, finalize_synthetic_response_for_test,
    };
    use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;

    let registry = Arc::new(MetricsRegistry::new());
    let plugin = Arc::new(
        ai_rate_limiter_with_metrics_registry_for_test(
            &unreachable_redis_ai_config(None),
            Arc::clone(&registry),
        )
        .unwrap(),
    );
    let mut ctx = reconcilable_ai_ctx(&plugin, 120);
    mark_federated(&mut ctx, "200", "100");

    let provider_body = bytes::Bytes::from(openai_response(40, 60));
    let mut status = 200;
    let mut headers = json_headers();
    let mut body = provider_body.clone();
    let plugins: [Arc<dyn Plugin>; 1] = [plugin];
    finalize_synthetic_response_for_test(&plugins, &mut ctx, &mut status, &mut headers, &mut body)
        .await;

    assert_eq!(status, 200);
    assert_eq!(body, provider_body);
    assert_eq!(
        registry
            .ai_rate_limit_local_accounting_tokens
            .load(Ordering::Relaxed),
        100,
        "the finalizer must have reconciled the federated usage"
    );
    assert_eq!(
        registry
            .rate_limit_unavailable_denials
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn redis_unavailable_stream_reconcile_charges_local_window_and_finalizes_reservation() {
    let plugin = Arc::new(
        AiRateLimiter::new(
            &unreachable_redis_ai_config(None),
            PluginHttpClient::default(),
        )
        .unwrap(),
    );
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();
    let before = registry
        .ai_rate_limit_local_accounting_tokens
        .load(Ordering::Relaxed);
    let frame = sse_frame(json!({
        "choices": [],
        "usage": {"prompt_tokens": 40, "completion_tokens": 60, "total_tokens": 100}
    }));

    // The first admission reserved nothing. The second reserved on Redis,
    // so neither may subtract a remote estimate from the local window.
    for (reserved, expected_usage) in [(0, "100"), (120, "200")] {
        let mut ctx = reconcilable_ai_ctx(&plugin, reserved);
        if reserved == 0 {
            ctx.metadata
                .remove(&plugin.metadata_key_for_test("ai_ratelimit_reserved_window_index"));
        }
        let (forwarded, inspected) = drive_stream(
            &plugin,
            &mut ctx,
            200,
            "text/event-stream",
            &[&frame],
            BodyOutcome::success(frame.len() as u64),
        )
        .await;
        assert!(inspected);
        assert_eq!(forwarded, frame);
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_usage").map(String::as_str),
            Some(expected_usage)
        );
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_locally_accounted").map(String::as_str),
            Some("true")
        );
        // The marker is for operators, so log sinks must print its value.
        assert!(
            !ferrum_edge::plugins::utils::metadata_redaction::metadata_value_is_redacted_with(
                &plugin.metadata_key_for_test("ai_ratelimit_locally_accounted"),
                &[],
                &[],
            )
        );
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_reservation_reconciled").map(String::as_str),
            Some("true")
        );

        // A later release must not undo the terminal charge.
        let mut headers = json_headers();
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 500, &mut headers, b"{}")
                .await,
        );
    }
    assert!(
        registry
            .ai_rate_limit_local_accounting_tokens
            .load(Ordering::Relaxed)
            >= before + 200
    );
    let rendered = registry.render();
    assert!(rendered.contains("# TYPE ferrum_ai_rate_limit_local_accounting_tokens_total counter"));
    assert!(rendered.contains("# TYPE ferrum_ai_rate_limit_unaccounted_tokens_total counter"));
    let mut next = ai_request_ctx(200, "next request");
    let admission = plugin.before_proxy(&mut next, &mut HashMap::new()).await;
    assert_generic_enforcement_unavailable(admission);
}

/// Ordinary buffered response path: local accounting does not relax the
/// existing fail-closed response contract when Redis cannot be charged.
#[tokio::test]
async fn fail_closed_reconcile_refuses_uncharged_successful_response() {
    let config = unreachable_redis_ai_config(None);
    let plugin = AiRateLimiter::new(&config, PluginHttpClient::default()).unwrap();

    let mut ctx = reconcilable_ai_ctx(&plugin, 120);
    let mut response_headers = json_headers();
    let body = openai_response(40, 60);
    let reconciled = plugin
        .on_response_body(&mut ctx, 200, &mut response_headers, &body)
        .await;
    assert_generic_enforcement_unavailable(reconciled);
    assert!(
        !response_headers.contains_key("x-ai-ratelimit-usage"),
        "no telemetry may be published for a budget nothing could evaluate"
    );
}

/// Federation/after-proxy reconciliation observes actual usage too, so the hook
/// refuses on the same terms. The proxy then keeps the provider response, see
/// `delivered_federated_response_is_not_counted_as_a_refusal`.
#[tokio::test]
async fn fail_closed_reconcile_refuses_uncharged_federated_response() {
    let config = unreachable_redis_ai_config(None);
    let plugin = AiRateLimiter::new(&config, PluginHttpClient::default()).unwrap();

    let mut ctx = reconcilable_ai_ctx(&plugin, 120);
    mark_federated(&mut ctx, "200", "100");

    let mut response_headers = json_headers();
    let reconciled = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_generic_enforcement_unavailable(reconciled);
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_reservation_reconciled").map(String::as_str),
        Some("true")
    );
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 503, &mut response_headers)
            .await,
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_usage").map(String::as_str),
        Some("100"),
        "replaying the federated reject hooks must not charge twice"
    );
}

/// Safe-release semantics are preserved: when the response is already non-2xx,
/// a failed charge or release can only over-count this consumer's own budget, so
/// the error response stands rather than being swapped for a 503.
#[tokio::test]
async fn fail_closed_reconcile_keeps_an_already_failed_response() {
    let config = unreachable_redis_ai_config(None);
    let plugin = AiRateLimiter::new(&config, PluginHttpClient::default()).unwrap();

    let mut ctx = reconcilable_ai_ctx(&plugin, 120);
    mark_federated(&mut ctx, "500", "100");

    let mut response_headers = json_headers();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );
}

/// The documented escape hatch still works — and only when asked for:
/// `local_fallback` reconciles the actual usage on per-process state instead of
/// refusing. The reservation lived on Redis, so the now-active local window is
/// charged the FULL actual usage rather than the relative delta.
#[tokio::test]
async fn local_fallback_reconcile_charges_local_state_instead_of_refusing() {
    let config = unreachable_redis_ai_config(Some("local_fallback"));
    let plugin = AiRateLimiter::new(&config, PluginHttpClient::default()).unwrap();

    let mut ctx = reconcilable_ai_ctx(&plugin, 120);
    let mut response_headers = json_headers();
    let body = openai_response(40, 60);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, &body)
            .await,
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-usage")
            .map(String::as_str),
        Some("100"),
        "local_fallback must reconcile actual usage on per-process state"
    );
}

// ─── GHSA-8f27-23x9-f825: HTTP-only protocol contract ────────────────────

/// Framed native-gRPC and gRPC-Web request bodies must never be buffered,
/// classified as a JSON AI request, or given a token reservation. Native gRPC
/// cannot reach these hooks at all under the HTTP-only protocol view; gRPC-Web
/// does ride the HTTP view, so the request-side screen is what keeps a
/// length-prefixed frame from being mistaken for a bare JSON AI document.
#[tokio::test]
async fn framed_grpc_requests_are_never_ai_candidates_or_reserved() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 1000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();

    // Unary, client/server/bidi-streaming (multiple concatenated frames),
    // compressed-message flag, and malformed/truncated framing — none of them
    // may produce a protected state.
    let cases: &[(&str, &str)] = &[
        // Unary frame whose payload happens to be an OpenAI-shaped AI request.
        (
            "application/grpc",
            "\u{0}\u{0}\u{0}\u{0}\u{2a}{\"model\":\"gpt-4o\",\"messages\":[],\"max_tokens\":500}",
        ),
        (
            "application/grpc+proto",
            "\u{0}\u{0}\u{0}\u{0}\u{6}\u{a}\u{4}chat",
        ),
        // `+json` variants satisfy the ordinary JSON content-type screen.
        (
            "application/grpc+json",
            "\u{0}\u{0}\u{0}\u{0}\u{2a}{\"model\":\"gpt-4o\",\"messages\":[],\"max_tokens\":500}",
        ),
        (
            "application/grpc-web+json",
            "\u{0}\u{0}\u{0}\u{0}\u{2a}{\"model\":\"gpt-4o\",\"messages\":[],\"max_tokens\":500}",
        ),
        ("application/grpc-web-text", "AAAAACp7Im1vZGVsIjoiZ3B0In0="),
        // Two concatenated frames (client-streaming shape).
        (
            "application/grpc+json",
            "\u{0}\u{0}\u{0}\u{0}\u{7}{\"a\":1}\u{0}\u{0}\u{0}\u{0}\u{7}{\"b\":1}",
        ),
        // Compressed-message flag set: payload is opaque to this plugin.
        ("application/grpc", "\u{1}\u{0}\u{0}\u{0}\u{8}\u{1f}\u{8b}"),
        // Malformed / truncated length prefix.
        ("application/grpc", "\u{0}\u{0}\u{0}"),
    ];

    for (content_type, body) in cases {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), (*content_type).to_string());
        ctx.metadata
            .insert("request_body".to_string(), (*body).to_string());

        // Native gRPC never reaches the HTTP view and is never buffered. A
        // gRPC-Web label is client-supplied, so its body IS buffered and its
        // bytes — a frame never parses as JSON — keep it out of scope
        // (ai_rate_limiter-MUSE-3).
        let grpc_web = content_type.starts_with("application/grpc-web");
        assert_eq!(
            plugin.should_buffer_request_body(&ctx),
            grpc_web,
            "only a gRPC-Web label is buffered for classification: {content_type}"
        );

        let mut headers = ctx.headers.clone();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            !has_scoped_meta(&ctx, "ai_ratelimit_request"),
            "framed body must not be classified as an AI request for {content_type}"
        );
        assert_eq!(
            reserved_tokens(&ctx),
            0,
            "framed body must not reserve tokens for {content_type}"
        );
        assert!(
            !has_scoped_meta(&ctx, "ai_ratelimit_reservation_id"),
            "framed body must not hold a reservation for {content_type}"
        );

        // The final-body hook is likewise inert: nothing was deferred, so it
        // must not retro-classify a framed body as an AI call.
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
        );
        assert!(!has_scoped_meta(&ctx, "ai_ratelimit_request"));
    }
}

/// A gRPC-Web framed response must not be parsed as a JSON usage document,
/// even when its media type ends in `+json` and its bytes happen to contain a
/// valid provider usage object. It is routed through the explicit
/// `on_unmetered_response` policy instead of being reconciled as if the
/// provider had reported usage.
#[tokio::test]
async fn framed_grpc_web_response_is_not_charged_as_json_usage() {
    // `observed_usage` reads `ai_ratelimit_usage` from metadata, which
    // `store_metadata` only writes when headers are exposed.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(120, "hello");
    let mut headers = ctx.headers.clone();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0, "an ordinary JSON AI POST must still reserve");

    // Body is byte-for-byte a valid OpenAI usage document; only the framed
    // content-type distinguishes it.
    let body = openai_response(400, 300);
    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web+json".to_string(),
    );
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, &body)
            .await,
    );
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_actual_tokens"),
        "a framed gRPC-Web body must never be reconciled as provider-reported usage"
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_unmetered_action").map(String::as_str),
        Some("charge_estimate"),
        "framed gRPC-Web must take the unmetered policy path, not JSON usage extract"
    );
    // Default `charge_estimate` keeps the reservation rather than charging 0
    // or the embedded OpenAI usage total (700).
    assert_eq!(observed_usage(&plugin).await, reserved);
}

/// The framed-response screen is content-type scoped: ordinary HTTP JSON and
/// SSE AI responses keep their existing reconciliation behavior.
#[tokio::test]
async fn ordinary_json_and_sse_responses_remain_eligible() {
    let json_plugin = AiRateLimiter::new(
        &json!({"token_limit": 10_000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(120, "hello");
    assert!(
        json_plugin.should_buffer_request_body(&ctx),
        "bare JSON AI POSTs must still be buffered"
    );
    let mut headers = ctx.headers.clone();
    assert_continue(json_plugin.before_proxy(&mut ctx, &mut headers).await);
    let mut response_headers = json_headers();
    let json_body = openai_response(400, 300);
    assert_continue(
        json_plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, &json_body)
            .await,
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("700"),
        "an ordinary JSON usage block must still be charged"
    );

    let sse_plugin = AiRateLimiter::new(
        &json!({"token_limit": 10_000, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut sse_ctx = ai_request_ctx(120, "hello");
    let mut sse_request_headers = sse_ctx.headers.clone();
    assert_continue(
        sse_plugin
            .before_proxy(&mut sse_ctx, &mut sse_request_headers)
            .await,
    );
    let sse_body =
        b"data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\ndata: [DONE]\n\n";
    let mut sse_response_headers = sse_headers();
    assert_continue(
        sse_plugin
            .on_response_body(&mut sse_ctx, 200, &mut sse_response_headers, sse_body)
            .await,
    );
    assert_eq!(
        scoped_meta(&sse_ctx, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("15"),
        "SSE usage extraction must be unchanged"
    );
}

// ─── GHSA-wh4p-pmxm-3784: composed instances reconcile independently ─────

fn local_limiter(token_limit: u64, count_mode: &str, limit_by: &str) -> AiRateLimiter {
    AiRateLimiter::new(
        &json!({
            "token_limit": token_limit,
            "window_seconds": 60,
            "count_mode": count_mode,
            "limit_by": limit_by,
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap()
}

/// Reserved estimate recorded by ONE specific instance.
fn instance_reserved(plugin: &AiRateLimiter, ctx: &RequestContext) -> u64 {
    ctx.metadata
        .get(&plugin.metadata_key_for_test("ai_ratelimit_reserved_tokens"))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
}

fn instance_released(plugin: &AiRateLimiter, ctx: &RequestContext) -> bool {
    ctx.metadata
        .contains_key(&plugin.metadata_key_for_test("ai_ratelimit_reservation_reconciled"))
}

#[tokio::test]
async fn two_local_instances_keep_separate_reservation_state() {
    // A per-consumer budget and a per-IP budget with different count modes and
    // therefore different estimates: the documented defense-in-depth pairing.
    let per_consumer = local_limiter(1_000_000, "total_tokens", "consumer");
    let per_ip = local_limiter(1_000_000, "completion_tokens", "ip");
    assert_ne!(
        per_consumer.instance_id_for_test(),
        per_ip.instance_id_for_test()
    );

    let mut ctx = ai_request_ctx(300, "a reasonably long prompt for estimation purposes");
    let mut headers = HashMap::new();
    assert_continue(per_consumer.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(per_ip.before_proxy(&mut ctx, &mut headers).await);

    let consumer_reserved = instance_reserved(&per_consumer, &ctx);
    let ip_reserved = instance_reserved(&per_ip, &ctx);
    assert!(consumer_reserved > 0 && ip_reserved > 0);
    assert_ne!(
        consumer_reserved, ip_reserved,
        "each instance must reserve its OWN estimate (total_tokens vs completion_tokens)"
    );
    assert_eq!(
        ip_reserved, 300,
        "completion_tokens mode reserves exactly the requested output cap"
    );

    // Each instance also owns a distinct local reservation id entry.
    assert!(
        ctx.metadata
            .contains_key(&per_consumer.metadata_key_for_test("ai_ratelimit_reservation_id"))
    );
    assert!(
        ctx.metadata
            .contains_key(&per_ip.metadata_key_for_test("ai_ratelimit_reservation_id"))
    );
}

#[tokio::test]
async fn out_of_order_reconciliation_charges_each_instance_its_own_actual_usage() {
    let first = local_limiter(1_000_000, "total_tokens", "consumer");
    let second = local_limiter(1_000_000, "completion_tokens", "ip");

    let mut ctx = ai_request_ctx(500, "prompt for out of order completion");
    let mut headers = HashMap::new();
    assert_continue(first.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(second.before_proxy(&mut ctx, &mut headers).await);

    // Response passes complete in REVERSE order relative to admission.
    let body = openai_response(40, 60);
    let mut response_headers = json_headers();
    assert_continue(
        second
            .on_response_body(&mut ctx, 200, &mut response_headers, &body)
            .await,
    );
    assert_continue(
        first
            .on_response_body(&mut ctx, 200, &mut response_headers, &body)
            .await,
    );

    // Each window holds exactly its own count mode's actual usage, never the
    // sibling's estimate.
    assert_eq!(observed_usage(&first).await, 100, "total_tokens instance");
    assert_eq!(
        observed_usage(&second).await,
        60,
        "completion_tokens instance"
    );
}

#[tokio::test]
async fn a_release_by_one_instance_does_not_suppress_its_sibling() {
    let first = local_limiter(1_000_000, "total_tokens", "consumer");
    let second = local_limiter(1_000_000, "total_tokens", "ip");

    let mut ctx = ai_request_ctx(200, "prompt whose backend fails");
    let mut headers = HashMap::new();
    assert_continue(first.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(second.before_proxy(&mut ctx, &mut headers).await);
    assert!(observed_usage(&first).await > 0);
    assert!(observed_usage(&second).await > 0);

    let mut response_headers = HashMap::new();
    assert_continue(
        first
            .after_proxy(&mut ctx, 502, &mut response_headers)
            .await,
    );
    assert!(instance_released(&first, &ctx));
    assert!(
        !instance_released(&second, &ctx),
        "the first instance's release marker must not be visible to the sibling"
    );
    assert_continue(
        second
            .after_proxy(&mut ctx, 502, &mut response_headers)
            .await,
    );
    assert!(instance_released(&second, &ctx));

    assert_eq!(observed_usage(&first).await, 0, "first budget released");
    assert_eq!(observed_usage(&second).await, 0, "second budget released");
}

#[tokio::test]
async fn a_repeated_release_pass_is_idempotent_per_instance() {
    let plugin = local_limiter(1_000_000, "total_tokens", "ip");
    let mut ctx = ai_request_ctx(200, "prompt whose backend fails");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(instance_reserved(&plugin, &ctx) > 0);

    // Three reachable release paths for one response: the status-only
    // `after_proxy` release, a buffered body pass, and a gateway-rejection
    // re-run of `after_proxy`.
    let mut response_headers = HashMap::new();
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 502, &mut response_headers)
            .await,
    );
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 502, &mut response_headers, b"")
            .await,
    );
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "the reservation must be released exactly once, never double-subtracted"
    );
}

#[tokio::test]
async fn mixed_backend_instances_do_not_share_a_reservation_backend() {
    // One local instance and one Redis-mode instance on the same request. The
    // Redis endpoint is unreachable, so admission fails closed for it — the
    // local instance must be entirely unaffected, and neither may read the
    // other's reservation markers.
    let local = local_limiter(1_000_000, "total_tokens", "ip");
    let centralized = AiRateLimiter::new(
        &unreachable_redis_ai_config(None),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(200, "mixed backend prompt");
    let mut headers = HashMap::new();
    assert_continue(local.before_proxy(&mut ctx, &mut headers).await);
    let local_reserved = instance_reserved(&local, &ctx);
    assert!(local_reserved > 0);

    assert_generic_enforcement_unavailable(centralized.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        instance_reserved(&centralized, &ctx),
        0,
        "a refused centralized admission must record no reservation"
    );
    assert_eq!(
        instance_reserved(&local, &ctx),
        local_reserved,
        "the centralized instance must not overwrite the local reservation"
    );
    assert!(
        !ctx.metadata
            .contains_key(&centralized.metadata_key_for_test("ai_ratelimit_reserved_window_index")),
        "no Redis window index may be recorded for a refused admission"
    );
}

#[tokio::test]
async fn exposed_header_metadata_is_instance_owned() {
    let small = local_limiter(1_000, "total_tokens", "ip");
    let large = local_limiter(9_000, "total_tokens", "consumer");

    let (mut ctx, mut headers) = budget_probe();
    assert_continue(small.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(large.before_proxy(&mut ctx, &mut headers).await);

    assert_eq!(
        ctx.metadata
            .get(&small.metadata_key_for_test("ai_ratelimit_limit"))
            .map(String::as_str),
        Some("1000")
    );
    assert_eq!(
        ctx.metadata
            .get(&large.metadata_key_for_test("ai_ratelimit_limit"))
            .map(String::as_str),
        Some("9000")
    );

    // The header NAMES collide by public contract (last writer in configured
    // order wins), but each instance publishes a self-consistent set rather
    // than an interleaving of two budgets.
    let mut response_headers = json_headers();
    assert_continue(
        small
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-limit")
            .map(String::as_str),
        Some("1000")
    );
    assert_continue(
        large
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    assert_eq!(
        response_headers
            .get("x-ai-ratelimit-limit")
            .map(String::as_str),
        Some("9000")
    );
}

// ─── GHSA-q2r2-6r7h-f69x / GHSA-rxj9-f483-g53f: streamed accounting ──────

use ferrum_edge::plugins::ResponseStreamAction;
use ferrum_edge::plugins::ai_rate_limiter::{
    active_stream_accounting_for_test, max_concurrent_stream_accounting_for_test,
};
use ferrum_edge::plugins::create_response_stream_inspector;
use ferrum_edge::proxy::deferred_log::BodyOutcome;

fn streaming_limiter(on_unmetered_response: &str) -> Arc<AiRateLimiter> {
    Arc::new(
        AiRateLimiter::new(
            &json!({
                "token_limit": 1_000_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "expose_headers": true,
                "on_unmetered_response": on_unmetered_response
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    )
}

/// Drive one streamed response through the SHARED inspector entry point that
/// every H1/H2, native H3, and cross-protocol dispatcher funnels through:
/// `create_response_stream_inspector` → per-chunk `on_chunk` → `on_end` →
/// `on_response_stream_terminated`. Returns the bytes forwarded downstream.
///
/// Protocol-specific body seams (H1 byte-chunk channel, H2/H3
/// `run_proxy_body_response_inspection`) are covered separately by the
/// `h1_h2_h3_gateway_streams_*` tests below.
async fn drive_stream(
    plugin: &Arc<AiRateLimiter>,
    ctx: &mut RequestContext,
    status: u16,
    content_type: &str,
    chunks: &[&[u8]],
    outcome: BodyOutcome,
) -> (Vec<u8>, bool) {
    let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut forwarded = Vec::new();
    let mut inspected = false;
    if let Some(mut inspector) =
        create_response_stream_inspector(&chain, ctx, status, Some(content_type))
    {
        inspected = true;
        for chunk in chunks {
            match inspector.on_chunk(&Bytes::copy_from_slice(chunk)).await {
                ResponseStreamAction::Forward(bytes) => forwarded.extend_from_slice(&bytes),
                ResponseStreamAction::Terminate(_) => {
                    panic!("ai_rate_limiter must never truncate a committed response stream")
                }
            }
        }
        if outcome.body_completed {
            match inspector.on_end().await {
                ResponseStreamAction::Forward(bytes) => forwarded.extend_from_slice(&bytes),
                ResponseStreamAction::Terminate(_) => panic!("must not terminate at end of stream"),
            }
        }
        drop(inspector);
    }
    plugin
        .on_response_stream_terminated(ctx, status, &outcome)
        .await;
    (forwarded, inspected)
}

fn sse_frame(value: serde_json::Value) -> Vec<u8> {
    format!("data: {value}\n\n").into_bytes()
}

/// One standards-correct `application/vnd.amazon.eventstream` message.
fn bedrock_event_stream_message(payload: &[u8]) -> Vec<u8> {
    ferrum_edge::_test_support::encode_aws_event_stream_message_for_test(b"", payload)
}

#[tokio::test]
async fn gemini_native_stream_is_charged_from_usage_metadata() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "gemini streaming prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 0);

    let first = sse_frame(json!({"candidates": [{"content": {"parts": [{"text": "he"}]}}]}));
    let last = sse_frame(json!({
        "candidates": [{"content": {"parts": [{"text": "llo"}]}}],
        "usageMetadata": {"promptTokenCount": 30, "candidatesTokenCount": 20, "totalTokenCount": 50}
    }));
    let (forwarded, inspected) = drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&first, &last],
        BodyOutcome::success((first.len() + last.len()) as u64),
    )
    .await;

    assert!(inspected, "a meterable Gemini SSE stream must be inspected");
    let mut expected = first.clone();
    expected.extend_from_slice(&last);
    assert_eq!(
        forwarded, expected,
        "every byte must be forwarded unchanged and in order"
    );
    assert_eq!(
        observed_usage(&plugin).await,
        50,
        "the reservation must be reconciled to the reported usageMetadata total"
    );
}

#[tokio::test]
async fn bedrock_event_stream_is_charged_from_invocation_metrics() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "bedrock streaming prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(instance_reserved(&plugin, &ctx) > 0);

    let inner = serde_json::to_vec(&json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {"inputTokenCount": 31, "outputTokenCount": 12}
    }))
    .unwrap();
    let encoded = { base64::engine::general_purpose::STANDARD.encode(inner) };
    let payload = serde_json::to_vec(&json!({"bytes": encoded})).unwrap();
    let message = bedrock_event_stream_message(&payload);

    // Split mid-message to prove the framing parser reassembles across chunks.
    let (head, tail) = message.split_at(message.len() / 2);
    let (forwarded, inspected) = drive_stream(
        &plugin,
        &mut ctx,
        200,
        "application/vnd.amazon.eventstream",
        &[head, tail],
        BodyOutcome::success(message.len() as u64),
    )
    .await;

    assert!(inspected);
    assert_eq!(
        forwarded, message,
        "event-stream bytes are forwarded intact"
    );
    assert_eq!(observed_usage(&plugin).await, 43);
}

#[tokio::test]
async fn tgi_native_stream_is_charged_from_generated_tokens() {
    let plugin = Arc::new(
        AiRateLimiter::new(
            &json!({
                "token_limit": 1_000_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "expose_headers": true,
                "count_mode": "completion_tokens",
                "provider": "tgi"
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    );
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({"inputs": "hello tgi", "parameters": {"max_new_tokens": 64}}).to_string(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        instance_reserved(&plugin, &ctx),
        64,
        "the native TGI output cap must size the reservation"
    );

    let token = sse_frame(json!({"token": {"id": 1, "text": "he"}}));
    let last = sse_frame(json!({
        "token": {"id": 2, "text": "llo"},
        "generated_text": "hello",
        "details": {"finish_reason": "eos_token", "generated_tokens": 9}
    }));
    let (_, inspected) = drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&token, &last],
        BodyOutcome::success(0),
    )
    .await;
    assert!(inspected);
    assert_eq!(
        observed_usage(&plugin).await,
        9,
        "the 64-token reservation must be corrected to the 9 actually generated"
    );
}

#[tokio::test]
async fn tgi_partial_total_usage_never_releases_unreported_prompt_reservation() {
    let plugin = Arc::new(
        AiRateLimiter::new(
            &json!({
                "token_limit": 1_000_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "expose_headers": true,
                "count_mode": "total_tokens",
                "provider": "tgi"
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    );
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "inputs": "a deliberately non-empty prompt whose tokens are not present in TGI details",
            "parameters": {"max_new_tokens": 64}
        })
        .to_string(),
    );
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(
        reserved > 64,
        "total mode must reserve prompt plus output cap"
    );

    let last = sse_frame(json!({
        "generated_text": "hello",
        "details": {"finish_reason": "eos_token", "generated_tokens": 9}
    }));
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&last],
        BodyOutcome::success(last.len() as u64),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "completion-only usage must not release the unreported prompt portion"
    );
}

#[tokio::test]
async fn streamed_response_without_terminal_usage_keeps_the_reservation() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "stream with no usage event");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 0);

    let frame = sse_frame(json!({"choices": [{"delta": {"content": "hi"}}]}));
    let done = b"data: [DONE]\n\n".to_vec();
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&frame, &done],
        BodyOutcome::success(0),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "charge_estimate must keep the pre-request reservation so streaming is not free"
    );
}

#[tokio::test]
async fn streamed_response_without_terminal_usage_releases_under_warn() {
    let plugin = streaming_limiter("warn");
    let mut ctx = ai_request_ctx(400, "stream with no usage event");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(instance_reserved(&plugin, &ctx) > 0);

    let frame = sse_frame(json!({"choices": [{"delta": {"content": "hi"}}]}));
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&frame],
        BodyOutcome::success(0),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "warn releases the estimate"
    );
    assert!(instance_released(&plugin, &ctx));
}

#[tokio::test]
async fn reject_mode_keeps_the_charge_on_a_committed_stream() {
    // Headers are already on the wire, so `reject` cannot substitute a 502. It
    // must degrade to its fail-closed accounting half rather than releasing.
    let plugin = streaming_limiter("reject");
    let mut ctx = ai_request_ctx(400, "stream with no usage event");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 0);

    let frame = sse_frame(json!({"choices": [{"delta": {"content": "hi"}}]}));
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&frame],
        BodyOutcome::success(0),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "reject must never make an already-delivered generation free"
    );
    // A later gateway-rejection pass must not release it either.
    let mut response_headers = HashMap::new();
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 500, &mut response_headers)
            .await,
    );
    assert_eq!(observed_usage(&plugin).await, reserved);
}

#[tokio::test]
async fn client_disconnect_mid_stream_keeps_the_larger_reservation_for_partial_usage() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(4000, "long stream the client abandons");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 77);

    // Anthropic reports input tokens up front; the client leaves before the
    // terminal `message_delta`.
    let start =
        sse_frame(json!({"type": "message_start", "message": {"usage": {"input_tokens": 77}}}));
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&start],
        BodyOutcome::client_disconnect(start.len() as u64),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "partial usage must not release the unreported completion reservation"
    );
}

#[tokio::test]
async fn a_never_ending_stream_forwards_incrementally_without_retaining_the_body() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "never ending stream");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);

    let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut inspector =
        create_response_stream_inspector(&chain, &mut ctx, 200, Some("text/event-stream"))
            .expect("a metered SSE response must attach an inspector");

    // 4 MiB of keep-alive comments and content deltas, never terminated.
    let chunk = sse_frame(json!({"choices": [{"delta": {"content": "x".repeat(512)}}]}));
    let mut forwarded_total = 0usize;
    let events = 4 * 1024 * 1024 / chunk.len();
    for _ in 0..events {
        match inspector.on_chunk(&Bytes::copy_from_slice(&chunk)).await {
            ResponseStreamAction::Forward(bytes) => {
                assert_eq!(
                    bytes.len(),
                    chunk.len(),
                    "each chunk must be released immediately, never held"
                );
                forwarded_total += bytes.len();
            }
            ResponseStreamAction::Terminate(_) => panic!("must not truncate"),
        }
    }
    assert!(forwarded_total >= 4 * 1024 * 1024 - chunk.len());
    drop(inspector);

    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::client_disconnect(0))
        .await;
    // The reservation is the prompt estimate plus the 400-token cap. Each event
    // delivers 512 ASCII characters, 128 tokens at the estimate rate.
    assert_eq!(
        observed_usage(&plugin).await,
        reserved - 400 + events as u64 * 128,
        "a never-ending stream is charged once, for the output it delivered"
    );
}

#[tokio::test]
async fn non_ai_and_non_meterable_streams_attach_no_inspector() {
    let plugin = streaming_limiter("charge_estimate");

    // A non-AI request on a shared proxy.
    let mut plain = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut plain, &mut headers).await);
    let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    assert!(
        create_response_stream_inspector(&chain, &mut plain, 200, Some("text/event-stream"))
            .is_none(),
        "an unrelated SSE route must never be parsed or accounted"
    );

    // An identified AI request whose response is neither SSE nor event-stream.
    let mut ai = ai_request_ctx(100, "hello");
    let mut ai_headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ai, &mut ai_headers).await);
    for content_type in [
        "application/json",
        "text/plain",
        "application/grpc-web+json",
    ] {
        assert!(
            create_response_stream_inspector(&chain, &mut ai, 200, Some(content_type)).is_none(),
            "{content_type} is not an incrementally meterable representation"
        );
    }
    // Nor for a non-2xx, whose release is a status-only decision.
    assert!(
        create_response_stream_inspector(&chain, &mut ai, 502, Some("text/event-stream")).is_none()
    );
}

#[tokio::test]
async fn stream_accounting_permits_are_bounded_and_returned() {
    // The aggregate bound only helps if permits are returned. Deliberately
    // count-free: the live counter is process-global and other tests in this
    // binary run concurrently, so leak detection is expressed as "far more
    // sequential streams than the cap all succeed".
    let cap = max_concurrent_stream_accounting_for_test();
    assert_eq!(cap, 4_096);

    let plugin = streaming_limiter("charge_estimate");
    let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let mut ctx = ai_request_ctx(100, "sequential stream");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    for iteration in 0..(cap * 2) {
        let inspector =
            create_response_stream_inspector(&chain, &mut ctx, 200, Some("text/event-stream"));
        assert!(
            inspector.is_some(),
            "stream accounting permit leaked by iteration {iteration}"
        );
        drop(inspector);
    }
    assert!(active_stream_accounting_for_test() <= cap);
}

#[tokio::test]
async fn malformed_and_truncated_stream_frames_apply_the_policy_exactly_once() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "malformed stream");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = instance_reserved(&plugin, &ctx);

    let garbage = b"data: {\"usage\": {broken\n\n:keepalive\n\ndata: \n\n".to_vec();
    let truncated = b"data: {\"usageMetadata\": {\"promptTok".to_vec();
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&garbage, &truncated],
        BodyOutcome::error(
            ferrum_edge::retry::ErrorClass::ReadWriteTimeout,
            garbage.len() as u64,
            false,
        ),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "a malformed/truncated stream is never charged as zero"
    );
    assert!(
        instance_released(&plugin, &ctx),
        "the unmetered policy consumes the release path exactly once"
    );

    // A second terminal pass (e.g. a rejection re-run) must not double-apply.
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(0))
        .await;
    assert_eq!(observed_usage(&plugin).await, reserved);
}

// ─── H1 / H2 / H3 gateway streaming seams (GHSA-rxj9) ───────────────────
//
// Production attaches the limiter inspector through the shared factory, then
// drives it via protocol-specific body seams:
//   * H1/reqwest → `run_response_inspection` into `inspected_streaming_body`
//   * direct H2 / native H3 → `run_proxy_body_response_inspection`
// These tests reuse those harnesses (`reqwest_inspected_response_body_for_test`
// / `inspected_proxy_body_for_test`) rather than standing up a server, and prove
// the attached `ai_rate_limiter` inspector is actually driven and terminally
// reconciled — not merely that source wiring mentions the inspector.

use bytes::Bytes;
use ferrum_edge::proxy::deferred_log::run_response_stream_termination_hooks;
use futures_util::stream;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};

#[derive(Clone, Copy, Debug)]
enum GatewayStreamBodyVariant {
    /// H1/reqwest-style decoded byte chunks → shared inspected channel body.
    H1,
    /// Direct-H2 ProxyBody DATA frames → `run_proxy_body_response_inspection`.
    H2,
    /// Native-H3-shaped ProxyBody DATA + trailers → same inspection driver.
    H3,
}

fn bedrock_usage_event_stream_chunks() -> Vec<Bytes> {
    let inner = serde_json::to_vec(&json!({
        "type": "message_stop",
        "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 30,
            "outputTokenCount": 20
        }
    }))
    .unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(inner);
    let payload = serde_json::to_vec(&json!({"bytes": encoded})).unwrap();
    let message = bedrock_event_stream_message(&payload);
    let split = message.len() / 2;
    vec![
        Bytes::copy_from_slice(&message[..split]),
        Bytes::copy_from_slice(&message[split..]),
    ]
}

async fn drain_proxy_body_data(mut body: ferrum_edge::proxy::ProxyBody) -> Vec<u8> {
    let mut forwarded = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("inspected body must not error on clean completion");
        if let Ok(data) = frame.into_data() {
            forwarded.extend_from_slice(&data);
        }
    }
    forwarded
}

async fn drive_gateway_stream_variant(
    variant: GatewayStreamBodyVariant,
    plugin: &Arc<AiRateLimiter>,
    ctx: &mut RequestContext,
    content_type: &str,
    chunks: Vec<Bytes>,
    complete: bool,
) -> Vec<u8> {
    let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let inspector = create_response_stream_inspector(&chain, ctx, 200, Some(content_type))
        .expect("a meterable AI SSE stream must attach an inspector");

    let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let inspected = match variant {
        GatewayStreamBodyVariant::H1 => {
            // The production reqwest inspection task reads `'static` chunks.
            let chunks: Vec<&'static [u8]> = chunks
                .into_iter()
                .map(|chunk| &*Box::leak(chunk.to_vec().into_boxed_slice()))
                .collect();
            ferrum_edge::_test_support::reqwest_inspected_response_body_for_test(
                &chunks, inspector, 0,
            )
        }
        GatewayStreamBodyVariant::H2 => {
            let frames = chunks
                .into_iter()
                .map(|chunk| Ok::<_, ferrum_edge::proxy::body::ProxyBodyError>(Frame::data(chunk)));
            let source = stream::iter(frames);
            let backend = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(
                StreamBody::new(source),
            ));
            ferrum_edge::_test_support::inspected_proxy_body_for_test(backend, inspector)
        }
        GatewayStreamBodyVariant::H3 => {
            // Native H3 also uses `run_proxy_body_response_inspection`; include a
            // trailer frame so the seam exercises DATA + trailer ordering.
            let mut frames: Vec<Result<Frame<Bytes>, ferrum_edge::proxy::body::ProxyBodyError>> =
                chunks
                    .into_iter()
                    .map(|chunk| Ok(Frame::data(chunk)))
                    .collect();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-test-trailer", "h3".parse().unwrap());
            frames.push(Ok(Frame::trailers(trailers)));
            let source = stream::iter(frames);
            let backend = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(
                StreamBody::new(source),
            ));
            ferrum_edge::_test_support::inspected_proxy_body_for_test(backend, inspector)
        }
    };

    let forwarded = if complete {
        drain_proxy_body_data(inspected).await
    } else {
        // Client disconnect: drop the client-visible body before EOF so the
        // inspection task cancels and the terminal hook still reconciles.
        drop(inspected);
        Vec::new()
    };

    if complete {
        assert_eq!(
            forwarded, expected,
            "{variant:?}: every byte must be forwarded unchanged"
        );
        run_response_stream_termination_hooks(
            &chain,
            ctx,
            200,
            &BodyOutcome::success(expected.len() as u64),
        )
        .await;
    } else {
        run_response_stream_termination_hooks(&chain, ctx, 200, &BodyOutcome::client_disconnect(0))
            .await;
    }
    forwarded
}

#[tokio::test]
async fn h1_h2_h3_gateway_streams_drive_ai_rate_limiter_and_reconcile() {
    for variant in [
        GatewayStreamBodyVariant::H1,
        GatewayStreamBodyVariant::H2,
        GatewayStreamBodyVariant::H3,
    ] {
        let plugin = streaming_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(400, &format!("gateway stream {variant:?}"));
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(instance_reserved(&plugin, &ctx) > 0);

        drive_gateway_stream_variant(
            variant,
            &plugin,
            &mut ctx,
            "application/vnd.amazon.eventstream",
            bedrock_usage_event_stream_chunks(),
            true,
        )
        .await;

        assert_eq!(
            observed_usage(&plugin).await,
            50,
            "{variant:?}: CRC-validated Bedrock usage must reconcile the reservation"
        );
        assert!(
            instance_released(&plugin, &ctx),
            "{variant:?}: terminal handoff must consume the release path"
        );
    }
}

#[tokio::test]
async fn h1_h2_h3_client_disconnect_still_terminally_reconciles() {
    for variant in [
        GatewayStreamBodyVariant::H1,
        GatewayStreamBodyVariant::H2,
        GatewayStreamBodyVariant::H3,
    ] {
        let plugin = streaming_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(400, &format!("disconnect {variant:?}"));
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let reserved = instance_reserved(&plugin, &ctx);
        assert!(reserved > 0);

        // Partial stream with no terminal usage yet — disconnect mid-flight.
        let partial = vec![Bytes::from(sse_frame(
            json!({"candidates": [{"content": {"parts": [{"text": "he"}]}}]}),
        ))];
        drive_gateway_stream_variant(
            variant,
            &plugin,
            &mut ctx,
            "text/event-stream",
            partial,
            false,
        )
        .await;

        assert_eq!(
            observed_usage(&plugin).await,
            reserved,
            "{variant:?}: client disconnect without usage applies charge_estimate"
        );
        assert!(
            instance_released(&plugin, &ctx),
            "{variant:?}: disconnect must still run the terminal release path once"
        );
    }
}

#[tokio::test]
async fn h2_h3_backend_error_applies_unmetered_policy_exactly_once() {
    // H2/H3 inspection driver surfaces a backend body error through the shared
    // channel; prove the limiter still reconciles via the terminal hook.
    for label in ["H2", "H3"] {
        let plugin = streaming_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(400, &format!("backend error stream {label}"));
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let reserved = instance_reserved(&plugin, &ctx);

        let chain: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
        let inspector =
            create_response_stream_inspector(&chain, &mut ctx, 200, Some("text/event-stream"))
                .expect("inspector");

        let chunk = Bytes::from(sse_frame(json!({"choices": [{"delta": {"content": "x"}}]})));
        let err: ferrum_edge::proxy::body::ProxyBodyError =
            Box::<dyn std::error::Error + Send + Sync>::from("backend read failed");
        let mut frames: Vec<Result<Frame<Bytes>, ferrum_edge::proxy::body::ProxyBodyError>> =
            vec![Ok(Frame::data(chunk.clone()))];
        if label == "H3" {
            // Still DATA-then-error; the H3 label documents the same frame driver
            // native H3 uses (trailers would not arrive after a body error).
            let _ = label;
        }
        frames.push(Err(err));
        let source = stream::iter(frames);
        let backend = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(
            StreamBody::new(source),
        ));
        let mut inspected =
            ferrum_edge::_test_support::inspected_proxy_body_for_test(backend, inspector);

        let mut forwarded = Vec::new();
        let mut saw_error = false;
        while let Some(frame) = inspected.frame().await {
            match frame {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        forwarded.extend_from_slice(&data);
                    }
                }
                Err(_) => {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(
            saw_error,
            "{label}: backend error must surface on the client body"
        );
        assert_eq!(forwarded, chunk.as_ref());

        run_response_stream_termination_hooks(
            &chain,
            &mut ctx,
            200,
            &BodyOutcome::error(
                ferrum_edge::retry::ErrorClass::ReadWriteTimeout,
                chunk.len() as u64,
                false,
            ),
        )
        .await;

        assert_eq!(observed_usage(&plugin).await, reserved);
        assert!(instance_released(&plugin, &ctx));
    }
}

// ─── Issue #5318: response telemetry is not a request-header mutation ────

use ferrum_edge::_test_support::validate_plugin_composition_candidate_with_real_ip_header_for_test;
use ferrum_edge::config::types::{GatewayConfig, PluginScope};

use super::plugin_utils::{make_plugin_config_with_json, make_proxy};

#[test]
fn expose_headers_never_declares_a_backend_request_mutation() {
    // `expose_headers` writes RESPONSE headers. Declaring a request-header
    // mutation made composition admission refuse an otherwise valid
    // limiter-plus-cache/dedup proxy the moment telemetry was switched on.
    for expose in [false, true] {
        let plugin = AiRateLimiter::new(
            &json!({"token_limit": 100, "expose_headers": expose}),
            PluginHttpClient::default(),
        )
        .unwrap();
        assert!(
            !plugin.modifies_request_headers(),
            "expose_headers={expose} must not claim a backend request-header mutation"
        );
        assert!(!plugin.modifies_request_query());
        assert!(!plugin.modifies_request_destination());
    }
}

/// One proxy carrying this limiter plus `sibling`, for composition admission.
fn composition_config(
    sibling: &str,
    sibling_config: serde_json::Value,
    expose: bool,
) -> GatewayConfig {
    let proxy = make_proxy("compose", "/compose", vec!["limiter", "sibling"]);
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![proxy],
        consumers: vec![],
        plugin_configs: vec![
            make_plugin_config_with_json(
                "limiter",
                "ai_rate_limiter",
                json!({
                    "token_limit": 100,
                    "count_mode": "completion_tokens",
                    "expose_headers": expose
                }),
                PluginScope::Proxy,
                Some("compose"),
            ),
            make_plugin_config_with_json(
                "sibling",
                sibling,
                sibling_config,
                PluginScope::Proxy,
                Some("compose"),
            ),
        ],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

#[test]
fn expose_headers_does_not_break_dedup_or_cache_composition() {
    // Issue #5318: flipping `expose_headers` was the ONLY difference between an
    // admitted and a refused proxy. Both siblings sit at a LOWER priority than
    // the limiter (3010 and 3500 vs 4200), so a genuine later request-header
    // mutator would still be refused — this asserts the limiter is not one.
    for (sibling, sibling_config) in [
        ("request_deduplication", json!({"ttl_seconds": 60})),
        ("response_caching", json!({"ttl_seconds": 60})),
    ] {
        for expose in [false, true] {
            let config = composition_config(sibling, sibling_config.clone(), expose);
            let admission =
                validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None);
            assert!(
                admission.is_ok(),
                "{sibling} + expose_headers={expose} must validate: {admission:?}"
            );
        }
    }
}

// ─── Issue #5319: only an identified AI request has a response lifecycle ──

/// Full request→response lifecycle for a non-AI request whose reply happens to
/// carry a usage-shaped JSON document, over the buffered hook the proxy runs
/// for EVERY response some plugin pinned onto that path.
async fn drive_non_ai_lifecycle(plugin: &AiRateLimiter, mut ctx: RequestContext, body: &[u8]) {
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "the fixture must not be classified as an AI request"
    );
    let mut response_headers = json_headers();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut response_headers, body)
            .await,
    );
}

#[tokio::test]
async fn non_ai_get_with_usage_shaped_reply_does_not_consume_the_budget() {
    // A stored-transcript / usage-reporting GET on a shared proxy returns a
    // perfectly ordinary OpenAI-shaped document. No model call happened, so the
    // budget must be untouched — and must not depend on whether the response
    // was delivered buffered (H1/H2) or streamed (H3).
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    drive_non_ai_lifecycle(&plugin, create_test_context(), &openai_response(15, 5)).await;

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "a non-AI GET must not be charged for usage data it merely returned"
    );
}

#[tokio::test]
async fn non_llm_json_post_with_usage_shaped_reply_does_not_consume_the_budget() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // `{"message": "contact me"}` has a generic field and no `model`, so it is
    // documented as NOT an AI request.
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.identified_consumer = create_test_context().identified_consumer;
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({"message": "contact me"}).to_string(),
    );
    drive_non_ai_lifecycle(&plugin, ctx, &openai_response(15, 5)).await;

    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "an ordinary non-LLM JSON POST must not be charged from its reply body"
    );
}

#[tokio::test]
async fn non_ai_request_is_not_charged_from_sibling_token_metadata() {
    // `ai_token_metrics` publishes `ai_*_tokens` for whatever it inspected. The
    // limiter must not turn a sibling's observation into a charge for a request
    // it never classified as an AI call.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    ctx.metadata
        .insert("ai_total_tokens".to_string(), "500".to_string());
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), b"")
            .await,
    );

    assert_eq!(observed_usage(&plugin).await, 0);
}

#[tokio::test]
async fn identified_ai_request_is_still_charged_from_the_same_reply() {
    // Control for the three tests above: the gate keys on the request
    // classification, not on the response shape.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(64, "hello");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &openai_response(15, 5))
            .await,
    );

    assert_eq!(
        observed_usage(&plugin).await,
        20,
        "an identified AI call must still reconcile to the provider's counters"
    );
}

// ─── Issue #5320: the unmetered 502's published header contract ──────────

#[tokio::test]
async fn unmetered_reject_502_publishes_the_ratelimit_headers() {
    // The docs promised a 502 WITHOUT rate-limit headers, but the rejection
    // replay runs this plugin's `after_proxy` on the final response and copies
    // its telemetry in. The published contract now describes that; this pins
    // the wire behaviour so the two cannot drift again.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(20, "hello");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let reserved = reserved_tokens(&ctx);
    assert!(reserved > 0);

    // A successful model response with no usage metadata.
    let mut response_headers = json_headers();
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut response_headers, br#"{"ok":true}"#)
        .await;
    let mut final_headers = match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 502);
            assert!(
                headers.is_empty(),
                "the rejection itself still carries no headers of its own"
            );
            headers
        }
        other => panic!("expected the unmetered reject, got {other:?}"),
    };

    // The proxy then replays the rejection through the after-proxy hooks.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(plugin.after_proxy(&mut ctx, 502, &mut final_headers).await);

    assert_eq!(final_headers.get("x-ai-ratelimit-limit").unwrap(), "100");
    assert_eq!(final_headers.get("x-ai-ratelimit-window").unwrap(), "60");
    assert_eq!(
        final_headers.get("x-ai-ratelimit-usage").unwrap(),
        &reserved.to_string(),
        "the 502 reports the reservation it deliberately KEEPS charged"
    );
    assert_eq!(
        final_headers.get("x-ai-ratelimit-remaining").unwrap(),
        &(100 - reserved).to_string()
    );
}

// ─── GHSA-pqjf-4jcj-34rp #1: encoded provider representations ────────────

fn gzip(plaintext: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(plaintext).unwrap();
    encoder.finish().unwrap()
}

fn encoded_json_headers(encoding: &str) -> HashMap<String, String> {
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), encoding.to_string());
    headers
}

#[tokio::test]
async fn gzip_encoded_usage_document_charges_the_same_as_its_plaintext_counterpart() {
    // A provider or intermediary may gzip an ordinary usage document. Parsing
    // the wire bytes classified it as unmetered, so the budget silently
    // followed the heuristic estimate instead of the reported counters.
    for (label, encoding) in [("plaintext", None), ("gzip", Some("gzip"))] {
        let plugin = AiRateLimiter::new(
            &json!({
                "token_limit": 1000,
                "window_seconds": 60,
                "count_mode": "completion_tokens",
                "limit_by": "ip",
                "expose_headers": true
            }),
            PluginHttpClient::default(),
        )
        .unwrap();

        let mut ctx = ai_request_ctx(64, "hello");
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

        let plaintext = openai_response(15, 5);
        let (body, mut response_headers) = match encoding {
            Some(encoding) => (gzip(&plaintext), encoded_json_headers(encoding)),
            None => (plaintext, json_headers()),
        };
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut response_headers, &body)
                .await,
        );

        assert_eq!(
            observed_usage(&plugin).await,
            5,
            "{label}: the reported completion counter must be charged, not the estimate"
        );
    }
}

#[tokio::test]
async fn identity_content_encoding_is_inspected_without_a_decode() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(64, "hello");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut encoded_json_headers("identity"),
                &openai_response(15, 5),
            )
            .await,
    );

    assert_eq!(observed_usage(&plugin).await, 5);
}

#[tokio::test]
async fn gzip_encoded_usage_document_is_not_refused_under_reject() {
    // Under `on_unmetered_response: reject` the old behaviour turned a
    // perfectly valid, metered, encoded response into a 502.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true,
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(64, "hello");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let body = gzip(&openai_response(15, 5));
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut encoded_json_headers("gzip"), &body)
            .await,
    );
    assert_eq!(observed_usage(&plugin).await, 20);
}

#[tokio::test]
async fn undecodable_response_encoding_is_unmetered_never_charged_as_zero() {
    // A coding this gateway cannot undo, and a body that is not the coding it
    // claims, must BOTH fall through to the configured unmetered policy rather
    // than being parsed as if they were plaintext.
    for (label, encoding, body) in [
        ("unsupported coding", "deflate", openai_response(15, 5)),
        ("malformed gzip", "gzip", openai_response(15, 5)),
    ] {
        let plugin = AiRateLimiter::new(
            &json!({
                "token_limit": 1000,
                "window_seconds": 60,
                "limit_by": "ip",
                "expose_headers": true
            }),
            PluginHttpClient::default(),
        )
        .unwrap();

        let mut ctx = ai_request_ctx(64, "hello");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
        let reserved = reserved_tokens(&ctx);
        assert!(reserved > 0, "{label}: fixture must pre-reserve");

        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut encoded_json_headers(encoding), &body)
                .await,
        );

        assert_eq!(
            observed_usage(&plugin).await,
            reserved,
            "{label}: an uninspectable representation keeps the reservation, never charges zero"
        );
    }
}

#[tokio::test]
async fn content_coded_streams_are_declined_and_resolved_by_the_unmetered_policy() {
    // The incremental parsers read SSE / event-stream FRAMING, not content
    // codings, so an encoded stream must not be handed to them at all.
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "encoded stream");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 0);

    let plaintext = sse_frame(json!({
        "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50}
    }));
    let encoded = gzip(&plaintext);
    let mut sse_hdrs = sse_headers();
    sse_hdrs.insert("content-encoding".to_string(), "gzip".to_string());
    assert_continue(plugin.after_proxy(&mut ctx, 200, &mut sse_hdrs).await);

    let (forwarded, inspected) = drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&encoded],
        BodyOutcome::success(encoded.len() as u64),
    )
    .await;

    assert!(
        !inspected,
        "a content-coded stream must not be parsed as SSE framing"
    );
    assert_eq!(forwarded, Vec::<u8>::new());
    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "the declined stream resolves through on_unmetered_response, fail-closed by default"
    );
}

// ─── Record streams, array streams, and output no usage report covers ────

fn metering_limiter(count_mode: &str, on_unmetered_response: &str) -> Arc<AiRateLimiter> {
    Arc::new(
        AiRateLimiter::new(
            &json!({
                "token_limit": 1_000_000,
                "window_seconds": 60,
                "limit_by": "ip",
                "count_mode": count_mode,
                "expose_headers": true,
                "on_unmetered_response": on_unmetered_response
            }),
            PluginHttpClient::default(),
        )
        .unwrap(),
    )
}

/// An AI request without an output cap, so `completion_tokens` mode reserves
/// nothing for it.
fn uncapped_ai_request_ctx(prompt: &str) -> RequestContext {
    let mut ctx = ai_request_ctx(0, prompt);
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": prompt}],
            "stream": true
        })
        .to_string(),
    );
    ctx
}

fn content_type_headers(content_type: &str) -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), content_type.to_string())])
}

/// Run one response from its headers on, streamed or buffered as the limiter
/// itself asks for its media type, and return the charge.
async fn charge_for_response(
    plugin: &Arc<AiRateLimiter>,
    ctx: &mut RequestContext,
    content_type: &str,
    body: &[u8],
) -> u64 {
    let mut headers = content_type_headers(content_type);
    ferrum_edge::_test_support::stamp_original_response_metadata_for_test(ctx, 200, &headers);
    assert_continue(plugin.after_proxy(ctx, 200, &mut headers).await);
    if plugin.should_buffer_response_body_for_content_type(ctx, Some(content_type), 200, &headers) {
        assert_continue(plugin.on_response_body(ctx, 200, &mut headers, body).await);
    } else {
        let (forwarded, inspected) = drive_stream(
            plugin,
            ctx,
            200,
            content_type,
            &body.chunks(7).collect::<Vec<_>>(),
            BodyOutcome::success(body.len() as u64),
        )
        .await;
        assert!(inspected, "{content_type}");
        assert_eq!(forwarded, body, "{content_type}");
    }
    observed_usage(plugin).await
}

#[tokio::test]
async fn every_gemini_response_form_is_charged_the_same() {
    let frames = [
        json!({
            "candidates": [{"content": {"parts": [{"text": "hel"}]}}],
            "usageMetadata": {"promptTokenCount": 3000, "totalTokenCount": 3000}
        }),
        json!({
            "candidates": [{"content": {"parts": [{"text": "lo"}]}, "finishReason": "STOP"}],
            "usageMetadata": {
                "promptTokenCount": 3000, "candidatesTokenCount": 1500,
                "thoughtsTokenCount": 500, "totalTokenCount": 5000
            }
        }),
    ];
    let forms = [
        ("generateContent", "application/json", frames[1].to_string()),
        (
            "streamGenerateContent",
            "application/json; charset=UTF-8",
            serde_json::to_string_pretty(&frames).unwrap(),
        ),
        (
            "streamGenerateContent?alt=sse",
            "text/event-stream",
            format!("data: {}\r\n\r\ndata: {}\r\n\r\n", frames[0], frames[1]),
        ),
    ];
    for (count_mode, expected) in [
        ("prompt_tokens", 3000),
        ("completion_tokens", 2000),
        ("total_tokens", 5000),
    ] {
        for (form, content_type, body) in &forms {
            let plugin = metering_limiter(count_mode, "reject");
            let mut ctx = ai_request_ctx(400, "gemini prompt");
            assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
            assert_eq!(
                charge_for_response(&plugin, &mut ctx, content_type, body.as_bytes()).await,
                expected,
                "{form} in {count_mode}"
            );
        }
    }
}

#[tokio::test]
async fn json_record_streams_are_charged_from_their_terminal_usage() {
    let ollama = format!(
        "{}\n{}\n",
        json!({"message": {"role": "assistant", "content": "hello"}, "done": false}),
        json!({"message": {"role": "assistant", "content": ""}, "done": true,
            "prompt_eval_count": 3000, "eval_count": 2000}),
    );
    let cohere = format!(
        "{}\n{}\n",
        json!({"event_type": "text-generation", "text": "hello"}),
        json!({"event_type": "stream-end", "response": {"text": "hello", "meta":
            {"tokens": {"input_tokens": 3000, "output_tokens": 2000}}}}),
    );
    for (content_type, body) in [
        ("application/x-ndjson", &ollama),
        ("application/stream+json", &cohere),
    ] {
        for (count_mode, expected) in [
            ("prompt_tokens", 3000),
            ("completion_tokens", 2000),
            ("total_tokens", 5000),
        ] {
            let plugin = metering_limiter(count_mode, "reject");
            let mut ctx = ai_request_ctx(400, "record stream");
            assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
            let headers = content_type_headers(content_type);
            assert!(!plugin.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &headers
            ));
            assert_eq!(
                charge_for_response(&plugin, &mut ctx, content_type, body.as_bytes()).await,
                expected,
                "streamed {content_type} in {count_mode}"
            );

            // Another plugin can still collect the body, and a server can label
            // its records as plain JSON.
            for collected_type in [content_type, "application/json"] {
                let plugin = metering_limiter(count_mode, "reject");
                let mut ctx = ai_request_ctx(400, "record stream");
                assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
                assert_continue(
                    plugin
                        .on_response_body(
                            &mut ctx,
                            200,
                            &mut content_type_headers(collected_type),
                            body.as_bytes(),
                        )
                        .await,
                );
                assert_eq!(
                    observed_usage(&plugin).await,
                    expected,
                    "collected {collected_type} in {count_mode}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_buffered_ollama_response_is_charged_from_its_root_counters() {
    let plugin = metering_limiter("total_tokens", "reject");
    let mut ctx = ai_request_ctx(400, "ollama");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let body = json!({"model": "llama-test", "response": "hello", "done": true,
        "prompt_eval_count": 3000, "eval_count": 2000})
    .to_string();
    assert_eq!(
        charge_for_response(&plugin, &mut ctx, "application/json", body.as_bytes()).await,
        5000
    );
}

/// 400 ASCII characters of output, 100 tokens at the estimate rate.
fn stream_without_usage() -> Vec<u8> {
    let mut body = sse_frame(json!({"choices": [{"delta": {"content": "x".repeat(300)}}]}));
    body.extend(sse_frame(json!({"choices": [{"delta": {"tool_calls": [
        {"function": {"name": "lookup", "arguments": "y".repeat(100)}}]}}]})));
    body
}

#[tokio::test]
async fn a_stream_without_usage_is_charged_for_the_output_it_delivered() {
    let mut finished = stream_without_usage();
    finished.extend_from_slice(b"data: [DONE]\n\n");
    let abandoned = stream_without_usage();
    for (case, body, outcome) in [
        (
            "finished without usage",
            finished.as_slice(),
            BodyOutcome::success(finished.len() as u64),
        ),
        (
            "left by the client",
            abandoned.as_slice(),
            BodyOutcome::client_disconnect(abandoned.len() as u64),
        ),
    ] {
        for (count_mode, reserves_prompt) in [("completion_tokens", false), ("total_tokens", true)]
        {
            let plugin = metering_limiter(count_mode, "charge_estimate");
            let mut ctx = uncapped_ai_request_ctx("a prompt that is not empty");
            assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
            let reserved = instance_reserved(&plugin, &ctx);
            assert_eq!(reserved > 0, reserves_prompt, "{case} in {count_mode}");
            assert_continue(plugin.after_proxy(&mut ctx, 200, &mut sse_headers()).await);
            drive_stream(
                &plugin,
                &mut ctx,
                200,
                "text/event-stream",
                &[body],
                outcome.clone(),
            )
            .await;
            assert_eq!(
                observed_usage(&plugin).await,
                reserved + 100,
                "{case} in {count_mode}"
            );
            assert!(instance_released(&plugin, &ctx));
        }
    }
}

#[tokio::test]
async fn a_delivered_output_estimate_only_raises_the_charge() {
    // (policy, output cap, expected charge) in `completion_tokens` mode, for
    // 100 tokens of delivered output.
    for (policy, cap, expected) in [
        ("charge_estimate", 400, 400),
        ("charge_estimate", 10, 100),
        ("reject", 400, 400),
        ("reject", 10, 100),
        ("warn", 400, 0),
        ("warn", 10, 0),
    ] {
        let plugin = metering_limiter("completion_tokens", policy);
        let mut ctx = ai_request_ctx(cap, "capped");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
        assert_eq!(instance_reserved(&plugin, &ctx), cap);
        let body = stream_without_usage();
        drive_stream(
            &plugin,
            &mut ctx,
            200,
            "text/event-stream",
            &[&body],
            BodyOutcome::success(body.len() as u64),
        )
        .await;
        assert_eq!(
            observed_usage(&plugin).await,
            expected,
            "{policy} with a cap of {cap}"
        );
    }
}

#[tokio::test]
async fn partial_usage_is_raised_to_cover_the_rest_of_the_output() {
    // The prompt was reported, the output was not.
    let plugin = metering_limiter("total_tokens", "charge_estimate");
    let mut ctx = uncapped_ai_request_ctx("hi");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let mut body = sse_frame(json!({"type": "message_start", "message":
        {"usage": {"input_tokens": 77, "output_tokens": 1}}}));
    body.extend(sse_frame(json!({"type": "content_block_delta", "delta":
        {"type": "text_delta", "text": "x".repeat(400)}})));
    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&body],
        BodyOutcome::client_disconnect(body.len() as u64),
    )
    .await;
    assert_eq!(observed_usage(&plugin).await, 177);
}

#[tokio::test]
async fn a_buffered_response_without_usage_is_charged_for_its_output() {
    let body = json!({"choices": [{"message": {"content": "x".repeat(400)}}]}).to_string();

    let plugin = metering_limiter("completion_tokens", "charge_estimate");
    let mut ctx = uncapped_ai_request_ctx("hello");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    assert_eq!(instance_reserved(&plugin, &ctx), 0);
    assert_eq!(
        charge_for_response(&plugin, &mut ctx, "application/json", body.as_bytes()).await,
        100
    );

    // `reject` can still withhold this response, so it does.
    let plugin = metering_limiter("completion_tokens", "reject");
    let mut ctx = uncapped_ai_request_ctx("hello");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut json_headers(), body.as_bytes())
        .await;
    assert_reject(result, Some(502));
}

#[tokio::test]
async fn an_unreadable_model_stream_needs_a_reservation() {
    for (encoding, capped, refused) in [
        (Some("gzip"), false, true),
        (Some("gzip"), true, false),
        (Some("identity"), false, false),
        (None, false, false),
    ] {
        for content_type in ["text/event-stream", "application/x-ndjson"] {
            let plugin = metering_limiter("completion_tokens", "charge_estimate");
            let mut ctx = if capped {
                ai_request_ctx(400, "hello")
            } else {
                uncapped_ai_request_ctx("hello")
            };
            assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
            let mut headers = content_type_headers(content_type);
            if let Some(encoding) = encoding {
                headers.insert("content-encoding".to_string(), encoding.to_string());
            }
            ferrum_edge::_test_support::stamp_original_response_metadata_for_test(
                &mut ctx, 200, &headers,
            );
            let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
            if refused {
                assert_reject(result, Some(502));
            } else {
                assert_continue(result);
            }
        }
    }
}

// ─── GHSA-pqjf-4jcj-34rp #2: multi-line SSE `data:` assembly ─────────────

/// Split one JSON payload just after its first structural comma, so the two
/// halves rejoin into the SAME valid document the event-stream grammar
/// produces when it joins consecutive `data` field values with a newline.
/// (Splitting at an arbitrary offset can land inside a string literal, where a
/// raw newline is not legal JSON — that is a malformed fixture, not the
/// multi-line case under test.)
fn split_json_payload(payload: &str) -> (&str, &str) {
    let cut = payload.find(',').map(|index| index + 1).unwrap_or(0);
    assert!(cut > 0, "fixture payload must carry a structural comma");
    payload.split_at(cut)
}

/// One SSE event whose `data` payload is split across two fields, exactly as
/// the event-stream grammar allows. The dispatched payload is the two values
/// joined by a newline.
fn split_sse_event(payload: &str) -> Vec<u8> {
    let (head, tail) = split_json_payload(payload);
    format!("data: {head}\ndata: {tail}\n\n").into_bytes()
}

fn usage_event_json() -> String {
    let usage = json!({
        "usage": {"prompt_tokens": 15, "completion_tokens": 5, "total_tokens": 20}
    });
    usage.to_string()
}

#[tokio::test]
async fn buffered_multi_line_sse_event_reconciles_like_its_single_line_form() {
    let single_line = format!("data: {}\n\n", usage_event_json()).into_bytes();
    let multi_line = split_sse_event(&usage_event_json());
    for (label, body) in [("single-line", single_line), ("multi-line", multi_line)] {
        let plugin = AiRateLimiter::new(
            &json!({
                "token_limit": 1000,
                "window_seconds": 60,
                "count_mode": "completion_tokens",
                "limit_by": "ip",
                "expose_headers": true
            }),
            PluginHttpClient::default(),
        )
        .unwrap();

        let mut ctx = ai_request_ctx(64, "hello");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
                .await,
        );

        assert_eq!(
            observed_usage(&plugin).await,
            5,
            "{label}: the assembled event's usage must be charged"
        );
    }
}

#[tokio::test]
async fn streamed_multi_line_sse_event_reconciles_across_arbitrary_chunk_splits() {
    let event = split_sse_event(&usage_event_json());
    for split in [1, event.len() / 3, event.len() / 2, event.len() - 1] {
        let plugin = streaming_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(400, "multiline stream");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);

        let (head, tail) = event.split_at(split);
        let (forwarded, inspected) = drive_stream(
            &plugin,
            &mut ctx,
            200,
            "text/event-stream",
            &[head, tail],
            BodyOutcome::success(event.len() as u64),
        )
        .await;

        assert!(inspected, "split at {split}: stream must be inspected");
        assert_eq!(forwarded, event, "split at {split}: bytes intact");
        assert_eq!(
            observed_usage(&plugin).await,
            20,
            "split at {split}: assembled usage must reconcile"
        );
    }
}

#[tokio::test]
async fn sse_comments_crlf_and_a_missing_final_blank_line_still_reconcile() {
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "crlf stream");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);

    // A keep-alive comment, an unrelated field, CRLF terminators, and no
    // trailing blank line after the terminal usage event.
    let payload = usage_event_json();
    let (head, tail) = split_json_payload(&payload);
    let head_line = format!("data: {head}\r\n");
    let tail_line = format!("data: {tail}\r\n");
    let mut body = b": keep-alive\r\nevent: message\r\n".to_vec();
    body.extend_from_slice(head_line.as_bytes());
    body.extend_from_slice(tail_line.as_bytes());

    let (forwarded, inspected) = drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&body],
        BodyOutcome::success(body.len() as u64),
    )
    .await;

    assert!(inspected);
    assert_eq!(forwarded, body);
    assert_eq!(
        observed_usage(&plugin).await,
        20,
        "a terminal event delivered without its final blank line must still be charged"
    );
}

#[tokio::test]
async fn adjacent_data_lines_without_an_event_boundary_are_still_parsed_individually() {
    // A non-conformant provider that omits the blank line between two complete
    // documents must keep exactly the accounting it had before event assembly.
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "count_mode": "completion_tokens",
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(64, "hello");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let first = json!({"choices": [{"delta": {"content": "hi"}}]});
    let second = usage_event_json();
    let body = format!("data: {first}\ndata: {second}\n\n").into_bytes();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
    );

    assert_eq!(observed_usage(&plugin).await, 5);
}

// ─── GHSA-pqjf-4jcj-34rp #3: OpenAI Responses terminal event ─────────────

fn responses_completed_event(input: u64, output: u64) -> Vec<u8> {
    sse_frame(json!({
        "type": "response.completed",
        "response": {
            "id": "resp_1",
            "object": "response",
            "status": "completed",
            "usage": {
                "input_tokens": input,
                "output_tokens": output,
                "total_tokens": input + output
            }
        }
    }))
}

#[tokio::test]
async fn responses_terminal_event_supplies_authoritative_usage() {
    for (label, buffered) in [("streamed", false), ("buffered", true)] {
        let plugin = streaming_limiter("charge_estimate");
        let mut ctx = ai_request_ctx(400, "responses stream");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);

        let created = sse_frame(json!({
            "type": "response.created",
            "response": {"id": "resp_1", "object": "response", "status": "in_progress"}
        }));
        let completed = responses_completed_event(15, 5);

        if buffered {
            let mut body = created.clone();
            body.extend_from_slice(&completed);
            assert_continue(
                plugin
                    .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
                    .await,
            );
        } else {
            let split = completed.len() / 2;
            let (head, tail) = completed.split_at(split);
            drive_stream(
                &plugin,
                &mut ctx,
                200,
                "text/event-stream",
                &[&created, head, tail],
                BodyOutcome::success((created.len() + completed.len()) as u64),
            )
            .await;
        }

        assert_eq!(
            observed_usage(&plugin).await,
            20,
            "{label}: response.completed carries usage under `response`, not at the root"
        );
    }
}

#[tokio::test]
async fn non_terminal_responses_events_are_never_usage_authorities() {
    // A progress snapshot that happens to carry a nested usage object must not
    // be trusted as the final count; the unmetered policy owns that stream.
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "responses progress");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    let reserved = instance_reserved(&plugin, &ctx);
    assert!(reserved > 0);

    let in_progress = sse_frame(json!({
        "type": "response.in_progress",
        "response": {
            "id": "resp_1",
            "object": "response",
            "status": "in_progress",
            "usage": {"input_tokens": 900, "output_tokens": 900, "total_tokens": 1800}
        }
    }));
    let failed = sse_frame(json!({
        "type": "response.failed",
        "response": {
            "id": "resp_1",
            "object": "response",
            "status": "failed",
            "usage": {"input_tokens": 900, "output_tokens": 900, "total_tokens": 1800}
        }
    }));

    drive_stream(
        &plugin,
        &mut ctx,
        200,
        "text/event-stream",
        &[&in_progress, &failed],
        BodyOutcome::success((in_progress.len() + failed.len()) as u64),
    )
    .await;

    assert_eq!(
        observed_usage(&plugin).await,
        reserved,
        "non-terminal Responses events must leave the reservation in place"
    );
}

// ─── GHSA-q2hx-w52w-c6r3: bounded per-key token-window history ───────────

use ferrum_edge::plugins::utils::rate_limit::{
    AiRateLimitOp, AiTokenRateAlgorithm, RateLimitAlgorithm, ReservationBackend,
    max_token_window_entries_for_test,
};

/// Settle `count` completed charges of one token each into `state`.
fn settle_charges(
    algorithm: &AiTokenRateAlgorithm,
    state: &mut <AiTokenRateAlgorithm as RateLimitAlgorithm>::State,
    now: std::time::Instant,
    count: usize,
) {
    for _ in 0..count {
        let outcome = algorithm.check_local(state, &AiRateLimitOp::Reserve { tokens: 1 }, now);
        assert!(outcome.allowed, "the fixture budget must never deny");
    }
}

#[test]
fn token_window_records_stay_bounded_as_completed_requests_increase() {
    // Both extremes the constructor admits: the largest budget and the longest
    // window. Before the bound, per-key retention was limited only by
    // `token_limit`, so this configuration had no practical ceiling at all.
    let cap = max_token_window_entries_for_test();
    let algorithm = AiTokenRateAlgorithm::new(u64::MAX, 31 * 24 * 60 * 60);
    let mut state = algorithm.new_state();
    let now = std::time::Instant::now();

    settle_charges(&algorithm, &mut state, now, cap * 2);
    let (records_at_2x, bytes_at_2x) = state.retained_records_for_test();
    settle_charges(&algorithm, &mut state, now, cap * 2);
    let (records_at_4x, bytes_at_4x) = state.retained_records_for_test();

    assert!(
        records_at_2x <= cap,
        "retained records {records_at_2x} must not exceed the cap {cap}"
    );
    assert_eq!(
        (records_at_2x, bytes_at_2x),
        (records_at_4x, bytes_at_4x),
        "doubling the completed-request count must not grow retained history"
    );

    // Aggregation, not eviction: every token is still charged.
    let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
    assert_eq!(
        budget.usage,
        Some((cap * 4) as u64),
        "coalescing must preserve the window total exactly"
    );
}

#[test]
fn reconciliation_still_corrects_a_live_reservation_at_the_record_cap() {
    // A budget at the record cap must keep behaving: the newest reservations
    // are never the ones aggregated, so an in-flight request still releases the
    // exact tokens it reserved.
    let cap = max_token_window_entries_for_test();
    let algorithm = AiTokenRateAlgorithm::new(u64::MAX, 31 * 24 * 60 * 60);
    let mut state = algorithm.new_state();
    let now = std::time::Instant::now();

    settle_charges(&algorithm, &mut state, now, cap * 2);
    let settled = algorithm
        .check_local(&mut state, &AiRateLimitOp::CheckBudget, now)
        .usage
        .unwrap();

    let reserved = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 500 }, now);
    assert!(reserved.allowed);
    let reservation_id = reserved
        .reservation_id
        .expect("a local reserve must carry a per-entry id");
    assert_eq!(reserved.usage, Some(settled + 500));

    algorithm.check_local(
        &mut state,
        &AiRateLimitOp::AdjustUsage {
            reservation_id: Some(reservation_id),
            reserved_window_index: None,
            reservation_backend: ReservationBackend::Local,
            actual_tokens: 20,
            delta: -480,
        },
        now,
    );

    let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
    assert_eq!(
        budget.usage,
        Some(settled + 20),
        "the reservation must reconcile to its actual usage even at the record cap"
    );
    assert!(state.retained_records_for_test().0 <= cap);
}

// ─── A deferred cut ahead of the limiter (#5826) ─────────────────────────

use ferrum_edge::plugins::{ResponseStreamInspector, chain_response_stream_inspectors};

/// An earlier chained inspector that clears the bytes before a `!` and defers
/// its cut, as a chained `ai_semantic_firewall` does.
struct DeferCutAtBang {
    deferred: Option<Option<Bytes>>,
}

#[async_trait::async_trait]
impl ResponseStreamInspector for DeferCutAtBang {
    async fn on_chunk(&mut self, chunk: &Bytes) -> ResponseStreamAction {
        let Some(at) = chunk.iter().position(|&byte| byte == b'!') else {
            return ResponseStreamAction::Forward(chunk.clone());
        };
        self.deferred = Some(Some(Bytes::from_static(b"CUT")));
        ResponseStreamAction::Forward(Bytes::copy_from_slice(&chunk[..at]))
    }

    fn has_deferred_cut(&self) -> bool {
        self.deferred.is_some()
    }

    fn take_deferred_cut(&mut self, _client_line_open: bool) -> Option<Bytes> {
        self.deferred.take().flatten()
    }
}

#[tokio::test]
async fn a_deferred_cut_ahead_of_the_limiter_charges_the_cleared_usage_once() {
    // The earlier inspector clears the usage frame in the chunk that trips its
    // cut. The limiter sees that frame only in the chain's flush for the cut,
    // which flushes it and then tells it the stream ended with a cut, so it
    // publishes twice; the reservation still reconciles to the reported total
    // once.
    let plugin = streaming_limiter("charge_estimate");
    let mut ctx = ai_request_ctx(400, "deferred cut prompt");
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(instance_reserved(&plugin, &ctx) > 0);

    let usage = sse_frame(json!({
        "choices": [{"index": 0, "delta": {"content": "hi"}}],
        "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50}
    }));
    let chunk = [usage.as_slice(), &b"!data: blocked\n\n"[..]].concat();
    let plugins: Vec<Arc<dyn Plugin>> = vec![plugin.clone()];
    let limiter_inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("a meterable SSE stream is inspected");
    let cutter: Box<dyn ResponseStreamInspector> = Box::new(DeferCutAtBang { deferred: None });
    let inspectors = vec![cutter, limiter_inspector];
    let mut chain = chain_response_stream_inspectors(inspectors).expect("chain");
    let ResponseStreamAction::Terminate(Some(sent)) =
        chain.on_chunk(&Bytes::copy_from_slice(&chunk)).await
    else {
        panic!("the deferred cut ends the stream");
    };
    let expected = [usage.as_slice(), &b"CUT"[..]].concat();
    assert_eq!(sent.as_ref(), expected.as_slice());
    drop(chain);
    plugin
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(sent.len() as u64))
        .await;

    assert_eq!(
        observed_usage(&plugin).await,
        50,
        "the reservation reconciles to the usage the cleared frame reported, once"
    );
}

// ─── Production-launch review fixes (ai_rate_limiter SOL-1..4, MUSE-1..8) ──

use ferrum_edge::plugins::utils::rate_limit::RateLimitBackend;

fn local_token_backend(
    token_limit: u64,
    window_seconds: u64,
) -> RateLimitBackend<String, AiTokenRateAlgorithm> {
    RateLimitBackend::from_plugin_config(
        "ai_rate_limiter",
        &json!({}),
        &PluginHttpClient::default(),
        AiTokenRateAlgorithm::new(token_limit, window_seconds),
    )
    .expect("a local token backend constructs")
}

/// A JSON `POST` context carrying `body` as its staged request text.
fn post_ctx_with_body(body: &str) -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    ctx
}

/// ai_rate_limiter-SOL-1: idle cleanup may delete an identity's window while a
/// request it admitted is still in flight. The recreated window must never hand
/// out an id a late correction can match, or that correction releases the NEW
/// request's live reservation and the identity reserves the budget twice.
#[test]
fn a_late_correction_never_releases_a_recreated_windows_reservation() {
    let backend = local_token_backend(100, 1);
    let key = "consumer:late-stream".to_string();
    let t0 = std::time::Instant::now();

    let first = backend.check_local_at(key.clone(), &AiRateLimitOp::Reserve { tokens: 100 }, t0);
    assert!(first.allowed);
    let stale_id = first
        .reservation_id
        .expect("a local reserve carries a reservation id");

    // Request A is still running when sampled cleanup reclaims the idle key.
    let later = t0 + std::time::Duration::from_secs(2);
    backend.prune_stale_at(later);
    assert!(!backend.contains_local_key(&key));

    let second =
        backend.check_local_at(key.clone(), &AiRateLimitOp::Reserve { tokens: 100 }, later);
    assert!(second.allowed);
    assert_ne!(
        second.reservation_id,
        Some(stale_id),
        "a recreated window must not reissue a stale reservation id"
    );

    // A's late non-2xx release, then a late low-usage success. Neither may
    // touch B's reservation; the success still charges what A consumed.
    for (actual_tokens, delta, expected_usage) in [(0_u64, -100_i64, 100_u64), (40, -60, 140)] {
        backend.check_local_at(
            key.clone(),
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(stale_id),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens,
                delta,
            },
            later,
        );
        let budget = backend.check_local_at(key.clone(), &AiRateLimitOp::CheckBudget, later);
        assert_eq!(budget.usage, Some(expected_usage));
        let refused =
            backend.check_local_at(key.clone(), &AiRateLimitOp::Reserve { tokens: 1 }, later);
        assert!(
            !refused.allowed,
            "B's full reservation must still hold the budget"
        );
    }
}

/// ai_rate_limiter-MUSE-1 (local half): a request that outlives its window is
/// charged its whole actual usage, whether that is below or above the expired
/// estimate — never just the excess, and never nothing.
#[test]
fn an_aged_out_local_reservation_reconciles_its_full_actual_usage() {
    let algorithm = AiTokenRateAlgorithm::new(10_000, 1);
    for actual in [40_u64, 500] {
        let mut state = algorithm.new_state();
        let t0 = std::time::Instant::now();
        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, t0);
        let reservation_id = reserved.reservation_id.expect("local reservation id");

        let late = t0 + std::time::Duration::from_secs(3);
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(reservation_id),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: actual,
                delta: actual as i64 - 100,
            },
            late,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, late);
        assert_eq!(
            budget.usage,
            Some(actual),
            "an aged-out reservation must charge its full actual usage ({actual})"
        );
    }
}

/// ai_rate_limiter-SOL-2: a body transform runs after `before_proxy`, so a rule
/// that renames `user_text` to `input` turns an ordinary JSON POST into a
/// provider call. The final-body pass must admit and meter it.
#[tokio::test]
async fn a_body_transform_that_creates_an_ai_call_is_admitted_and_metered() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 500,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let inbound =
        json!({"model": "gpt-4o-mini", "user_text": "hello", "max_output_tokens": 100}).to_string();
    let transformed = serde_json::to_vec(
        &json!({"model": "gpt-4o-mini", "input": "hello", "max_output_tokens": 100}),
    )
    .unwrap();

    for round in 0..2 {
        let mut ctx = post_ctx_with_body(&inbound);
        let mut headers = json_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            !has_scoped_meta(&ctx, "ai_ratelimit_request"),
            "round {round}: the inbound body is not an AI request"
        );

        // An unchanged final body stays out of scope.
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, inbound.as_bytes())
                .await,
        );
        assert!(!has_scoped_meta(&ctx, "ai_ratelimit_request"));

        // The transformed body is a Responses call: admitted and reserved.
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, &transformed)
                .await,
        );
        assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
        assert!(reserved_tokens(&ctx) > 0, "round {round}: reserved");

        assert_continue(
            plugin
                .on_response_body(
                    &mut ctx,
                    200,
                    &mut json_headers(),
                    &openai_response(150, 50),
                )
                .await,
        );
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_actual_tokens").map(String::as_str),
            Some("200"),
            "round {round}: the provider usage is charged"
        );
    }

    // 400 tokens are charged; the next transformed call no longer fits.
    let mut ctx = post_ctx_with_body(&inbound);
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &transformed)
            .await,
        Some(429),
    );
}

/// Issue #7568: a body transform that creates an AI call larger than the
/// whole budget is refused on the final-body pass with the non-retryable
/// `400` (no `Retry-After`), and it charges nothing: a call that fits is
/// admitted straight afterwards against an untouched budget.
#[tokio::test]
async fn a_body_transform_that_creates_an_oversized_ai_call_is_refused_with_400() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 500,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let inbound =
        json!({"model": "gpt-4o-mini", "user_text": "hello", "max_output_tokens": 600}).to_string();
    let oversized = serde_json::to_vec(
        &json!({"model": "gpt-4o-mini", "input": "hello", "max_output_tokens": 600}),
    )
    .unwrap();

    let mut ctx = post_ctx_with_body(&inbound);
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &oversized)
        .await
    {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400, "{body}");
            assert!(!headers.contains_key("retry-after"), "{headers:?}");
            assert!(body.contains("limit of 500 tokens"), "{body}");
        }
        other => panic!("expected the oversized 400, got {other:?}"),
    }
    assert_eq!(
        observed_usage(&plugin).await,
        0,
        "the refusal charged nothing"
    );

    let fits = serde_json::to_vec(
        &json!({"model": "gpt-4o-mini", "input": "hello", "max_output_tokens": 100}),
    )
    .unwrap();
    let mut ctx = post_ctx_with_body(&inbound);
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &fits)
            .await,
    );
    assert!(reserved_tokens(&ctx) > 0, "the fitting call is admitted");
}

/// ai_rate_limiter-SOL-3: Cohere v1 chat makes `model` optional. A Cohere-scoped
/// limiter (explicit provider, or the `/v1/chat` path) must meter it.
#[tokio::test]
async fn cohere_v1_requests_without_a_model_are_metered() {
    let body =
        json!({"message": "Tell me about LLMs", "stream": false, "max_tokens": 100}).to_string();
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "provider": "cohere",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = post_ctx_with_body(&body);
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert!(reserved_tokens(&ctx) > 0);
    let reply = serde_json::to_vec(&json!({
        "text": "LLMs are...",
        "meta": {"tokens": {"input_tokens": 20, "output_tokens": 80}}
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &reply)
            .await,
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("100")
    );

    // `auto` scopes a bare `message` by Cohere's chat path, and only there.
    let auto = local_limiter(1000, "total_tokens", "ip");
    let mut chat = post_ctx_with_body(&body);
    chat.path = "/v1/chat".to_string();
    assert_continue(auto.before_proxy(&mut chat, &mut json_headers()).await);
    assert!(has_scoped_meta(&chat, "ai_ratelimit_request"));
    let mut generic = post_ctx_with_body(&body);
    generic.path = "/api/contact".to_string();
    assert_continue(auto.before_proxy(&mut generic, &mut json_headers()).await);
    assert!(!has_scoped_meta(&generic, "ai_ratelimit_request"));
}

/// ai_rate_limiter-SOL-4: `response.incomplete` is a TERMINAL Responses event (a
/// finished response that stopped early) and bills the usage it reports. Under
/// `warn` it must be charged, not refunded as if usage were missing.
#[tokio::test]
async fn a_responses_incomplete_terminal_is_charged_not_refunded() {
    let incomplete = sse_frame(json!({
        "type": "response.incomplete",
        "response": {
            "id": "resp_1",
            "object": "response",
            "status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "usage": {"input_tokens": 20, "output_tokens": 64, "total_tokens": 84}
        }
    }));
    for (label, buffered) in [("streamed", false), ("buffered", true)] {
        let plugin = streaming_limiter("warn");
        let mut ctx = ai_request_ctx(64, "incomplete responses stream");
        assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
        assert!(instance_reserved(&plugin, &ctx) > 0);
        if buffered {
            assert_continue(
                plugin
                    .on_response_body(&mut ctx, 200, &mut sse_headers(), &incomplete)
                    .await,
            );
        } else {
            drive_stream(
                &plugin,
                &mut ctx,
                200,
                "text/event-stream",
                &[&incomplete],
                BodyOutcome::success(incomplete.len() as u64),
            )
            .await;
        }
        assert_eq!(
            observed_usage(&plugin).await,
            84,
            "{label}: response.incomplete usage must be charged"
        );
    }
}

/// ai_rate_limiter-MUSE-2: a JSON POST `serde_json` cannot parse (nesting past
/// its depth limit) that a lenient upstream still serves is an uninspectable
/// candidate — charged from provider usage, and a usage-less 2xx is refused
/// under the default policy — never a free call. A leading BOM is ignored.
#[tokio::test]
async fn unparseable_json_posts_are_uninspectable_candidates_not_free_calls() {
    let deep = format!(
        "{{\"model\":\"m\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":{}1{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(
        serde_json::from_str::<serde_json::Value>(&deep).is_err(),
        "the fixture must exceed the JSON parser's depth limit"
    );
    let plugin = local_limiter(10_000, "total_tokens", "ip");

    let mut metered = post_ctx_with_body(&deep);
    assert_continue(plugin.before_proxy(&mut metered, &mut json_headers()).await);
    assert!(has_scoped_meta(&metered, "ai_ratelimit_request"));
    assert!(has_scoped_meta(
        &metered,
        "ai_ratelimit_compressed_ai_request"
    ));
    assert_eq!(reserved_tokens(&metered), 0);
    assert_continue(
        plugin
            .on_response_body(
                &mut metered,
                200,
                &mut json_headers(),
                &openai_response(30, 20),
            )
            .await,
    );
    assert_eq!(
        scoped_meta(&metered, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("50")
    );

    let mut unmetered = post_ctx_with_body(&deep);
    assert_continue(
        plugin
            .before_proxy(&mut unmetered, &mut json_headers())
            .await,
    );
    assert_reject(
        plugin
            .on_response_body(&mut unmetered, 200, &mut json_headers(), br#"{"ok":true}"#)
            .await,
        Some(502),
    );

    // Prose under a non-JSON label and an empty JSON body stay out of scope.
    let mut text_headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let mut prose = post_ctx_with_body("please call me back");
    assert_continue(plugin.before_proxy(&mut prose, &mut text_headers).await);
    assert!(!has_scoped_meta(&prose, "ai_ratelimit_request"));
    let mut empty = post_ctx_with_body("");
    assert_continue(plugin.before_proxy(&mut empty, &mut json_headers()).await);
    assert!(!has_scoped_meta(&empty, "ai_ratelimit_request"));

    // A BOM-prefixed chat body is parsed and estimated normally.
    let bom = format!(
        "\u{feff}{}",
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    );
    let mut bom_ctx = post_ctx_with_body(&bom);
    assert_continue(plugin.before_proxy(&mut bom_ctx, &mut json_headers()).await);
    assert!(has_scoped_meta(&bom_ctx, "ai_ratelimit_request"));
    assert!(!has_scoped_meta(
        &bom_ctx,
        "ai_ratelimit_compressed_ai_request"
    ));
    assert!(reserved_tokens(&bom_ctx) > 0);
}

/// ai_rate_limiter-MUSE-3: the client-supplied label cannot exempt a call. A
/// chat body sent as `text/plain`, unlabelled, or under a gRPC-Web label is
/// buffered, reserved, and metered like `application/json`.
#[tokio::test]
async fn mislabelled_ai_bodies_are_buffered_and_reserved() {
    for label in [Some("text/plain"), None, Some("application/grpc-web+json")] {
        let plugin = local_limiter(10_000, "total_tokens", "ip");
        let mut ctx = ai_request_ctx(50, "mislabelled");
        ctx.headers.remove("content-type");
        let mut headers = HashMap::new();
        if let Some(label) = label {
            ctx.headers
                .insert("content-type".to_string(), label.to_string());
            headers.insert("content-type".to_string(), label.to_string());
        }
        assert!(
            plugin.should_buffer_request_body(&ctx),
            "{label:?} must be buffered"
        );
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            has_scoped_meta(&ctx, "ai_ratelimit_request"),
            "{label:?} must be classified from its body"
        );
        assert!(instance_reserved(&plugin, &ctx) > 0, "{label:?} reserves");
    }
}

/// A request as the proxy stages it: the size of any body, and a text view only
/// of one that is valid UTF-8.
fn staged_post(label: Option<&str>, body: &[u8]) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata.insert(
        "request_body_size_bytes".to_string(),
        body.len().to_string(),
    );
    if let Ok(text) = std::str::from_utf8(body) {
        ctx.metadata
            .insert("request_body".to_string(), text.to_string());
    }
    let mut headers = HashMap::new();
    if let Some(label) = label {
        headers.insert("content-type".to_string(), label.to_string());
    }
    ctx.headers = headers.clone();
    (ctx, headers)
}

/// Drive the request half: `before_proxy`, then the final request-body hook
/// over the same bytes unless the first one already refused.
async fn drive_request(
    plugin: &AiRateLimiter,
    label: Option<&str>,
    body: &[u8],
) -> (PluginResult, RequestContext) {
    let (mut ctx, mut headers) = staged_post(label, body);
    let early = plugin.before_proxy(&mut ctx, &mut headers).await;
    if !matches!(early, PluginResult::Continue) {
        return (early, ctx);
    }
    let late = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    (late, ctx)
}

/// Encode text as UTF-16 or UTF-32 in either byte order, with and without a
/// byte-order mark.
fn wide_encodings(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut encoded = Vec::new();
    for (bom_name, prefix) in [("", ""), (" with a BOM", "\u{feff}")] {
        let text = format!("{prefix}{text}");
        let utf16: Vec<u16> = text.encode_utf16().collect();
        let utf32: Vec<u32> = text.chars().map(u32::from).collect();
        encoded.push((
            format!("UTF-16LE{bom_name}"),
            utf16.iter().flat_map(|unit| unit.to_le_bytes()).collect(),
        ));
        encoded.push((
            format!("UTF-16BE{bom_name}"),
            utf16.iter().flat_map(|unit| unit.to_be_bytes()).collect(),
        ));
        encoded.push((
            format!("UTF-32LE{bom_name}"),
            utf32.iter().flat_map(|unit| unit.to_le_bytes()).collect(),
        ));
        encoded.push((
            format!("UTF-32BE{bom_name}"),
            utf32.iter().flat_map(|unit| unit.to_be_bytes()).collect(),
        ));
    }
    encoded
}

/// A chat body some JSON decoder reads and this limiter does not is a
/// candidate under every label, as it is under `application/json`: an
/// exhausted budget refuses it, and with `model_limits` its unreadable model
/// refuses it.
#[tokio::test]
async fn unreadable_chat_bodies_are_candidates_under_every_label() {
    let chat = chat_body("caf\u{e9}");
    let mut bodies = wide_encodings(&chat);
    // ASCII text in these encodings is valid UTF-8 as well, so `before_proxy`
    // has a view of it.
    bodies.extend(wide_encodings(&chat_body("m")));
    for (name, prefix) in [
        ("a NUL", "\0"),
        ("a vertical tab", "\u{b}"),
        ("U+00A0", "\u{a0}"),
        ("U+3000", "\u{3000}"),
        ("a comment", "/* c */"),
    ] {
        bodies.push((
            format!("UTF-8 behind {name}"),
            format!("{prefix}{chat}").into_bytes(),
        ));
    }
    let mut latin1 = chat.replace('\u{e9}', "?").into_bytes();
    for byte in &mut latin1 {
        if *byte == b'?' {
            *byte = 0xE9;
        }
    }
    bodies.push(("ISO-8859-1".to_string(), latin1));

    let exhausted = local_limiter(100, "total_tokens", "ip");
    let mut ai = ai_request_ctx(10, "hi");
    assert_continue(exhausted.before_proxy(&mut ai, &mut HashMap::new()).await);
    assert_continue(
        exhausted
            .on_response_body(&mut ai, 200, &mut json_headers(), &openai_response(100, 50))
            .await,
    );
    let fresh = local_limiter(10_000, "total_tokens", "ip");
    let per_model = model_budget_limiter();
    for label in [
        None,
        Some("text/plain"),
        Some("application/octet-stream"),
        Some("application/x-www-form-urlencoded"),
        Some("application/json"),
    ] {
        for (name, body) in &bodies {
            let (result, _) = drive_request(&exhausted, label, body).await;
            assert!(
                matches!(
                    result,
                    PluginResult::Reject {
                        status_code: 429,
                        ..
                    }
                ),
                "{name} under {label:?}: {result:?}"
            );
            let (result, _) = drive_request(&per_model, label, body).await;
            assert!(
                matches!(
                    result,
                    PluginResult::Reject {
                        status_code: 400,
                        ..
                    }
                ),
                "{name} under {label:?}: {result:?}"
            );
            // With room in the budget it is admitted and settled from the
            // provider's reply.
            let (result, ctx) = drive_request(&fresh, label, body).await;
            assert_continue(result);
            assert!(
                has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"),
                "{name} under {label:?}"
            );
        }

        if label == Some("application/json") {
            continue;
        }
        for upload in [
            &b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR"[..],
            &b"\xFF\xD8\xFF\xE0\x00\x10JFIF"[..],
            &b"please call me back"[..],
            &b"model=o1&prompt=hi"[..],
            &b"caf\xE9 au lait"[..],
        ] {
            for plugin in [&exhausted, &per_model] {
                let (result, ctx) = drive_request(plugin, label, upload).await;
                assert_continue(result);
                assert!(
                    !has_scoped_meta(&ctx, "ai_ratelimit_request"),
                    "{upload:?} under {label:?}"
                );
            }
        }
    }
}

/// Under a declared charset other than UTF-8 the provider may read another
/// document from the same bytes (UTF-7 is plain ASCII and still parses), so
/// neither the model nor the size of the prompt is known.
#[tokio::test]
async fn a_chat_body_in_another_charset_is_uninspectable() {
    let per_model = model_budget_limiter();
    let plain = local_limiter(10_000, "total_tokens", "ip");
    let body = chat_body("+AG8-1");
    for (label, readable) in [
        ("application/json; charset=utf-7", false),
        ("application/json; charset=\"utf-7\"", false),
        ("application/json; charset*=utf-8''utf-7", false),
        ("application/json; charset=utf-16", false),
        ("text/plain; charset=utf-7", false),
        ("application/json; charset=\"UTF-8\"", true),
        ("text/plain; charset=utf8", true),
    ] {
        let (result, _) = drive_request(&per_model, Some(label), body.as_bytes()).await;
        let (admitted, ctx) = drive_request(&plain, Some(label), body.as_bytes()).await;
        assert_continue(admitted);
        assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"), "{label}");
        assert_eq!(
            has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"),
            !readable,
            "{label}"
        );
        if readable {
            assert_continue(result);
            assert!(reserved_tokens(&ctx) > 0, "{label}");
        } else {
            assert_reject(result, Some(400));
            assert_eq!(reserved_tokens(&ctx), 0, "{label}");
        }
    }

    // A header rule that relabels an admitted body makes its model unknown.
    let (mut ctx, mut headers) = staged_post(Some("application/json"), body.as_bytes());
    assert_continue(per_model.before_proxy(&mut ctx, &mut headers).await);
    let relabelled = HashMap::from([(
        "content-type".to_string(),
        "application/json; charset=utf-7".to_string(),
    )]);
    assert_reject(
        per_model
            .on_final_request_body_with_context(&mut ctx, &relabelled, body.as_bytes())
            .await,
        Some(400),
    );
}

/// A coded body under a label that does not declare JSON is classified from the
/// plaintext the representation gate decodes for this limiter.
#[tokio::test]
async fn coded_bodies_under_other_labels_are_classified_from_their_plaintext() {
    let coded = b"\x1F\x8Bcoded";
    let coded_post = |label: &str| {
        let (mut ctx, mut headers) = staged_post(Some(label), coded);
        headers.insert("content-encoding".to_string(), "gzip".to_string());
        ctx.headers = headers.clone();
        (ctx, headers)
    };
    let exhausted = local_limiter(100, "total_tokens", "ip");
    let mut ai = ai_request_ctx(10, "hi");
    assert_continue(exhausted.before_proxy(&mut ai, &mut HashMap::new()).await);
    assert_continue(
        exhausted
            .on_response_body(&mut ai, 200, &mut json_headers(), &openai_response(100, 50))
            .await,
    );
    for (plaintext, expected) in [
        (chat_body("m"), Some(429)),
        (too_deep_chat_body("m"), Some(429)),
        ("an ordinary compressed note".to_string(), None),
        (json!({"order_id": 42}).to_string(), None),
    ] {
        let (mut ctx, mut headers) = coded_post("text/plain");
        assert!(exhausted.should_buffer_request_body(&ctx));
        assert_continue(exhausted.before_proxy(&mut ctx, &mut headers).await);
        assert!(exhausted.enforces_final_request_body_policy(&ctx, &headers, coded));
        ferrum_edge::_test_support::stage_final_request_body_plaintext(
            &mut ctx,
            plaintext.into_bytes(),
        );
        let result = exhausted
            .on_final_request_body_with_context(&mut ctx, &headers, coded)
            .await;
        match expected {
            Some(status) => assert_reject(result, Some(status)),
            None => {
                assert_continue(result);
                assert!(!has_scoped_meta(&ctx, "ai_ratelimit_request"));
            }
        }
    }

    // Nothing to claim: no coding, an empty body, a JSON label (admitted as a
    // candidate already), native gRPC, or a method out of scope.
    let plugin = local_limiter(10_000, "total_tokens", "ip");
    let (ctx, headers) = coded_post("text/plain");
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &headers, b""));
    let (plain_ctx, plain_headers) = staged_post(Some("text/plain"), b"note");
    assert!(!plugin.enforces_final_request_body_policy(&plain_ctx, &plain_headers, b"note"));
    let (mut json_ctx, mut json_coded) = coded_post("application/json");
    assert_continue(plugin.before_proxy(&mut json_ctx, &mut json_coded).await);
    assert!(!plugin.enforces_final_request_body_policy(&json_ctx, &json_coded, coded));
    let (grpc_ctx, grpc_headers) = coded_post("application/grpc+json");
    assert!(!plugin.enforces_final_request_body_policy(&grpc_ctx, &grpc_headers, coded));
    let (mut get_ctx, get_headers) = coded_post("text/plain");
    get_ctx.method = "GET".to_string();
    assert!(!plugin.enforces_final_request_body_policy(&get_ctx, &get_headers, coded));
}

/// ai_rate_limiter-MUSE-4: out-of-scope traffic can never be charged, so it
/// must never be refused by an exhausted budget or an unavailable store.
#[tokio::test]
async fn out_of_scope_requests_never_consult_the_budget() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ai = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut ai, &mut HashMap::new()).await);
    assert_continue(
        plugin
            .on_response_body(&mut ai, 200, &mut json_headers(), &openai_response(100, 50))
            .await,
    );
    let (mut probe, mut probe_headers) = budget_probe();
    assert_reject(
        plugin.before_proxy(&mut probe, &mut probe_headers).await,
        Some(429),
    );

    let mut get = create_test_context();
    assert_continue(plugin.before_proxy(&mut get, &mut HashMap::new()).await);
    let mut framed = post_ctx_with_body("\u{0}\u{0}\u{0}\u{0}\u{5}hello");
    let mut framed_headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    )]);
    assert_continue(plugin.before_proxy(&mut framed, &mut framed_headers).await);
    let mut order = post_ctx_with_body(&json!({"order_id": 42}).to_string());
    assert_continue(plugin.before_proxy(&mut order, &mut json_headers()).await);

    // A centralized outage refuses AI admission, never out-of-scope traffic.
    let centralized = AiRateLimiter::new(
        &unreachable_redis_ai_config(None),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut get = create_test_context();
    assert_continue(
        centralized
            .before_proxy(&mut get, &mut HashMap::new())
            .await,
    );
    let mut order = post_ctx_with_body(&json!({"order_id": 42}).to_string());
    assert_continue(
        centralized
            .before_proxy(&mut order, &mut json_headers())
            .await,
    );
    let (mut probe, mut probe_headers) = budget_probe();
    assert_generic_enforcement_unavailable(
        centralized
            .before_proxy(&mut probe, &mut probe_headers)
            .await,
    );
}

/// ai_rate_limiter-MUSE-5: embedding and predict surfaces of supported
/// providers are AI calls, and Cohere Embed's billed units are its usage.
#[tokio::test]
async fn embedding_and_predict_surfaces_are_metered() {
    let plugin = local_limiter(10_000, "total_tokens", "ip");
    let mut embed = post_ctx_with_body(
        &json!({
            "model": "embed-english-v3.0",
            "texts": ["alpha", "beta"],
            "input_type": "search_document"
        })
        .to_string(),
    );
    assert_continue(plugin.before_proxy(&mut embed, &mut json_headers()).await);
    assert!(has_scoped_meta(&embed, "ai_ratelimit_request"));
    let reply = serde_json::to_vec(&json!({
        "id": "emb-1",
        "embeddings": [[0.1, 0.2], [0.3, 0.4]],
        "texts": ["alpha", "beta"],
        "meta": {"api_version": {"version": "1"}, "billed_units": {"input_tokens": 12}}
    }))
    .unwrap();
    assert_continue(
        plugin
            .on_response_body(&mut embed, 200, &mut json_headers(), &reply)
            .await,
    );
    assert_eq!(
        scoped_meta(&embed, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("12")
    );

    for (body, is_ai) in [
        (json!({"content": {"parts": [{"text": "hello"}]}}), true),
        (
            json!({"requests": [{"model": "models/text-embedding-004", "content": {"parts": [{"text": "a"}]}}]}),
            true,
        ),
        (json!({"instances": [{"content": "hello"}]}), true),
        (json!({"instances": [{"prompt": "hello"}]}), true),
        (json!({"instances": [[1.0, 2.0]]}), false),
        (json!({"content": "plain document"}), false),
    ] {
        let mut ctx = post_ctx_with_body(&body.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        assert_eq!(
            has_scoped_meta(&ctx, "ai_ratelimit_request"),
            is_ai,
            "classification of {body}"
        );
    }
}

/// ai_rate_limiter-MUSE-6: wide scripts reserve at least a token per CJK
/// scalar, and recognized media parts reserve `media_token_estimate` each.
#[tokio::test]
async fn estimates_are_script_aware_and_reserve_media() {
    let chat =
        |content: String| json!({"model": "m", "messages": [{"role": "user", "content": content}]});
    let ascii = prompt_tokens_reserved(chat("a".repeat(200))).await;
    let cjk = prompt_tokens_reserved(chat("你".repeat(200))).await;
    assert_eq!(
        cjk - ascii,
        150,
        "200 CJK scalars reserve 200 tokens where 200 ASCII characters reserve 50"
    );

    let vision = json!({
        "model": "m",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "hi"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
            {"type": "image_url", "image_url": {"url": "https://example.com/cat.png"}}
        ]}]
    });
    let mut reserved = Vec::new();
    for media_token_estimate in [0_u64, 500] {
        let plugin = AiRateLimiter::new(
            &json!({
                "token_limit": 1_000_000,
                "count_mode": "prompt_tokens",
                "limit_by": "ip",
                "media_token_estimate": media_token_estimate
            }),
            PluginHttpClient::default(),
        )
        .unwrap();
        let mut ctx = post_ctx_with_body(&vision.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        reserved.push(instance_reserved(&plugin, &ctx));
    }
    assert_eq!(
        reserved[1] - reserved[0],
        1000,
        "two image parts reserve 500 tokens each"
    );
}

/// ai_rate_limiter-MUSE-7: a listed consumer is enforced against its own
/// ceiling; everyone else keeps the default.
#[tokio::test]
async fn consumer_limits_override_the_default_ceiling() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "consumer",
            "consumer_limits": {"testuser": 50},
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_limit").map(String::as_str),
        Some("50")
    );
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &openai_response(30, 20))
            .await,
    );

    let (mut probe, mut probe_headers) = budget_probe();
    match plugin.before_proxy(&mut probe, &mut probe_headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 429);
            assert!(body.contains("exceeds limit 50"), "{body}");
        }
        other => panic!("the overridden consumer must be refused, got {other:?}"),
    }

    // An unlisted caller (here keyed by IP) keeps the default ceiling.
    let (mut other, mut other_headers) = budget_probe();
    other.identified_consumer = None;
    other.authenticated_identity = None;
    assert_continue(plugin.before_proxy(&mut other, &mut other_headers).await);
    assert_eq!(
        scoped_meta(&other, "ai_ratelimit_limit").map(String::as_str),
        Some("1000")
    );

    assert!(
        AiRateLimiter::new(
            &json!({"token_limit": 1000, "limit_by": "ip", "consumer_limits": {"testuser": 50}}),
            PluginHttpClient::default(),
        )
        .is_err(),
        "consumer_limits requires limit_by: consumer"
    );
}

/// ai_rate_limiter-MUSE-7: a listed model has its own window and ceiling and
/// never consumes the default budget.
#[tokio::test]
async fn model_limits_give_a_model_its_own_budget_window() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "model_limits": {"o1": 100},
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let o1_body = json!({
        "model": "o1",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 10
    })
    .to_string();

    let mut o1 = post_ctx_with_body(&o1_body);
    assert_continue(plugin.before_proxy(&mut o1, &mut json_headers()).await);
    assert_eq!(
        scoped_meta(&o1, "ai_ratelimit_budget_model").map(String::as_str),
        Some("o1")
    );
    assert_eq!(
        scoped_meta(&o1, "ai_ratelimit_limit").map(String::as_str),
        Some("100")
    );
    assert_continue(
        plugin
            .on_response_body(&mut o1, 200, &mut json_headers(), &openai_response(80, 40))
            .await,
    );

    let mut o1_again = post_ctx_with_body(&o1_body);
    assert_reject(
        plugin
            .before_proxy(&mut o1_again, &mut json_headers())
            .await,
        Some(429),
    );

    // Another model is charged against the untouched default window.
    let mut other = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut other, &mut HashMap::new()).await);
    assert_eq!(
        scoped_meta(&other, "ai_ratelimit_limit").map(String::as_str),
        Some("100000")
    );
    assert!(!has_scoped_meta(&other, "ai_ratelimit_budget_model"));
    assert_eq!(
        scoped_meta(&other, "ai_ratelimit_usage"),
        scoped_meta(&other, "ai_ratelimit_reserved_tokens"),
        "the default window holds only this call's reservation, not o1's 120 tokens"
    );
}

/// ai_rate_limiter-MUSE-8: budget refusals carry `Retry-After` whether or not
/// telemetry headers are exposed.
#[tokio::test]
async fn budget_refusals_carry_retry_after() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 30, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                &openai_response(100, 50),
            )
            .await,
    );
    let (mut probe, mut probe_headers) = budget_probe();
    match plugin.before_proxy(&mut probe, &mut probe_headers).await {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(headers.get("retry-after").map(String::as_str), Some("30"));
            assert!(
                !headers.contains_key("x-ai-ratelimit-limit"),
                "telemetry stays opt-in"
            );
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
}

// ─── Batch envelopes ─────────────────────────────────────────────────────

fn anthropic_batch(requests: &[serde_json::Value]) -> serde_json::Value {
    let requests: Vec<serde_json::Value> = requests
        .iter()
        .enumerate()
        .map(|(index, params)| json!({"custom_id": index.to_string(), "params": params}))
        .collect();
    json!({"requests": requests})
}

fn gemini_batch(requests: &[serde_json::Value]) -> serde_json::Value {
    let requests: Vec<serde_json::Value> = requests
        .iter()
        .map(|request| json!({"request": request}))
        .collect();
    json!({"batch": {"input_config": {"requests": {"requests": requests}}}})
}

fn chat_request(model: &str, max_tokens: u64) -> serde_json::Value {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "Summarize this text."}],
        "max_tokens": max_tokens
    })
}

/// What a provider answers to the creation of a batch.
fn batch_accepted_response() -> Vec<u8> {
    json!({
        "id": "msgbatch_1",
        "type": "message_batch",
        "processing_status": "in_progress",
        "request_counts": {"processing": 2, "succeeded": 0, "errored": 0}
    })
    .to_string()
    .into_bytes()
}

async fn admitted_reservation(plugin: &AiRateLimiter, body: &serde_json::Value) -> u64 {
    let mut ctx = post_ctx_with_body(&body.to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    reserved_tokens(&ctx)
}

#[tokio::test]
async fn a_batch_reserves_the_sum_of_its_requests() {
    for count_mode in ["total_tokens", "prompt_tokens", "completion_tokens"] {
        let plugin = local_limiter(1_000_000, count_mode, "ip");

        let requests = [chat_request("one", 100), chat_request("two", 250)];
        let mut sum = 0;
        for request in &requests {
            sum += admitted_reservation(&plugin, request).await;
        }
        assert!(sum > 0);
        assert_eq!(
            admitted_reservation(&plugin, &anthropic_batch(&requests)).await,
            sum,
            "{count_mode}"
        );

        let requests = [100, 250].map(|cap| {
            json!({
                "contents": [{"parts": [{"text": "Summarize this text."}]}],
                "generationConfig": {"maxOutputTokens": cap}
            })
        });
        let mut sum = 0;
        for request in &requests {
            sum += admitted_reservation(&plugin, request).await;
        }
        assert!(sum > 0);
        assert_eq!(
            admitted_reservation(&plugin, &gemini_batch(&requests)).await,
            sum,
            "{count_mode}"
        );
    }
}

#[tokio::test]
async fn a_batch_larger_than_the_limit_is_refused() {
    let plugin = local_limiter(1_000, "total_tokens", "ip");
    let request = chat_request("one", 600);
    let mut ctx = post_ctx_with_body(&anthropic_batch(&[request.clone(), request]).to_string());
    match plugin.before_proxy(&mut ctx, &mut json_headers()).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("limit of 1000 tokens"), "{body}");
        }
        other => panic!("an oversized batch must be refused, got {other:?}"),
    }
}

/// The answer to a batch creation carries no usage, so its reservation is the
/// only charge it can have, whatever the policy for a usage-less response.
#[tokio::test]
async fn an_accepted_batch_keeps_its_reservation_charged() {
    let batch = anthropic_batch(&[chat_request("one", 100), chat_request("two", 250)]);
    for policy in ["charge_estimate", "warn", "reject"] {
        let limiter = || {
            AiRateLimiter::new(
                &json!({
                    "token_limit": 100_000,
                    "window_seconds": 60,
                    "limit_by": "ip",
                    "on_unmetered_response": policy,
                    "expose_headers": true
                }),
                PluginHttpClient::default(),
            )
            .unwrap()
        };

        let plugin = limiter();
        let mut ctx = post_ctx_with_body(&batch.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        let reserved = reserved_tokens(&ctx);
        assert!(reserved >= 350, "{policy}: {reserved}");
        assert_continue(
            plugin
                .on_response_body(
                    &mut ctx,
                    200,
                    &mut json_headers(),
                    &batch_accepted_response(),
                )
                .await,
        );
        assert_eq!(observed_usage(&plugin).await, reserved, "{policy}");

        // A batch the provider refused costs nothing.
        let plugin = limiter();
        let mut ctx = post_ctx_with_body(&batch.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        assert_continue(
            plugin
                .on_response_body(&mut ctx, 400, &mut json_headers(), br#"{"type":"error"}"#)
                .await,
        );
        assert_eq!(observed_usage(&plugin).await, 0, "{policy}");
    }
}

/// Without a reservation there is nothing to keep, so the policy applies.
#[tokio::test]
async fn a_batch_without_an_estimate_follows_the_unmetered_policy() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "ip",
            "count_mode": "completion_tokens",
            "on_unmetered_response": "reject"
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let batch = gemini_batch(&[json!({"contents": [{"parts": [{"text": "hi"}]}]})]);
    let mut ctx = post_ctx_with_body(&batch.to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert_eq!(reserved_tokens(&ctx), 0);
    assert_reject(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                br#"{"name":"batches/1"}"#,
            )
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn a_batch_is_charged_to_the_one_model_budget_of_its_requests() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "model_limits": {"o1": 1000}
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    for (models, budget_model) in [(["o1", "o1"], Some("o1")), (["cheap", "cheaper"], None)] {
        let batch = anthropic_batch(&models.map(|model| chat_request(model, 10)));
        let mut ctx = post_ctx_with_body(&batch.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_budget_model").map(String::as_str),
            budget_model
        );
    }

    let mixed = anthropic_batch(&["o1", "cheap"].map(|model| chat_request(model, 10))).to_string();
    let assert_refused = |result: PluginResult| match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("one token budget"), "{body}");
        }
        other => panic!("a batch over several budgets must be refused, got {other:?}"),
    };
    let mut ctx = post_ctx_with_body(&mixed);
    assert_refused(plugin.before_proxy(&mut ctx, &mut json_headers()).await);

    // A later transform cannot introduce the mix either.
    let mut ctx = post_ctx_with_body(&chat_request("cheap", 10).to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert_refused(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), mixed.as_bytes())
            .await,
    );
}

/// A decoded body that is classified only in the final hook reserves nothing
/// for an ordinary call, whose response is charged. A batch has no such charge.
#[tokio::test]
async fn a_batch_classified_in_the_final_hook_reserves_its_estimate() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "on_unmetered_response": "reject",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.metadata.insert(
        "compression:request_encoding".to_string(),
        "gzip".to_string(),
    );
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let batch = anthropic_batch(&[chat_request("one", 100), chat_request("two", 250)]);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, batch.to_string().as_bytes())
            .await,
    );
    let reserved = reserved_tokens(&ctx);
    assert!(reserved >= 350, "{reserved}");
    assert_continue(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                &batch_accepted_response(),
            )
            .await,
    );
    assert_eq!(observed_usage(&plugin).await, reserved);
}

/// Request bodies that carry `payload` as an image or file outside a direct
/// content part, with the number of media items each one has.
fn media_outside_direct_parts(payload: &str) -> [(&'static str, serde_json::Value, u64); 8] {
    let data_url = format!("data:image/png;base64,{payload}");
    let anthropic_image = json!({
        "type": "image",
        "source": {"type": "base64", "media_type": "image/png", "data": payload}
    });
    [
        (
            "Anthropic tool_result",
            json!({"model": "m", "messages": [{"role": "user", "content": [{
                "type": "tool_result",
                "tool_use_id": "t1",
                "content": [{"type": "text", "text": "two pages"}, anthropic_image, anthropic_image]
            }]}]}),
            2,
        ),
        (
            "Converse blocks",
            json!({"modelId": "m", "messages": [{"role": "user", "content": [
                {"image": {"format": "png", "source": {"bytes": payload}}},
                {"document": {"format": "pdf", "name": "d", "source": {"bytes": payload}}},
                {"video": {"format": "mp4", "source": {"bytes": payload}}}
            ]}]}),
            3,
        ),
        (
            "Converse toolResult",
            json!({"modelId": "m", "messages": [{"role": "user", "content": [{"toolResult": {
                "toolUseId": "t1",
                "content": [{"image": {"format": "png", "source": {"bytes": payload}}}]
            }}]}]}),
            1,
        ),
        (
            "Ollama chat",
            json!({"model": "m", "messages": [
                {"role": "user", "content": "compare", "images": [payload, payload]}
            ]}),
            2,
        ),
        (
            "Ollama generate",
            json!({"model": "m", "prompt": "describe", "images": [payload]}),
            1,
        ),
        (
            "Responses function_call_output",
            json!({"model": "m", "input": [{
                "type": "function_call_output",
                "call_id": "c1",
                "output": [{"type": "input_image", "image_url": data_url}]
            }]}),
            1,
        ),
        (
            "Responses custom_tool_call_output",
            json!({"model": "m", "input": [{
                "type": "custom_tool_call_output",
                "call_id": "c1",
                "output": [{"type": "input_image", "image_url": data_url}]
            }]}),
            1,
        ),
        (
            "Responses computer_call_output",
            json!({"model": "m", "input": [{
                "type": "computer_call_output",
                "call_id": "c1",
                "output": {"type": "computer_screenshot", "image_url": data_url}
            }]}),
            1,
        ),
    ]
}

/// One limiter per case: an admitted reservation stays charged to its window.
fn media_limiter(media_token_estimate: u64) -> AiRateLimiter {
    AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "count_mode": "prompt_tokens",
            "limit_by": "ip",
            "media_token_estimate": media_token_estimate
        }),
        PluginHttpClient::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn media_outside_direct_parts_is_reserved_as_media() {
    // Counted as text, one payload alone would exceed the whole budget.
    let payload = "A".repeat(900_000);
    for (label, body, items) in media_outside_direct_parts(&payload) {
        let text = admitted_reservation(&media_limiter(0), &body).await;
        assert!(text > 0 && text < 150, "{label}: {text}");
        assert_eq!(
            admitted_reservation(&media_limiter(500), &body).await,
            text + 500 * items,
            "{label}"
        );
    }
}

/// The same places count in full when they hold prose.
#[tokio::test]
async fn text_in_media_places_is_counted() {
    let prose = "billed words ".repeat(400);
    for (label, body, items) in media_outside_direct_parts(&prose) {
        // The data URL prefix makes any payload a URL leaf.
        if label.starts_with("Responses") {
            continue;
        }
        let reserved = prompt_tokens_reserved(body).await;
        assert!(reserved >= 1300 * items, "{label}: {reserved}");
    }

    let converse_text = json!({"modelId": "m", "messages": [{"role": "user", "content": [
        {"document": {"format": "txt", "name": "d", "source": {"text": prose}}}
    ]}]});
    let reserved = admitted_reservation(&media_limiter(50_000), &converse_text).await;
    assert!((1300..50_000).contains(&reserved), "{reserved}");
}

/// A tool result admits only the media of its own provider, and only in its own
/// item. Anywhere else the payload is text.
#[tokio::test]
async fn media_in_a_wrong_parent_or_family_is_counted_as_text() {
    let payload = "A".repeat(8_000);
    let data_url = format!("data:image/png;base64,{payload}");
    let input_image = json!({"type": "input_image", "image_url": data_url});
    let screenshot = json!({"type": "computer_screenshot", "image_url": data_url});
    let openai_image = json!({"type": "image_url", "image_url": {"url": data_url}});
    let anthropic_image = json!({
        "type": "image",
        "source": {"type": "base64", "media_type": "image/png", "data": payload}
    });
    let converse_image = json!({"image": {"format": "png", "source": {"bytes": payload}}});
    let input = |item: serde_json::Value| json!({"model": "m", "input": [item]});
    let tool_result = |part: &serde_json::Value| {
        json!({"model": "m", "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [part]}
        ]}]})
    };
    let converse_result = |part: &serde_json::Value| {
        json!({"modelId": "m", "messages": [{"role": "user", "content": [
            {"toolResult": {"toolUseId": "t1", "content": [part]}}
        ]}]})
    };
    for (label, body) in [
        (
            "output of a message",
            input(json!({"type": "message", "role": "user", "content": "hi",
                "output": [input_image]})),
        ),
        (
            "output of an untyped item",
            input(json!({"role": "user", "content": "hi", "output": [input_image]})),
        ),
        (
            "screenshot in a message",
            input(json!({"role": "user", "content": [screenshot]})),
        ),
        (
            "screenshot of a function call",
            input(json!({"type": "function_call_output", "call_id": "c", "output": [screenshot]})),
        ),
        (
            "input image of a computer call",
            input(json!({"type": "computer_call_output", "call_id": "c", "output": input_image})),
        ),
        ("OpenAI part in tool_result", tool_result(&openai_image)),
        ("Converse part in tool_result", tool_result(&converse_image)),
        ("OpenAI part in toolResult", converse_result(&openai_image)),
        (
            "Anthropic part in toolResult",
            converse_result(&anthropic_image),
        ),
        (
            "toolResult in a typed part",
            json!({"model": "m", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "hi", "toolResult": {"content": [converse_image]}}
            ]}]}),
        ),
        (
            "toolResult beside another block",
            json!({"modelId": "m", "messages": [{"role": "user", "content": [
                {"text": "hi", "toolResult": {"content": [converse_image]}}
            ]}]}),
        ),
        (
            "Converse image beside another block",
            json!({"modelId": "m", "messages": [{"role": "user", "content": [
                {"text": "hi", "image": {"format": "png", "source": {"bytes": payload}}}
            ]}]}),
        ),
        (
            "Converse block with two media",
            converse_result(&json!({
                "image": {"format": "png", "source": {"bytes": payload}},
                "document": {"format": "pdf", "name": "d", "source": {"bytes": payload}}
            })),
        ),
        (
            "parts of a chat message",
            json!({"modelId": "m", "messages": [{"role": "user", "parts": [converse_image]}]}),
        ),
        (
            "content of a Gemini message",
            json!({"contents": [{"role": "user", "content": [
                {"inline_data": {"mime_type": "image/png", "data": payload}}
            ]}]}),
        ),
    ] {
        let reserved = admitted_reservation(&media_limiter(50_000), &body).await;
        assert!((2_000..50_000).contains(&reserved), "{label}: {reserved}");
    }
}

/// A payload that the estimate counts as text is not charged as a medium too.
/// A stored file has no payload in the request, so only its name counts.
#[tokio::test]
async fn media_and_text_payloads_are_told_apart() {
    let prose = "billed words ".repeat(400);
    let text_document = json!({
        "type": "document",
        "source": {"type": "text", "media_type": "text/plain", "data": prose}
    });
    let anthropic = |part: serde_json::Value| json!({"model": "m", "messages": [{"role": "user", "content": [part]}]});
    let in_result = |part: serde_json::Value| {
        anthropic(json!({"type": "tool_result", "tool_use_id": "t1", "content": [part]}))
    };
    let converse = |source: serde_json::Value| {
        json!({"modelId": "m", "messages": [{"role": "user", "content": [{"toolResult": {
            "toolUseId": "t1",
            "content": [{"document": {"format": "txt", "name": "d", "source": source}}]
        }}]}]})
    };
    let stored = json!({"type": "image", "source": {"type": "file", "file_id": "file_1"}});
    let input = |item: serde_json::Value| json!({"model": "m", "input": [item]});
    for (label, body) in [
        ("text document", anthropic(text_document.clone())),
        ("text document in a tool result", in_result(text_document)),
        ("Converse text", converse(json!({"text": prose}))),
        ("Converse prose as bytes", converse(json!({"bytes": prose}))),
    ] {
        let reserved = admitted_reservation(&media_limiter(50_000), &body).await;
        assert!((1_300..50_000).contains(&reserved), "{label}: {reserved}");
    }
    // Too short to be told from a word.
    let short = converse(json!({"bytes": "aGVsbG8="}));
    let reserved = admitted_reservation(&media_limiter(50_000), &short).await;
    assert!(reserved < 200, "{reserved}");
    for (label, body) in [
        ("stored file", anthropic(stored.clone())),
        ("stored file in a tool result", in_result(stored)),
        (
            "S3 object",
            converse(json!({"s3Location": {"uri": "s3://bucket/key"}})),
        ),
        (
            "Responses image",
            input(json!({"role": "user", "content": [
                {"type": "input_image", "file_id": "file_1"}
            ]})),
        ),
        (
            "Responses file in a function call result",
            input(
                json!({"type": "function_call_output", "call_id": "c", "output": [
                    {"type": "input_file", "file_id": "file_1"}
                ]}),
            ),
        ),
        (
            "Responses screenshot",
            input(json!({"type": "computer_call_output", "call_id": "c",
                "output": {"type": "computer_screenshot", "file_id": "file_1"}})),
        ),
    ] {
        let reserved = admitted_reservation(&media_limiter(50_000), &body).await;
        assert!((50_000..50_200).contains(&reserved), "{label}: {reserved}");
    }
}

/// Gemini takes a bare object for a list of one.
#[tokio::test]
async fn gemini_lists_of_one_are_estimated_like_lists() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "media_token_estimate": 1000
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let image = json!({"inline_data": {
        "mime_type": "image/png",
        "data": base64::engine::general_purpose::STANDARD.encode([7_u8; 9000])
    }});
    let list = json!({"contents": [{"role": "user", "parts": [image]}]});
    let bare = json!({"contents": {"role": "user", "parts": image}});
    let reserved = admitted_reservation(&plugin, &list).await;
    assert!((1000..2000).contains(&reserved), "{reserved}");
    assert_eq!(admitted_reservation(&plugin, &bare).await, reserved);

    let embed = json!({"content": {"parts": {"text": "Summarize this text."}}});
    assert!(admitted_reservation(&plugin, &embed).await > 0);
}

// ─── PR #6847 review round 1 (PR6847-SOL-1..5) ───────────────────────────

/// A JSON chat document nested past `serde_json`'s depth limit.
fn too_deep_chat_body(model: &str) -> String {
    format!(
        "{{\"model\":\"{model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":{}1{}}}",
        "[".repeat(200),
        "]".repeat(200)
    )
}

fn model_budget_limiter() -> AiRateLimiter {
    AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "model_limits": {"o1": 100},
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap()
}

fn chat_body(model: &str) -> String {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 10
    })
    .to_string()
}

/// PR6847-SOL-1: a gRPC-Web label is non-AI only when the body really is a
/// frame. An unparseable body that begins like a JSON object stays an
/// uninspectable candidate under that label too.
#[tokio::test]
async fn an_unparseable_json_object_under_a_grpc_web_label_is_a_candidate() {
    let plugin = local_limiter(10_000, "total_tokens", "ip");
    let deep = too_deep_chat_body("m");
    let mut headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web+json".to_string(),
    )]);
    let mut ctx = post_ctx_with_body(&deep);
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"));
    assert_reject(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), br#"{"ok":true}"#)
            .await,
        Some(502),
    );

    // A genuine frame under the same label stays out of scope.
    let mut frame = post_ctx_with_body("\u{0}\u{0}\u{0}\u{0}\u{7}{\"a\":1}");
    assert_continue(plugin.before_proxy(&mut frame, &mut headers).await);
    assert!(!has_scoped_meta(&frame, "ai_ratelimit_request"));
}

/// PR6847-SOL-2: each listed model owns an independent window, so with
/// `model_limits` a candidate whose model cannot be read is refused rather
/// than admitted against any single window — here model `b` is exhausted
/// while the smaller `a` window is still empty.
#[tokio::test]
async fn uninspectable_candidates_cannot_escape_a_model_budget() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "model_limits": {"a": 100, "b": 200}
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut b = post_ctx_with_body(&chat_body("b"));
    assert_continue(plugin.before_proxy(&mut b, &mut json_headers()).await);
    assert_continue(
        plugin
            .on_response_body(&mut b, 200, &mut json_headers(), &openai_response(150, 50))
            .await,
    );
    let mut b_again = post_ctx_with_body(&chat_body("b"));
    assert_reject(
        plugin.before_proxy(&mut b_again, &mut json_headers()).await,
        Some(429),
    );

    // A still-compressed call (to `b`, unknowably) is refused with 415.
    let (mut compressed, mut gzip_headers) = budget_probe();
    match plugin
        .before_proxy(&mut compressed, &mut gzip_headers)
        .await
    {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 415);
            assert_eq!(
                headers.get("accept-encoding").map(String::as_str),
                Some("identity")
            );
        }
        other => panic!("an unknown-model compressed call must be refused, got {other:?}"),
    }
    assert!(!has_scoped_meta(&compressed, "ai_ratelimit_request"));

    // An unparseable body is refused with 400.
    let mut deep = post_ctx_with_body(&too_deep_chat_body("b"));
    assert_reject(
        plugin.before_proxy(&mut deep, &mut json_headers()).await,
        Some(400),
    );

    // Without model budgets the same candidate is admitted as before.
    let plain = local_limiter(10_000, "total_tokens", "ip");
    let (mut compressed, mut gzip_headers) = budget_probe();
    assert_continue(plain.before_proxy(&mut compressed, &mut gzip_headers).await);
    assert!(has_scoped_meta(&compressed, "ai_ratelimit_request"));
}

/// PR6847-SOL-2: the decoded fallback is attributed to the model its final
/// plaintext names and checked against that model's window; a plaintext that
/// still cannot be read is refused.
#[tokio::test]
async fn the_decoded_fallback_attributes_its_real_model() {
    let plugin = model_budget_limiter();
    let deferred = || {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.metadata.insert(
            "compression:request_encoding".to_string(),
            "gzip".to_string(),
        );
        ctx
    };
    for (model, expected) in [("cheap", None), ("o1", Some("o1"))] {
        let mut ctx = deferred();
        let mut headers = json_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(has_scoped_meta(
            &ctx,
            "ai_ratelimit_deferred_compressed_classify"
        ));
        assert!(!has_scoped_meta(&ctx, "ai_ratelimit_budget_model"));
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, chat_body(model).as_bytes())
                .await,
        );
        assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
        assert_eq!(
            scoped_meta(&ctx, "ai_ratelimit_budget_model").map(String::as_str),
            expected,
            "{model}: the decoded body's model decides the budget"
        );
        if model == "o1" {
            assert_continue(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), &openai_response(80, 40))
                    .await,
            );
        }
    }

    // o1 is now exhausted: a decoded o1 call is refused on o1's window.
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, chat_body("o1").as_bytes())
            .await,
        Some(429),
    );

    // A decoded o1 call whose own estimate exceeds o1's whole ceiling can
    // never be admitted: the non-retryable oversized 400, not o1's 429.
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let oversized = json!({
        "model": "o1",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 500
    })
    .to_string();
    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, oversized.as_bytes())
        .await
    {
        PluginResult::Reject {
            status_code,
            body,
            headers,
            ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("limit of 100 tokens"), "{body}");
            assert!(!headers.contains_key("retry-after"));
        }
        other => panic!("an oversized decoded call must be refused with 400, got {other:?}"),
    }
    // The same on a budget with room: a fresh limiter whose o1 window is empty.
    let fresh = model_budget_limiter();
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(fresh.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        fresh
            .on_final_request_body_with_context(&mut ctx, &headers, oversized.as_bytes())
            .await,
        Some(400),
    );

    // A decoded plaintext that does not parse cannot name its model.
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                too_deep_chat_body("o1").as_bytes(),
            )
            .await,
        Some(400),
    );
}

/// Issue #7568: the decoded fallback consults no budget in `before_proxy`, so
/// an exhausted DEFAULT window cannot answer a call that the final body
/// attributes to another model: an oversized `o1` estimate still gets the
/// non-retryable `400`, and a fitting `o1` call is admitted on its own empty
/// window. A decoded call that stays on the default window is still refused by
/// the exhausted default window, while a decoded body that is not an AI call
/// never consults the budget, exactly like a plaintext non-AI body.
#[tokio::test]
async fn an_exhausted_default_window_does_not_preempt_the_decoded_fallback() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "model_limits": {"o1": 100},
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut cheap = post_ctx_with_body(&chat_body("cheap"));
    assert_continue(plugin.before_proxy(&mut cheap, &mut json_headers()).await);
    assert_continue(
        plugin
            .on_response_body(
                &mut cheap,
                200,
                &mut json_headers(),
                &openai_response(900, 100),
            )
            .await,
    );
    let mut cheap_again = post_ctx_with_body(&chat_body("cheap"));
    assert_reject(
        plugin
            .before_proxy(&mut cheap_again, &mut json_headers())
            .await,
        Some(429),
    );

    let deferred = || {
        let mut ctx = create_test_context();
        ctx.method = "POST".to_string();
        ctx.metadata.insert(
            "compression:request_encoding".to_string(),
            "gzip".to_string(),
        );
        ctx
    };
    let oversized = json!({
        "model": "o1",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 500
    })
    .to_string();
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, oversized.as_bytes())
        .await
    {
        PluginResult::Reject {
            status_code,
            body,
            headers,
            ..
        } => {
            assert_eq!(status_code, 400);
            assert!(body.contains("limit of 100 tokens"), "{body}");
            assert!(!headers.contains_key("retry-after"));
        }
        other => panic!("an oversized decoded o1 call must be refused with 400, got {other:?}"),
    }

    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, chat_body("o1").as_bytes())
            .await,
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_budget_model").map(String::as_str),
        Some("o1")
    );
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));

    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, chat_body("cheap").as_bytes())
            .await,
        Some(429),
    );

    let non_ai = r#"{"hello":"world"}"#;
    let mut plaintext = post_ctx_with_body(non_ai);
    assert_continue(
        plugin
            .before_proxy(&mut plaintext, &mut json_headers())
            .await,
    );
    let mut ctx = deferred();
    let mut headers = json_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, non_ai.as_bytes())
            .await,
    );
    assert!(!has_scoped_meta(&ctx, "ai_ratelimit_request"));
}

/// PR6847-SOL-3 (round 2): a transform that rewrites an admitted call into a
/// body the gateway cannot parse may now name any model, so it is refused —
/// and the gateway rejection releases the admitted reservation.
#[tokio::test]
async fn an_admitted_call_rewritten_into_an_unparseable_body_is_refused() {
    let plugin = model_budget_limiter();
    let cheap = chat_body("cheap");

    let mut ctx = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    let reservation = reserved_tokens(&ctx);
    assert!(reservation > 0);
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                too_deep_chat_body("o1").as_bytes(),
            )
            .await,
        Some(400),
    );
    // The proxy replays the rejection through `after_proxy`, which releases.
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(plugin.after_proxy(&mut ctx, 400, &mut HashMap::new()).await);

    let mut next = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut next, &mut json_headers()).await);
    assert_eq!(
        scoped_meta(&next, "ai_ratelimit_usage").map(String::as_str),
        Some(reservation.to_string().as_str()),
        "the refused call's reservation was released"
    );
}

/// PR6847-SOL-3: a transform that changes `model` moves the reservation to
/// the final model's budget, and is refused when that window is exhausted.
#[tokio::test]
async fn a_model_rewrite_is_charged_to_the_final_models_budget() {
    let plugin = model_budget_limiter();
    let cheap = chat_body("cheap");
    let o1 = chat_body("o1");

    let mut ctx = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert!(!has_scoped_meta(&ctx, "ai_ratelimit_budget_model"));
    let default_reservation = reserved_tokens(&ctx);
    assert!(default_reservation > 0);

    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), o1.as_bytes())
            .await,
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_budget_model").map(String::as_str),
        Some("o1")
    );
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_limit").map(String::as_str),
        Some("100")
    );
    assert!(reserved_tokens(&ctx) > 0);

    // The default window no longer holds the moved reservation: a new cheap
    // call sees only its own reservation there.
    let mut next = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut next, &mut json_headers()).await);
    assert_eq!(
        scoped_meta(&next, "ai_ratelimit_usage").map(String::as_str),
        Some(default_reservation.to_string().as_str())
    );

    // The provider's usage is charged to o1's window...
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &openai_response(80, 40))
            .await,
    );
    // ...so the next rewrite into o1 is refused.
    let mut again = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut again, &mut json_headers()).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut again, &json_headers(), o1.as_bytes())
            .await,
        Some(429),
    );
}

/// PR6847-SOL-4: a transform that creates an AI request the gateway cannot
/// parse enters the fail-closed candidate lifecycle, as at `before_proxy`.
#[tokio::test]
async fn an_unparseable_transformed_body_is_an_uninspectable_candidate() {
    let plugin = local_limiter(10_000, "total_tokens", "ip");
    let inbound = json!({"model": "m", "user_text": "hi"}).to_string();
    let transformed = too_deep_chat_body("m");

    let mut metered = post_ctx_with_body(&inbound);
    assert_continue(plugin.before_proxy(&mut metered, &mut json_headers()).await);
    assert!(!has_scoped_meta(&metered, "ai_ratelimit_request"));
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut metered,
                &json_headers(),
                transformed.as_bytes(),
            )
            .await,
    );
    assert!(has_scoped_meta(&metered, "ai_ratelimit_request"));
    assert!(has_scoped_meta(
        &metered,
        "ai_ratelimit_compressed_ai_request"
    ));
    assert_continue(
        plugin
            .on_response_body(
                &mut metered,
                200,
                &mut json_headers(),
                &openai_response(30, 20),
            )
            .await,
    );
    assert_eq!(
        scoped_meta(&metered, "ai_ratelimit_actual_tokens").map(String::as_str),
        Some("50")
    );

    let mut unmetered = post_ctx_with_body(&inbound);
    assert_continue(
        plugin
            .before_proxy(&mut unmetered, &mut json_headers())
            .await,
    );
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut unmetered,
                &json_headers(),
                transformed.as_bytes(),
            )
            .await,
    );
    assert_reject(
        plugin
            .on_response_body(&mut unmetered, 200, &mut json_headers(), br#"{"ok":true}"#)
            .await,
        Some(502),
    );
}

/// PR6847-SOL-5: a `GET` never consults the budget, even when another plugin
/// staged an AI-shaped body for it.
#[tokio::test]
async fn a_body_bearing_get_never_consults_the_budget() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ai = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut ai, &mut HashMap::new()).await);
    assert_continue(
        plugin
            .on_response_body(&mut ai, 200, &mut json_headers(), &openai_response(100, 50))
            .await,
    );

    let staged_get = || {
        let mut ctx = create_test_context();
        ctx.metadata
            .insert("request_body".to_string(), chat_body("gpt-4o-mini"));
        ctx
    };
    let mut get = staged_get();
    assert_continue(plugin.before_proxy(&mut get, &mut json_headers()).await);
    assert!(!has_scoped_meta(&get, "ai_ratelimit_request"));

    let centralized = AiRateLimiter::new(
        &unreachable_redis_ai_config(None),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut get = staged_get();
    assert_continue(
        centralized
            .before_proxy(&mut get, &mut json_headers())
            .await,
    );
    assert!(!has_scoped_meta(&get, "ai_ratelimit_request"));
}

// ─── GHSA-49cr-v28q-9hgp: duplicate JSON members ─────────────────────────

/// Duplicate member names make the budgeted document and the forwarded bytes
/// two different documents: `serde_json` keeps the LAST `model`, while a
/// first-key-wins upstream serves the FIRST. Such a body cannot name its model
/// budget, so with `model_limits` it is refused like any other unreadable
/// candidate, at arrival and on the final backend-visible body.
#[tokio::test]
async fn a_duplicated_model_member_cannot_select_a_model_budget() {
    let plugin = model_budget_limiter();
    let ambiguous = [
        // Charged to the default window as `cheap`, served as `o1`.
        r#"{"model":"o1","model":"cheap","messages":[{"role":"user","content":"hi"}],"max_tokens":10}"#,
        // An escaped spelling of the same member name.
        r#"{"model":"o1","mod\u0065l":"cheap","messages":[{"role":"user","content":"hi"}],"max_tokens":10}"#,
        // A nested duplicate changes the prompt estimate.
        r#"{"model":"o1","messages":[{"role":"user","content":"a long prompt","content":"hi"}],"max_tokens":10}"#,
    ];
    for body in ambiguous {
        let mut ctx = post_ctx_with_body(body);
        assert_reject(
            plugin.before_proxy(&mut ctx, &mut json_headers()).await,
            Some(400),
        );
        assert!(
            !has_scoped_meta(&ctx, "ai_ratelimit_budget_model"),
            "{body}"
        );
        assert!(!has_scoped_meta(&ctx, "ai_ratelimit_request"), "{body}");
    }

    // An admitted call a transform rewrites into a duplicate-member body is
    // refused on the final body instead of being re-attributed.
    let mut ctx = post_ctx_with_body(&chat_body("cheap"));
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), ambiguous[0].as_bytes())
            .await,
        Some(400),
    );

    // Without model budgets the same body is an uninspectable AI candidate:
    // admitted with no estimate taken from the ambiguous document.
    let plain = local_limiter(10_000, "total_tokens", "ip");
    let mut ctx = post_ctx_with_body(ambiguous[0]);
    assert_continue(plain.before_proxy(&mut ctx, &mut json_headers()).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"));
}

/// The same holds for a member name in another letter case, which some backends
/// accept: the budget would be read from another name than the backend uses.
#[tokio::test]
async fn a_model_member_in_another_letter_case_cannot_select_a_model_budget() {
    let plugin = model_budget_limiter();
    let ambiguous = [
        r#"{"model":"cheap","Model":"o1","messages":[{"role":"user","content":"hi"}],"max_tokens":10}"#,
        r#"{"Model":"o1","messages":[{"role":"user","content":"hi"}],"max_tokens":10}"#,
        r#"{"model":"o1","messages":[{"role":"user","content":"hi"}],"Max_Tokens":90000}"#,
        r#"{"model":"o1","Messages":[{"role":"user","content":"a long prompt"}],"max_tokens":10}"#,
    ];
    for body in ambiguous {
        let mut ctx = post_ctx_with_body(body);
        assert_reject(
            plugin.before_proxy(&mut ctx, &mut json_headers()).await,
            Some(400),
        );
        assert!(
            !has_scoped_meta(&ctx, "ai_ratelimit_budget_model"),
            "{body}"
        );

        let mut ctx = post_ctx_with_body(&chat_body("cheap"));
        assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
                .await,
            Some(400),
        );
    }

    // Without model budgets it is an AI candidate that cannot be read.
    let plain = local_limiter(10_000, "total_tokens", "ip");
    let mut ctx = post_ctx_with_body(ambiguous[0]);
    assert_continue(plain.before_proxy(&mut ctx, &mut json_headers()).await);
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_request"));
    assert!(has_scoped_meta(&ctx, "ai_ratelimit_compressed_ai_request"));
}

// ─── GHSA-rxwj-x6c6-f4j5: Consumer vs external identity ─────────────────

/// `consumer_limits` names mapped Consumers only, and `limit_by: consumer`
/// keeps an external identity that spells a Consumer's username on its own
/// window.
#[tokio::test]
async fn consumer_limits_and_windows_never_apply_to_an_external_identity() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1000,
            "window_seconds": 60,
            "limit_by": "consumer",
            "consumer_limits": {"testuser": 50},
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    // The mapped Consumer `testuser` spends its 50-token override.
    let mut consumer = ai_request_ctx(10, "hi");
    assert_continue(
        plugin
            .before_proxy(&mut consumer, &mut HashMap::new())
            .await,
    );
    assert_eq!(
        scoped_meta(&consumer, "ai_ratelimit_limit").map(String::as_str),
        Some("50")
    );
    assert_continue(
        plugin
            .on_response_body(
                &mut consumer,
                200,
                &mut json_headers(),
                &openai_response(30, 20),
            )
            .await,
    );

    // A jwks_auth principal named `testuser` gets neither the override nor the
    // Consumer's exhausted window.
    let mut external = ai_request_ctx(10, "hi");
    super::plugin_utils::commit_external_identity(&mut external, "testuser", "jwks_auth");
    assert_continue(
        plugin
            .before_proxy(&mut external, &mut HashMap::new())
            .await,
    );
    assert_eq!(
        scoped_meta(&external, "ai_ratelimit_limit").map(String::as_str),
        Some("1000")
    );
    assert_eq!(
        scoped_meta(&external, "ai_ratelimit_usage"),
        scoped_meta(&external, "ai_ratelimit_reserved_tokens"),
        "the external window holds only this call's reservation"
    );
}

// ─── Reservation larger than the ceiling (issue #7568) ──────────────────

/// The reservation `ai_request_ctx(max_tokens, "hi")` takes, measured on an
/// unconstrained instance.
async fn hi_reservation(max_tokens: u64) -> u64 {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 1_000_000,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(max_tokens, "hi");
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    let usage: u64 = scoped_meta(&ctx, "ai_ratelimit_usage")
        .expect("exposed usage")
        .parse()
        .unwrap();
    assert!(
        usage > max_tokens,
        "the prompt estimate is added to the cap"
    );
    usage
}

/// A request whose own reservation exceeds the ceiling can never be admitted,
/// so it gets a non-retryable `400` naming the estimate, with no
/// `Retry-After` and no false `remaining: 0` / `usage: 0`, and it reserves
/// nothing: a smaller request is admitted straight afterwards.
#[tokio::test]
async fn reservation_above_the_token_limit_is_a_non_retryable_400() {
    let oversized = hi_reservation(4000).await;
    let small = hi_reservation(10).await;
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 3000,
            "window_seconds": 3600,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(4000, "hi");
    match plugin.before_proxy(&mut ctx, &mut json_headers()).await {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400, "{body}");
            assert!(
                !headers.contains_key("retry-after"),
                "no retry can succeed, so no Retry-After: {headers:?}"
            );
            assert_eq!(headers.get("x-ai-ratelimit-limit").unwrap(), "3000");
            assert_eq!(headers.get("x-ai-ratelimit-window").unwrap(), "3600");
            assert!(
                !headers.contains_key("x-ai-ratelimit-remaining")
                    && !headers.contains_key("x-ai-ratelimit-usage"),
                "the budget was not consulted, so no usage/remaining: {headers:?}"
            );
            let parsed: serde_json::Value = serde_json::from_str(&body).expect("JSON body");
            assert_eq!(parsed["error"], "AI request exceeds token limit");
            let details = parsed["details"].as_str().unwrap();
            assert!(
                details.contains(&format!("estimated {oversized} tokens")),
                "{details}"
            );
            assert!(details.contains("limit of 3000 tokens"), "{details}");
            assert!(!details.contains("Token usage 0"), "{details}");
        }
        other => panic!("expected the oversized reservation to be refused, got {other:?}"),
    }
    assert!(
        !has_scoped_meta(&ctx, "ai_ratelimit_request"),
        "a refused request must not be marked as an admitted AI call"
    );

    // Nothing was reserved: a request that fits is admitted against the full
    // budget.
    let mut fits = ai_request_ctx(10, "hi");
    assert_continue(plugin.before_proxy(&mut fits, &mut json_headers()).await);
    assert_eq!(
        scoped_meta(&fits, "ai_ratelimit_usage").map(String::as_str),
        Some(small.to_string().as_str())
    );
    assert_eq!(
        scoped_meta(&fits, "ai_ratelimit_remaining").map(String::as_str),
        Some((3000 - small).to_string().as_str())
    );
}

/// A reservation exactly at the ceiling still fits an empty window; one token
/// more is refused with the `400`.
#[tokio::test]
async fn reservation_equal_to_the_token_limit_is_admitted() {
    let exact = hi_reservation(100).await;
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": exact, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(100, "hi");
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);

    let plugin = AiRateLimiter::new(
        &json!({"token_limit": exact - 1, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut ctx = ai_request_ctx(100, "hi");
    match plugin.before_proxy(&mut ctx, &mut json_headers()).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 400),
        other => panic!("expected a 400 one token over the ceiling, got {other:?}"),
    }
}

/// The comparison uses the effective ceiling: a consumer override lower than
/// the default refuses a reservation the default would admit.
#[tokio::test]
async fn reservation_above_a_consumer_override_is_a_400() {
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": 100000,
            "window_seconds": 60,
            "limit_by": "consumer",
            "consumer_limits": {"testuser": 50}
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    // `create_test_context` maps the request to Consumer `testuser`.
    let mut ctx = ai_request_ctx(100, "hi");
    match plugin.before_proxy(&mut ctx, &mut json_headers()).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400, "{body}");
            assert!(body.contains("limit of 50 tokens"), "{body}");
        }
        other => panic!("expected a 400 against the override, got {other:?}"),
    }
}

/// An ordinary budget refusal caused by the reservation names the
/// reservation and reports the budget actually left, while keeping the
/// `429` + `Retry-After` contract.
#[tokio::test]
async fn budget_refusal_names_the_reservation_and_the_real_remaining() {
    let first_cost = hi_reservation(60).await;
    let second_cost = hi_reservation(30).await;
    let limit = first_cost + second_cost - 1;
    let plugin = AiRateLimiter::new(
        &json!({
            "token_limit": limit,
            "window_seconds": 60,
            "limit_by": "ip",
            "expose_headers": true
        }),
        PluginHttpClient::default(),
    )
    .unwrap();
    let mut first = ai_request_ctx(60, "hi");
    assert_continue(plugin.before_proxy(&mut first, &mut json_headers()).await);

    let mut second = ai_request_ctx(30, "hi");
    match plugin.before_proxy(&mut second, &mut json_headers()).await {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 429, "{body}");
            assert_eq!(headers.get("retry-after").unwrap(), "60");
            assert_eq!(
                headers.get("x-ai-ratelimit-usage").unwrap(),
                &first_cost.to_string()
            );
            assert_eq!(
                headers.get("x-ai-ratelimit-remaining").unwrap(),
                &(second_cost - 1).to_string()
            );
            assert!(
                body.contains(&format!(
                    "Token usage {first_cost} plus this request's estimated {second_cost} tokens exceeds limit {limit}"
                )),
                "{body}"
            );
        }
        other => panic!("expected a budget 429, got {other:?}"),
    }
}

/// Issue #7568: the centralized window reports usage truncated to a whole
/// token, so a refused reservation can come back with `usage + reserved`
/// equal to the limit. The refusal must not advertise room for the request it
/// just refused.
#[tokio::test]
async fn budget_refusal_never_advertises_room_for_the_refused_reservation() {
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 60, "expose_headers": true}),
        PluginHttpClient::default(),
    )
    .unwrap();
    // Weighted usage 99.45 is reported as 99; a 1-token reservation was refused.
    match plugin.budget_refusal_for_test(99, 100, 1) {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 429, "{body}");
            assert_eq!(headers.get("x-ai-ratelimit-usage").unwrap(), "100");
            assert_eq!(headers.get("x-ai-ratelimit-remaining").unwrap(), "0");
            assert!(
                body.contains("Token usage 100 plus this request's estimated 1 tokens"),
                "{body}"
            );
        }
        other => panic!("expected a budget 429, got {other:?}"),
    }
    // A reported usage that already explains the refusal is kept as is.
    match plugin.budget_refusal_for_test(60, 100, 50) {
        PluginResult::Reject { headers, .. } => {
            assert_eq!(headers.get("x-ai-ratelimit-usage").unwrap(), "60");
            assert_eq!(headers.get("x-ai-ratelimit-remaining").unwrap(), "40");
        }
        other => panic!("expected a budget 429, got {other:?}"),
    }
}

/// Issue #7568: the oversized-reservation `400` is still a rate-limit
/// rejection for `ferrum_rate_limit_exceeded_total`.
#[tokio::test]
async fn oversized_reservation_counts_as_a_rate_limit_rejection() {
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();
    let plugin = AiRateLimiter::new(
        &json!({"token_limit": 50, "window_seconds": 60, "limit_by": "ip"}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let before = registry.rate_limit_exceeded.load(Ordering::Relaxed);
    let mut ctx = ai_request_ctx(4000, "hi");
    assert_reject(
        plugin.before_proxy(&mut ctx, &mut json_headers()).await,
        Some(400),
    );
    assert!(registry.rate_limit_exceeded.load(Ordering::Relaxed) > before);
}

/// Issue #7568: when a body transform moves a request to another model's
/// budget and that budget refuses it, the rejection replay through
/// `after_proxy` must keep the final budget's headers rather than replaying
/// the telemetry `before_proxy` staged for the abandoned default budget.
#[tokio::test]
async fn a_final_model_refusal_keeps_its_own_headers_through_rejection_replay() {
    let plugin = model_budget_limiter();
    let cheap = chat_body("cheap");
    let oversized_o1 = json!({
        "model": "o1",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 4000
    })
    .to_string();

    // 400: the final model's reservation exceeds its own ceiling.
    let mut ctx = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut ctx, &mut json_headers()).await);
    assert_eq!(
        scoped_meta(&ctx, "ai_ratelimit_limit").map(String::as_str),
        Some("100000")
    );
    let mut response_headers = match plugin
        .on_final_request_body_with_context(&mut ctx, &json_headers(), oversized_o1.as_bytes())
        .await
    {
        PluginResult::Reject {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 400, "{body}");
            headers
        }
        other => panic!("expected a 400, got {other:?}"),
    };
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(
        plugin
            .after_proxy(&mut ctx, 400, &mut response_headers)
            .await,
    );
    assert_eq!(response_headers.get("x-ai-ratelimit-limit").unwrap(), "100");
    assert!(!response_headers.contains_key("x-ai-ratelimit-remaining"));
    assert!(!response_headers.contains_key("x-ai-ratelimit-usage"));

    // 429: fill o1's window, then a rewrite into o1 is refused by its budget.
    let o1 = chat_body("o1");
    let mut filler = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut filler, &mut json_headers()).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut filler, &json_headers(), o1.as_bytes())
            .await,
    );
    assert_continue(
        plugin
            .on_response_body(
                &mut filler,
                200,
                &mut json_headers(),
                &openai_response(80, 40),
            )
            .await,
    );
    let mut again = post_ctx_with_body(&cheap);
    assert_continue(plugin.before_proxy(&mut again, &mut json_headers()).await);
    let mut response_headers = match plugin
        .on_final_request_body_with_context(&mut again, &json_headers(), o1.as_bytes())
        .await
    {
        PluginResult::Reject {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 429, "{body}");
            headers
        }
        other => panic!("expected a 429, got {other:?}"),
    };
    let refused_usage = response_headers.get("x-ai-ratelimit-usage").cloned();
    again
        .metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    assert_continue(
        plugin
            .after_proxy(&mut again, 429, &mut response_headers)
            .await,
    );
    assert_eq!(response_headers.get("x-ai-ratelimit-limit").unwrap(), "100");
    assert_eq!(
        response_headers.get("x-ai-ratelimit-usage").cloned(),
        refused_usage
    );
    assert_eq!(response_headers.get("retry-after").unwrap(), "60");
}

/// Issue #7568: with two limiters on one route, the rejection replay must not
/// let the instance that admitted the request overwrite the refusing
/// instance's headers with its own, broader budget.
#[tokio::test]
async fn a_second_limiters_refusal_keeps_its_headers_through_rejection_replay() {
    let broad = AiRateLimiter::new(
        &json!({"token_limit": 100_000, "window_seconds": 120, "limit_by": "ip", "expose_headers": true}),
        PluginHttpClient::default(),
    )
    .unwrap();
    let tight = AiRateLimiter::new(
        &json!({"token_limit": 100, "window_seconds": 60, "limit_by": "ip", "expose_headers": true}),
        PluginHttpClient::default(),
    )
    .unwrap();

    let mut ctx = ai_request_ctx(4000, "hi");
    assert_continue(broad.before_proxy(&mut ctx, &mut json_headers()).await);
    let mut response_headers = match tight.before_proxy(&mut ctx, &mut json_headers()).await {
        PluginResult::Reject {
            status_code,
            headers,
            body,
        } => {
            assert_eq!(status_code, 400, "{body}");
            headers
        }
        other => panic!("expected a 400, got {other:?}"),
    };
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    for limiter in [&broad, &tight] {
        assert_continue(
            limiter
                .after_proxy(&mut ctx, 400, &mut response_headers)
                .await,
        );
    }
    assert_eq!(response_headers.get("x-ai-ratelimit-limit").unwrap(), "100");
    assert_eq!(response_headers.get("x-ai-ratelimit-window").unwrap(), "60");
    assert!(!response_headers.contains_key("x-ai-ratelimit-remaining"));
    assert!(!response_headers.contains_key("x-ai-ratelimit-usage"));
    // The admitting limiter still released its reservation.
    assert_eq!(observed_usage(&broad).await, 0);
}

#[test]
fn a_fractional_redis_refusal_reports_whole_tokens_rounded_up() {
    use ferrum_edge::plugins::utils::rate_limit::refused_reservation_report_for_test as refused;
    // One previous-window token with 60% of the window elapsed contributes
    // 0.4, so the usage before an 80-token current window is 80.4: only 19
    // whole tokens still fit under a ceiling of 100, so usage reads 81.
    assert_eq!(refused(1, 80, 0.6, 100, Some(80)), (81, 19));
    // Whole values are unchanged.
    assert_eq!(refused(0, 80, 0.6, 100, Some(80)), (80, 20));
    // An empty window reports no usage.
    assert_eq!(refused(0, 0, 0.5, 100, Some(0)), (0, 100));
    // Negative counters floor at zero only in the final usage: a negative
    // previous count (read between a decrement and its compensating write)
    // offsets a positive current count exactly as admission counts it.
    assert_eq!(refused(-7, 0, 0.5, 100, Some(0)), (0, 100));
    assert_eq!(refused(0, -3, 0.5, 100, Some(-3)), (0, 100));
    assert_eq!(refused(-20, 80, 0.5, 100, Some(80)), (70, 30));
    // A confirmed rollback that had to floor a negative current counter
    // leaves less room than admission time suggested: a previous share of 90
    // and a current -5 give usage 85, but after the rollback floors the
    // counter to 0 only 10 tokens fit, not 15.
    assert_eq!(refused(180, -5, 0.5, 100, Some(0)), (85, 10));
    // An unconfirmed rollback keeps the admission-time usage (the refusal
    // body names the reservation separately) but advertises no capacity,
    // because the reservation may still be charged.
    assert_eq!(refused(1, 80, 0.6, 100, None), (81, 0));
    // The current window is counted exactly even where `f64` cannot hold
    // the post-charge total: six tokens under a 2^53 - 1 ceiling leave
    // exactly 2^53 - 7.
    let ceiling = 9_007_199_254_740_991_u64;
    assert_eq!(refused(0, 6, 0.0, ceiling, Some(6)), (6, ceiling - 6));
    // Where `f64` makes admission stricter than integer arithmetic, the
    // advertised remaining is what admission would actually accept: with a
    // 2^53 + 5 ceiling, six current tokens and a previous share of 1.5,
    // integer arithmetic says 2^53 - 3 fit, but admission (which rounds the
    // ceiling down to 2^53 + 4 and the totals to even values) accepts only
    // 2^53 - 4.
    let ceiling = 9_007_199_254_740_997_u64;
    let (usage, remaining) = refused(2, 6, 0.25, ceiling, Some(6));
    assert_eq!(usage, 8);
    assert_eq!(remaining, 9_007_199_254_740_988);
    // A Redis counter cannot grow past `i64::MAX`, so only one more token
    // fits on top of `i64::MAX - 1` whatever the ceiling.
    assert_eq!(
        refused(0, i64::MAX - 1, 0.0, u64::MAX, Some(i64::MAX - 1)),
        (i64::MAX as u64 - 1, 1)
    );
}
