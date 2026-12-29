use ferrum_edge::plugins::{PluginResult, ProxyProtocol, RequestContext, create_plugin, priority};
use serde_json::json;
use std::collections::HashMap;

use super::plugin_utils::{
    assert_continue, assert_reject, create_test_context,
    normalize_compressed_request_for_plugin_test,
};

fn create_graphql_context(query: &str, operation_name: Option<&str>) -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());

    let mut body = serde_json::Map::new();
    body.insert(
        "query".to_string(),
        serde_json::Value::String(query.to_string()),
    );
    if let Some(name) = operation_name {
        body.insert(
            "operationName".to_string(),
            serde_json::Value::String(name.to_string()),
        );
    }
    ctx.metadata.insert(
        "request_body".to_string(),
        serde_json::to_string(&body).unwrap(),
    );
    ctx
}

fn make_graphql_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers
}

// ── Plugin creation ──

#[test]
fn test_graphql_plugin_creation() {
    let config = json!({
        "max_depth": 10,
        "max_complexity": 100
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    assert_eq!(plugin.name(), "graphql");
    assert_eq!(plugin.priority(), priority::GRAPHQL);
    assert_eq!(
        plugin.supported_protocols(),
        &[ProxyProtocol::Http, ProxyProtocol::WebSocket]
    );
    assert!(!plugin.requires_websocket_framing());
    assert!(!plugin.requires_ws_frame_hooks());
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.requires_request_body_before_before_proxy());
    assert!(!plugin.requires_response_body_buffering());
    assert!(!plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(!plugin.is_auth_plugin());
}

#[test]
fn test_graphql_empty_config_returns_error() {
    let result = create_plugin("graphql", &json!({}));
    assert!(result.is_err(), "Empty config should return Err");
    let err = result.err().unwrap();
    assert!(err.contains("no protection rules configured"));
    assert!(err.contains("introspection_allowed: false"));
}

#[test]
fn test_graphql_non_object_config_returns_error() {
    let result = create_plugin("graphql", &json!("bad"));
    assert!(result.is_err(), "Non-object config should return Err");
    assert!(result.err().unwrap().contains("config must be an object"));
}

#[test]
fn test_graphql_rejects_invalid_scalar_config_types() {
    for config in [
        json!({"max_depth": "5"}),
        json!({"max_complexity": "100"}),
        json!({"max_aliases": "3"}),
        json!({"introspection_allowed": "false"}),
        json!({"limit_by": null}),
        json!({"sync_mode": null}),
        json!({"sync_mode": 1}),
    ] {
        let result = create_plugin("graphql", &config);
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }

    let sync_mode_error = create_plugin("graphql", &json!({"max_depth": 5, "sync_mode": null}))
        .err()
        .expect("null sync_mode must be rejected");
    assert!(
        sync_mode_error.starts_with("graphql: `sync_mode` must be a string"),
        "GraphQL must own the sync_mode admission error: {sync_mode_error}"
    );
}

#[test]
fn test_graphql_rejects_invalid_rate_limit_shapes() {
    for config in [
        json!({"type_rate_limits": "query"}),
        json!({"operation_rate_limits": []}),
        json!({"type_rate_limits": {"other": {"max_requests": 1, "window_seconds": 60}}}),
        json!({"operation_rate_limits": {"": {"max_requests": 1, "window_seconds": 60}}}),
        json!({"operation_rate_limits": {"bad-name": {"max_requests": 1, "window_seconds": 60}}}),
        json!({"type_rate_limits": {"query": "bad"}}),
        json!({"type_rate_limits": {"query": {"max_requests": "1", "window_seconds": 60}}}),
        json!({"type_rate_limits": {"query": {"max_requests": 0, "window_seconds": 60}}}),
        json!({"type_rate_limits": {"query": {"max_requests": 1, "window_seconds": 60, "burst": 2}}}),
        json!({"type_rate_limits": {}}),
        json!({"operation_rate_limits": {}}),
        json!({"introspection_allowed": true}),
        json!({"type_rate_limits": {"Query": {"max_requests": 1, "window_seconds": 60}}}),
        json!({"max_depth": 5, "limit_by": "IP"}),
        json!({"max_depth": 5, "sync_mode": "REDIS", "redis_url": "redis://localhost:6379"}),
        json!({"max_depth": 5, "sync_mode": "database"}),
        json!({"max_depth": 5, "sync_mode": "redis"}),
        json!({"max_depth": 5, "sync_mode": "local", "redis_url": "garbage"}),
        json!({"max_depth": 5, "sync_mode": "local", "redis_tls": "yes"}),
        json!({"max_depth": 5, "sync_mode": "local", "redis_pool_size": 0}),
    ] {
        let result = create_plugin("graphql", &config);
        assert!(result.is_err(), "config should be rejected: {config:?}");
    }
}

#[test]
fn test_graphql_rejects_unknown_top_level_keys() {
    // GHSA-q3p3-94cj-8wh6 GraphQL component: a valid rule must not mask typos.
    for config in [
        json!({"max_depth": 10, "introspection_allowd": false}),
        json!({
            "type_rate_limits": {"query": {"max_requests": 1, "window_seconds": 60}},
            "sync_mdoe": "redis",
            "redis_url": "redis://localhost:6379/0"
        }),
        json!({"max_depth": 5, "limit_byy": "consumer"}),
        json!({"max_depth": 5, "redis_key_prefx": "ferrum:graphql"}),
        json!({"max_depth": 5, "type_rate_limit": {"query": {"max_requests": 1, "window_seconds": 60}}}),
        json!({"max_depth": 5, "require_inspectable_transport": false}),
    ] {
        let err = create_plugin("graphql", &config)
            .err()
            .unwrap_or_else(|| panic!("config should be rejected: {config:?}"));
        assert!(
            err.contains("unknown configuration key"),
            "expected unknown-key rejection for {config:?}, got: {err}"
        );
    }
}

#[test]
fn test_graphql_accepts_closed_redis_and_named_operation_shapes() {
    for config in [
        json!({"introspection_allowed": false}),
        json!({"operation_rate_limits": {"getUser": {"max_requests": 1, "window_seconds": 60}}}),
        json!({
            "type_rate_limits": {
                "query": { "max_requests": 10, "window_seconds": 60 }
            },
            "sync_mode": "redis",
            "redis_url": "redis://cache.internal:6379/0",
            "redis_pool_size": 1,
            "redis_connect_timeout_seconds": 1,
            "redis_health_check_interval_seconds": 1
        }),
        json!({
            "type_rate_limits": {
                "query": { "max_requests": 10, "window_seconds": 60 }
            },
            "sync_mode": "redis",
            "redis_url": "redis://cache.internal:6379/0",
            "redis_connect_timeout_seconds": 5
        }),
        json!({
            "max_depth": 5,
            "sync_mode": "local",
            "redis_url": "redis://cache.internal:6379/0",
            "redis_tls": false,
            "redis_pool_size": 1
        }),
    ] {
        create_plugin("graphql", &config)
            .unwrap_or_else(|err| panic!("config should be accepted: {config:?}: {err}"))
            .unwrap();
    }
}

#[test]
fn test_graphql_warmup_hostnames_for_redis() {
    let plugin = create_plugin(
        "graphql",
        &json!({
            "type_rate_limits": {
                "query": { "max_requests": 10, "window_seconds": 60 }
            },
            "sync_mode": "redis",
            "redis_url": "redis://cache.internal:6379/0"
        }),
    )
    .unwrap()
    .unwrap();

    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["cache.internal".to_string()]
    );
}

#[test]
fn test_graphql_only_buffers_matching_post_json_requests() {
    let plugin = create_plugin("graphql", &json!({"max_depth": 5}))
        .unwrap()
        .unwrap();

    let post_json_ctx = create_graphql_context("{ user { id } }", None);
    assert!(plugin.should_buffer_request_body(&post_json_ctx));

    let mut get_ctx = create_graphql_context("{ user { id } }", None);
    get_ctx.method = "GET".to_string();
    assert!(!plugin.should_buffer_request_body(&get_ctx));

    let mut text_ctx = create_graphql_context("{ user { id } }", None);
    text_ctx
        .headers
        .insert("content-type".to_string(), "text/plain".to_string());
    assert!(!plugin.should_buffer_request_body(&text_ctx));
}

#[test]
fn test_graphql_in_available_plugins() {
    let plugins = ferrum_edge::plugins::available_plugins();
    assert!(plugins.contains(&"graphql"));
}

// ── Depth limiting ──

#[tokio::test]
async fn test_depth_within_limit() {
    let config = json!({ "max_depth": 5 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { name email } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_depth_exceeds_limit() {
    let config = json!({ "max_depth": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { posts { comments { author { name } } } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn configured_decompression_exposes_plaintext_before_graphql_policy() {
    let plugin = create_plugin("graphql", &json!({"max_depth": 2}))
        .unwrap()
        .unwrap();
    let plaintext = serde_json::to_vec(&json!({
        "query": "{ user { posts { comments { author { name } } } } }"
    }))
    .unwrap();

    for encoding in ["gzip", "br"] {
        let (mut ctx, mut headers, _) = normalize_compressed_request_for_plugin_test(
            "application/json",
            "/graphql",
            encoding,
            &plaintext,
        )
        .await;
        assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(400));
    }
}

#[tokio::test]
async fn test_depth_at_exact_limit() {
    let config = json!({ "max_depth": 3 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    // Depth of 3: { user { posts { title } } }
    let query = "{ user { posts { title } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

// ── Complexity limiting ──

#[tokio::test]
async fn test_complexity_within_limit() {
    let config = json!({ "max_complexity": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { name email } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_complexity_exceeds_limit() {
    let config = json!({ "max_complexity": 3 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { name email age phone address } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

// ── Alias limiting ──

#[tokio::test]
async fn test_alias_within_limit() {
    let config = json!({ "max_aliases": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ first: user(id: 1) { name } second: user(id: 2) { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_alias_exceeds_limit() {
    let config = json!({ "max_aliases": 1 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ a: user(id: 1) { name } b: user(id: 2) { name } c: user(id: 3) { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_alias_count_counts_ignored_tokens_before_colon() {
    let config = json!({ "max_aliases": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let plain = "{ a1: f a2: f a3: f }";
    let comma = "{ a1,: f a2,: f a3,: f }";
    let comment = "{ a1# ign\n: f a2# ign\n: f a3# ign\n: f }";

    for query in [plain, comma, comment] {
        let mut ctx = create_graphql_context(query, None);
        let mut headers = make_graphql_headers();
        match plugin.before_proxy(&mut ctx, &mut headers).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 400);
                assert!(
                    body.contains("Query uses 3 aliases, maximum allowed is 2"),
                    "expected alias-budget rejection for {query:?}, got {body}"
                );
            }
            other => panic!("Expected Reject(400) for {query:?}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_two_aliases_pass_with_ignored_tokens_before_colon() {
    let config = json!({ "max_aliases": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let plain = "{ a1: f a2: f }";
    let comma = "{ a1,: f a2,: f }";
    let comment = "{ a1# ign\n: f a2# ign\n: f }";

    for query in [plain, comma, comment] {
        let mut ctx = create_graphql_context(query, None);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_continue(result);
    }
}

#[tokio::test]
async fn test_alias_count_unaffected_by_commas_in_argument_lists() {
    let config = json!({ "max_aliases": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user(id: 1, status: active) { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

// ── Introspection control ──

#[tokio::test]
async fn test_introspection_allowed_by_default() {
    // Use a minimal valid config so the plugin instantiates; introspection_allowed defaults to true
    let config = json!({"max_depth": 10});
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ __schema { types { name } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_introspection_blocked() {
    let config = json!({ "introspection_allowed": false });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ __schema { types { name } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn test_introspection_type_blocked() {
    let config = json!({ "introspection_allowed": false });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = r#"{ __type(name: "User") { fields { name } } }"#;
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));
}

// ── Operation type detection ──

#[tokio::test]
async fn test_mutation_detected() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "mutation CreateUser { createUser(name: \"test\") { id } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_operation_type").unwrap(),
        "mutation"
    );
    assert_eq!(
        ctx.metadata.get("graphql_operation_name").unwrap(),
        "CreateUser"
    );
}

#[tokio::test]
async fn test_subscription_detected() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "subscription OnMessage { messageAdded { content } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_operation_type").unwrap(),
        "subscription"
    );
}

#[tokio::test]
async fn test_shorthand_query() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_operation_type").unwrap(), "query");
}

#[tokio::test]
async fn test_operation_name_from_body() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query GetUser { user { name } }";
    let mut ctx = create_graphql_context(query, Some("GetUser"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_operation_name").unwrap(),
        "GetUser"
    );
}

// ── Per-type rate limiting ──

#[tokio::test]
async fn test_type_rate_limiting() {
    let config = json!({
        "type_rate_limits": {
            "mutation": { "max_requests": 2, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "mutation { createUser(name: \"a\") { id } }";

    // First two should pass
    for _ in 0..2 {
        let mut ctx = create_graphql_context(query, None);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_continue(result);
    }

    // Third should be rate limited
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_query_type_not_limited_when_mutation_limited() {
    let config = json!({
        "type_rate_limits": {
            "mutation": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    // Exhaust mutation limit
    let mutation = "mutation { deleteUser(id: 1) { id } }";
    let mut ctx = create_graphql_context(mutation, None);
    let mut headers = make_graphql_headers();
    let _ = plugin.before_proxy(&mut ctx, &mut headers).await;

    let mut ctx = create_graphql_context(mutation, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));

    // Queries should still work
    let query = "{ user { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

// ── Per-named-operation rate limiting ──

#[tokio::test]
async fn test_named_operation_rate_limiting() {
    let config = json!({
        "operation_rate_limits": {
            "GetUser": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query GetUser { user { name } }";

    // First request passes
    let mut ctx = create_graphql_context(query, Some("GetUser"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);

    // Second is rate limited
    let mut ctx = create_graphql_context(query, Some("GetUser"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

// ── Rate-limit metric accounting ──

/// Quota refusals of both rate maps are rate-limit rejections and must be
/// counted in `ferrum_rate_limit_exceeded_total`; policy refusals are not.
#[tokio::test]
async fn quota_refusals_increment_rate_limit_exceeded_metric() {
    use ferrum_edge::_test_support::graphql_with_metrics_registry_for_test;
    use ferrum_edge::plugins::Plugin;
    use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    let query = "query GetUser { user { name } }";
    for mut config in [
        json!({"type_rate_limits": {
            "query": { "max_requests": 1, "window_seconds": 60 }
        }}),
        json!({"operation_rate_limits": {
            "GetUser": { "max_requests": 1, "window_seconds": 60 }
        }}),
    ] {
        config["introspection_allowed"] = json!(false);
        // Only this plugin owns the registry, so no concurrent test can satisfy
        // the assertions.
        let registry = Arc::new(MetricsRegistry::new());
        let plugin =
            graphql_with_metrics_registry_for_test(&config, Arc::clone(&registry)).unwrap();

        let mut ctx = create_graphql_context("{ __schema { types { name } } }", None);
        assert_reject(
            plugin
                .before_proxy(&mut ctx, &mut make_graphql_headers())
                .await,
            Some(403),
        );
        let mut ctx = create_graphql_context(query, Some("GetUser"));
        assert_continue(
            plugin
                .before_proxy(&mut ctx, &mut make_graphql_headers())
                .await,
        );
        assert_eq!(
            registry.rate_limit_exceeded.load(Ordering::Relaxed),
            0,
            "admission and policy refusals must not count as quota refusals: {config}"
        );

        for expected in 1..=2 {
            let mut ctx = create_graphql_context(query, Some("GetUser"));
            match plugin
                .before_proxy(&mut ctx, &mut make_graphql_headers())
                .await
            {
                PluginResult::Reject {
                    status_code,
                    headers,
                    ..
                } => {
                    assert_eq!(status_code, 429);
                    assert_eq!(
                        headers.get("x-graphql-ratelimit-limit").map(String::as_str),
                        Some("1")
                    );
                    assert_eq!(
                        headers
                            .get("x-graphql-ratelimit-remaining")
                            .map(String::as_str),
                        Some("0")
                    );
                }
                other => panic!("expected a quota refusal, got {other:?}"),
            }
            assert_eq!(
                registry.rate_limit_exceeded.load(Ordering::Relaxed),
                expected,
                "each quota refusal must count once: {config}"
            );
        }
        assert_eq!(
            registry
                .rate_limit_unavailable_denials
                .load(Ordering::Relaxed),
            0
        );
    }
}

/// A `503` for an unreachable centralized store is not a quota refusal: it
/// counts in `ferrum_rate_limit_enforcement_unavailable_total` instead.
#[tokio::test]
async fn unavailable_enforcement_increments_its_own_metric() {
    use ferrum_edge::_test_support::graphql_with_metrics_registry_for_test;
    use ferrum_edge::plugins::Plugin;
    use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    for mut config in [
        json!({"type_rate_limits": {
            "query": { "max_requests": 5, "window_seconds": 60 }
        }}),
        json!({"operation_rate_limits": {
            "GetUser": { "max_requests": 5, "window_seconds": 60 }
        }}),
    ] {
        config["sync_mode"] = json!("redis");
        config["redis_url"] = json!("redis://127.0.0.1:1/0");
        config["redis_connect_timeout_seconds"] = json!(1);
        config["redis_health_check_interval_seconds"] = json!(3600);
        let registry = Arc::new(MetricsRegistry::new());
        let plugin =
            graphql_with_metrics_registry_for_test(&config, Arc::clone(&registry)).unwrap();

        let mut ctx = create_graphql_context("query GetUser { user { name } }", Some("GetUser"));
        assert_reject(
            plugin
                .before_proxy(&mut ctx, &mut make_graphql_headers())
                .await,
            Some(503),
        );
        assert_eq!(
            registry
                .rate_limit_unavailable_denials
                .load(Ordering::Relaxed),
            1,
            "{config}"
        );
        assert_eq!(registry.rate_limit_exceeded.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn test_consumer_rate_limiting_uses_authenticated_identity_fallback() {
    let config = json!({
        "limit_by": "consumer",
        "type_rate_limits": {
            "mutation": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let query = "mutation { createUser(name: \"a\") { id } }";

    let mut ctx = create_graphql_context(query, None);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("oidc-user-a".to_string());
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);

    let mut ctx = create_graphql_context(query, None);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("oidc-user-a".to_string());
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));

    let mut ctx = create_graphql_context(query, None);
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("oidc-user-b".to_string());
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_consumer_identity_equal_to_ip_does_not_share_ip_budget() {
    // An authenticated identity that happens to equal an IP must not drain
    // the anonymous budget of the caller at that IP.
    let config = json!({
        "limit_by": "consumer",
        "type_rate_limits": {
            "mutation": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let query = "mutation { createUser(name: \"a\") { id } }";

    let mut ctx = create_graphql_context(query, None);
    ctx.client_ip = "203.0.113.7".to_string();
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("203.0.113.7".to_string());
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let mut ctx = create_graphql_context(query, None);
    ctx.client_ip = "203.0.113.7".to_string();
    ctx.identified_consumer = None;
    ctx.authenticated_identity = None;
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

// ── Uninspectable transports (GHSA-762h) ──

fn assert_uninspectable_reject(result: PluginResult) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400, "uninspectable transport must be 400");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
            let parsed: serde_json::Value =
                serde_json::from_str(&body).expect("reject body must be JSON");
            let message = parsed["errors"][0]["message"]
                .as_str()
                .expect("GraphQL error message");
            assert!(!message.is_empty(), "reject message must be non-empty");
        }
        other => panic!("Expected Reject(400), got {other:?}"),
    }
}

#[tokio::test]
async fn test_get_query_rejected_by_default() {
    // GHSA-762h: GraphQL GET (?query=...) must not fail open.
    let config = json!({ "max_depth": 10, "introspection_allowed": false });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "GET".to_string();
    ctx.path =
        "/graphql?query=%7B%20__schema%20%7B%20types%20%7B%20name%20%7D%20%7D%20%7D".to_string();
    let mut headers = HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_websocket_upgrade_rejected_before_uninspectable_frames() {
    let plugin = create_plugin("graphql", &json!({"max_depth": 10}))
        .unwrap()
        .unwrap();
    assert!(
        plugin
            .supported_protocols()
            .contains(&ProxyProtocol::WebSocket)
    );

    let mut ctx = create_test_context();
    ctx.method = "GET".to_string();
    let mut headers = HashMap::from([
        ("connection".to_string(), "Upgrade".to_string()),
        ("upgrade".to_string(), "websocket".to_string()),
        (
            "sec-websocket-protocol".to_string(),
            "graphql-transport-ws".to_string(),
        ),
    ]);

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_application_graphql_rejected_by_default() {
    let config = json!({ "max_depth": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers.insert(
        "content-type".to_string(),
        "application/graphql".to_string(),
    );
    ctx.metadata
        .insert("request_body".to_string(), "{ user { id } }".to_string());
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/graphql".to_string(),
    );
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_json_batch_array_rejected_by_default() {
    let config = json!({ "max_depth": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"[{"query":"{ user { id } }"},{"query":"{ post { id } }"}]"#.to_string(),
    );
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_apq_envelope_without_query_rejected_by_default() {
    let config = json!({ "max_depth": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abcdef"}}}"#.to_string(),
    );
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_non_json_body_under_json_content_type_rejected_by_default() {
    let config = json!({ "max_depth": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata
        .insert("request_body".to_string(), "not-valid-json{{{".to_string());
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_canonical_post_json_still_enforces_policy() {
    // Canonical path must still apply introspection/depth policy.
    let config = json!({
        "max_depth": 2,
        "introspection_allowed": false
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_graphql_context("{ __schema { types { name } } }", None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));

    let deep = "{ user { posts { comments { text } } } }";
    let mut ctx = create_graphql_context(deep, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

/// Runs `before_proxy` for one otherwise acceptable request sent with
/// `content_type`.
async fn evaluate_with_content_type(content_type: &str) -> (bool, PluginResult) {
    let plugin = create_plugin("graphql", &json!({"max_depth": 10}))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ user { id } }", None);
    ctx.headers
        .insert("content-type".to_string(), content_type.to_string());
    let mut headers = ctx.headers.clone();
    let buffers = plugin.should_buffer_request_body(&ctx);
    (buffers, plugin.before_proxy(&mut ctx, &mut headers).await)
}

#[tokio::test]
async fn only_json_media_types_are_inspectable() {
    for content_type in [
        "application/x-www-form-urlencoded; x=json",
        "application/x-www-form-urlencoded x+json",
        "multipart/form-data; boundary=json",
        "application/graphql; x=json",
        "text/plain; note=application/json",
        "application/jsonp",
        "application/notjson",
        "text/application/json",
        "application/json-seq",
        "text/json",
        "+json",
        "json",
        "",
    ] {
        let (buffers, result) = evaluate_with_content_type(content_type).await;
        assert!(!buffers, "{content_type:?} must not enable buffering");
        assert_uninspectable_reject(result);
    }
}

#[tokio::test]
async fn json_media_types_with_utf8_parameters_are_inspectable() {
    for content_type in [
        "application/json",
        "Application/JSON",
        "application/json;",
        "application/json; charset=utf-8",
        "application/json; charset=\"UTF-8\"",
        "application/json; x=y",
        "application/graphql+json",
        "application/vnd.api+json; charset=utf8",
    ] {
        let (buffers, result) = evaluate_with_content_type(content_type).await;
        assert!(buffers, "{content_type:?} must enable buffering");
        assert_continue(result);
    }
}

#[tokio::test]
async fn json_under_another_charset_is_uninspectable() {
    for content_type in [
        "application/json; charset=utf-7",
        "application/json; charset=utf-16",
        "application/json; x=y; charset=shift_jis",
    ] {
        let (_, result) = evaluate_with_content_type(content_type).await;
        assert_uninspectable_reject(result);
    }
}

/// Runs `before_proxy` for an acceptable JSON body sent with `query` in the URL.
async fn evaluate_with_url_query(query: &str) -> PluginResult {
    let plugin = create_plugin("graphql", &json!({"max_depth": 10}))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ ping }", None);
    ctx.set_raw_query_string(query.to_string());
    let mut headers = make_graphql_headers();
    plugin.before_proxy(&mut ctx, &mut headers).await
}

#[tokio::test]
async fn graphql_parameters_in_the_url_of_a_post_are_refused() {
    for query in [
        "query=%7Bping%7D",
        "operationName=A",
        "variables=%7B%7D",
        "extensions=%7B%7D",
        "query",
        "%71uery=x",
        "Query=x",
        "operationname=A",
        "+query=x",
        "query+=x",
        "a=1&query=x",
        "a=1;query=x",
        "a;query=x",
        "query;a=1",
        "variables[id]=1",
        "variables%5Bid%5D=1",
        "%5Bquery%5D=x",
        "query%00a=x",
        "que%7=x",
    ] {
        assert_uninspectable_reject(evaluate_with_url_query(query).await);
    }
}

#[tokio::test]
async fn unrelated_url_parameters_on_a_post_are_accepted() {
    for query in [
        "",
        "&",
        "op=GetUser",
        "opname=GetUser&trace=1",
        "query_id=1",
        "myquery=1",
        "note=query",
        "note=query%3Dx",
        "a%20b=1&c+d=2",
        "rate=100%",
    ] {
        assert_continue(evaluate_with_url_query(query).await);
    }
}

/// A query rule runs after `before_proxy`, so the final phase reads the query
/// the backend receives even when the envelope is unchanged.
#[tokio::test]
async fn a_query_rule_that_adds_a_graphql_parameter_is_refused_in_the_final_phase() {
    for (rule_key, refused) in [("query", true), ("tenant", false)] {
        let graphql = create_plugin("graphql", &json!({"max_depth": 10}))
            .unwrap()
            .unwrap();
        let transformer = create_plugin(
            "request_transformer",
            &json!({"rules": [{
                "operation": "add",
                "target": "query",
                "key": rule_key,
                "value": "x"
            }]}),
        )
        .unwrap()
        .unwrap();
        let mut ctx = create_graphql_context("{ ping }", None);
        ctx.set_raw_query_string("a=1".to_string());
        let mut headers = make_graphql_headers();
        assert_continue(graphql.before_proxy(&mut ctx, &mut headers).await);
        assert_continue(transformer.before_proxy(&mut ctx, &mut headers).await);

        let envelope = ctx.metadata.get("request_body").cloned().unwrap();
        let result = graphql
            .on_final_request_body_with_context(&mut ctx, &headers, envelope.as_bytes())
            .await;
        if refused {
            assert_uninspectable_reject(result);
        } else {
            assert_continue(result);
        }
    }
}

/// The same for the media type: an unchanged envelope under a changed
/// `Content-Type` is not the representation that was inspected.
#[tokio::test]
async fn an_unchanged_envelope_under_another_content_type_is_refused_in_the_final_phase() {
    let plugin = create_plugin("graphql", &json!({"max_depth": 10}))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ ping }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    headers.insert(
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let envelope = ctx.metadata.get("request_body").cloned().unwrap();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, envelope.as_bytes())
        .await;
    assert_uninspectable_reject(result);
}

#[tokio::test]
async fn test_no_query_field_rejected_by_default() {
    let config = json!({ "max_depth": 1 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        r#"{"data": "not graphql"}"#.to_string(),
    );
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_uninspectable_reject(result);
}

// ── Comments and strings in queries ──

#[tokio::test]
async fn test_comments_ignored_in_depth() {
    let config = json!({ "max_depth": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = r#"{
        # This is a comment
        user {
            name # inline comment
        }
    }"#;
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_string_braces_not_counted() {
    let config = json!({ "max_depth": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = r#"{ user(filter: "{ nested: { deep } }") { name } }"#;
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_introspection_tokens_in_strings_and_comments_are_ignored() {
    let config = json!({ "introspection_allowed": false });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = r#"{
        # __schema in a comment is not an introspection field
        user(filter: "__type") { name }
    }"#;
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

/// GraphQL names are ASCII, so a non-ASCII character outside a string or
/// comment is a syntax error. It is refused (without panicking on the
/// multi-byte character) rather than treated as a separator.
#[tokio::test]
async fn test_non_ascii_query_text_is_rejected_without_panicking() {
    let config = json!({ "max_depth": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ café { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_leading_comment_before_operation_keyword() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "# warm-up comment\nmutation CreateUser { createUser(name: \"a\") { id } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_operation_type").unwrap(),
        "mutation"
    );
}

// ── Metadata populated ──

#[tokio::test]
async fn test_metadata_populated() {
    let config = json!({ "max_depth": 100, "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query GetUser { user { name email } }";
    let mut ctx = create_graphql_context(query, Some("GetUser"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);

    assert_eq!(ctx.metadata.get("graphql_operation_type").unwrap(), "query");
    assert_eq!(
        ctx.metadata.get("graphql_operation_name").unwrap(),
        "GetUser"
    );
    assert!(ctx.metadata.contains_key("graphql_depth"));
    assert!(ctx.metadata.contains_key("graphql_complexity"));
}

// ── Edge cases ──

#[test]
fn test_empty_config_returns_error_on_creation() {
    let result = create_plugin("graphql", &json!({}));
    assert!(result.is_err(), "Empty config should return Err");
    let err = result.err().unwrap();
    assert!(err.contains("no protection rules configured"));
}

// ── Constructor validation: limit_by ──

#[test]
fn test_unknown_limit_by_rejected() {
    let result = create_plugin(
        "graphql",
        &json!({
            "max_depth": 5,
            "limit_by": "country"
        }),
    );
    let err = result.err().expect("unknown limit_by must be rejected");
    assert!(
        err.contains("`limit_by` must be exactly `ip` or `consumer`"),
        "got: {err}"
    );
}

// ── Constructor validation: rate-limit specs ──

#[test]
fn test_zero_window_seconds_in_type_limit_rejected() {
    let result = create_plugin(
        "graphql",
        &json!({
            "type_rate_limits": {
                "query": { "max_requests": 5, "window_seconds": 0 }
            }
        }),
    );
    let err = result.err().expect("window_seconds=0 must be rejected");
    assert!(
        err.contains("`window_seconds` must be greater than zero"),
        "got: {err}"
    );
}

#[test]
fn test_missing_max_requests_in_operation_limit_rejected() {
    let result = create_plugin(
        "graphql",
        &json!({
            "operation_rate_limits": {
                "GetUser": { "window_seconds": 60 }
            }
        }),
    );
    let err = result.err().expect("missing max_requests must be rejected");
    assert!(err.contains("`max_requests` is required"), "got: {err}");
}

#[test]
fn test_missing_window_seconds_in_type_limit_rejected() {
    let result = create_plugin(
        "graphql",
        &json!({
            "type_rate_limits": {
                "query": { "max_requests": 5 }
            }
        }),
    );
    let err = result
        .err()
        .expect("missing window_seconds must be rejected");
    assert!(err.contains("`window_seconds` is required"), "got: {err}");
}

#[tokio::test]
async fn test_combined_depth_and_complexity() {
    let config = json!({
        "max_depth": 3,
        "max_complexity": 5
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    // Within both limits
    let query = "{ user { name email } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);

    // Exceeds depth but not complexity
    let query = "{ a { b { c { d { e } } } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

// ── Rejection body format ──

#[tokio::test]
async fn test_rejection_uses_graphql_error_format() {
    let config = json!({ "max_depth": 1 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ user { posts { comments { text } } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400);
            // Should be valid JSON with errors array
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(parsed.get("errors").unwrap().as_array().is_some());
            assert_eq!(headers.get("content-type").unwrap(), "application/json");
        }
        _ => panic!("Expected Reject"),
    }
}

// ── Operation selection by operationName (finding #18) ──

#[tokio::test]
async fn test_operation_name_selects_correct_op_type() {
    // Multi-operation document: a leading query and a trailing mutation. With
    // operationName="B" the executed operation is the MUTATION, so op_type must
    // be "mutation" — not the first operation's "query".
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query A { user { name } } mutation B { createUser(name: \"x\") { id } }";
    let mut ctx = create_graphql_context(query, Some("B"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_operation_type").unwrap(),
        "mutation",
        "op_type must reflect the operation selected by operationName, not the first operation"
    );
    assert_eq!(ctx.metadata.get("graphql_operation_name").unwrap(), "B");
}

#[tokio::test]
async fn test_operation_name_selects_first_op_type() {
    // Same document, but operationName="A" selects the leading query.
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query A { user { name } } mutation B { createUser(name: \"x\") { id } }";
    let mut ctx = create_graphql_context(query, Some("A"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_operation_type").unwrap(), "query");
    assert_eq!(ctx.metadata.get("graphql_operation_name").unwrap(), "A");
}

#[tokio::test]
async fn test_per_type_rate_limit_not_bypassed_by_operation_selection() {
    // Regression for the per-type rate-limit bypass: a mutation limit must apply
    // when operationName selects the mutation in a multi-operation document.
    // Before the fix op_type was always "query" (the first op), so the mutation
    // bucket was never checked and the limit was silently bypassed.
    let config = json!({
        "type_rate_limits": {
            "mutation": { "max_requests": 2, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query A { user { name } } mutation B { createUser(name: \"x\") { id } }";

    // First two mutation invocations pass.
    for _ in 0..2 {
        let mut ctx = create_graphql_context(query, Some("B"));
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_continue(result);
    }

    // Third is rate limited because the mutation bucket is now enforced.
    let mut ctx = create_graphql_context(query, Some("B"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_unrelated_large_operation_does_not_inflate_selected_op() {
    // The selected operation is small; an unrelated, deeply nested operation in
    // the same document must NOT cause a false-positive depth rejection. Before
    // the fix, depth was measured over the whole document.
    let config = json!({ "max_depth": 2, "max_complexity": 3 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query Small { user { id } } \
                 query Huge { a { b { c { d { e { f } } } } } }";
    let mut ctx = create_graphql_context(query, Some("Small"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    // Selected op depth is 2 (user{ id }), well within the limit.
    assert_eq!(ctx.metadata.get("graphql_depth").unwrap(), "2");

    // And selecting the huge operation IS rejected.
    let mut ctx = create_graphql_context(query, Some("Huge"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_multi_operation_without_operation_name_rejected() {
    // The GraphQL spec requires operationName when a document defines more than
    // one operation. Omitting it must be rejected rather than silently analyzing
    // (and rate-limiting against) the wrong operation.
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query A { user { name } } mutation B { createUser(name: \"x\") { id } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_unknown_operation_name_rejected() {
    // operationName that matches no operation in the document is a client error.
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query A { user { name } } mutation B { createUser(name: \"x\") { id } }";
    let mut ctx = create_graphql_context(query, Some("DoesNotExist"));
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_single_named_operation_without_operation_name_allowed() {
    // A single named operation does not require operationName (only multi-op
    // documents do), so this must still be analyzed normally.
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query OnlyOne { user { name } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_operation_type").unwrap(), "query");
    assert_eq!(
        ctx.metadata.get("graphql_operation_name").unwrap(),
        "OnlyOne"
    );
}

// ── Fragment-aware depth/complexity (finding #66) ──

#[tokio::test]
async fn test_fragment_spread_counts_toward_depth_limit() {
    // The operation spreads a fragment whose resolved nesting pushes total depth
    // past the limit. Each literal block (the operation and the fragment) nests
    // only 3 levels — within max_depth=4 — but the RESOLVED depth at the spread
    // site is 5. Before the fix fragments were not expanded, so the measured
    // depth was 3 and this bypassed the limit; now it is rejected.
    let config = json!({ "max_depth": 4 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { a { b { ...Deep } } } fragment Deep on T { c { d { e } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
    assert_eq!(
        ctx.metadata.get("graphql_depth").unwrap(),
        "5",
        "resolved depth must include the expanded fragment's nesting"
    );
}

#[tokio::test]
async fn test_fragment_syntax_without_structured_operation_is_rejected() {
    let config = json!({ "max_depth": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "fragment OnlyFragment on Query { viewer { id } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;

    assert_reject(result, Some(400));
}

#[tokio::test]
async fn test_fragment_spread_under_depth_limit_allowed() {
    // The same query passes when the limit accommodates the resolved depth,
    // confirming the expansion is accurate rather than blanket-rejecting
    // fragment-using queries.
    let config = json!({ "max_depth": 5 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { a { b { ...Deep } } } fragment Deep on T { c { d { e } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_fragment_fanout_counts_toward_complexity_limit() {
    // A wide fragment spread at multiple sites: measured complexity before the
    // fix counted the fragment's fields once (~5) plus 3 spread tokens (~8);
    // the resolved complexity is 5 fields x 3 spreads = 15. With max_complexity
    // 10 the pre-fix value passed but the resolved value must be rejected.
    let config = json!({ "max_complexity": 10 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { ...F ...F ...F } fragment F on T { a b c d e }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
    assert_eq!(
        ctx.metadata.get("graphql_complexity").unwrap(),
        "15",
        "each fragment spread site must contribute the fragment's full field count"
    );
}

#[tokio::test]
async fn test_nested_fragment_chain_expands() {
    // Chained fragments (A spreads B spreads C) must compose their depth.
    let config = json!({ "max_depth": 3 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { ...A } \
                 fragment A on T { a { ...B } } \
                 fragment B on T { b { ...C } } \
                 fragment C on T { c { d } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    // Resolved depth: a(1) > b(2) > c(3) > d(4) = 4 > max_depth 3 -> reject.
    assert_reject(result, Some(400));
    assert_eq!(ctx.metadata.get("graphql_depth").unwrap(), "4");
}

#[tokio::test]
async fn test_cyclic_fragment_terminates() {
    // Cyclic fragment spreads (A -> B -> A) are invalid GraphQL but a hostile
    // client can still send them. The analyzer MUST terminate (cycle-safe) and
    // not recurse forever, which would turn the limiter into its own DoS.
    let config = json!({ "max_depth": 100, "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { ...A } \
                 fragment A on T { x ...B } \
                 fragment B on T { y ...A }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    // Completes without hanging; tiny resolved cost is within the limits.
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_self_referential_fragment_terminates() {
    // A fragment that spreads itself must also terminate.
    let config = json!({ "max_depth": 100, "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query { ...Loop } fragment Loop on T { f ...Loop }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_inline_fragment_does_not_add_depth() {
    // Inline fragments (`... on Type { ... }`) select fields on the same level;
    // they must not add an extra nesting level.
    let config = json!({ "max_depth": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    // user { ... on Admin { name } } : depth is 2 (user -> name), not 3.
    let query = "{ user { ... on Admin { name } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_depth").unwrap(), "2");
}

#[tokio::test]
async fn test_keyword_spelled_nested_fields_count_toward_complexity() {
    // Selection-set identifiers that spell GraphQL keywords are legal field
    // names. `{ on { on { on { x } } } }` is four fields; the old keyword skip
    // measured complexity 1 (`x` only).
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ on { on { on { x } } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    let complexity: u32 = ctx
        .metadata
        .get("graphql_complexity")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        complexity >= 4,
        "keyword-named nested fields must count toward complexity, got {complexity}"
    );
}

#[tokio::test]
async fn test_keyword_named_fields_enforce_max_complexity() {
    let config = json!({ "max_complexity": 3 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ on { on { on { x } } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
    assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "4");
}

#[tokio::test]
async fn test_aliased_keyword_named_fields_count_aliases_and_complexity() {
    // `{ a1: on a2: on a3: on }` is three aliases and three fields.
    let config = json!({ "max_complexity": 100, "max_aliases": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ a1: on a2: on a3: on }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "3");
}

#[tokio::test]
async fn test_aliased_keyword_named_fields_enforce_max_aliases() {
    let config = json!({ "max_aliases": 2 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ a1: on a2: on a3: on }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 400);
            assert!(
                body.contains("Query uses 3 aliases, maximum allowed is 2"),
                "expected alias-budget rejection, got {body}"
            );
        }
        other => panic!("Expected Reject(400), got {other:?}"),
    }
}

#[tokio::test]
async fn test_every_document_keyword_spelling_is_a_legal_field_name() {
    // Every identifier the selection-set analyzer used to skip is a legal
    // field name inside `{ ... }`.
    let spellings = [
        "query",
        "mutation",
        "subscription",
        "fragment",
        "on",
        "true",
        "false",
        "null",
    ];
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for name in spellings {
        let query = format!("{{ {name} {{ x }} }}");
        let mut ctx = create_graphql_context(&query, None);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_continue(result);
        assert_eq!(
            ctx.metadata.get("graphql_complexity").unwrap(),
            "2",
            "{name} as a nested field must count as complexity 2"
        );
    }
}

#[tokio::test]
async fn test_inline_fragment_on_is_not_counted_as_a_field() {
    // `{ ... on Foo { x } }` must count only `x`. Counting the type-condition
    // keyword would inflate complexity after the selection-set keyword skip
    // is removed.
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ ... on Foo { x } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_complexity").unwrap(),
        "1",
        "inline-fragment `on` must not be double-counted as a field"
    );
    assert_eq!(ctx.metadata.get("graphql_depth").unwrap(), "1");
}

#[tokio::test]
async fn test_argument_literals_and_directives_are_not_fields() {
    // true/false/null in arguments, `@on` directives, and keyword spellings
    // inside strings/comments must not contribute complexity.
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = r#"{ x(flag: true, n: null, b: false) @on(if: true) # on query
y(msg: "on true null") }"#;
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_complexity").unwrap(),
        "2",
        "argument literals, directives, strings, and comments must not count as fields"
    );
}

#[tokio::test]
async fn test_top_level_operation_keywords_still_parse() {
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for (query, op_type) in [
        ("query { user { id } }", "query"),
        ("mutation { createUser { id } }", "mutation"),
        ("subscription { messageAdded { content } }", "subscription"),
    ] {
        let mut ctx = create_graphql_context(query, None);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_continue(result);
        assert_eq!(ctx.metadata.get("graphql_operation_type").unwrap(), op_type);
        assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "2");
    }
}

#[tokio::test]
async fn test_introspection_inside_fragment_is_detected() {
    // __schema hidden behind a fragment spread must still trip introspection
    // control once fragments are expanded into the selected operation.
    let config = json!({ "introspection_allowed": false });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query =
        "query { ...Introspect } fragment Introspect on Query { __schema { types { name } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));
}

#[tokio::test]
async fn test_deep_non_cyclic_fragment_chain_is_bounded() {
    // A long, non-cyclic chain of single-spread fragments (F0 -> F1 -> ... ->
    // Fn) would, if expanded naively, recurse once per link and could overflow
    // the stack — a DoS in the limiter itself. The analyzer caps recursion and
    // must reject (400) rather than panic/hang. The chain has no braces, so
    // measured depth stays 1; only the recursion bound stops it.
    let config = json!({ "max_depth": 1000, "max_complexity": 1_000_000 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let chain_len = 4000;
    let mut query = String::from("query { ...F0 }");
    for n in 0..chain_len {
        if n + 1 < chain_len {
            query.push_str(&format!(" fragment F{n} on T {{ ...F{} }}", n + 1));
        } else {
            query.push_str(&format!(" fragment F{n} on T {{ leaf }}"));
        }
    }

    let mut ctx = create_graphql_context(&query, None);
    let mut headers = make_graphql_headers();
    // Must complete (no stack overflow / hang) and reject the over-deep chain.
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
}

// ── Final backend-visible envelope re-evaluation (GHSA-3xrr-4h3f-89pc) ──

/// The exact envelope `before_proxy` inspected must not be parsed or charged a
/// second time in the final request-body phase.
#[tokio::test]
async fn unchanged_envelope_is_not_re_evaluated_in_the_final_phase() {
    let plugin = create_plugin("graphql", &json!({ "max_depth": 3 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a { b } }", None);
    let mut headers = make_graphql_headers();

    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let depth_after_before_proxy = ctx.metadata.get("graphql_depth").cloned();

    let envelope = ctx.metadata.get("request_body").cloned().unwrap();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, envelope.as_bytes())
        .await;

    assert_continue(result);
    assert_eq!(
        ctx.metadata.get("graphql_depth").cloned(),
        depth_after_before_proxy
    );
}

/// A request transform that replaces `query` with a deeper document after
/// `before_proxy` allowed the original must be caught over the dispatched
/// envelope.
#[tokio::test]
async fn transformed_envelope_is_re_evaluated_against_the_depth_limit() {
    let plugin = create_plugin("graphql", &json!({ "max_depth": 2 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let transformed = json!({ "query": "{ a { b { c { d { e } } } } }" }).to_string();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
        .await;

    assert_reject(result, Some(400));
}

/// The same hazard through introspection: a rename can install an introspecting
/// document after the policy allowed an ordinary one.
#[tokio::test]
async fn transformed_envelope_is_re_evaluated_against_introspection_policy() {
    let plugin = create_plugin("graphql", &json!({ "introspection_allowed": false }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ user { id } }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let transformed = json!({ "query": "{ __schema { types { name } } }" }).to_string();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
        .await;

    assert_reject(result, Some(403));
}

/// A transform that destroys the inspectable envelope is a rejection, not a
/// pass-through.
#[tokio::test]
async fn transformed_envelope_that_is_not_json_fails_closed() {
    let plugin = create_plugin("graphql", &json!({ "max_depth": 5 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"not json at all")
        .await;

    assert_reject(result, Some(400));
}

/// A request this instance never admitted has no recorded envelope digest, so
/// the final phase stays inert rather than inventing a decision.
#[tokio::test]
async fn final_phase_is_inert_without_a_before_proxy_decision() {
    let plugin = create_plugin("graphql", &json!({ "max_depth": 1 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a { b { c } } }", None);
    let headers = make_graphql_headers();

    let envelope = ctx.metadata.get("request_body").cloned().unwrap();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, envelope.as_bytes())
        .await;

    assert_continue(result);
}

/// Two configured instances each keep their own envelope marker, so one cannot
/// consume the other's decision.
#[tokio::test]
async fn multiple_instances_track_their_own_envelope_decisions() {
    let permissive = create_plugin("graphql", &json!({ "max_depth": 10 }))
        .unwrap()
        .unwrap();
    let strict = create_plugin("graphql", &json!({ "max_depth": 2 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a }", None);
    let mut headers = make_graphql_headers();
    assert_continue(permissive.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(strict.before_proxy(&mut ctx, &mut headers).await);

    let transformed = json!({ "query": "{ a { b { c { d } } } }" }).to_string();
    assert_continue(
        permissive
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );
    assert_reject(
        strict
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
        Some(400),
    );
}

// ── Complete `Ignored` grammar: UnicodeBOM (GHSA-wr84-jm45-wrwp) ──

/// A `UnicodeBOM` between the operation keyword and the operation name is an
/// ignored token, so the operation is still NAMED and its configured
/// named-operation budget is consulted. Treating the BOM as an unknown byte
/// parsed the document as anonymous and let the budget be bypassed entirely.
#[tokio::test]
async fn bom_before_the_operation_name_keeps_the_named_operation_budget() {
    let config = json!({
        "operation_rate_limits": {
            "GetUser": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let query = "query\u{feff}GetUser { user { name } }";

    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    let operation_name = ctx.metadata.get("graphql_operation_name").cloned();
    assert_eq!(
        operation_name.as_deref(),
        Some("GetUser"),
        "a BOM is an ignored token, so the operation keeps its name"
    );

    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

/// Every ignored-token class is equivalent between an operation keyword and its
/// name: whitespace, line terminators, commas, comments, and the BOM.
#[tokio::test]
async fn every_ignored_token_class_keeps_the_operation_name() {
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for separator in [
        " ",
        "\n",
        ",",
        "# ignored\n",
        "\u{feff}",
        "\u{feff} ,# ignored\n\u{feff}",
    ] {
        let query = format!("query{separator}GetUser {{ user {{ name }} }}");
        let mut ctx = create_graphql_context(&query, None);
        let mut headers = make_graphql_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let operation_name = ctx.metadata.get("graphql_operation_name").cloned();
        assert_eq!(
            operation_name.as_deref(),
            Some("GetUser"),
            "separator {separator:?} must leave the operation named"
        );
        assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "2");
    }
}

/// A BOM must not hide the `mutation` keyword, which would downgrade the
/// operation type and charge the wrong per-type budget.
#[tokio::test]
async fn bom_before_a_leading_mutation_keyword_keeps_the_operation_type() {
    let config = json!({
        "type_rate_limits": {
            "mutation": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let query = "\u{feff}mutation { createUser { id } }";

    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata.get("graphql_operation_type").unwrap(),
        "mutation",
        "a leading BOM must not downgrade the operation to a query"
    );

    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

/// The BOM is ignored wherever the other ignored tokens are: before an alias
/// colon and before a fragment name. A fragment whose name the parser loses is
/// never expanded, which hides everything it selects from the analyzer.
#[tokio::test]
async fn bom_is_ignored_before_alias_colons_and_fragment_names() {
    let alias_plugin = create_plugin("graphql", &json!({ "max_aliases": 1 }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ a1\u{feff}: f a2\u{feff}: f }", None);
    let mut headers = make_graphql_headers();
    assert_reject(
        alias_plugin.before_proxy(&mut ctx, &mut headers).await,
        Some(400),
    );

    let introspect = create_plugin("graphql", &json!({ "introspection_allowed": false }))
        .unwrap()
        .unwrap();
    let query = "query { ...F } fragment\u{feff}F on Query { __schema { types { name } } }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    let result = introspect.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(403));
}

// ── Directive punctuator and directive name are distinct tokens (#5130) ──

/// `@` and the directive name are separate lexical tokens, so any ignored token
/// may sit between them. Inferring directive context from the immediately
/// preceding byte counted the directive name as a selected field and rejected
/// legitimate traffic with a complexity one higher than the adjacent spelling.
#[tokio::test]
async fn ignored_tokens_after_the_directive_punctuator_do_not_add_complexity() {
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for separator in ["", " ", "\n", ",", "# ignored\n", "\u{feff}", " ,\n"] {
        let query = format!("{{ ok @{separator}skip(if: false) }}");
        let mut ctx = create_graphql_context(&query, None);
        let mut headers = make_graphql_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(
            ctx.metadata.get("graphql_complexity").unwrap(),
            "1",
            "separator {separator:?} after `@` must not turn the directive into a field"
        );
    }
}

/// An unbalanced document has no complete operation for the gateway to
/// measure, so it is refused. It used to reach a whole-document fallback scan
/// that measured it with weaker rules than the structured parser.
#[tokio::test]
async fn unbalanced_documents_are_rejected_instead_of_scanned() {
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for separator in ["", " ", ",", "\u{feff}"] {
        let query = format!("{{ ok @{separator}skip(if: false)");
        let mut ctx = create_graphql_context(&query, None);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_reject(result, Some(400));
    }
}

/// A one-field query with a directive must be admitted under `max_complexity: 1`
/// however its directive is spelled — the reported reproduction.
#[tokio::test]
async fn spaced_directive_is_admitted_under_a_one_field_complexity_budget() {
    let config = json!({ "max_complexity": 1 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    for query in ["{ ok @skip(if: false) }", "{ ok @ skip(if: false) }"] {
        let mut ctx = create_graphql_context(query, None);
        let mut headers = make_graphql_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    }
}

/// Directive arguments must still be skipped, and a genuine field after a
/// directive must still be counted.
#[tokio::test]
async fn directives_still_skip_arguments_and_following_fields_still_count() {
    let config = json!({ "max_complexity": 100 });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "{ ok @ include(if: $show, other: nested) second }";
    let mut ctx = create_graphql_context(query, None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "2");
}

// ── One token per rate bucket per request (#5131) ──

/// A body transform that changes the envelope without changing the operation
/// (adding an unrelated `extensions` member) must cost ONE token, not two.
/// Charging the final phase again refused the very first request under
/// `max_requests: 1`, with the backend never contacted.
#[tokio::test]
async fn harmless_body_transform_charges_the_type_budget_once() {
    let config = json!({
        "type_rate_limits": {
            "query": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let transformed = r#"{"query":"{ ok }","extensions":{"audit":"enabled"}}"#;
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );
}

/// The same for a named-operation budget: the operation name is unchanged, so
/// the transformed envelope reuses the token the early phase already spent.
#[tokio::test]
async fn harmless_body_transform_charges_the_named_budget_once() {
    let config = json!({
        "operation_rate_limits": {
            "GetUser": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let query = "query GetUser { user { name } }";
    let mut ctx = create_graphql_context(query, Some("GetUser"));
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let transformed = json!({
        "query": query,
        "operationName": "GetUser",
        "extensions": { "audit": "enabled" }
    });
    let transformed = transformed.to_string();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );
}

/// Re-serializing the same envelope (different bytes, same operation) is the
/// other shape of the same hazard.
#[tokio::test]
async fn reserialized_envelope_does_not_spend_a_second_token() {
    let config = json!({
        "type_rate_limits": {
            "query": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let reserialized = "{\n  \"query\": \"{ ok }\"\n}";
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, reserialized.as_bytes())
            .await,
    );
}

/// Charging once is not the same as not charging: a second request over the
/// same budget must still be refused.
#[tokio::test]
async fn the_single_charge_still_exhausts_the_budget_for_the_next_request() {
    let config = json!({
        "type_rate_limits": {
            "query": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let transformed = r#"{"query":"{ ok }","extensions":{"audit":"enabled"}}"#;

    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );

    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(429));
}

/// A transform that actually selects a DIFFERENT operation type reaches a
/// bucket this request never claimed, so the dispatched operation is still
/// charged and still enforced.
#[tokio::test]
async fn a_transform_to_another_operation_type_is_charged_and_enforced() {
    let config = json!({
        "type_rate_limits": {
            "mutation": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let transformed = r#"{"query":"mutation { createUser { id } }"}"#;

    // First request: the query passes freely, the transformed mutation spends
    // the mutation budget's only token.
    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );

    // Second request: the same transform now finds the mutation budget spent.
    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
        Some(429),
    );
}

/// The same for a renamed operation: the early phase charged `GetUser`, and the
/// dispatched `GetOrder` is charged against its own budget.
#[tokio::test]
async fn a_transform_to_another_operation_name_is_charged_and_enforced() {
    let config = json!({
        "operation_rate_limits": {
            "GetOrder": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let transformed = r#"{"query":"query GetOrder { order { id } }","operationName":"GetOrder"}"#;

    let mut ctx = create_graphql_context("query GetUser { user { name } }", Some("GetUser"));
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );

    let mut ctx = create_graphql_context("query GetUser { user { name } }", Some("GetUser"));
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
        Some(429),
    );
}

/// Two configured instances build identical bucket key strings over separate
/// budgets, so the claim is per instance: neither may consume the other's, and
/// neither may charge itself twice.
#[tokio::test]
async fn the_once_per_request_claim_is_scoped_to_one_instance() {
    let config = json!({
        "type_rate_limits": {
            "query": { "max_requests": 1, "window_seconds": 60 }
        }
    });
    let first = create_plugin("graphql", &config).unwrap().unwrap();
    let second = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_graphql_context("{ ok }", None);
    let mut headers = make_graphql_headers();
    assert_continue(first.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(second.before_proxy(&mut ctx, &mut headers).await);

    let transformed = r#"{"query":"{ ok }","extensions":{"audit":"enabled"}}"#;
    assert_continue(
        first
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );
    assert_continue(
        second
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
    );
}

/// Structural policy is unaffected by the accounting claim: a transformed
/// envelope is still fully re-parsed and re-decided even when its rate bucket
/// was already charged.
#[tokio::test]
async fn structural_policy_still_runs_over_an_already_charged_bucket() {
    let config = json!({
        "max_depth": 2,
        "type_rate_limits": {
            "query": { "max_requests": 10, "window_seconds": 60 }
        }
    });
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();

    let mut ctx = create_graphql_context("{ a }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let transformed = r#"{"query":"{ a { b { c { d } } } }"}"#;
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await,
        Some(400),
    );
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"sync_mode": token}),
            "`sync_mode`",
            "must be exactly",
        ),
        (
            json!({"operation_rate_limits": {"UNREGISTERED_TRAFFIC_TOKEN": {}}}),
            "`operation_rate_limits`",
            "`max_requests` is required",
        ),
        (
            json!({"operation_rate_limits": {token: {}}}),
            "`operation_rate_limits`",
            "valid GraphQL operation name",
        ),
        (
            json!({"max_depth": true}),
            "`max_depth`",
            "must be an integer",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("graphql", &config)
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
fn rate_map_bounds_keep_the_fixed_parent_and_withhold_operation_names() {
    use ferrum_edge::plugins::utils::rate_limit::{
        MAX_RATE_LIMIT_MAX_REQUESTS, MAX_RATE_LIMIT_WINDOW_SECONDS,
    };

    for (parent, key) in [
        ("type_rate_limits", "query"),
        ("operation_rate_limits", "OperationIdentifierCanary"),
        // GraphQL names cannot start with a digit; this is the reachable shape.
        ("operation_rate_limits", "_918273641"),
    ] {
        for (field, maximum) in [
            ("max_requests", MAX_RATE_LIMIT_MAX_REQUESTS),
            ("window_seconds", MAX_RATE_LIMIT_WINDOW_SECONDS),
        ] {
            let mut config = json!({parent: {key: {"max_requests": 10, "window_seconds": 60}}});
            ferrum_edge::plugins::validate_plugin_config("graphql", &config)
                .expect("the operation key and baseline rate spec must be accepted");
            config[parent][key][field] = json!(maximum + 1);
            let error = ferrum_edge::plugins::validate_plugin_config("graphql", &config)
                .expect_err("an excessive rate bound must fail admission");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(
                rendered.contains(&format!("graphql: `{parent}`")),
                "{rendered}"
            );
            assert!(rendered.contains(&format!("`{field}`")), "{rendered}");
            assert!(
                rendered.contains(&format!("must be <= {maximum}")),
                "{rendered}"
            );
            assert!(!rendered.contains(key), "{key}: {rendered}");
            assert!(!rendered.contains(&(maximum + 1).to_string()), "{rendered}");
        }
    }
}

#[test]
fn rate_map_shape_errors_keep_schema_and_suggestions_without_supplied_content() {
    for (parent, key) in [
        ("type_rate_limits", "query"),
        ("operation_rate_limits", "OperationIdentifierCanary"),
        ("operation_rate_limits", "_918273641"),
    ] {
        let hostile_key = "'\"\\\n`GRAPHQL_KEY_CANARY";
        for (spec, reason) in [
            (
                json!({
                    "window_seconds": 60,
                    "max_requets": {"GRAPHQL_PAYLOAD_KEY": ["GRAPHQL_VALUE_CANARY"]},
                    hostile_key: "GRAPHQL_SCALAR_CANARY",
                    "918273642": ["GRAPHQL_ARRAY_CANARY"]
                }),
                "did you mean `max_requests`?",
            ),
            (json!({"window_seconds": 60}), "`max_requests` is required"),
            (
                json!({
                    "window_seconds": 60,
                    "max_requests": {"GRAPHQL_PAYLOAD_KEY": ["GRAPHQL_VALUE_CANARY"]}
                }),
                "`max_requests` is required and must be a positive integer",
            ),
        ] {
            let config = json!({parent: {key: spec}});
            let error = ferrum_edge::plugins::validate_plugin_config("graphql", &config)
                .expect_err("invalid rate spec must fail admission");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.contains("graphql:"), "{rendered}");
            assert!(rendered.contains(&format!("`{parent}`")), "{rendered}");
            assert!(rendered.contains(reason), "{rendered}");
            if config[parent][key].get("max_requets").is_some() {
                assert!(
                    rendered.contains("unknown configuration key(s)"),
                    "{rendered}"
                );
            }
            for withheld in [
                key,
                "max_requets",
                "GRAPHQL_KEY_CANARY",
                "GRAPHQL_PAYLOAD_KEY",
                "GRAPHQL_VALUE_CANARY",
                "GRAPHQL_SCALAR_CANARY",
                "GRAPHQL_ARRAY_CANARY",
                "918273642",
            ] {
                assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
            }
        }
    }
}

#[test]
fn unreachable_operation_key_shapes_are_rejected_before_shared_rate_bounds() {
    for key in ["918273641", "'\"\\\n`GRAPHQL_OPERATION_CANARY"] {
        let config = json!({"operation_rate_limits": {key: {
            "max_requests": 918273642,
            "window_seconds": 60
        }}});
        let error = ferrum_edge::plugins::validate_plugin_config("graphql", &config)
            .expect_err("numeric and quote-bearing operation names are not GraphQL names");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("graphql: `operation_rate_limits`"),
            "{rendered}"
        );
        assert!(
            rendered.contains("valid GraphQL operation name"),
            "{rendered}"
        );
        for withheld in ["918273641", "918273642", "GRAPHQL_OPERATION_CANARY"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

// ── Spec-exact string tokenization (GHSA-chqw-m79r-hgjx) ──

/// Operation `Q` whose variable default is a block string holding two
/// backslashes before an escaped triple quote. A conforming lexer reads the
/// first backslash as one byte of content and `\"""` as an escaped delimiter,
/// so the string runs on through the selection-looking text and the `#` to the
/// closing `"""`, and `Q`'s selection set is whatever follows on the next line.
/// Pairing the backslashes ended the string early and analyzed `{ harmless }`
/// in its place.
fn block_string_hidden_selection(selection: &str) -> String {
    block_string_hidden_selection_after(r"\\", selection)
}

/// [`block_string_hidden_selection`] with any run of backslashes before the
/// escaped delimiter. Every non-empty run leaves the string open: a conforming
/// lexer takes the run's last backslash with the `"""` as the escape and every
/// earlier one as one byte of content.
fn block_string_hidden_selection_after(backslashes: &str, selection: &str) -> String {
    let string_default = format!(r##""""{backslashes}""") {{ harmless }} #""""##);
    format!("query Q($v: String = {string_default}\n) {selection}")
}

async fn evaluate_graphql(
    config: serde_json::Value,
    query: &str,
    operation_name: Option<&str>,
) -> (PluginResult, RequestContext) {
    let plugin = create_plugin("graphql", &config).unwrap().unwrap();
    let mut ctx = create_graphql_context(query, operation_name);
    let mut headers = make_graphql_headers();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

fn reject_status_and_message(result: PluginResult) -> (u16, String) {
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            let parsed: serde_json::Value =
                serde_json::from_str(&body).expect("reject body must be JSON");
            let message = parsed["errors"][0]["message"]
                .as_str()
                .expect("GraphQL error message")
                .to_string();
            (status_code, message)
        }
        other => panic!("Expected Reject, got {other:?}"),
    }
}

/// The advisory's reproduction: the introspection the backend executes must be
/// the introspection the gateway sees, with or without `operationName`.
#[tokio::test]
async fn escaped_block_string_delimiter_after_a_backslash_does_not_hide_introspection() {
    let selection = "{ __type(name: $v) { name } __schema { types { name } } }";
    let query = block_string_hidden_selection(selection);

    for operation_name in [Some("Q"), None] {
        let config = json!({ "introspection_allowed": false });
        let (result, ctx) = evaluate_graphql(config, &query, operation_name).await;
        assert_reject(result, Some(403));
        let parsed_name = ctx.metadata.get("graphql_operation_name").cloned();
        assert_eq!(
            parsed_name.as_deref(),
            Some("Q"),
            "the document defines exactly one operation, `Q`"
        );
    }
}

/// The same hidden selection must not drop depth, complexity, or alias work
/// from the gateway's measurements.
#[tokio::test]
async fn escaped_block_string_delimiter_after_a_backslash_does_not_hide_query_cost() {
    let cases = [
        (
            json!({ "max_depth": 2 }),
            "{ a(v: $v) { b { c { d { e } } } } }",
            "Query depth 5 exceeds maximum allowed depth of 2",
        ),
        (
            json!({ "max_complexity": 2 }),
            "{ a(v: $v) b c d e }",
            "Query complexity 5 exceeds maximum allowed complexity of 2",
        ),
        (
            json!({ "max_aliases": 1 }),
            "{ a1: a(v: $v) a2: a a3: a }",
            "Query uses 3 aliases, maximum allowed is 1",
        ),
    ];

    for (config, selection, expected) in cases {
        let query = block_string_hidden_selection(selection);
        for operation_name in [Some("Q"), None] {
            let (result, _) = evaluate_graphql(config.clone(), &query, operation_name).await;
            let (status, message) = reject_status_and_message(result);
            assert_eq!(status, 400, "{selection} with {operation_name:?}");
            assert_eq!(message, expected, "{selection} with {operation_name:?}");
        }

        // The final request-body recheck measures the same selection.
        let plugin = create_plugin("graphql", &config).unwrap().unwrap();
        let mut ctx = create_graphql_context("{ ok }", None);
        let mut headers = make_graphql_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let transformed = json!({ "query": query }).to_string();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
            .await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "final body: {selection}");
        assert_eq!(message, expected, "final body: {selection}");
    }

    // Positive control: under limits that admit it, the measured operation is
    // the real selection set, not the text inside the block string.
    let query = block_string_hidden_selection("{ a(v: $v) { b { c { d { e } } } } }");
    let config = json!({ "max_depth": 5, "introspection_allowed": false });
    let (result, ctx) = evaluate_graphql(config, &query, Some("Q")).await;
    assert_continue(result);
    assert_eq!(ctx.metadata.get("graphql_depth").unwrap(), "5");
    assert_eq!(ctx.metadata.get("graphql_complexity").unwrap(), "5");
}

/// The final backend-visible envelope is re-parsed with the same lexer, so a
/// transform that installs the hidden selection is caught there too.
#[tokio::test]
async fn final_body_recheck_uses_spec_exact_block_string_boundaries() {
    let plugin = create_plugin("graphql", &json!({ "introspection_allowed": false }))
        .unwrap()
        .unwrap();
    let mut ctx = create_graphql_context("{ user { id } }", None);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    let query = block_string_hidden_selection("{ __type(name: $v) { name } }");
    let transformed = json!({ "query": query, "operationName": "Q" }).to_string();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, transformed.as_bytes())
        .await;

    assert_reject(result, Some(403));
}

/// Positive controls: legitimate block strings are single tokens, whatever
/// braces, comment markers, field names, backslashes, or escaped delimiters
/// they hold.
#[tokio::test]
async fn legitimate_block_strings_are_single_tokens() {
    let cases = [
        // An escaped delimiter is content; the string ends at the next `"""`.
        (
            r#"query Q($v: String = """say \""" { __schema } """) { echo(v: $v) }"#,
            "1",
            "1",
        ),
        // A backslash that does not start `\"""` is one byte of content.
        (
            r#"{ echo(v: """C:\dir\sub \n \u00 \\ end""") { id } }"#,
            "2",
            "2",
        ),
        // Braces, `#`, and field-looking text inside a block string are content.
        (
            r#"{ search(text: """ { __schema { types } } # not a comment """) { id } }"#,
            "2",
            "2",
        ),
        // A multi-line block string with a comment-looking line.
        (
            "{ echo(v: \"\"\"\n  line one\n  # still content\n  __schema\n\"\"\") { id } }",
            "2",
            "2",
        ),
        // An escaped delimiter immediately before the closing delimiter.
        (r#"{ echo(v: """a\"""""") { id } }"#, "2", "2"),
        // Four opening quotes: `"""` opens and the fourth is content.
        (r#"{ echo(v: """"a""") { id } }"#, "2", "2"),
    ];

    for (query, expected_depth, expected_complexity) in cases {
        let config = json!({ "introspection_allowed": false, "max_depth": 2 });
        let (result, ctx) = evaluate_graphql(config, query, None).await;
        assert_continue(result);
        let depth = ctx.metadata.get("graphql_depth").cloned();
        let complexity = ctx.metadata.get("graphql_complexity").cloned();
        assert_eq!(depth.as_deref(), Some(expected_depth), "{query}");
        assert_eq!(complexity.as_deref(), Some(expected_complexity), "{query}");
    }
}

/// Regular strings keep their own escape grammar: `\\` then `"` closes the
/// string, `\"` does not, and every defined escape (including both unicode
/// forms) stays inside the literal.
#[tokio::test]
async fn regular_string_escapes_keep_their_own_grammar() {
    for query in [
        r#"{ a(x: "back\\", y: "quote \" } { __schema }") { id } }"#,
        r#"{ a(x: "\u0041 \u{1F600} \" \\ \/ \b \f \n \r \t") { id } }"#,
    ] {
        let config = json!({ "introspection_allowed": false, "max_depth": 2 });
        let (result, ctx) = evaluate_graphql(config, query, None).await;
        assert_continue(result);
        let depth = ctx.metadata.get("graphql_depth").cloned();
        let complexity = ctx.metadata.get("graphql_complexity").cloned();
        assert_eq!(depth.as_deref(), Some("2"), "{query}");
        assert_eq!(complexity.as_deref(), Some("2"), "{query}");
    }
}

/// A string literal that does not lex is refused rather than run to
/// end-of-input, where it hid everything after it from every limit.
#[tokio::test]
async fn malformed_string_literals_fail_closed() {
    for query in [
        // Unterminated block string.
        r#"query Q($v: String = """abc) { __schema { types { name } } }"#,
        // `"""` always opens a block string, never an empty string and a quote.
        r#"{ a(x: """) { id } }"#,
        // Four closing quotes: `"""` closes and the fourth opens a regular
        // string that never closes.
        r#"{ a(x: """abc"""") { id } }"#,
        // A block string whose only closing delimiter is escaped never closes.
        r#"{ a(x: """abc\""") { __schema { types { name } } } }"#,
        // Unterminated regular string.
        r#"{ a(x: "abc) { __schema { types { name } } } }"#,
        // A line terminator ends a regular string unclosed.
        "{ a(x: \"abc\n\") { id } }",
        "{ a(x: \"abc\r\") { id } }",
        // Escapes a regular string does not define.
        r#"{ a(x: "\q") { id } }"#,
        r#"{ a(x: "\u12") { id } }"#,
        r#"{ a(x: "\u{}") { id } }"#,
        r#"{ a(x: "\u{41") { id } }"#,
        // A trailing backslash.
        "{ a(x: \"\\",
    ] {
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, query, None).await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "{query:?}");
        assert!(
            message.starts_with("Malformed GraphQL document"),
            "{query:?}: {message}"
        );
    }
}

/// A string at document level is one token. Reading its contents as structure
/// found a harmless definition of the selected operation inside it.
#[tokio::test]
async fn document_level_string_contents_are_not_parsed_as_definitions() {
    for query in [
        r#""""query Q { harmless }""" query Q { __schema { types { name } } }"#,
        r#""query Q { harmless }" query Q { __schema { types { name } } }"#,
    ] {
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, query, Some("Q")).await;
        assert_reject(result, Some(403));
    }
}

/// An unbalanced document whose block string holds an escaped delimiter is
/// refused, not handed to a scan that could draw a different string boundary.
#[tokio::test]
async fn unbalanced_document_with_an_escaped_block_string_delimiter_is_rejected() {
    let config = json!({ "introspection_allowed": false });
    let query = r#"{ a(x: """\""" """) { __schema { types { name } }"#;
    let (result, _) = evaluate_graphql(config, query, None).await;
    let (status, message) = reject_status_and_message(result);
    assert_eq!(status, 400);
    assert!(
        message.starts_with("Malformed GraphQL document"),
        "{message}"
    );
}

/// Any run of backslashes before `"""` keeps the block string open, since only
/// the run's last backslash forms the escape. Odd and even runs must measure
/// the same real selection.
#[tokio::test]
async fn every_backslash_run_before_an_escaped_delimiter_keeps_the_block_string_open() {
    let selection = "{ __type(name: $v) { name } }";
    for backslashes in [r"\", r"\\", r"\\\", r"\\\\"] {
        let query = block_string_hidden_selection_after(backslashes, selection);
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, &query, None).await;
        assert_reject(result, Some(403));
    }
}

/// A comment ends at a bare CR as well as at LF and CRLF, exactly as the
/// `LineTerminator` production says, so the line after it is structure.
#[tokio::test]
async fn comments_end_at_every_line_terminator() {
    let selection = "{ __schema { types { name } } }";
    for terminator in ["\r", "\r\n", "\n"] {
        let query = format!("query Q # {{ harmless }}{terminator}{selection}");
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, &query, None).await;
        assert_reject(result, Some(403));

        let query = format!("{{ a # comment{terminator} b }}");
        let config = json!({ "max_complexity": 2 });
        let (result, ctx) = evaluate_graphql(config, &query, None).await;
        assert_continue(result);
        let complexity = ctx.metadata.get("graphql_complexity").cloned();
        assert_eq!(complexity.as_deref(), Some("2"), "{terminator:?}");
    }
}

/// Outside strings and comments only GraphQL tokens and `Ignored` are
/// accepted. A character the structural scanners would treat as a separator
/// but a conforming parser rejects (NBSP, U+2028, a form feed, a non-ASCII
/// letter) could otherwise hide a fragment name or an alias.
#[tokio::test]
async fn invalid_characters_outside_strings_and_comments_are_rejected() {
    for query in [
        "query { ...F } fragment\u{a0}F on Query { __schema { types { name } } }",
        "query { ...F } fragment\u{2028}F on Query { __schema { types { name } } }",
        "query\u{c}Q { a }",
        "{ a\u{b}b }",
        "{ aé: f b: f }",
        "{ a. }",
        "{ a .. b }",
        "{ a(x: 01) }",
        "{ a(x: 1.) }",
        "{ a(x: .5) }",
        "{ a(x: 1e) }",
        "{ a(x: 1x) }",
        "{ a(x: 1.5.2) }",
        "{ a(x: -) }",
    ] {
        let config = json!({ "introspection_allowed": false, "max_aliases": 5 });
        let (result, _) = evaluate_graphql(config, query, None).await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "{query:?}");
        assert!(
            message.starts_with("Malformed GraphQL document"),
            "{query:?}: {message}"
        );
    }

    // Positive controls: every legal number form, punctuator, and ignored
    // token is still accepted.
    let query = "query Q($a: [Int!]! = [0, -1, 2.5, -3e10, 4E+2, 5.0e-1]) @d(x: $a) \
                 { f(a: $a, o: { k: [true, null] }) { g } ... on T { h } }";
    let config = json!({ "introspection_allowed": false, "max_depth": 2 });
    let (result, ctx) = evaluate_graphql(config, query, None).await;
    assert_continue(result);
    let complexity = ctx.metadata.get("graphql_complexity").cloned();
    assert_eq!(complexity.as_deref(), Some("3"));
}

/// A named spread with no matching fragment definition is refused. Skipping
/// it left whatever the backend resolves for it unmeasured.
#[tokio::test]
async fn spreads_of_undefined_fragments_are_rejected() {
    for query in [
        "{ ...Missing }",
        "query { a { ...Missing } }",
        "query { ...A } fragment A on T { a ...Missing }",
    ] {
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, query, None).await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "{query}");
        assert_eq!(
            message, "Query spreads a fragment the document does not define",
            "{query}"
        );
    }
}

/// A document that is not a sequence of complete executable definitions is
/// refused rather than measured by a weaker scan: unbalanced definitions,
/// tokens between definitions, nameless or duplicate fragments, duplicate
/// operation names, and an anonymous operation beside others.
#[tokio::test]
async fn structurally_invalid_documents_are_rejected() {
    for (query, operation_name) in [
        ("{ a(x: 1 { __schema { types { name } } } }", None),
        (r#""d" mutation { x"#, None),
        ("query Q", None),
        ("query Q { a } }", None),
        ("foo { a }", None),
        ("query A { a } query A { __schema { x } }", Some("A")),
        ("{ a } query B { b }", Some("B")),
        ("{ ...F } fragment F on T {a} fragment F on T {b}", None),
        ("query { a } fragment on T { b }", None),
        ("fragment F on T { a }", None),
        ("# only a comment", None),
    ] {
        let config = json!({ "introspection_allowed": false });
        let (result, _) = evaluate_graphql(config, query, operation_name).await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "{query}");
        assert!(
            message.starts_with("Malformed GraphQL document"),
            "{query}: {message}"
        );
    }
}

fn create_raw_graphql_context(body: &str) -> RequestContext {
    let mut ctx = create_graphql_context("{ ok }", None);
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    ctx
}

/// A top-level member that decides what the backend executes may appear only
/// once, in any ASCII letter case. A JSON reader that keeps the first copy
/// would run a different document from the last copy the gateway would
/// otherwise measure.
#[tokio::test]
async fn repeated_graphql_envelope_members_are_rejected() {
    let plugin = create_plugin("graphql", &json!({ "introspection_allowed": false }))
        .unwrap()
        .unwrap();
    for body in [
        r#"{"query":"{ __schema { types { name } } }","query":"{ ok }"}"#,
        r#"{"query":"{ __schema { types { name } } }","qu\u0065ry":"{ ok }"}"#,
        // Member names are compared case-insensitively, for backends whose JSON
        // binding is.
        r#"{"query":"{ __schema { types { name } } }","Query":"{ ok }"}"#,
        r#"{"query":"query A { ok } query B { ok }","operationName":"A","OPERATIONNAME":"B"}"#,
        r#"{"query":"query A { ok } query B { ok }","operationName":"A","operationName":"B"}"#,
        r#"{"query":"{ ok }","variables":{},"variables":{}}"#,
        r#"{"query":"{ ok }","extensions":{},"extensions":{}}"#,
    ] {
        let mut ctx = create_raw_graphql_context(body);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "{body}");
        assert!(message.contains("repeats a top-level"), "{body}");

        // The final request-body recheck applies the same rule.
        let mut ctx = create_graphql_context("{ ok }", None);
        let mut headers = make_graphql_headers();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        let (status, message) = reject_status_and_message(result);
        assert_eq!(status, 400, "final body: {body}");
        assert!(message.contains("repeats a top-level"), "{body}");
    }

    // Positive control: a repeated member the plugin does not read is not a
    // GraphQL envelope ambiguity.
    let mut ctx = create_raw_graphql_context(r#"{"query":"{ ok }","trace":1,"trace":2}"#);
    let mut headers = make_graphql_headers();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
}

/// Issue #7152: `before_proxy` inspects the buffered body in place instead of
/// copying it, and leaves `request_body` exactly as it found it for later
/// plugins on every outcome.
#[tokio::test]
async fn before_proxy_leaves_the_request_body_metadata_in_place() {
    let plugin = create_plugin(
        "graphql",
        &json!({ "max_depth": 3, "introspection_allowed": false }),
    )
    .unwrap()
    .unwrap();
    for (body, admitted) in [
        (r#"{"query":"{ user { id } }"}"#, true),
        (r#"{"query":"{ a { b { c { d } } } }"}"#, false),
        (r#"{"query":"{ __schema { types { name } } }"}"#, false),
        (r#"{"query":"{ ok }","query":"{ ok }"}"#, false),
        (r#"[{"query":"{ ok }"}]"#, false),
        ("not-valid-json{{{", false),
    ] {
        let mut ctx = create_raw_graphql_context(body);
        let mut headers = make_graphql_headers();
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        assert_eq!(matches!(result, PluginResult::Continue), admitted, "{body}");
        assert_eq!(
            ctx.metadata.get("request_body").map(String::as_str),
            Some(body),
            "request_body must be restored after the check: {body}"
        );
    }
}

/// Issue #7152: the single envelope parse refuses every non-object JSON
/// document as uninspectable, as the separate `Value` parse did.
#[tokio::test]
async fn non_object_json_envelopes_are_uninspectable() {
    let plugin = create_plugin("graphql", &json!({ "max_depth": 10 }))
        .unwrap()
        .unwrap();
    for body in [
        "null",
        "true",
        "42",
        "-1.5e3",
        r#""{ ok }""#,
        "[]",
        r#"[1,{"query":"{ ok }"}]"#,
    ] {
        let mut ctx = create_raw_graphql_context(body);
        let mut headers = make_graphql_headers();
        assert_uninspectable_reject(plugin.before_proxy(&mut ctx, &mut headers).await);
    }
}
