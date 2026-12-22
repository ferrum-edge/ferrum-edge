//! Tests for rate_limiting plugin

use ferrum_edge::config::types::BackendScheme;
use ferrum_edge::identity::SpiffeId;
use ferrum_edge::plugins::rate_limiting::MCP_TOOL_CALL_RATE_LIMITED;
use ferrum_edge::plugins::{
    ALL_PROTOCOLS, HTTP_ONLY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, RequestContext,
    StreamConnectionContext, priority, rate_limiting::RateLimiting,
};
use ferrum_edge::proxy::client_ip::{TrustedProxies, resolve_client_ip};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::plugin_utils::{
    assert_continue, assert_reject, create_test_consumer, create_test_context,
};

fn rate_limiting_config(mut config: Value) -> Value {
    let Some(object) = config.as_object_mut() else {
        return config;
    };
    if object.contains_key("limits") {
        return config;
    }

    let mut default_rule = serde_json::Map::new();
    default_rule.insert("scope".to_string(), json!("default"));
    for field in [
        "requests_per_second",
        "requests_per_minute",
        "requests_per_hour",
        "window_seconds",
        "max_requests",
    ] {
        if let Some(value) = object.remove(field) {
            default_rule.insert(field.to_string(), value);
        }
    }
    object.insert(
        "limits".to_string(),
        Value::Array(vec![Value::Object(default_rule)]),
    );
    config
}

fn make_rate_limiter(config: Value) -> RateLimiting {
    RateLimiting::new(&rate_limiting_config(config), PluginHttpClient::default()).unwrap()
}

#[tokio::test]
async fn test_rate_limiting_plugin_creation() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "consumer"
    });
    let plugin = make_rate_limiter(config);
    assert_eq!(plugin.name(), "rate_limiting");
    assert_eq!(plugin.priority(), priority::RATE_LIMITING);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
    assert!(!plugin.is_auth_plugin());
    assert!(plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(!plugin.requires_request_body_buffering());
    assert!(!plugin.requires_response_body_buffering());
    assert_eq!(plugin.tracked_keys_count(), Some(0));
}

#[tokio::test]
async fn test_rate_limiting_plugin_consumer_limiting() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 3,
        "limit_by": "consumer"
    });
    let plugin = make_rate_limiter(config);

    let consumer = create_test_consumer();

    // In consumer mode, on_request_received should pass through (no-op)
    let mut ctx = create_test_context();
    ctx.identified_consumer = Some(Arc::new(consumer.clone()));
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Consumer-based limiting happens in authorize phase (after auth identifies consumer)
    let mut ctx = create_test_context();
    ctx.identified_consumer = Some(Arc::new(consumer.clone()));
    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    // Multiple requests for same consumer should be rate limited via authorize
    let mut rejected_count = 0;
    for _i in 0..6 {
        let mut ctx_test = create_test_context();
        ctx_test.identified_consumer = Some(Arc::new(consumer.clone()));
        let result = plugin.authorize(&mut ctx_test).await;
        if matches!(result, PluginResult::Reject { .. }) {
            rejected_count += 1;
        }
    }

    // Should have some rejections after hitting the limit
    assert!(
        rejected_count > 0,
        "Expected some requests to be rate limited"
    );
}

#[tokio::test]
async fn test_rate_limiting_plugin_ip_limiting() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    // First request should pass
    let mut ctx = create_test_context();
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Multiple requests should eventually be rate limited
    let mut rejected_count = 0;
    for _i in 0..10 {
        let mut ctx_test = create_test_context();
        let result = plugin.on_request_received(&mut ctx_test).await;
        if matches!(result, PluginResult::Reject { .. }) {
            rejected_count += 1;
        }
    }

    // Should have some rejections after hitting the limit
    assert!(
        rejected_count > 0,
        "Expected some requests to be rate limited"
    );
}

#[tokio::test]
async fn test_rate_limiting_uses_canonical_ingress_identity() {
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip"
    }));

    let mut native = create_test_context();
    native.client_ip = "192.0.2.10".to_string();
    assert_continue(plugin.on_request_received(&mut native).await);

    let mut mapped = create_test_context();
    let no_trust = TrustedProxies::parse_strict("", "test").expect("empty trust list is valid");
    mapped.client_ip = resolve_client_ip("::ffff:192.0.2.10", None, &no_trust);
    assert_reject(plugin.on_request_received(&mut mapped).await, Some(429));
    assert_eq!(plugin.tracked_keys_count(), Some(1));
}

#[tokio::test]
async fn test_rate_limiting_plugin_short_window() {
    let config = json!({
        "window_seconds": 1,
        "max_requests": 2,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // First request should pass
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Second request should pass
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Third request should be rejected and exported by the process-wide
    // aggregate limiter metric.
    let registry = ferrum_edge::plugins::prometheus_metrics::global_registry();
    let before = registry.rate_limit_exceeded.load(Ordering::Relaxed);
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
    assert!(registry.rate_limit_exceeded.load(Ordering::Relaxed) > before);
}

#[tokio::test]
async fn test_rate_limiting_plugin_zero_limit() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 0,
        "limit_by": "ip"
    });
    let result = RateLimiting::new(&rate_limiting_config(config), PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("must be greater than zero"));
}

#[tokio::test]
async fn test_rate_limiting_plugin_invalid_config() {
    let cases = [
        json!(null),
        json!([]),
        json!({"window_seconds": "invalid", "max_requests": 1}),
        json!({"window_seconds": 0, "max_requests": 1}),
        json!({"window_seconds": 60, "max_requests": "10"}),
        json!({"requests_per_second": "10"}),
        json!({"requests_per_minute": false}),
        json!({"requests_per_hour": []}),
        json!({"window_seconds": 60, "max_requests": 1, "limit_by": "invalid_type"}),
        json!({"window_seconds": 60, "max_requests": 1, "limit_by": false}),
        json!({"window_seconds": 60, "max_requests": 1, "expose_headers": "true"}),
        json!({"window_seconds": 60, "max_requests": 1, "sync_mode": "redsi"}),
        json!({"window_seconds": 60, "max_requests": 1, "sync_mode": "database"}),
        json!({"window_seconds": 60, "max_requests": 1, "sync_mode": "redis"}),
        json!({"window_seconds": 60, "max_requests": 1, "sync_mode": "redis", "redis_url": ""}),
        json!({
            "window_seconds": 60,
            "max_requests": 1,
            "sync_mode": "redis",
            "redis_url": "redis://localhost:6379/0",
            "redis_health_check_interval_seconds": 0
        }),
    ];

    for config in cases {
        assert!(
            RateLimiting::new(
                &rate_limiting_config(config.clone()),
                PluginHttpClient::default()
            )
            .is_err(),
            "config should fail validation: {config}"
        );
    }
}

#[tokio::test]
async fn test_rate_limiting_consumer_rules_override_default_for_many_consumers() {
    let config = json!({
        "limit_by": "consumer",
        "limits": [
            { "scope": "default", "window_seconds": 60, "max_requests": 3 },
            { "scope": "consumers", "consumers": ["testuser"], "window_seconds": 60, "max_requests": 1 },
            { "scope": "consumers", "consumers": ["partner", "batch-worker"], "window_seconds": 60, "max_requests": 2 }
        ]
    });
    let plugin = make_rate_limiter(config);

    let mut testuser_1 = create_test_context();
    assert_continue(plugin.authorize(&mut testuser_1).await);
    let mut testuser_2 = create_test_context();
    assert_reject(plugin.authorize(&mut testuser_2).await, Some(429));

    let mut partner = create_test_consumer();
    partner.username = "partner".to_string();
    for _ in 0..2 {
        let mut ctx = create_test_context();
        ctx.identified_consumer = Some(Arc::new(partner.clone()));
        assert_continue(plugin.authorize(&mut ctx).await);
    }
    let mut partner_over = create_test_context();
    partner_over.identified_consumer = Some(Arc::new(partner));
    assert_reject(plugin.authorize(&mut partner_over).await, Some(429));

    let mut batch_worker = create_test_consumer();
    batch_worker.username = "batch-worker".to_string();
    for _ in 0..2 {
        let mut ctx = create_test_context();
        ctx.identified_consumer = Some(Arc::new(batch_worker.clone()));
        assert_continue(plugin.authorize(&mut ctx).await);
    }
    let mut batch_over = create_test_context();
    batch_over.identified_consumer = Some(Arc::new(batch_worker));
    assert_reject(plugin.authorize(&mut batch_over).await, Some(429));

    for _ in 0..3 {
        let mut ctx = create_test_context();
        ctx.identified_consumer = None;
        ctx.authenticated_identity = Some("unlisted-consumer".to_string());
        assert_continue(plugin.authorize(&mut ctx).await);
    }
    let mut unlisted_over = create_test_context();
    unlisted_over.identified_consumer = None;
    unlisted_over.authenticated_identity = Some("unlisted-consumer".to_string());
    assert_reject(plugin.authorize(&mut unlisted_over).await, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_consumer_rules_apply_default_to_ip_fallback() {
    let config = json!({
        "limit_by": "consumer",
        "limits": [
            { "scope": "default", "window_seconds": 60, "max_requests": 2 },
            { "scope": "consumers", "consumers": ["testuser"], "window_seconds": 60, "max_requests": 1 }
        ]
    });
    let plugin = make_rate_limiter(config);

    for _ in 0..2 {
        let mut ctx = create_test_context();
        ctx.identified_consumer = None;
        ctx.authenticated_identity = None;
        assert_continue(plugin.authorize(&mut ctx).await);
    }
    let mut over = create_test_context();
    over.identified_consumer = None;
    over.authenticated_identity = None;
    assert_reject(plugin.authorize(&mut over).await, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_limit_scope_is_case_insensitive() {
    let config = json!({
        "limit_by": "Consumer",
        "limits": [
            { "scope": "Default", "window_seconds": 60, "max_requests": 2 },
            { "scope": "Consumers", "consumers": ["testuser"], "window_seconds": 60, "max_requests": 1 }
        ]
    });

    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    assert_continue(plugin.authorize(&mut ctx).await);
    let mut over = create_test_context();
    assert_reject(plugin.authorize(&mut over).await, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_limits_invalid_config() {
    let cases = [
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "consumers", "consumers": ["testuser"], "window_seconds": 60, "max_requests": 1 }
            ]
        }),
        json!({
            "limit_by": "consumer",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "consumers", "consumers": [], "window_seconds": 60, "max_requests": 1 }
            ]
        }),
        json!({
            "limit_by": "consumer",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "consumers", "consumers": ["testuser"], "sync_mode": "database", "max_requests": 1, "window_seconds": 60 }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10, "requests_per_minute": 5 }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10, "limit_by": "consumer" }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "requests_per_minute": 10, "requests_per_minutes": 20 }
            ]
        }),
        json!({
            "limit_by": "consumer",
            "limits": [
                { "scope": "consumers", "consumers": ["testuser"], "window_seconds": 60, "max_requests": 1 }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "default", "window_seconds": 60, "max_requests": 20 }
            ]
        }),
        json!({
            "limit_by": "consumer",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "consumers", "consumers": ["alice"], "window_seconds": 60, "max_requests": 1 },
                { "scope": "consumers", "consumers": ["alice"], "window_seconds": 60, "max_requests": 2 }
            ]
        }),
        json!({
            "limit_by": "consumer",
            "limits": [
                { "scope": "default", "window_seconds": 60, "max_requests": 10 },
                { "scope": "consumers", "consumers": ["alice", "alice"], "window_seconds": 60, "max_requests": 1 }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": [
                { "scope": "default", "window_seconds": 60 }
            ]
        }),
        json!({
            "limit_by": "ip",
            "limits": []
        }),
        json!({
            "limit_by": "ip",
            "window_seconds": 60,
            "max_requests": 10
        }),
    ];

    for config in cases {
        assert!(
            RateLimiting::new(&config, PluginHttpClient::default()).is_err(),
            "config should fail validation: {config}"
        );
    }
}

#[tokio::test]
async fn test_rate_limiting_ip_mode_authorize_is_noop() {
    // In IP mode, authorize() should NOT apply rate limiting (only on_request_received does)
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // on_request_received uses the limit
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // authorize should always return Continue in IP mode (not count against the limit)
    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    // The next on_request_received should be rejected (limit=1, already used)
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_consumer_mode_on_request_received_is_noop() {
    // In consumer mode, on_request_received() should be a no-op (authorize handles limiting)
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "consumer"
    });
    let plugin = make_rate_limiter(config);

    let consumer = create_test_consumer();

    // on_request_received should pass through in consumer mode
    let mut ctx = create_test_context();
    ctx.identified_consumer = Some(Arc::new(consumer.clone()));
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
    assert_eq!(plugin.tracked_keys_count(), Some(0));

    // authorize uses the limit for consumer mode
    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    // Second authorize should be rejected (limit=1, already used)
    let mut ctx2 = create_test_context();
    ctx2.identified_consumer = Some(Arc::new(consumer.clone()));
    let result = plugin.authorize(&mut ctx2).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_consumer_fallback_to_ip() {
    // In consumer mode, unauthenticated requests fall back to IP-based keying
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "consumer"
    });
    let plugin = make_rate_limiter(config);

    // No consumer set — should fall back to IP-based key
    let mut ctx = create_test_context();
    ctx.identified_consumer = None;
    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    // Second request from same IP (no consumer) should be rejected
    let mut ctx2 = create_test_context();
    ctx2.identified_consumer = None;
    let result = plugin.authorize(&mut ctx2).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn ipv6_rate_limit_prefix_defaults_to_64_and_can_be_overridden() {
    let shared = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip"
    }));
    let mut first = create_test_context();
    first.client_ip = "2001:db8:abcd:12::1".to_string();
    assert_continue(shared.on_request_received(&mut first).await);
    let mut sibling = create_test_context();
    sibling.client_ip = "2001:db8:abcd:12::ffff".to_string();
    assert_reject(shared.on_request_received(&mut sibling).await, Some(429));

    let per_host = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip",
        "ipv6_prefix": 128
    }));
    let mut first = create_test_context();
    first.client_ip = "2001:db8:abcd:12::1".to_string();
    assert_continue(per_host.on_request_received(&mut first).await);
    let mut sibling = create_test_context();
    sibling.client_ip = "2001:db8:abcd:12::ffff".to_string();
    assert_continue(per_host.on_request_received(&mut sibling).await);
}

#[test]
fn ipv6_prefix_rejects_out_of_range_and_non_integer_values() {
    for value in [json!(0), json!(129), json!("64"), Value::Null] {
        let result = RateLimiting::new(
            &rate_limiting_config(json!({
                "window_seconds": 60,
                "max_requests": 1,
                "ipv6_prefix": value
            })),
            PluginHttpClient::default(),
        );
        let Err(error) = result else {
            panic!("invalid IPv6 prefix must fail plugin construction");
        };
        assert!(error.contains("ipv6_prefix"), "unexpected error: {error}");
    }
}

#[tokio::test]
async fn test_rate_limiting_spiffe_mode_on_request_received_is_noop() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "spiffe_identity"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    ctx.peer_spiffe_id = Some(SpiffeId::new("spiffe://example.test/ns/app/sa/api").unwrap());

    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
    assert_eq!(plugin.tracked_keys_count(), Some(0));
}

#[tokio::test]
async fn test_rate_limiting_spiffe_identity_limits_by_spiffe_id() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "spiffe"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx1 = create_test_context();
    ctx1.client_ip = "10.0.0.1".to_string();
    ctx1.peer_spiffe_id = Some(SpiffeId::new("spiffe://example.test/ns/app/sa/api").unwrap());
    assert_continue(plugin.authorize(&mut ctx1).await);

    let mut ctx2 = create_test_context();
    ctx2.client_ip = "10.0.0.2".to_string();
    ctx2.peer_spiffe_id = Some(SpiffeId::new("spiffe://example.test/ns/app/sa/api").unwrap());
    assert_reject(plugin.authorize(&mut ctx2).await, Some(429));

    let mut ctx3 = create_test_context();
    ctx3.client_ip = "10.0.0.3".to_string();
    ctx3.peer_spiffe_id = Some(SpiffeId::new("spiffe://example.test/ns/app/sa/web").unwrap());
    assert_continue(plugin.authorize(&mut ctx3).await);
}

#[tokio::test]
async fn test_rate_limiting_spiffe_identity_fallback_to_ip() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "spiffe_identity"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx1 = create_test_context();
    ctx1.peer_spiffe_id = None;
    assert_continue(plugin.authorize(&mut ctx1).await);

    let mut ctx2 = create_test_context();
    ctx2.peer_spiffe_id = None;
    assert_reject(plugin.authorize(&mut ctx2).await, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_warmup_hostnames_for_redis() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "sync_mode": "redis",
        "redis_url": "redis://cache.internal:6379/0"
    });
    let plugin = make_rate_limiter(config);
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["cache.internal".to_string()]
    );
}

#[test]
fn test_rate_limiting_accepts_redis_connect_timeout_above_one_second() {
    // Issue #2310: values above the redis-rs 1s default must remain admissible
    // and flow into the shared Redis client.
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "sync_mode": "redis",
        "redis_url": "redis://cache.internal:6379/0",
        "redis_connect_timeout_seconds": 5
    }));
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["cache.internal".to_string()]
    );
}

#[tokio::test]
async fn test_rate_limiting_different_ips_independent() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    // IP 1: first request passes
    let mut ctx1 = create_test_context();
    ctx1.client_ip = "10.0.0.1".to_string();
    let result = plugin.on_request_received(&mut ctx1).await;
    assert_continue(result);

    // IP 1: second request rejected
    let result = plugin.on_request_received(&mut ctx1).await;
    assert_reject(result, Some(429));

    // IP 2: first request passes (independent counter)
    let mut ctx2 = create_test_context();
    ctx2.client_ip = "10.0.0.2".to_string();
    let result = plugin.on_request_received(&mut ctx2).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_rate_limiting_explicit_rate_config() {
    let config = json!({
        "requests_per_second": 2,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // First two should pass
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Third should be rejected
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_non_standard_window_exact() {
    // Non-standard window: 45 seconds, 10 requests.
    // Previously this was converted via integer division to per-minute rate:
    //   (10 * 60) / 45 = 13 req/min (precision loss: should be 13.33)
    // Now it should use the exact 45-second window with 10 requests.
    let config = json!({
        "window_seconds": 45,
        "max_requests": 10,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // All 10 requests within the 45s window should pass
    for _i in 0..10 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // The 11th request should be rejected
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_non_standard_window_7s() {
    // 7-second window with 3 requests
    // Old behavior: (3 * 60) / 7 = 25 req/min (a completely different rate)
    // New behavior: exactly 3 requests per 7 seconds
    let config = json!({
        "window_seconds": 7,
        "max_requests": 3,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // First 3 should pass
    for _ in 0..3 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // 4th should be rejected
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_non_standard_window_90s() {
    // 90-second window (between 60s and 3600s)
    let config = json!({
        "window_seconds": 90,
        "max_requests": 5,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // All 5 should pass
    for _ in 0..5 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // 6th should be rejected
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

// ─── Token Bucket (per-second TPS) Tests ───────────────────────────────

#[tokio::test]
async fn test_rate_limiting_tps_uses_token_bucket() {
    // requests_per_second creates a 1s window → token bucket (≤5s threshold)
    let config = json!({
        "requests_per_second": 5,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // All 5 should pass (bucket starts full)
    for _ in 0..5 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // 6th should be rejected (bucket empty)
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_tps_refills_over_time() {
    let config = json!({
        "requests_per_second": 10,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // Drain all 10 tokens
    for _ in 0..10 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // Should be rejected now
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));

    // Wait for tokens to refill (100ms = ~1 token at 10/s rate)
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // Should have ~1 token available now
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);
}

#[tokio::test]
async fn test_rate_limiting_high_tps_limit() {
    // Ensure high TPS limits work without memory issues.
    // With a token bucket at 10,000 req/s, micro-refill during the loop
    // means we may slightly exceed the nominal bucket capacity. Fire 2x
    // the bucket capacity to guarantee drainage even on slow CI runners
    // where per-iteration time (~10μs) allows significant token refill.
    let config = json!({
        "requests_per_second": 10000,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // Fire 20,000 requests — 2x bucket capacity guarantees some rejections
    // even if each iteration takes ~10μs (refilling ~100 tokens total)
    let mut passed = 0;
    let mut rejected = 0;
    for _ in 0..20_000 {
        let result = plugin.on_request_received(&mut ctx).await;
        match result {
            PluginResult::Continue => passed += 1,
            PluginResult::Reject { .. } | PluginResult::RejectBinary { .. } => rejected += 1,
        }
    }

    // Should have passed ~10,000 (token bucket allows capacity + micro-refill)
    assert!(
        passed >= 10000,
        "Expected at least 10000 passed, got {}",
        passed
    );
    // Should have rejected some — 2x capacity ensures the bucket drains
    assert!(
        rejected > 0,
        "Expected some rejections after draining bucket, passed={} rejected={}",
        passed,
        rejected
    );
}

#[tokio::test]
async fn test_rate_limiting_tps_zero_limit() {
    // Zero TPS should be rejected at construction time
    let config = json!({
        "requests_per_second": 0,
        "limit_by": "ip"
    });
    let result = RateLimiting::new(&rate_limiting_config(config), PluginHttpClient::default());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("must be greater than zero"));
}

#[tokio::test]
async fn test_rate_limiting_combined_tps_and_per_minute() {
    // Both per-second AND per-minute limits — both must pass
    let config = json!({
        "requests_per_second": 5,
        "requests_per_minute": 10,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    // First 5 pass (within per-second burst)
    for _ in 0..5 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    // 6th rejected by per-second limit
    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_window_1s_uses_token_bucket() {
    // window_seconds: 1 → ≤5s threshold → should use token bucket
    let config = json!({
        "window_seconds": 1,
        "max_requests": 3,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    for _ in 0..3 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_window_5s_uses_token_bucket() {
    // window_seconds: 5 → boundary, ≤5s → token bucket
    let config = json!({
        "window_seconds": 5,
        "max_requests": 10,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    for _ in 0..10 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

#[tokio::test]
async fn test_rate_limiting_window_6s_uses_sliding_window() {
    // window_seconds: 6 → >5s → sliding window (exact counting)
    let config = json!({
        "window_seconds": 6,
        "max_requests": 3,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();

    for _ in 0..3 {
        let result = plugin.on_request_received(&mut ctx).await;
        assert_continue(result);
    }

    let result = plugin.on_request_received(&mut ctx).await;
    assert_reject(result, Some(429));
}

// ─── Expose Headers Tests ───────────────────────────────────────────────

#[tokio::test]
async fn test_expose_headers_disabled_by_default() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip"
    });
    let plugin = make_rate_limiter(config);
    assert!(plugin.modifies_request_headers());
}

#[tokio::test]
async fn test_expose_headers_enabled() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);
    assert!(plugin.modifies_request_headers());
}

#[tokio::test]
async fn test_expose_headers_on_success_response() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Rate info should be stored in metadata
    assert_eq!(ctx.metadata.get("ratelimit_limit").unwrap(), "5");
    assert_eq!(ctx.metadata.get("ratelimit_remaining").unwrap(), "4");
    assert_eq!(ctx.metadata.get("ratelimit_window").unwrap(), "60");
    // The limiter key/identity must never be stored as metadata — it would be
    // injected onto the downstream response and disclose internal identity.
    assert!(!ctx.metadata.contains_key("ratelimit_identity"));

    // after_proxy should inject headers into response
    let mut response_headers: HashMap<String, String> = HashMap::new();
    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_continue(result);

    assert_eq!(response_headers.get("x-ratelimit-limit").unwrap(), "5");
    assert_eq!(response_headers.get("x-ratelimit-remaining").unwrap(), "4");
    assert_eq!(response_headers.get("x-ratelimit-window").unwrap(), "60");
    // x-ratelimit-identity must never be reflected to the client.
    assert!(!response_headers.contains_key("x-ratelimit-identity"));
}

#[tokio::test]
async fn test_expose_headers_on_success_request_to_backend() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // before_proxy should inject headers into request to backend
    let mut request_headers: HashMap<String, String> = HashMap::from([
        ("x-ratelimit-identity".to_string(), "client".to_string()),
        ("x_ratelimit_identity".to_string(), "client".to_string()),
    ]);
    let result = plugin.before_proxy(&mut ctx, &mut request_headers).await;
    assert_continue(result);

    assert_eq!(request_headers.get("x-ratelimit-limit").unwrap(), "5");
    assert_eq!(request_headers.get("x-ratelimit-remaining").unwrap(), "4");
    // The limiter identity is no longer exposed on the upstream request either,
    // and a client copy is dropped in every spelling a backend reads as it.
    assert!(!request_headers.contains_key("x-ratelimit-identity"));
    assert!(!request_headers.contains_key("x_ratelimit_identity"));
}

#[tokio::test]
async fn test_expose_headers_on_rejection() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    // Use up the limit
    let mut ctx = create_test_context();
    let result = plugin.on_request_received(&mut ctx).await;
    assert_continue(result);

    // Next request should be rejected WITH rate limit headers
    let mut ctx2 = create_test_context();
    let result = plugin.on_request_received(&mut ctx2).await;
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(headers.get("x-ratelimit-limit").unwrap(), "1");
            assert_eq!(headers.get("x-ratelimit-remaining").unwrap(), "0");
            assert_eq!(headers.get("x-ratelimit-window").unwrap(), "60");
            // The 429 response must not echo the limiter identity to the client.
            assert!(!headers.contains_key("x-ratelimit-identity"));
        }
        _ => panic!("Expected Reject, got {:?}", result),
    }
}

#[tokio::test]
async fn test_expose_headers_disabled_no_headers_on_rejection() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip",
        "expose_headers": false
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    plugin.on_request_received(&mut ctx).await;

    let mut ctx2 = create_test_context();
    let result = plugin.on_request_received(&mut ctx2).await;
    match result {
        PluginResult::Reject { headers, .. } => {
            // `Retry-After` is the client backoff contract, not budget
            // telemetry, so it is the one header a quota 429 still carries.
            assert!(
                headers.keys().all(|name| name == "retry-after"),
                "only Retry-After may ride a refusal when expose_headers is false: {headers:?}"
            );
            assert!(
                headers.contains_key("retry-after"),
                "a quota 429 carries Retry-After: {headers:?}"
            );
        }
        _ => panic!("Expected Reject"),
    }
}

#[tokio::test]
async fn test_expose_headers_disabled_no_headers_on_success() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip",
        "expose_headers": false
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    plugin.on_request_received(&mut ctx).await;

    // No metadata should be stored
    assert!(!ctx.metadata.contains_key("ratelimit_limit"));

    // after_proxy should not inject anything
    let mut response_headers: HashMap<String, String> = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(response_headers.is_empty());
}

#[tokio::test]
async fn test_strips_spoofed_identity_header_before_backend() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip",
        "expose_headers": false
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    plugin.on_request_received(&mut ctx).await;

    let mut request_headers: HashMap<String, String> = HashMap::new();
    request_headers.insert(
        "X-RateLimit-Identity".to_string(),
        "consumer:spoofed".to_string(),
    );
    request_headers.insert(
        "x-ratelimit-identity".to_string(),
        "spiffe:spoofed".to_string(),
    );

    let result = plugin.before_proxy(&mut ctx, &mut request_headers).await;
    assert_continue(result);
    assert!(
        !request_headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("x-ratelimit-identity")),
        "spoofed identity header must be stripped before backend: {request_headers:?}"
    );
}

#[tokio::test]
async fn test_strips_backend_identity_header_before_client() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip",
        "expose_headers": false
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers: HashMap<String, String> = HashMap::new();
    response_headers.insert(
        "X-RateLimit-Identity".to_string(),
        "backend-user".to_string(),
    );
    response_headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_continue(result);
    assert!(
        !response_headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("x-ratelimit-identity")),
        "backend identity header must be stripped before client: {response_headers:?}"
    );
    assert_eq!(
        response_headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
}

/// Regression test for finding #56: with limit_by=consumer the limiter key is
/// `consumer:<username>`, which is the gateway's internal notion of the caller
/// identity. It must NEVER be reflected back to the downstream client (nor the
/// upstream request) via x-ratelimit-identity, even when expose_headers=true.
/// The standard, non-sensitive x-ratelimit-* headers must still be emitted.
#[tokio::test]
async fn test_expose_headers_consumer_identity_not_leaked() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "consumer",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    let consumer = create_test_consumer();
    let mut ctx = create_test_context();
    ctx.identified_consumer = Some(Arc::new(consumer));

    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    // The consumer identity must not be retained as metadata (it would otherwise
    // be injected onto the response by after_proxy).
    assert!(!ctx.metadata.contains_key("ratelimit_identity"));
    // Standard rate-limit metadata still present.
    assert_eq!(ctx.metadata.get("ratelimit_limit").unwrap(), "5");

    // Downstream client response: identity must be absent, standard headers kept.
    let mut response_headers: HashMap<String, String> = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(
        !response_headers.contains_key("x-ratelimit-identity"),
        "consumer identity leaked to downstream client: {response_headers:?}"
    );
    assert_eq!(response_headers.get("x-ratelimit-limit").unwrap(), "5");
    assert_eq!(response_headers.get("x-ratelimit-remaining").unwrap(), "4");
    assert_eq!(response_headers.get("x-ratelimit-window").unwrap(), "60");

    // Upstream request to the backend must not carry the identity either.
    let mut request_headers: HashMap<String, String> = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut request_headers).await;
    assert!(
        !request_headers.contains_key("x-ratelimit-identity"),
        "consumer identity leaked to upstream request: {request_headers:?}"
    );
    assert_eq!(request_headers.get("x-ratelimit-limit").unwrap(), "5");
}

/// Regression test for finding #56 (SPIFFE variant): with limit_by=spiffe the
/// limiter key is `spiffe:<peer SVID>`, the peer workload's verbatim SPIFFE id.
/// It must NEVER be reflected back to the client (nor the upstream request).
#[tokio::test]
async fn test_expose_headers_spiffe_identity_not_leaked() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "spiffe_identity",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    let mut ctx = create_test_context();
    ctx.peer_spiffe_id = Some(SpiffeId::new("spiffe://example.test/ns/app/sa/api").unwrap());

    let result = plugin.authorize(&mut ctx).await;
    assert_continue(result);

    assert!(!ctx.metadata.contains_key("ratelimit_identity"));

    let mut response_headers: HashMap<String, String> = HashMap::new();
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(
        !response_headers.contains_key("x-ratelimit-identity"),
        "peer SVID leaked to downstream client: {response_headers:?}"
    );
    assert_eq!(response_headers.get("x-ratelimit-limit").unwrap(), "5");

    let mut request_headers: HashMap<String, String> = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut request_headers).await;
    assert!(
        !request_headers.contains_key("x-ratelimit-identity"),
        "peer SVID leaked to upstream request: {request_headers:?}"
    );
}

/// Regression test for finding #56 (429 path): the rejection response must not
/// echo the consumer limiter identity even though expose_headers=true.
#[tokio::test]
async fn test_expose_headers_rejection_consumer_identity_not_leaked() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "consumer",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    // First request for the consumer consumes the single allowed slot.
    let mut ctx = create_test_context();
    ctx.identified_consumer = Some(Arc::new(create_test_consumer()));
    assert_continue(plugin.authorize(&mut ctx).await);

    // Second request for the same consumer is rejected.
    let mut ctx2 = create_test_context();
    ctx2.identified_consumer = Some(Arc::new(create_test_consumer()));
    let result = plugin.authorize(&mut ctx2).await;
    match result {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(headers.get("x-ratelimit-limit").unwrap(), "1");
            assert_eq!(headers.get("x-ratelimit-remaining").unwrap(), "0");
            assert!(
                !headers.contains_key("x-ratelimit-identity"),
                "consumer identity leaked on 429 response: {headers:?}"
            );
        }
        _ => panic!("Expected Reject, got {result:?}"),
    }
}

#[tokio::test]
async fn test_expose_headers_remaining_decrements() {
    let config = json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    // Request 1: remaining should be 4
    let mut ctx1 = create_test_context();
    plugin.on_request_received(&mut ctx1).await;
    assert_eq!(ctx1.metadata.get("ratelimit_remaining").unwrap(), "4");

    // Request 2: remaining should be 3
    let mut ctx2 = create_test_context();
    plugin.on_request_received(&mut ctx2).await;
    assert_eq!(ctx2.metadata.get("ratelimit_remaining").unwrap(), "3");

    // Request 3: remaining should be 2
    let mut ctx3 = create_test_context();
    plugin.on_request_received(&mut ctx3).await;
    assert_eq!(ctx3.metadata.get("ratelimit_remaining").unwrap(), "2");
}

#[tokio::test]
async fn test_expose_headers_reports_tightest_window() {
    // per-second limit of 3 and per-minute limit of 100.
    // After 2 requests, per-second remaining=1 is tighter than per-minute remaining=98.
    let config = json!({
        "requests_per_second": 3,
        "requests_per_minute": 100,
        "limit_by": "ip",
        "expose_headers": true
    });
    let plugin = make_rate_limiter(config);

    let mut ctx1 = create_test_context();
    plugin.on_request_received(&mut ctx1).await;

    let mut ctx2 = create_test_context();
    plugin.on_request_received(&mut ctx2).await;

    // Tightest window should be per-second (remaining=1 < remaining=98)
    assert_eq!(ctx2.metadata.get("ratelimit_limit").unwrap(), "3");
    assert_eq!(ctx2.metadata.get("ratelimit_remaining").unwrap(), "1");
    assert_eq!(ctx2.metadata.get("ratelimit_window").unwrap(), "1");
}

// ─── Shared synthetic/rejection finalizer (issue #2306) ─────────────────

fn assert_standard_ratelimit_headers(
    headers: &HashMap<String, String>,
    limit: &str,
    remaining: &str,
) {
    assert_eq!(
        headers.get("x-ratelimit-limit").map(String::as_str),
        Some(limit),
        "expected x-ratelimit-limit={limit}, got {headers:?}"
    );
    assert_eq!(
        headers.get("x-ratelimit-remaining").map(String::as_str),
        Some(remaining),
        "expected x-ratelimit-remaining={remaining}, got {headers:?}"
    );
    assert_eq!(
        headers.get("x-ratelimit-window").map(String::as_str),
        Some("60"),
        "expected x-ratelimit-window=60, got {headers:?}"
    );
    assert!(
        !headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("x-ratelimit-identity")),
        "x-ratelimit-identity must never reach the client: {headers:?}"
    );
}

#[test]
fn test_applies_after_proxy_on_reject_for_synthetic_decoration() {
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }));
    assert!(
        plugin.applies_after_proxy_on_reject(),
        "rate_limiting must opt into the shared rejection/synthetic after_proxy path"
    );
}

/// Issue #2306: H1/H2 and the shared H3 path all decorate gateway-generated
/// responses through `apply_reject_after_proxy_and_synthetic_body_hooks`.
#[test]
fn test_h1_h2_and_shared_h3_reach_reject_synthetic_finalizer() {
    let h1_h2 = include_str!("../../../src/proxy/mod.rs");
    let h3 = include_str!("../../../src/http3/server.rs");

    assert!(
        h1_h2.contains("apply_reject_after_proxy_and_synthetic_body_hooks("),
        "H1/H2 reject/synthetic path must use the shared finalizer"
    );
    assert!(
        h3.contains("apply_reject_after_proxy_and_synthetic_body_hooks("),
        "H3 reject/synthetic path must use the shared finalizer"
    );
}

/// Admitted + counted request whose later plugin returns a synthetic 2xx must
/// still receive the same `x-ratelimit-*` headers as a backend response.
#[tokio::test]
async fn test_expose_headers_on_admitted_synthetic_2xx_via_shared_finalizer() {
    let plugin = Arc::new(make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }))) as Arc<dyn Plugin>;

    let mut ctx = create_test_context();
    assert_continue(plugin.on_request_received(&mut ctx).await);
    assert_eq!(ctx.metadata.get("ratelimit_limit").unwrap(), "5");
    assert_eq!(ctx.metadata.get("ratelimit_remaining").unwrap(), "4");

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert(
        "x-ratelimit-identity".to_string(),
        "spoofed-identity".to_string(),
    );
    let body = "mock-ok";
    let finalized = ferrum_edge::_test_support::finalize_plugin_rejection_for_test(
        std::slice::from_ref(&plugin),
        &mut ctx,
        PluginResult::Reject {
            status_code: 200,
            body: body.to_string(),
            headers,
        },
    )
    .await;

    match finalized {
        PluginResult::RejectBinary {
            status_code,
            body: final_body,
            headers: final_headers,
        } => {
            assert_eq!(status_code, 200, "finalizer must not change status");
            assert_eq!(
                final_body.as_ref(),
                body.as_bytes(),
                "finalizer must not change body"
            );
            assert_standard_ratelimit_headers(&final_headers, "5", "4");
        }
        other => panic!("Expected finalized RejectBinary, got {other:?}"),
    }
}

/// Admitted + counted request rejected by a later plugin must still expose the
/// counted budget on the client-visible 4xx.
#[tokio::test]
async fn test_expose_headers_on_later_plugin_4xx_via_shared_finalizer() {
    let plugin = Arc::new(make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }))) as Arc<dyn Plugin>;

    let mut ctx = create_test_context();
    assert_continue(plugin.on_request_received(&mut ctx).await);

    let body = r#"{"error":"forbidden"}"#;
    let finalized = ferrum_edge::_test_support::finalize_plugin_rejection_for_test(
        std::slice::from_ref(&plugin),
        &mut ctx,
        PluginResult::Reject {
            status_code: 403,
            body: body.to_string(),
            headers: HashMap::new(),
        },
    )
    .await;

    match finalized {
        PluginResult::RejectBinary {
            status_code,
            body: final_body,
            headers: final_headers,
        } => {
            assert_eq!(status_code, 403, "finalizer must not change status");
            assert_eq!(
                final_body.as_ref(),
                body.as_bytes(),
                "finalizer must not change body"
            );
            assert_standard_ratelimit_headers(&final_headers, "5", "4");
        }
        other => panic!("Expected finalized RejectBinary, got {other:?}"),
    }
}

/// Even with expose_headers=false, the reject-path after_proxy still strips a
/// spoofed identity header from gateway-generated responses.
#[tokio::test]
async fn test_strips_identity_on_synthetic_path_when_expose_headers_disabled() {
    let plugin = Arc::new(make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": false
    }))) as Arc<dyn Plugin>;

    let mut ctx = create_test_context();
    assert_continue(plugin.on_request_received(&mut ctx).await);
    assert!(!ctx.metadata.contains_key("ratelimit_limit"));

    let finalized = ferrum_edge::_test_support::finalize_plugin_rejection_for_test(
        std::slice::from_ref(&plugin),
        &mut ctx,
        PluginResult::Reject {
            status_code: 200,
            body: "ok".to_string(),
            headers: HashMap::from([
                ("content-type".to_string(), "text/plain".to_string()),
                (
                    "X-RateLimit-Identity".to_string(),
                    "backend-user".to_string(),
                ),
            ]),
        },
    )
    .await;

    match finalized {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers
                    .keys()
                    .any(|key| key.eq_ignore_ascii_case("x-ratelimit-identity")),
                "identity must be stripped on synthetic responses: {headers:?}"
            );
            assert!(
                !headers
                    .keys()
                    .any(|key| key.to_ascii_lowercase().starts_with("x-ratelimit-")),
                "expose_headers=false must not inject telemetry: {headers:?}"
            );
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("text/plain")
            );
        }
        other => panic!("Expected finalized RejectBinary, got {other:?}"),
    }
}

/// Requests that never reached the rate-limit check have no metadata; the
/// finalizer must not invent `x-ratelimit-*` values even when expose_headers is on.
#[tokio::test]
async fn test_expose_headers_absent_metadata_skips_synthetic_injection() {
    let plugin = Arc::new(make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }))) as Arc<dyn Plugin>;

    // Never call on_request_received / authorize — no rate-limit metadata.
    let mut ctx = create_test_context();
    assert!(!ctx.metadata.contains_key("ratelimit_limit"));

    let finalized = ferrum_edge::_test_support::finalize_plugin_rejection_for_test(
        std::slice::from_ref(&plugin),
        &mut ctx,
        PluginResult::Reject {
            status_code: 200,
            body: "ok".to_string(),
            headers: HashMap::from([("content-type".to_string(), "text/plain".to_string())]),
        },
    )
    .await;

    match finalized {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(
                !headers
                    .keys()
                    .any(|key| key.to_ascii_lowercase().starts_with("x-ratelimit-")),
                "must not synthesize rate-limit headers without metadata: {headers:?}"
            );
        }
        other => panic!("Expected finalized RejectBinary, got {other:?}"),
    }
}

/// gRPC reject normalization preserves standard rate-limit telemetry headers
/// (they are part of the supported gRPC response-header contract) while still
/// stripping `x-ratelimit-identity`.
#[tokio::test]
async fn test_expose_headers_survive_grpc_reject_normalization() {
    let plugin = Arc::new(make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }))) as Arc<dyn Plugin>;

    let mut ctx = create_test_context();
    assert_continue(plugin.on_request_received(&mut ctx).await);

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert(
        "X-RateLimit-Identity".to_string(),
        "consumer:spoofed".to_string(),
    );
    let finalized = ferrum_edge::_test_support::finalize_plugin_rejection_for_test(
        std::slice::from_ref(&plugin),
        &mut ctx,
        PluginResult::Reject {
            status_code: 403,
            body: r#"{"error":"forbidden"}"#.to_string(),
            headers,
        },
    )
    .await;

    let PluginResult::RejectBinary {
        status_code,
        body,
        headers: decorated,
    } = finalized
    else {
        panic!("Expected finalized RejectBinary");
    };
    assert_standard_ratelimit_headers(&decorated, "5", "4");

    let normalized = ferrum_edge::_test_support::normalize_reject_response(
        hyper::StatusCode::from_u16(status_code).expect("valid status"),
        &body,
        &decorated,
        true,
    );
    assert_eq!(normalized.http_status, hyper::StatusCode::OK);
    assert_eq!(normalized.grpc_status, Some(7)); // PERMISSION_DENIED from 403
    assert_standard_ratelimit_headers(&normalized.headers, "5", "4");
    assert_eq!(
        normalized.headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
}

// ── Redis failure policy (GHSA-87rq-v4hx-8rcq) ────────────────────────────
//
// `sync_mode: "redis"` is chosen because a budget must hold *across* gateway
// processes. Silently continuing on per-process counters during an outage (or
// against an endpoint the client cannot enforce against, such as a Cluster)
// multiplies the configured limit by the number of reachable data planes, so
// the degraded behavior is an explicit, validated policy that defaults closed.

fn redis_rate_limit_config(extra: Value) -> Value {
    let mut config = json!({
        "limit_by": "ip",
        "limits": [{ "scope": "default", "requests_per_minute": 10 }],
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:6379/0",
        // Long enough that no background recovery dial happens during a test.
        "redis_health_check_interval_seconds": 3600
    });
    let (Some(object), Some(extra)) = (config.as_object_mut(), extra.as_object()) else {
        return config;
    };
    for (key, value) in extra {
        object.insert(key.clone(), value.clone());
    }
    config
}

#[test]
fn redis_failure_policy_defaults_to_local_fallback_for_http_rate_limiting() {
    use ferrum_edge::_test_support::{RedisFailurePolicy, rate_limit_redis_failure_policy};

    let default_config = redis_rate_limit_config(json!({}));
    let policy = rate_limit_redis_failure_policy("rate_limiting", &default_config)
        .expect("valid redis config");
    assert_eq!(
        policy,
        Some(RedisFailurePolicy::LocalFallback),
        "an unspecified HTTP rate-limiter policy preserves per-pod availability"
    );

    let explicit = rate_limit_redis_failure_policy(
        "rate_limiting",
        &redis_rate_limit_config(json!({ "redis_failure_policy": "fail_closed" })),
    )
    .expect("valid redis config");
    assert_eq!(
        explicit,
        Some(RedisFailurePolicy::FailClosed),
        "operators can explicitly require centralized enforcement"
    );

    // A local-only policy has no centralized store to lose.
    let local = rate_limit_redis_failure_policy(
        "rate_limiting",
        &rate_limiting_config(json!({ "limit_by": "ip", "requests_per_minute": 10 })),
    )
    .expect("valid local config");
    assert_eq!(local, None);
}

#[test]
fn redis_failure_policy_is_validated_in_local_mode_and_rejects_unknown_values() {
    use ferrum_edge::_test_support::rate_limit_redis_failure_policy;

    let bad = rate_limit_redis_failure_policy(
        "rate_limiting",
        &redis_rate_limit_config(json!({ "redis_failure_policy": "fail_open" })),
    )
    .expect_err("unknown policy value must fail admission");
    assert!(bad.contains("redis_failure_policy"), "diagnostic: {bad}");

    let wrong_type = rate_limit_redis_failure_policy(
        "rate_limiting",
        &redis_rate_limit_config(json!({ "redis_failure_policy": true })),
    )
    .expect_err("non-string policy must fail admission");
    assert!(wrong_type.contains("redis_failure_policy"));

    // Validated even while sync_mode is local: a later toggle to redis must not
    // activate a value admission never checked.
    let latent = rate_limiting_config(json!({
        "limit_by": "ip",
        "requests_per_minute": 10,
        "redis_failure_policy": "nonsense"
    }));
    RateLimiting::new(&latent, PluginHttpClient::default())
        .err()
        .expect("latent redis_failure_policy must be validated in local mode");
}

/// Every affected consumer must accept the key, so an operator can express the
/// policy uniformly instead of discovering that one plugin silently rejects it.
#[test]
fn redis_failure_policy_is_accepted_by_every_rate_limit_consumer() {
    use ferrum_edge::_test_support::{RedisFailurePolicy, rate_limit_redis_failure_policy};

    let redis_fields = |extra: Value| {
        let mut base = json!({
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:6379/0",
            "redis_health_check_interval_seconds": 3600,
            "redis_failure_policy": "local_fallback"
        });
        let (Some(object), Some(extra)) = (base.as_object_mut(), extra.as_object()) else {
            return base;
        };
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
        base
    };

    let cases = [
        (
            "rate_limiting",
            redis_fields(json!({
                "limit_by": "ip",
                "limits": [{ "scope": "default", "requests_per_minute": 10 }]
            })),
        ),
        (
            "graphql",
            redis_fields(json!({
                "type_rate_limits": { "query": { "max_requests": 5, "window_seconds": 60 } }
            })),
        ),
        (
            "grpc_method_router",
            redis_fields(json!({
                "method_rate_limits": {
                    "/pkg.Svc/M": { "max_requests": 5, "window_seconds": 60 }
                }
            })),
        ),
        (
            "udp_rate_limiting",
            redis_fields(json!({ "datagrams_per_second": 10 })),
        ),
        (
            "ai_rate_limiter",
            redis_fields(json!({ "token_limit": 100, "window_seconds": 60 })),
        ),
        (
            "ws_rate_limiting",
            redis_fields(json!({ "frames_per_second": 10, "burst_size": 10 })),
        ),
    ];

    for (plugin, mut config) in cases {
        let policy = rate_limit_redis_failure_policy(plugin, &config)
            .unwrap_or_else(|error| panic!("{plugin} must accept redis_failure_policy: {error}"));
        assert_eq!(
            policy,
            Some(RedisFailurePolicy::LocalFallback),
            "{plugin} must honor the configured redis_failure_policy"
        );
        config
            .as_object_mut()
            .unwrap()
            .remove("redis_failure_policy");
        assert_eq!(
            rate_limit_redis_failure_policy(plugin, &config).unwrap(),
            Some(if plugin == "rate_limiting" {
                RedisFailurePolicy::LocalFallback
            } else {
                RedisFailurePolicy::FailClosed
            }),
            "only rate_limiting changes its default"
        );
    }
}

/// The defining behavior: while the centralized store cannot be consulted, a
/// fail-closed policy refuses instead of admitting on a budget only this
/// process can see. `503` (not `429`) because the caller is not over its limit
/// — the limit is unprovable — and no rate-limit headers are advertised.
#[tokio::test]
async fn fail_closed_policy_refuses_while_redis_is_unavailable() {
    use ferrum_edge::_test_support::rate_limiting_refusal_under_redis_outage;

    let refusal = rate_limiting_refusal_under_redis_outage(
        &redis_rate_limit_config(json!({
            "expose_headers": true,
            "redis_failure_policy": "fail_closed"
        })),
        "ip:203.0.113.7",
    )
    .await
    .expect("valid redis config")
    .expect("fail_closed must refuse rather than admit on per-process state");

    assert_eq!(refusal.0, 503, "an unprovable budget is not a 429");
    assert!(
        refusal.1.contains("temporarily unavailable"),
        "body: {}",
        refusal.1
    );
    assert!(
        !refusal.1.contains("redis") && !refusal.1.contains("Redis"),
        "the refusal must not disclose the enforcement backend: {}",
        refusal.1
    );
}

/// Omitted policy keeps the API available under per-pod limiting.
#[tokio::test]
async fn local_fallback_policy_admits_while_redis_is_unavailable() {
    use ferrum_edge::_test_support::rate_limiting_refusal_under_redis_outage;

    let refusal = rate_limiting_refusal_under_redis_outage(
        &redis_rate_limit_config(json!({})),
        "ip:203.0.113.7",
    )
    .await
    .expect("valid redis config");

    assert!(
        refusal.is_none(),
        "local_fallback must admit on per-process state, got {refusal:?}"
    );
}

fn stream_context() -> StreamConnectionContext {
    StreamConnectionContext::new(
        "203.0.113.7".to_string(),
        "203.0.113.7".to_string(),
        "rate-limit-stream-test".to_string(),
        None,
        9000,
        BackendScheme::Tcp,
        Arc::new(ferrum_edge::ConsumerIndex::new(&[])),
    )
}

#[tokio::test]
async fn stream_local_fallback_marks_degraded_decision() {
    use ferrum_edge::_test_support::rate_limiting_mark_redis_unavailable_for_test;
    use ferrum_edge::plugins::prometheus_metrics::global_registry;

    let plugin = make_rate_limiter(redis_rate_limit_config(json!({})));
    assert!(rate_limiting_mark_redis_unavailable_for_test(&plugin));
    let before = global_registry().render_uncached();

    let mut ctx = stream_context();
    assert_continue(plugin.on_stream_connect(&mut ctx).await);
    assert_eq!(
        ctx.metadata
            .as_ref()
            .and_then(|metadata| metadata.get("ratelimit_local_fallback"))
            .map(String::as_str),
        Some("true")
    );
    let after = global_registry().render_uncached();
    assert_ne!(
        metric_value(&before, "ferrum_rate_limit_local_fallback_decisions_total"),
        metric_value(&after, "ferrum_rate_limit_local_fallback_decisions_total")
    );
}

#[tokio::test]
async fn stream_fail_closed_records_enforcement_unavailable() {
    use ferrum_edge::_test_support::rate_limiting_mark_redis_unavailable_for_test;
    use ferrum_edge::plugins::prometheus_metrics::global_registry;

    let plugin = make_rate_limiter(redis_rate_limit_config(json!({
        "redis_failure_policy": "fail_closed"
    })));
    assert!(rate_limiting_mark_redis_unavailable_for_test(&plugin));
    let before = global_registry().render_uncached();

    let mut ctx = stream_context();
    expect_reject(plugin.on_stream_connect(&mut ctx).await, 503);

    let after = global_registry().render_uncached();
    assert_ne!(
        metric_value(&before, "ferrum_rate_limit_enforcement_unavailable_total"),
        metric_value(&after, "ferrum_rate_limit_enforcement_unavailable_total")
    );
}

fn metric_value(rendered: &str, name: &str) -> Option<u64> {
    rendered.lines().find_map(|line| {
        let (series, value) = line.split_once(' ')?;
        series
            .starts_with(name)
            .then(|| value.parse::<u64>().ok())?
    })
}

#[tokio::test]
async fn default_fallback_retains_budget_on_reload_and_marks_request_metadata() {
    use ferrum_edge::_test_support::rate_limiting_mark_redis_unavailable_for_test;

    let config = json!({
        "sync_mode": "redis",
        "redis_url": "redis://127.0.0.1:1/0",
        "redis_health_check_interval_seconds": 3600,
        "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 2}]
    });
    let first = RateLimiting::new_with_policy_identity(
        &config,
        PluginHttpClient::default(),
        "fallback-reload-test",
        "policy",
    )
    .unwrap();
    assert!(rate_limiting_mark_redis_unavailable_for_test(&first));
    for _ in 0..2 {
        let mut ctx = create_test_context();
        assert_continue(first.on_request_received(&mut ctx).await);
        assert_eq!(meta(&ctx, "ratelimit_local_fallback"), Some("true"));
    }
    let mut explicit = config.clone();
    explicit["redis_failure_policy"] = json!("local_fallback");
    let reloaded = RateLimiting::new_with_policy_identity(
        &explicit,
        PluginHttpClient::default(),
        "fallback-reload-test",
        "policy",
    )
    .unwrap();
    assert!(rate_limiting_mark_redis_unavailable_for_test(&reloaded));
    let mut ctx = create_test_context();
    expect_reject(reloaded.on_request_received(&mut ctx).await, 429);
    assert_eq!(meta(&ctx, "ratelimit_local_fallback"), Some("true"));
}

/// The capacity `429` is attributed from the DECISION's provenance, not from
/// the backend's current availability.
///
/// `check_rate` is the one arm with no outcome to carry the marker, and a
/// per-decision fallback — a sub-bucket rollover, a reply this code cannot pair
/// — leaves the client available, so `local_fallback_active()` answers the
/// wrong question there. The runtime regression for the provenance itself lives
/// in `redis_rate_limiter_tests.rs`
/// (`a_second_rollover_attributes_its_capacity_refusal_to_the_fallback_budget`);
/// this pins the plugin wiring that consumes it, including that one attribution
/// call publishes BOTH the metadata and the counter.
#[test]
fn the_capacity_refusal_is_attributed_from_the_decision_not_from_availability() {
    let source = include_str!("../../../src/plugins/rate_limiting.rs");
    let check_rate = source
        .split("    async fn check_rate(")
        .nth(1)
        .expect("check_rate must exist")
        .split("\n    async fn ")
        .next()
        .expect("the next method ends the body");
    assert!(
        check_rate.contains("self.decide(key, limit_op, ctx).await"),
        "request admission must go through the shared decision"
    );
    assert!(
        !check_rate.contains("local_fallback_active()"),
        "check_rate must use decision attribution"
    );
    let body = source
        .split("    async fn decide(")
        .nth(1)
        .expect("decide must exist")
        .split("\n    async fn ")
        .next()
        .expect("the next method ends the body");

    assert!(
        body.contains("check_same_key_with_local_capacity_attributed(")
            || body.contains("check_with_redis_key_and_local_capacity_attributed("),
        "admission must ask for the decision's provenance"
    );
    assert!(
        body.contains("let Some(outcome) = decision.outcome else {"),
        "the capacity arm is the `None` outcome of that decision"
    );
    assert!(
        body.contains("if decision.local_fallback {"),
        "the capacity refusal must be attributed from the decision it came with"
    );
    assert!(
        !body.contains("local_fallback_active()"),
        "reconstructing the attribution from the backend's current availability \
         drops it for every per-decision fallback that leaves the client healthy"
    );

    let marker = source
        .split("    fn mark_local_fallback(")
        .nth(1)
        .expect("mark_local_fallback must exist")
        .split("\n    async fn ")
        .next()
        .expect("the next method ends the body");
    assert!(
        marker.contains("\"ratelimit_local_fallback\""),
        "attribution must publish the request metadata"
    );
    assert!(
        marker.contains("record_rate_limit_local_fallback_decision()"),
        "attribution must publish the alertable counter alongside the metadata"
    );
}

// ── Composed limiters and the single public header set (issue #5003) ──────
//
// `x-ratelimit-limit` / `-remaining` / `-window` are one fixed public contract,
// but a route may carry several `rate_limiting` instances and every instance
// opts into the shared rejection finalizer. Composition therefore has to name
// one authoritative verdict — the refusing limiter, or the tightest budget when
// all of them admitted — instead of whichever `after_proxy` happened to run
// last.

fn composed_limiter(requests_per_minute: u64, expose_headers: bool) -> Arc<dyn Plugin> {
    Arc::new(make_rate_limiter(json!({
        "limit_by": "ip",
        "expose_headers": expose_headers,
        "requests_per_minute": requests_per_minute,
    }))) as Arc<dyn Plugin>
}

fn composed_budget_limiter(
    policy_id: &str,
    max_requests: u64,
    window_seconds: u64,
) -> Arc<dyn Plugin> {
    let config = rate_limiting_config(json!({
        "limit_by": "ip",
        "expose_headers": true,
        "window_seconds": window_seconds,
        "max_requests": max_requests,
    }));
    Arc::new(
        RateLimiting::new_with_config_id(&config, PluginHttpClient::default(), policy_id).unwrap(),
    ) as Arc<dyn Plugin>
}

fn composed_window_limiter(policy_id: &str, window_seconds: u64) -> Arc<dyn Plugin> {
    composed_budget_limiter(policy_id, 2, window_seconds)
}

fn meta<'a>(ctx: &'a RequestContext, key: &str) -> Option<&'a str> {
    ctx.metadata.get(key).map(String::as_str)
}

/// Assert the refusal status without consuming the result: `PluginResult` is
/// not `Clone`, and the finalizer needs the original value.
fn expect_reject(result: PluginResult, expected_status: u16) -> PluginResult {
    match &result {
        PluginResult::Reject { status_code, .. } => {
            assert_eq!(*status_code, expected_status);
        }
        other => panic!("Expected Reject, got {other:?}"),
    }
    result
}

/// Run the shared rejection finalizer over `plugins` and return its headers.
async fn finalized_rejection_headers(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    rejection: PluginResult,
) -> HashMap<String, String> {
    use ferrum_edge::_test_support::finalize_plugin_rejection_for_test;

    let finalized = finalize_plugin_rejection_for_test(plugins, ctx, rejection).await;
    match finalized {
        PluginResult::RejectBinary { headers, .. } => headers,
        other => panic!("Expected finalized RejectBinary, got {other:?}"),
    }
}

fn assert_no_ratelimit_headers(headers: &HashMap<String, String>) {
    assert!(
        !headers
            .keys()
            .any(|key| key.to_ascii_lowercase().starts_with("x-ratelimit-")),
        "no rate-limit telemetry may describe this response: {headers:?}"
    );
}

/// The refusing limiter's 429 telemetry must survive the finalizer, not be
/// overwritten by a sibling that admitted the very same request.
#[tokio::test]
async fn composed_limiters_publish_the_refusing_budget_on_a_429() {
    let generous = composed_limiter(100, true);
    let strict = composed_limiter(1, true);
    let plugins = [Arc::clone(&generous), Arc::clone(&strict)];

    // Request 1 consumes the strict limiter's only slot.
    let mut first = create_test_context();
    assert_continue(generous.on_request_received(&mut first).await);
    assert_continue(strict.on_request_received(&mut first).await);

    // Request 2: the generous limiter admits and stages `remaining: 98`, then
    // the strict limiter refuses.
    let mut ctx = create_test_context();
    assert_continue(generous.on_request_received(&mut ctx).await);
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("98"));
    let rejection = expect_reject(strict.on_request_received(&mut ctx).await, 429);

    let finalized = finalized_rejection_headers(&plugins, &mut ctx, rejection).await;
    assert_standard_ratelimit_headers(&finalized, "1", "0");
}

/// Refusal wins across the two enforcement phases too: an IP limiter admits in
/// `on_request_received`, and a consumer limiter then refuses in `authorize`.
#[tokio::test]
async fn a_consumer_limiter_refusal_outranks_an_admitted_ip_budget() {
    let by_ip = composed_limiter(100, true);
    let by_consumer = Arc::new(make_rate_limiter(json!({
        "limit_by": "consumer",
        "expose_headers": true,
        "requests_per_minute": 1,
    }))) as Arc<dyn Plugin>;
    let plugins = [Arc::clone(&by_ip), Arc::clone(&by_consumer)];

    let mut first = create_test_context();
    assert_continue(by_ip.on_request_received(&mut first).await);
    assert_continue(by_consumer.authorize(&mut first).await);

    let mut ctx = create_test_context();
    assert_continue(by_ip.on_request_received(&mut ctx).await);
    let rejection = expect_reject(by_consumer.authorize(&mut ctx).await, 429);

    let finalized = finalized_rejection_headers(&plugins, &mut ctx, rejection).await;
    assert_standard_ratelimit_headers(&finalized, "1", "0");
}

/// A refusing limiter configured not to expose headers publishes nothing — and
/// that verdict also retires the budget a sibling staged for the same request.
#[tokio::test]
async fn a_refusing_limiter_that_hides_headers_retires_a_sibling_budget() {
    let generous = composed_limiter(100, true);
    let strict = composed_limiter(1, false);
    let plugins = [Arc::clone(&generous), Arc::clone(&strict)];

    let mut first = create_test_context();
    assert_continue(generous.on_request_received(&mut first).await);
    assert_continue(strict.on_request_received(&mut first).await);

    let mut ctx = create_test_context();
    assert_continue(generous.on_request_received(&mut ctx).await);
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("98"));
    let rejection = expect_reject(strict.on_request_received(&mut ctx).await, 429);

    let finalized = finalized_rejection_headers(&plugins, &mut ctx, rejection).await;
    assert_no_ratelimit_headers(&finalized);
}

/// A fail-closed `503` is not a budget verdict. An earlier sibling's admitted
/// telemetry must not be published as the unavailable limiter's answer.
#[tokio::test]
async fn an_admitted_sibling_budget_is_not_published_on_a_fail_closed_503() {
    use ferrum_edge::_test_support::rate_limiting_mark_redis_unavailable_for_test;

    let generous = composed_limiter(100, true);
    let centralized = make_rate_limiter(redis_rate_limit_config(json!({
        "expose_headers": true,
        "redis_failure_policy": "fail_closed",
        // Nothing listens on port 1; the client is then forced unavailable so
        // the outage is deterministic rather than dial-timing dependent.
        "redis_url": "redis://127.0.0.1:1/0",
    })));
    assert!(
        rate_limiting_mark_redis_unavailable_for_test(&centralized),
        "sync_mode=redis must build a client that can be marked unavailable"
    );
    let centralized = Arc::new(centralized) as Arc<dyn Plugin>;
    let plugins = [Arc::clone(&generous), Arc::clone(&centralized)];

    let mut ctx = create_test_context();
    assert_continue(generous.on_request_received(&mut ctx).await);
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("99"));
    let rejection = expect_reject(centralized.on_request_received(&mut ctx).await, 503);

    let finalized = finalized_rejection_headers(&plugins, &mut ctx, rejection).await;
    assert_no_ratelimit_headers(&finalized);
}

/// With every limiter admitting, the tightest budget is published — the same
/// rule one instance already applies across its own windows — and the answer
/// does not depend on the order the instances run in.
#[tokio::test]
async fn composed_admitted_limiters_publish_the_tightest_budget_in_either_order() {
    let generous = composed_limiter(100, true);
    let strict = composed_limiter(5, true);
    let mut ctx = create_test_context();
    assert_continue(generous.on_request_received(&mut ctx).await);
    assert_continue(strict.on_request_received(&mut ctx).await);
    assert_eq!(meta(&ctx, "ratelimit_limit"), Some("5"));
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("4"));

    let generous_reversed = composed_limiter(100, true);
    let strict_reversed = composed_limiter(5, true);
    let mut reversed = create_test_context();
    assert_continue(strict_reversed.on_request_received(&mut reversed).await);
    assert_continue(generous_reversed.on_request_received(&mut reversed).await);
    assert_eq!(
        meta(&reversed, "ratelimit_limit"),
        Some("5"),
        "plugin order must not decide which budget the client sees"
    );
    assert_eq!(meta(&reversed, "ratelimit_remaining"), Some("4"));
}

/// Equal remaining counts still have one stable owner: the smaller window
/// wins, regardless of which policy's priority makes it run first.
#[tokio::test]
async fn composed_admitted_limiters_break_equal_remaining_ties_independent_of_order() {
    let short = composed_window_limiter("short-window-policy", 1);
    let long = composed_window_limiter("long-window-policy", 60);
    let mut ctx = create_test_context();
    assert_continue(short.on_request_received(&mut ctx).await);
    assert_continue(long.on_request_received(&mut ctx).await);

    assert_eq!(meta(&ctx, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&ctx, "ratelimit_window"), Some("1"));
    let mut headers = HashMap::new();
    assert_continue(short.after_proxy(&mut ctx, 200, &mut headers).await);
    assert_continue(long.after_proxy(&mut ctx, 200, &mut headers).await);
    assert_eq!(
        headers.get("x-ratelimit-limit").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        headers.get("x-ratelimit-remaining").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        headers.get("x-ratelimit-window").map(String::as_str),
        Some("1")
    );

    let short_reversed = composed_window_limiter("short-window-policy", 1);
    let long_reversed = composed_window_limiter("long-window-policy", 60);
    let mut reversed = create_test_context();
    assert_continue(long_reversed.on_request_received(&mut reversed).await);
    assert_continue(short_reversed.on_request_received(&mut reversed).await);

    assert_eq!(meta(&reversed, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&reversed, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&reversed, "ratelimit_window"), Some("1"));
    let mut reversed_headers = HashMap::new();
    assert_continue(
        long_reversed
            .after_proxy(&mut reversed, 200, &mut reversed_headers)
            .await,
    );
    assert_continue(
        short_reversed
            .after_proxy(&mut reversed, 200, &mut reversed_headers)
            .await,
    );
    assert_eq!(reversed_headers, headers);
}

/// Equal remaining counts and windows prefer the smaller limit, regardless
/// of which policy's priority makes it run first.
#[tokio::test]
async fn composed_admitted_limit_ties_choose_the_smaller_limit_in_either_order() {
    let smaller_measurement = composed_budget_limiter("smaller-limit-policy", 2, 60);
    let mut smaller_measured = create_test_context();
    assert_continue(
        smaller_measurement
            .on_request_received(&mut smaller_measured)
            .await,
    );
    let smaller_remaining = meta(&smaller_measured, "ratelimit_remaining");

    let larger_measurement = composed_budget_limiter("larger-limit-policy", 3, 60);
    let mut larger_precharge = create_test_context();
    assert_continue(
        larger_measurement
            .on_request_received(&mut larger_precharge)
            .await,
    );
    let mut larger_measured = create_test_context();
    assert_continue(
        larger_measurement
            .on_request_received(&mut larger_measured)
            .await,
    );
    let larger_remaining = meta(&larger_measured, "ratelimit_remaining");
    assert_eq!(smaller_remaining, Some("1"));
    assert_eq!(larger_remaining, Some("1"));
    assert_eq!(smaller_remaining, larger_remaining);

    let smaller = composed_budget_limiter("smaller-limit-policy", 2, 60);
    let larger = composed_budget_limiter("larger-limit-policy", 3, 60);
    let mut larger_precharge = create_test_context();
    assert_continue(larger.on_request_received(&mut larger_precharge).await);
    let mut ctx = create_test_context();
    assert_continue(smaller.on_request_received(&mut ctx).await);
    assert_continue(larger.on_request_received(&mut ctx).await);

    assert_eq!(meta(&ctx, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&ctx, "ratelimit_window"), Some("60"));
    let mut headers = HashMap::new();
    assert_continue(smaller.after_proxy(&mut ctx, 200, &mut headers).await);
    assert_continue(larger.after_proxy(&mut ctx, 200, &mut headers).await);
    assert_eq!(
        headers.get("x-ratelimit-limit").map(String::as_str),
        Some("2")
    );

    let smaller_reversed = composed_budget_limiter("smaller-limit-policy", 2, 60);
    let larger_reversed = composed_budget_limiter("larger-limit-policy", 3, 60);
    let mut larger_reversed_precharge = create_test_context();
    assert_continue(
        larger_reversed
            .on_request_received(&mut larger_reversed_precharge)
            .await,
    );
    let mut reversed = create_test_context();
    assert_continue(larger_reversed.on_request_received(&mut reversed).await);
    assert_continue(smaller_reversed.on_request_received(&mut reversed).await);

    assert_eq!(meta(&reversed, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&reversed, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&reversed, "ratelimit_window"), Some("60"));
    let mut reversed_headers = HashMap::new();
    assert_continue(
        larger_reversed
            .after_proxy(&mut reversed, 200, &mut reversed_headers)
            .await,
    );
    assert_continue(
        smaller_reversed
            .after_proxy(&mut reversed, 200, &mut reversed_headers)
            .await,
    );
    assert_eq!(reversed_headers, headers);
}

/// Otherwise identical budgets use the lexicographically smaller policy id
/// as the stable owner in either plugin order.
#[tokio::test]
async fn composed_admitted_policy_id_ties_choose_the_smaller_id_in_either_order() {
    let smaller_id = composed_budget_limiter("a-policy", 2, 60);
    let larger_id = composed_budget_limiter("z-policy", 2, 60);
    let mut ctx = create_test_context();
    assert_continue(smaller_id.on_request_received(&mut ctx).await);
    assert_continue(larger_id.on_request_received(&mut ctx).await);
    assert_eq!(meta(&ctx, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&ctx, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&ctx, "ratelimit_window"), Some("60"));
    assert_eq!(
        meta(&ctx, "ratelimit_authority"),
        Some("admitted:1:2:60:a-policy")
    );

    let smaller_id_reversed = composed_budget_limiter("a-policy", 2, 60);
    let larger_id_reversed = composed_budget_limiter("z-policy", 2, 60);
    let mut reversed = create_test_context();
    assert_continue(larger_id_reversed.on_request_received(&mut reversed).await);
    assert_continue(smaller_id_reversed.on_request_received(&mut reversed).await);
    assert_eq!(meta(&reversed, "ratelimit_remaining"), Some("1"));
    assert_eq!(meta(&reversed, "ratelimit_limit"), Some("2"));
    assert_eq!(meta(&reversed, "ratelimit_window"), Some("60"));
    assert_eq!(
        meta(&reversed, "ratelimit_authority"),
        Some("admitted:1:2:60:a-policy")
    );
}

/// Window fields belong inside `limits` rules. At the root they are ordinary
/// unknown keys of the closed config (no dedicated removed-key diagnostic,
/// issue #7113).
#[test]
fn root_window_fields_are_unknown_keys() {
    for field in [
        "requests_per_second",
        "requests_per_minute",
        "requests_per_hour",
        "window_seconds",
        "max_requests",
        "consumer_limits",
    ] {
        let mut config = json!({
            "limit_by": "ip",
            "limits": [{"scope": "default", "requests_per_minute": 10}]
        });
        config[field] = json!(10);
        let error = RateLimiting::new(&config, PluginHttpClient::default())
            .err()
            .unwrap_or_else(|| panic!("root `{field}` must be rejected"));
        assert!(
            error.contains("unknown configuration key"),
            "root `{field}`: {error}"
        );
    }
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"limits": [{"scope": "default", token: true}]}),
            "`limits[0]`",
            "not valid inside `limits`",
        ),
        (
            json!({"limits": [{"scope": token, "requests_per_second": 1}]}),
            "`scope`",
            "must be `default` or `consumers`",
        ),
        (
            json!({"limits": [{"scope": "default", "requests_per_second": true}]}),
            "`requests_per_second`",
            "must be an integer",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("rate_limiting", &config)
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
fn traffic_root_unknown_keys_keep_fixed_context_and_suggestions_when_rendered() {
    // Keep the traffic callers of the shared unknown-key helper in one table.
    // The helper withholds the whole qualified key, including its root path.
    // Typos must not be substrings of the retained schema suggestions: the
    // negative canaries below must distinguish supplied keys from suggestions.
    for (plugin, typo, suggestion) in [
        ("compression", "gzip_leveel", "gzip_level"),
        ("graphql", "max_deptz", "max_depth"),
        ("grpc_method_router", "allow_methodz", "allow_methods"),
        ("grpc_web", "expose_headerz", "expose_headers"),
        ("load_testing", "request_timeot_ms", "request_timeout_ms"),
        ("rate_limiting", "expose_headerz", "expose_headers"),
        ("request_deduplication", "ttl_secondz", "ttl_seconds"),
        ("request_size_limiting", "max_bytez", "max_bytes"),
        ("response_caching", "ttl_secondz", "ttl_seconds"),
        ("response_size_limiting", "max_bytez", "max_bytes"),
        ("sse", "retry_mz", "retry_ms"),
        ("udp_rate_limiting", "window_secondz", "window_seconds"),
        (
            "ws_message_size_limiting",
            "max_frame_bytez",
            "max_frame_bytes",
        ),
        ("ws_rate_limiting", "frames_per_seconz", "frames_per_second"),
    ] {
        let hostile_key = "'\"\\\n`ROOT_QUOTE_CANARY";
        let config = json!({
            typo: "ROOT_SCALAR_CANARY",
            "ROOT_IDENTIFIER_CANARY": {"ROOT_PAYLOAD_KEY": "ROOT_OBJECT_CANARY"},
            "918273641": [{"ROOT_ARRAY_KEY": "ROOT_ARRAY_CANARY"}],
            hostile_key: "ROOT_HOSTILE_VALUE"
        });
        let error = ferrum_edge::plugins::validate_plugin_config(plugin, &config)
            .expect_err("unknown root keys must still fail admission");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.starts_with(&format!(
                "{plugin}: `config`: unknown configuration key(s):"
            )),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("did you mean `{suggestion}`?")),
            "{rendered}"
        );
        for withheld in [
            typo,
            "ROOT_SCALAR_CANARY",
            "ROOT_IDENTIFIER_CANARY",
            "ROOT_PAYLOAD_KEY",
            "ROOT_OBJECT_CANARY",
            "918273641",
            "ROOT_ARRAY_KEY",
            "ROOT_ARRAY_CANARY",
            "ROOT_QUOTE_CANARY",
            "ROOT_HOSTILE_VALUE",
        ] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

#[test]
fn shared_rate_bounds_keep_the_nonzero_rule_index_when_rendered() {
    use ferrum_edge::plugins::utils::rate_limit::{
        MAX_RATE_LIMIT_MAX_REQUESTS, MAX_RATE_LIMIT_WINDOW_SECONDS,
    };

    for (field, maximum) in [
        ("window_seconds", MAX_RATE_LIMIT_WINDOW_SECONDS),
        ("max_requests", MAX_RATE_LIMIT_MAX_REQUESTS),
        ("requests_per_second", MAX_RATE_LIMIT_MAX_REQUESTS),
        ("requests_per_minute", MAX_RATE_LIMIT_MAX_REQUESTS),
        ("requests_per_hour", MAX_RATE_LIMIT_MAX_REQUESTS),
    ] {
        let mut rule = json!({"scope": "consumers", "consumers": ["HTTP_CONSUMER_CANARY"]});
        if matches!(field, "window_seconds" | "max_requests") {
            rule["window_seconds"] = json!(60);
            rule["max_requests"] = json!(10);
        }
        rule[field] = json!(1);
        let valid = json!({
            "limit_by": "consumer",
            "limits": [{"scope": "default", "requests_per_second": 10}, rule]
        });
        ferrum_edge::plugins::validate_plugin_config("rate_limiting", &valid)
            .expect("both rules must be valid before changing the bound");

        for value in [0, maximum + 1] {
            let mut config = valid.clone();
            config["limits"][1][field] = json!(value);
            let error = RateLimiting::new(&config, PluginHttpClient::default())
                .err()
                .expect("the second rule must fail the shared bound");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(
                rendered.contains("rate_limiting: `limits[1]`"),
                "{rendered}"
            );
            assert!(rendered.contains(&format!("`{field}`")), "{rendered}");
            if value == 0 {
                assert!(rendered.contains("must be greater than zero"), "{rendered}");
                assert!(!rendered.contains('0'), "{rendered}");
            } else {
                assert!(
                    rendered.contains(&format!("must be <= {maximum}")),
                    "{rendered}"
                );
                assert!(!rendered.contains(&value.to_string()), "{rendered}");
            }
            assert!(!rendered.contains("HTTP_CONSUMER_CANARY"), "{rendered}");
        }
    }
}

#[test]
fn traffic_backend_errors_keep_plugin_context_and_withhold_policy_and_identity() {
    use ferrum_edge::_test_support::create_rate_limit_plugin_with_config_id;
    use ferrum_edge::config::{BackendEgressPolicy, PoolConfig};
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::plugins::create_plugin_with_http_client_and_config_id;

    // These are the five traffic entry points into the shared backend. Local
    // mode still validates policy and identity, without contacting Redis.
    for (plugin, valid) in [
        (
            "rate_limiting",
            json!({"limits": [{"scope": "default", "requests_per_second": 10}]}),
        ),
        ("graphql", json!({"max_depth": 5})),
        (
            "grpc_method_router",
            json!({"allow_methods": ["/pkg.Service/Method"]}),
        ),
        ("udp_rate_limiting", json!({"datagrams_per_second": 10})),
        ("ws_rate_limiting", json!({"frames_per_second": 10})),
    ] {
        create_rate_limit_plugin_with_config_id(plugin, &valid, Some("valid-policy"))
            .expect("the baseline must reach and pass backend construction");
        for (policy, reason) in [
            (json!("POLICY_IDENTIFIER_CANARY"), "must be exactly"),
            (json!("918273641"), "must be exactly"),
            (json!("'\"\\\n`POLICY_QUOTE_CANARY"), "must be exactly"),
            (json!(918273641), "must be a string"),
            (
                json!({"POLICY_PAYLOAD_KEY": ["POLICY_VALUE_CANARY"]}),
                "must be a string",
            ),
        ] {
            let mut config = valid.clone();
            config["redis_failure_policy"] = policy;
            let error = create_rate_limit_plugin_with_config_id(plugin, &config, None)
                .expect_err("invalid failure policy must fail backend construction");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.starts_with(&format!("{plugin}: ")), "{rendered}");
            for retained in [
                "`redis_failure_policy`",
                reason,
                "`fail_closed`",
                "`local_fallback`",
            ] {
                assert!(rendered.contains(retained), "{retained}: {rendered}");
            }
            for withheld in [
                "POLICY_IDENTIFIER_CANARY",
                "918273641",
                "POLICY_QUOTE_CANARY",
                "POLICY_PAYLOAD_KEY",
                "POLICY_VALUE_CANARY",
            ] {
                assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
            }
        }

        for identity in [
            "IDENTITY_CANARY:invalid",
            "918273641:invalid",
            "'\"\\\n`IDENTITY_QUOTE_CANARY",
        ] {
            let error = create_rate_limit_plugin_with_config_id(plugin, &valid, Some(identity))
                .expect_err("malformed config id must fail backend construction");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.starts_with(&format!("{plugin}: ")), "{rendered}");
            assert!(rendered.contains("invalid plugin config id"), "{rendered}");
            assert!(rendered.contains("must start with"), "{rendered}");
            for withheld in ["IDENTITY_CANARY", "918273641", "IDENTITY_QUOTE_CANARY"] {
                assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
            }

            let http_client = PluginHttpClient::new(
                &PoolConfig::default(),
                DnsCache::new(DnsConfig::default()),
                1000,
                0,
                100,
                false,
                None,
                Arc::new(Vec::new()),
                identity,
                BackendEgressPolicy::unrestricted(),
                Arc::new(Vec::new()),
                0,
            );
            let error = create_plugin_with_http_client_and_config_id(
                plugin,
                &valid,
                http_client,
                Some("valid-policy"),
            )
            .err()
            .expect("malformed client namespace must fail backend construction");
            let rendered =
                ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.starts_with(&format!("{plugin}: ")), "{rendered}");
            assert!(rendered.contains("invalid Redis namespace"), "{rendered}");
            assert!(rendered.contains("must start with"), "{rendered}");
            for withheld in ["IDENTITY_CANARY", "918273641", "IDENTITY_QUOTE_CANARY"] {
                assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// `mcp_tool_calls`: count MCP `tools/call` requests (issue #5908)
// ---------------------------------------------------------------------------

/// A consumer-keyed tool-call limiter allowing two calls per minute.
fn mcp_limiter(mcp_tool_calls: Value) -> RateLimiting {
    RateLimiting::new(
        &json!({
            "limit_by": "consumer",
            "expose_headers": true,
            "limits": [{ "scope": "default", "window_seconds": 60, "max_requests": 2 }],
            "mcp_tool_calls": mcp_tool_calls
        }),
        PluginHttpClient::default(),
    )
    .expect("valid mcp_tool_calls config")
}

fn mcp_post_raw(body: &str) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/mcp".to_string();
    ctx.metadata
        .insert("request_body".to_string(), body.to_string());
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    (ctx, headers)
}

fn mcp_call(id: i64, name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": {} }
    })
}

async fn send_raw(plugin: &RateLimiting, body: &str) -> (PluginResult, RequestContext) {
    let (mut ctx, mut headers) = mcp_post_raw(body);
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    (result, ctx)
}

async fn send_mcp(plugin: &RateLimiting, body: &Value) -> (PluginResult, RequestContext) {
    send_raw(plugin, &body.to_string()).await
}

/// The JSON-RPC refusal body and headers; the refusal rides HTTP 200.
fn jsonrpc_refusal(result: PluginResult) -> (Value, HashMap<String, String>) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(
                status_code, 200,
                "a JSON-RPC refusal rides HTTP 200: {body}"
            );
            let body = serde_json::from_str(&body).expect("JSON-RPC refusal body");
            (body, headers)
        }
        other => panic!("expected a JSON-RPC refusal, got {other:?}"),
    }
}

fn header<'a, S: std::hash::BuildHasher>(
    headers: &'a HashMap<String, String, S>,
    name: &str,
) -> Option<&'a str> {
    headers.get(name).map(String::as_str)
}

#[tokio::test]
async fn mcp_tool_calls_charge_only_tools_call() {
    let plugin = mcp_limiter(json!({}));
    for body in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    ] {
        for _ in 0..5 {
            let (result, ctx) = send_mcp(&plugin, &body).await;
            assert_continue(result);
            assert!(
                !ctx.metadata.contains_key("ratelimit_remaining"),
                "an uncounted method publishes no budget: {body}"
            );
        }
    }

    let (result, ctx) = send_mcp(&plugin, &mcp_call(10, "pets.getPet")).await;
    assert_continue(result);
    assert_eq!(header(&ctx.metadata, "ratelimit_remaining"), Some("1"));
    assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("1"));
    let (result, _) = send_mcp(&plugin, &mcp_call(11, "pets.getPet")).await;
    assert_continue(result);

    let (result, _) = send_mcp(&plugin, &mcp_call(12, "pets.getPet")).await;
    let (body, headers) = jsonrpc_refusal(result);
    assert_eq!(body["jsonrpc"], json!("2.0"));
    assert_eq!(body["id"], json!(12), "the refusal names the call: {body}");
    assert_eq!(body["error"]["code"], json!(MCP_TOOL_CALL_RATE_LIMITED));
    assert_eq!(
        body["error"]["message"],
        "MCP tool-call rate limit exceeded"
    );
    assert_eq!(header(&headers, "content-type"), Some("application/json"));
    assert_eq!(header(&headers, "x-ratelimit-limit"), Some("2"));
    assert_eq!(header(&headers, "x-ratelimit-remaining"), Some("0"));
    assert_eq!(header(&headers, "x-ratelimit-window"), Some("60"));

    // Discovery keeps working once the tool-call budget is spent.
    let list = json!({"jsonrpc": "2.0", "id": 13, "method": "tools/list"});
    assert_continue(send_mcp(&plugin, &list).await.0);
}

#[tokio::test]
async fn mcp_tool_calls_mode_leaves_the_request_phases_alone() {
    let plugin = mcp_limiter(json!({}));
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(!plugin.is_authorize_plugin());
    assert!(plugin.requires_request_body_before_before_proxy());
    for _ in 0..5 {
        let mut ctx = create_test_context();
        assert_continue(plugin.on_request_received(&mut ctx).await);
        assert_continue(plugin.authorize(&mut ctx).await);
    }
    // No HTTP-phase charge was taken: the first two tool calls still fit.
    assert_continue(send_mcp(&plugin, &mcp_call(1, "a")).await.0);
    assert_continue(send_mcp(&plugin, &mcp_call(2, "a")).await.0);

    let request_limiter = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 2,
        "limit_by": "consumer"
    }));
    assert!(!request_limiter.requires_request_body_before_before_proxy());
    assert!(request_limiter.is_authorize_plugin());
}

#[tokio::test]
async fn mcp_tool_calls_count_each_batch_member_and_refuse_the_whole_batch() {
    let plugin = mcp_limiter(json!({}));
    let within = json!([mcp_call(1, "a"), mcp_call(2, "b")]);
    let (result, ctx) = send_mcp(&plugin, &within).await;
    assert_continue(result);
    assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("2"));
    assert_eq!(header(&ctx.metadata, "ratelimit_remaining"), Some("0"));
    let (result, _) = send_mcp(&plugin, &mcp_call(3, "a")).await;
    jsonrpc_refusal(result);

    // Three calls against a budget of two: the third charge refuses the
    // whole batch, and every request-form member is answered by its own id.
    let plugin = mcp_limiter(json!({}));
    let batch = json!([
        mcp_call(1, "a"),
        {"jsonrpc": "2.0", "id": "list", "method": "tools/list"},
        mcp_call(3, "b"),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        mcp_call(5, "c")
    ]);
    let (result, ctx) = send_mcp(&plugin, &batch).await;
    assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("3"));
    let (body, _) = jsonrpc_refusal(result);
    let errors = body.as_array().expect("a batch refusal is an array");
    let ids: Vec<&Value> = errors.iter().map(|error| &error["id"]).collect();
    assert_eq!(ids, vec![&json!(1), &json!("list"), &json!(3), &json!(5)]);
    for error in errors {
        assert_eq!(error["error"]["code"], json!(MCP_TOOL_CALL_RATE_LIMITED));
    }

    // A refused notification-only batch is one error with `id: null`.
    let plugin = mcp_limiter(json!({}));
    let notification = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "a" }
    });
    let batch = json!([notification.clone(), notification.clone(), notification]);
    let (body, _) = jsonrpc_refusal(send_mcp(&plugin, &batch).await.0);
    assert_eq!(body["id"], Value::Null, "{body}");
    assert_eq!(body["error"]["code"], json!(MCP_TOOL_CALL_RATE_LIMITED));
}

#[tokio::test]
async fn mcp_tool_call_notification_is_charged_and_unsupported_encoding_fails_closed() {
    let plugin = mcp_limiter(json!({}));
    let notification = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "a", "arguments": {} }
    });
    let (result, ctx) = send_mcp(&plugin, &notification).await;
    assert_continue(result);
    assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("1"));

    let (mut ctx, mut headers) = mcp_post_raw(&notification.to_string());
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    let (body, _) = jsonrpc_refusal(result);
    assert_eq!(body["error"]["code"], json!(-32017), "{body}");
    assert_eq!(
        body["error"]["message"],
        "MCP request content encoding cannot be inspected"
    );
    assert_eq!(
        header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
        Some("unsupported_content_encoding")
    );
}

#[tokio::test]
async fn mcp_tool_calls_can_count_listed_tools_and_keep_per_tool_budgets() {
    let plugin = mcp_limiter(json!({"tools": ["pets.createPet"]}));
    for id in 0..5 {
        assert_continue(send_mcp(&plugin, &mcp_call(id, "pets.getPet")).await.0);
    }
    assert_continue(send_mcp(&plugin, &mcp_call(10, "pets.createPet")).await.0);
    assert_continue(send_mcp(&plugin, &mcp_call(11, "pets.createPet")).await.0);
    jsonrpc_refusal(send_mcp(&plugin, &mcp_call(12, "pets.createPet")).await.0);

    let plugin = mcp_limiter(json!({"tools": ["a", "b"], "per_tool": true}));
    assert_continue(send_mcp(&plugin, &mcp_call(1, "a")).await.0);
    assert_continue(send_mcp(&plugin, &mcp_call(2, "a")).await.0);
    jsonrpc_refusal(send_mcp(&plugin, &mcp_call(3, "a")).await.0);
    // `b` keeps its own budget; an unlisted tool is never counted.
    assert_continue(send_mcp(&plugin, &mcp_call(4, "b")).await.0);
    for id in 5..10 {
        assert_continue(send_mcp(&plugin, &mcp_call(id, "c")).await.0);
    }
}

#[tokio::test]
async fn mcp_tool_calls_read_escaped_names_and_refuse_ambiguous_bodies() {
    let plugin = mcp_limiter(json!({}));
    let escaped = r#"{"jsonrpc":"2.0","id":1,"m\u0065thod":"tools\/call","params":{"name":"a"}}"#;
    assert_continue(send_raw(&plugin, escaped).await.0);
    assert_continue(send_raw(&plugin, escaped).await.0);
    jsonrpc_refusal(send_raw(&plugin, escaped).await.0);

    // Which method a server executes would depend on its JSON parser.
    let plugin = mcp_limiter(json!({}));
    for ambiguous in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"a"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}"#,
    ] {
        let (result, ctx) = send_raw(&plugin, ambiguous).await;
        let (body, _) = jsonrpc_refusal(result);
        assert_eq!(body["error"]["code"], json!(-32600), "{body}");
        assert_eq!(body["id"], Value::Null);
        assert_eq!(
            header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
            Some("true"),
            "{ambiguous}"
        );
    }
}

#[tokio::test]
async fn mcp_tool_calls_scope_follows_the_mcp_gateway_media_types_and_endpoint() {
    let plugin = mcp_limiter(json!({"endpoint_path": "/mcp"}));

    // Another path on the same proxy is neither buffered nor counted.
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/pets".to_string();
    assert!(!plugin.should_buffer_request_body(&ctx));
    for id in 0..5 {
        let (mut ctx, mut headers) = mcp_post_raw(&mcp_call(id, "a").to_string());
        ctx.path = "/pets".to_string();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    }

    // `mcp_gateway` admits a request without `Content-Type`, so it is counted.
    ctx.path = "/mcp".to_string();
    assert!(plugin.should_buffer_request_body(&ctx));
    ctx.headers.insert(
        "content-type".to_string(),
        "application/json-rpc".to_string(),
    );
    assert!(plugin.should_buffer_request_body(&ctx));
    // Any other label is buffered too: it does not say what the server reads.
    ctx.headers
        .insert("content-type".to_string(), "text/plain".to_string());
    assert!(plugin.should_buffer_request_body(&ctx));
    // A `grpc_web` translation relabels length-prefixed frames as native gRPC.
    ctx.headers.insert(
        "content-type".to_string(),
        "application/grpc+json".to_string(),
    );
    assert!(!plugin.should_buffer_request_body(&ctx));
    ctx.method = "GET".to_string();
    ctx.headers.remove("content-type");
    assert!(!plugin.should_buffer_request_body(&ctx));

    for id in 0..2 {
        let (mut ctx, mut headers) = mcp_post_raw(&mcp_call(id, "a").to_string());
        headers.remove("content-type");
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    }
    let (mut ctx, mut headers) = mcp_post_raw(&mcp_call(3, "a").to_string());
    headers.remove("content-type");
    jsonrpc_refusal(plugin.before_proxy(&mut ctx, &mut headers).await);
}

fn mcp_tool_calls_config(mcp_tool_calls: Value) -> Value {
    json!({
        "limit_by": "consumer",
        "limits": [{ "scope": "default", "requests_per_minute": 10 }],
        "mcp_tool_calls": mcp_tool_calls
    })
}

fn assert_mcp_tool_calls_rejected(mcp_tool_calls: Value, expected: &str) {
    let config = mcp_tool_calls_config(mcp_tool_calls);
    let result = RateLimiting::new(&config, PluginHttpClient::default());
    let Err(error) = result else {
        panic!("{config} must be rejected");
    };
    assert!(error.contains(expected), "{config}: {error}");
}

#[test]
fn mcp_tool_calls_config_is_closed_and_bounded() {
    assert_mcp_tool_calls_rejected(json!(true), "must be an object");
    assert_mcp_tool_calls_rejected(json!({"toolz": ["a"]}), "unknown configuration key");
    assert_mcp_tool_calls_rejected(json!({"per_tool": true}), "requires `mcp_tool_calls");
    assert_mcp_tool_calls_rejected(json!({"per_tool": "yes"}), "must be a boolean");
    assert_mcp_tool_calls_rejected(json!({"tools": []}), "must name between 1 and 256");
    assert_mcp_tool_calls_rejected(json!({"tools": "a"}), "must be an array of tool names");
    assert_mcp_tool_calls_rejected(json!({"tools": ["a", "a"]}), "duplicates an earlier");
    assert_mcp_tool_calls_rejected(json!({"tools": [""]}), "must be a non-empty tool name");
    assert_mcp_tool_calls_rejected(json!({"tools": ["a\nb"]}), "must be a non-empty tool");
    let too_many: Vec<String> = (0..257).map(|index| format!("tool-{index}")).collect();
    assert_mcp_tool_calls_rejected(json!({ "tools": too_many }), "must name between 1 and 256");
    let starts_with_slash = "must be a path starting with `/`";
    assert_mcp_tool_calls_rejected(json!({"endpoint_path": "mcp"}), starts_with_slash);
    assert_mcp_tool_calls_rejected(json!({"endpoint_path": "/mcp?x=1"}), starts_with_slash);

    let config = mcp_tool_calls_config(Value::Null);
    let plugin = RateLimiting::new(&config, PluginHttpClient::default());
    let plugin = plugin.expect("null keeps request counting");
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
}

// ---------------------------------------------------------------------------
// Production-launch review fixes (rate_limiting-SOL-1..4, -CLAUDE-1/2/4/5/8)
// ---------------------------------------------------------------------------

/// An MCP POST carrying `body` as the proxy snapshots it for this limiter: the
/// raw bytes (which it now requests), plus the UTF-8 text view only when the
/// bytes are valid UTF-8.
fn mcp_post_bytes(body: &[u8]) -> (RequestContext, HashMap<String, String>) {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/mcp".to_string();
    ctx.request_body_bytes = Some(bytes::Bytes::copy_from_slice(body));
    if let Ok(text) = std::str::from_utf8(body) {
        ctx.metadata
            .insert("request_body".to_string(), text.to_string());
    }
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    (ctx, headers)
}

fn utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut encoded = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        encoded.extend_from_slice(&unit.to_le_bytes());
    }
    encoded
}

/// rate_limiting-SOL-1: the strict recognizer's "no `tools/call`" is not proof
/// the upstream executes none. A body strict UTF-8 JSON cannot read but a
/// lenient parser (Python's `json.loads` on bytes) still decodes into a call
/// must be refused, never forwarded uncharged past an exhausted budget.
#[tokio::test]
async fn mcp_tool_calls_refuse_bodies_strict_json_cannot_read() {
    let plugin = mcp_limiter(json!({}));
    assert!(
        plugin.needs_request_body_bytes(),
        "a tool-call limiter needs the raw bytes of a non-UTF-8 body"
    );
    assert!(
        !make_rate_limiter(json!({"window_seconds": 60, "max_requests": 2}))
            .needs_request_body_bytes()
    );

    // Exhaust the two-call budget with ordinary calls.
    assert_continue(send_mcp(&plugin, &mcp_call(1, "a")).await.0);
    assert_continue(send_mcp(&plugin, &mcp_call(2, "a")).await.0);
    jsonrpc_refusal(send_mcp(&plugin, &mcp_call(3, "a")).await.0);

    let call = mcp_call(4, "a").to_string();
    let nan_call = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"a","arguments":{"x":NaN}}}"#;
    let mut utf8_bom = b"\xEF\xBB\xBF".to_vec();
    utf8_bom.extend_from_slice(call.as_bytes());
    let mut latin1 = br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"a","arguments":{"note":"caf"#.to_vec();
    latin1.extend_from_slice(b"\xE9\"}}}");
    let utf32le: Vec<u8> = call
        .chars()
        .flat_map(|ch| (ch as u32).to_le_bytes())
        .collect();
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("UTF-16LE with a BOM".to_string(), utf16le_with_bom(&call)),
        ("UTF-32LE without a BOM".to_string(), utf32le),
        ("UTF-8 with a BOM".to_string(), utf8_bom),
        ("NaN argument".to_string(), nan_call.as_bytes().to_vec()),
        (
            "comment before the document".to_string(),
            format!("// x\n{call}").into_bytes(),
        ),
        ("invalid UTF-8 inside a string".to_string(), latin1),
    ];
    for whitespace in [
        '\u{0085}', '\u{00A0}', '\u{1680}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}',
        '\u{2005}', '\u{2006}', '\u{2007}', '\u{2008}', '\u{2028}', '\u{2029}', '\u{205F}',
        '\u{3000}',
    ] {
        let mut nul_led = vec![0u8];
        nul_led.extend(format!("{whitespace}{call}").into_bytes());
        cases.push((
            format!("NUL + U+{:04X} UTF-8", u32::from(whitespace)),
            nul_led,
        ));
        let utf16le_ws: Vec<u8> = format!("{whitespace}{call}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        cases.push((
            format!("UTF-16LE U+{:04X} lead", u32::from(whitespace)),
            utf16le_ws,
        ));
    }
    for (label, body) in cases {
        let (mut ctx, mut headers) = mcp_post_bytes(&body);
        let result = plugin.before_proxy(&mut ctx, &mut headers).await;
        let (refusal, _) = jsonrpc_refusal(result);
        assert_eq!(
            refusal["error"]["code"],
            json!(-32600),
            "{label}: {refusal}"
        );
        assert_eq!(
            header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
            Some("unparseable_body"),
            "{label}"
        );
    }

    // A strictly valid body that merely carries an escape, or names
    // `tools/call` outside the method, is read faithfully and stays free.
    let plugin = mcp_limiter(json!({}));
    for body in [
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"cursor":"a\nb"}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"tools/call"}}"#,
    ] {
        for _ in 0..3 {
            let (result, ctx) = send_raw(&plugin, body).await;
            assert_continue(result);
            assert!(!ctx.metadata.contains_key("ratelimit_mcp_uninspectable"));
        }
    }
    assert_continue(send_mcp(&plugin, &mcp_call(9, "a")).await.0);
}

/// rate_limiting-CLAUDE-2: a JSON body declared in a charset other than UTF-8
/// is refused like `mcp_gateway` refuses it, while UTF-8 spellings still count.
#[tokio::test]
async fn mcp_tool_calls_refuse_a_non_utf8_charset() {
    let plugin = mcp_limiter(json!({}));
    for content_type in [
        "application/json; charset=iso-8859-1",
        "application/json; charset=utf-7",
        "application/json; charset*=utf-8''utf-8",
    ] {
        let (mut ctx, mut headers) = mcp_post_raw(&mcp_call(1, "a").to_string());
        headers.insert("content-type".to_string(), content_type.to_string());
        let (refusal, _) = jsonrpc_refusal(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(refusal["error"]["code"], json!(-32600), "{content_type}");
        assert_eq!(
            header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
            Some("unsupported_charset"),
            "{content_type}"
        );
        assert!(
            !ctx.metadata.contains_key("ratelimit_mcp_tool_calls"),
            "a refused charset charges nothing: {content_type}"
        );
    }

    for (id, content_type) in [
        (2, "application/json; charset=utf-8"),
        (3, "application/json; charset=\"UTF8\""),
    ] {
        let (mut ctx, mut headers) = mcp_post_raw(&mcp_call(id, "a").to_string());
        headers.insert("content-type".to_string(), content_type.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("1"));
    }
    // Both UTF-8 calls were charged, so the budget of two is spent.
    jsonrpc_refusal(send_mcp(&plugin, &mcp_call(4, "a")).await.0);
}

/// rate_limiting-SOL-1: an in-scope POST without any body snapshot was never
/// inspected, so it is refused rather than passed as call-free.
#[tokio::test]
async fn mcp_tool_calls_refuse_an_in_scope_post_without_a_body_snapshot() {
    let plugin = mcp_limiter(json!({"endpoint_path": "/mcp"}));
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/mcp".to_string();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let (refusal, _) = jsonrpc_refusal(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(refusal["error"]["code"], json!(-32600), "{refusal}");
    assert_eq!(
        header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
        Some("missing_body")
    );

    // An empty body is a snapshot: it carries no call and passes uncounted.
    let (mut ctx, mut headers) = mcp_post_bytes(b"");
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    // Out-of-scope paths are still never inspected.
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/pets".to_string();
    assert_continue(plugin.before_proxy(&mut ctx, &mut HashMap::new()).await);
}

/// An MCP server may read the body whatever its `Content-Type` says, so a
/// `tools/call` is counted under every label.
#[tokio::test]
async fn mcp_tool_calls_are_counted_under_every_label() {
    for label in [
        "text/plain",
        "text/plain; x=application/json",
        "application/octet-stream",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "text/plain, application/json",
        "application/grpc-web+json",
    ] {
        let plugin = mcp_limiter(json!({}));
        for id in 0..2 {
            let (mut ctx, mut headers) = mcp_post_bytes(mcp_call(id, "a").to_string().as_bytes());
            headers.insert("content-type".to_string(), label.to_string());
            assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
            assert_eq!(
                header(&ctx.metadata, "ratelimit_mcp_tool_calls"),
                Some("1"),
                "{label}"
            );
        }
        let (mut ctx, mut headers) = mcp_post_bytes(mcp_call(3, "a").to_string().as_bytes());
        headers.insert("content-type".to_string(), label.to_string());
        let (refusal, _) = jsonrpc_refusal(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(
            refusal["error"]["code"],
            json!(MCP_TOOL_CALL_RATE_LIMITED),
            "{label}"
        );
    }
}

/// A body under another label is held to the declared-JSON rules once it may
/// carry a call, and is left alone otherwise.
#[tokio::test]
async fn mcp_tool_calls_under_other_labels_refuse_only_what_may_be_a_call() {
    let plugin = mcp_limiter(json!({}));
    let call = mcp_call(1, "a").to_string();
    let mut utf8_bom = b"\xEF\xBB\xBF".to_vec();
    utf8_bom.extend_from_slice(call.as_bytes());
    let ambiguous =
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}"#.to_vec();
    for (label, body, reason) in [
        ("text/plain", utf16le_with_bom(&call), "unparseable_body"),
        ("text/plain", utf8_bom, "unparseable_body"),
        ("application/octet-stream", ambiguous, "true"),
        (
            "text/plain; charset=utf-7",
            call.clone().into_bytes(),
            "unsupported_charset",
        ),
        (
            "text/plain; charset=utf-7",
            b"+AHsAIg-method+ACI-".to_vec(),
            "unsupported_charset",
        ),
        (
            "text/plain; charset=iso-8859-1",
            call.clone().into_bytes(),
            "unsupported_charset",
        ),
    ] {
        let (mut ctx, mut headers) = mcp_post_bytes(&body);
        headers.insert("content-type".to_string(), label.to_string());
        let (refusal, _) = jsonrpc_refusal(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert_eq!(refusal["error"]["code"], json!(-32600), "{label}");
        assert_eq!(
            header(&ctx.metadata, "ratelimit_mcp_uninspectable"),
            Some(reason),
            "{label}"
        );
    }

    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    for (label, body) in [
        (
            "application/x-www-form-urlencoded",
            &b"note=tools/call&id=1"[..],
        ),
        ("text/plain; charset=iso-8859-1", &b"caf\xE9"[..]),
        ("text/markdown", &b"# Title\n\nplain text"[..]),
        ("text/plain", list.as_bytes()),
        ("image/png", &b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR"[..]),
        ("application/octet-stream", &b""[..]),
        // A gRPC-Web frame carrying a protobuf message.
        (
            "application/grpc-web+proto",
            &b"\x00\x00\x00\x00\x03\x0A\x01a"[..],
        ),
    ] {
        let (mut ctx, mut headers) = mcp_post_bytes(body);
        headers.insert("content-type".to_string(), label.to_string());
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(
            !ctx.metadata.contains_key("ratelimit_mcp_uninspectable")
                && !ctx.metadata.contains_key("ratelimit_mcp_tool_calls"),
            "{label}"
        );
    }
}

/// Content-coded bytes under another label say nothing about the document in
/// them, so the call is counted from the plaintext the representation gate
/// decodes for this plugin.
#[tokio::test]
async fn mcp_tool_calls_count_a_coded_body_under_another_label_from_its_plaintext() {
    let plugin = mcp_limiter(json!({"endpoint_path": "/mcp"}));
    let coded = b"\x1F\x8Bcoded";
    let coded_post = |label: &str| {
        let (ctx, mut headers) = mcp_post_bytes(coded);
        headers.insert("content-type".to_string(), label.to_string());
        headers.insert("content-encoding".to_string(), "gzip".to_string());
        (ctx, headers)
    };
    for id in 0..3 {
        let (mut ctx, mut headers) = coded_post("text/plain");
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
        assert!(!ctx.metadata.contains_key("ratelimit_mcp_tool_calls"));
        assert!(plugin.needs_final_request_body_context());
        assert!(plugin.enforces_final_request_body_policy(&ctx, &headers, coded));
        // A header rule that relabels the body after this plugin ran changes
        // nothing: the body was not counted.
        let mut relabelled = headers.clone();
        relabelled.insert("content-type".to_string(), "application/json".to_string());
        assert!(plugin.enforces_final_request_body_policy(&ctx, &relabelled, coded));

        ferrum_edge::_test_support::stage_final_request_body_plaintext(
            &mut ctx,
            mcp_call(id, "a").to_string().into_bytes(),
        );
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, coded)
            .await;
        if id < 2 {
            assert_continue(result);
            assert_eq!(header(&ctx.metadata, "ratelimit_mcp_tool_calls"), Some("1"));
        } else {
            let (refusal, _) = jsonrpc_refusal(result);
            assert_eq!(refusal["error"]["code"], json!(MCP_TOOL_CALL_RATE_LIMITED));
        }
    }

    // An ordinary coded upload decodes to something that is not a call.
    let (mut ctx, headers) = coded_post("text/plain");
    ferrum_edge::_test_support::stage_final_request_body_plaintext(&mut ctx, b"prose".to_vec());
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, coded)
            .await,
    );

    // Nothing to claim: no coding, an empty body, another path, native gRPC,
    // or a limiter that counts no tool calls.
    let (ctx, headers) = coded_post("text/plain");
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &headers, b""));
    let mut identity = headers.clone();
    identity.insert("content-encoding".to_string(), "identity".to_string());
    assert!(!plugin.enforces_final_request_body_policy(&ctx, &identity, coded));
    let (mut other_path, _) = coded_post("text/plain");
    other_path.path = "/pets".to_string();
    assert!(!plugin.enforces_final_request_body_policy(&other_path, &headers, coded));
    let (grpc, grpc_headers) = coded_post("application/grpc+json");
    assert!(!plugin.enforces_final_request_body_policy(&grpc, &grpc_headers, coded));
    let plain = make_rate_limiter(json!({"window_seconds": 60, "max_requests": 2}));
    assert!(!plain.enforces_final_request_body_policy(&ctx, &headers, coded));
    assert!(!plain.needs_final_request_body_context());
}

/// rate_limiting-SOL-3 / -CLAUDE-4: a successful WebSocket handshake bypasses
/// `after_proxy`, so the handshake hook must publish the staged budget and
/// strip a backend-supplied identity header.
#[tokio::test]
async fn websocket_handshake_response_carries_rate_limit_headers() {
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }));
    let mut ctx = create_test_context();
    assert_continue(plugin.on_request_received(&mut ctx).await);

    let mut response_headers = HashMap::from([(
        "X-RateLimit-Identity".to_string(),
        "backend-supplied".to_string(),
    )]);
    plugin.apply_websocket_handshake_response_headers(&ctx, 101, &mut response_headers);
    assert_eq!(header(&response_headers, "x-ratelimit-limit"), Some("5"));
    assert_eq!(
        header(&response_headers, "x-ratelimit-remaining"),
        Some("4")
    );
    assert_eq!(header(&response_headers, "x-ratelimit-window"), Some("60"));
    assert!(
        !response_headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("x-ratelimit-identity")),
        "the handshake response must not carry a limiter identity: {response_headers:?}"
    );

    // Without expose_headers nothing is published, but the identity header is
    // still stripped.
    let hidden = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip"
    }));
    let mut ctx = create_test_context();
    assert_continue(hidden.on_request_received(&mut ctx).await);
    let mut response_headers = HashMap::from([(
        "x-ratelimit-identity".to_string(),
        "backend-supplied".to_string(),
    )]);
    hidden.apply_websocket_handshake_response_headers(&ctx, 200, &mut response_headers);
    assert!(response_headers.is_empty(), "{response_headers:?}");
}

/// rate_limiting-SOL-4 / -CLAUDE-6: `limit_by: service` is one aggregate budget
/// shared by every caller, charged after authentication.
#[tokio::test]
async fn service_dimension_shares_one_budget_across_callers() {
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 2,
        "limit_by": "Service",
        "expose_headers": true
    }));
    assert!(plugin.is_authorize_plugin(), "service charges in authorize");

    // The request phase charges nothing.
    for _ in 0..5 {
        let mut ctx = create_test_context();
        assert_continue(plugin.on_request_received(&mut ctx).await);
    }

    let mut first = create_test_context();
    first.client_ip = "192.0.2.1".to_string();
    assert_continue(plugin.authorize(&mut first).await);
    assert_eq!(header(&first.metadata, "ratelimit_remaining"), Some("1"));

    let mut second = create_test_context();
    second.client_ip = "198.51.100.2".to_string();
    second.identified_consumer = None;
    assert_continue(plugin.authorize(&mut second).await);
    assert_eq!(header(&second.metadata, "ratelimit_remaining"), Some("0"));

    let mut third = create_test_context();
    third.client_ip = "203.0.113.3".to_string();
    assert_reject(plugin.authorize(&mut third).await, Some(429));

    // Stream connections share one budget too.
    let streams = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "service"
    }));
    let mut ctx = stream_context();
    assert_continue(streams.on_stream_connect(&mut ctx).await);
    let mut other = stream_context();
    other.client_ip = "198.51.100.9".to_string();
    assert!(matches!(
        streams.on_stream_connect(&mut other).await,
        PluginResult::Reject { .. }
    ));

    // Consumer-scoped rules stay a `limit_by: consumer` feature.
    let config = json!({
        "limit_by": "service",
        "limits": [
            { "scope": "default", "requests_per_minute": 10 },
            { "scope": "consumers", "consumers": ["a"], "requests_per_minute": 20 }
        ]
    });
    let error = RateLimiting::new(&config, PluginHttpClient::default())
        .err()
        .expect("consumer rules require limit_by=consumer");
    assert!(error.contains("limit_by=consumer"), "{error}");
}

/// rate_limiting-CLAUDE-5: every quota 429 carries `Retry-After`, whatever
/// `expose_headers` says, sized to when the refusing window frees budget.
#[tokio::test]
async fn quota_refusals_carry_retry_after() {
    fn retry_after(result: PluginResult) -> u64 {
        match result {
            PluginResult::Reject {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 429);
                headers
                    .get("retry-after")
                    .unwrap_or_else(|| panic!("a quota 429 carries Retry-After: {headers:?}"))
                    .parse()
                    .expect("Retry-After is whole seconds")
            }
            other => panic!("expected a 429, got {other:?}"),
        }
    }

    // Sliding aggregate (> 5s): the oldest counted sub-interval leaves after
    // at most `ceil(60 * 64 / 63)` = 61 seconds.
    let sliding = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 1,
        "limit_by": "ip"
    }));
    let mut ctx = create_test_context();
    assert_continue(sliding.on_request_received(&mut ctx).await);
    let mut ctx = create_test_context();
    let seconds = retry_after(sliding.on_request_received(&mut ctx).await);
    assert!(
        (60..=61).contains(&seconds),
        "sliding Retry-After {seconds}"
    );

    // Token bucket (<= 5s): one token of `5 per 5s` refills in one second, not
    // the whole window.
    let bucket = make_rate_limiter(json!({
        "window_seconds": 5,
        "max_requests": 5,
        "limit_by": "ip",
        "expose_headers": true
    }));
    for _ in 0..5 {
        let mut ctx = create_test_context();
        assert_continue(bucket.on_request_received(&mut ctx).await);
    }
    let mut ctx = create_test_context();
    assert_eq!(retry_after(bucket.on_request_received(&mut ctx).await), 1);

    // The state-capacity refusal is not a budget verdict and carries none.
    let capped = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 5,
        "limit_by": "ip",
        "max_state_entries": 1
    }));
    let mut ctx = create_test_context();
    assert_continue(capped.on_request_received(&mut ctx).await);
    let mut ctx = create_test_context();
    ctx.client_ip = "198.51.100.7".to_string();
    match capped.on_request_received(&mut ctx).await {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert!(headers.is_empty(), "{headers:?}");
        }
        other => panic!("expected a capacity 429, got {other:?}"),
    }
}

/// PR6814-MUSE-1: a request refused by several windows is told the LONGEST
/// wait, so a compliant client is not refused again by the longer window; the
/// published budget still names the first refusing window.
#[tokio::test]
async fn a_multi_window_refusal_names_the_longest_wait() {
    let plugin = make_rate_limiter(json!({
        "requests_per_second": 5,
        "requests_per_minute": 5,
        "limit_by": "ip",
        "expose_headers": true
    }));
    for _ in 0..5 {
        let mut ctx = create_test_context();
        assert_continue(plugin.on_request_received(&mut ctx).await);
    }
    let mut ctx = create_test_context();
    match plugin.on_request_received(&mut ctx).await {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(header(&headers, "x-ratelimit-window"), Some("1"));
            let seconds: u64 = header(&headers, "retry-after")
                .expect("Retry-After")
                .parse()
                .expect("whole seconds");
            assert!(
                (60..=61).contains(&seconds),
                "the per-minute window's wait, not the per-second one: {seconds}"
            );
        }
        other => panic!("expected a 429, got {other:?}"),
    }
}

/// rate_limiting-CLAUDE-8: the local key cap is `max_state_entries`, bounded
/// and validated; at the cap existing keys keep their budgets.
#[tokio::test]
async fn max_state_entries_bounds_distinct_local_keys() {
    let plugin = make_rate_limiter(json!({
        "window_seconds": 60,
        "max_requests": 10,
        "limit_by": "ip",
        "max_state_entries": 2
    }));
    for ip in ["192.0.2.1", "192.0.2.2"] {
        let mut ctx = create_test_context();
        ctx.client_ip = ip.to_string();
        assert_continue(plugin.on_request_received(&mut ctx).await);
    }
    assert_eq!(plugin.tracked_keys_count(), Some(2));
    let mut ctx = create_test_context();
    ctx.client_ip = "192.0.2.3".to_string();
    assert_reject(plugin.on_request_received(&mut ctx).await, Some(429));
    // A tracked key is still admitted at the cap.
    let mut ctx = create_test_context();
    ctx.client_ip = "192.0.2.1".to_string();
    assert_continue(plugin.on_request_received(&mut ctx).await);
    assert_eq!(plugin.tracked_keys_count(), Some(2));

    for (value, label) in [
        (json!(0), "zero"),
        (json!(10_000_001_u64), "above the ceiling"),
        (json!(-1), "negative"),
        (json!("100"), "a string"),
        (Value::Null, "null"),
    ] {
        let config = rate_limiting_config(json!({
            "window_seconds": 60,
            "max_requests": 10,
            "max_state_entries": value
        }));
        let error = RateLimiting::new(&config, PluginHttpClient::default())
            .err()
            .unwrap_or_else(|| panic!("max_state_entries {label} must be rejected"));
        assert!(
            error.contains("`max_state_entries` must be an integer from 1 through 10000000"),
            "{label}: {error}"
        );
    }
    let config = rate_limiting_config(json!({
        "window_seconds": 60,
        "max_requests": 10,
        "max_state_entries": 10_000_000_u64
    }));
    assert!(RateLimiting::new(&config, PluginHttpClient::default()).is_ok());
}

/// GHSA-rxwj-x6c6-f4j5: with `limit_by: consumer`, an unmapped external
/// identity that spells a Consumer's username neither inherits that
/// Consumer's `scope: consumers` override nor spends its bucket, and two
/// realms that issue the same subject keep separate buckets.
#[tokio::test]
async fn external_identity_never_shares_a_consumer_bucket_or_override() {
    let plugin = make_rate_limiter(json!({
        "limit_by": "consumer",
        "limits": [
            { "scope": "default", "window_seconds": 60, "max_requests": 1 },
            { "scope": "consumers", "consumers": ["security-scanner"], "window_seconds": 60, "max_requests": 3 }
        ]
    }));

    // The jwks_auth principal is held to the default rule, not the override.
    let mut jwks =
        super::plugin_utils::committed_external_identity_context("security-scanner", "jwks_auth");
    assert_continue(plugin.authorize(&mut jwks).await);
    let mut jwks_again =
        super::plugin_utils::committed_external_identity_context("security-scanner", "jwks_auth");
    assert_reject(plugin.authorize(&mut jwks_again).await, Some(429));

    // The same subject from another realm has its own bucket.
    let mut ldap =
        super::plugin_utils::committed_external_identity_context("security-scanner", "ldap_auth");
    assert_continue(plugin.authorize(&mut ldap).await);

    // The mapped Consumer keeps its whole override budget: the external
    // principals spent none of it.
    for _ in 0..3 {
        let mut scanner = super::plugin_utils::consumer_context("security-scanner");
        assert_continue(plugin.authorize(&mut scanner).await);
    }
    let mut scanner_over = super::plugin_utils::consumer_context("security-scanner");
    assert_reject(plugin.authorize(&mut scanner_over).await, Some(429));
}

/// The namespaced key layout behind the separation above.
#[test]
fn principal_keys_separate_consumers_external_identities_and_realms() {
    use ferrum_edge::plugins::utils::principal::Principal;

    let consumer = super::plugin_utils::consumer_context("alice");
    let jwks = super::plugin_utils::committed_external_identity_context("alice", "jwks_auth");
    let ldap = super::plugin_utils::committed_external_identity_context("alice", "ldap_auth");

    let consumer_key = Principal::of_request(&consumer).expect("consumer").key();
    let jwks_key = Principal::of_request(&jwks).expect("jwks").key();
    let ldap_key = Principal::of_request(&ldap).expect("ldap").key();
    assert_eq!(consumer_key, "consumer:alice");
    assert!(jwks_key.starts_with("external:jwks_auth:"), "{jwks_key}");
    assert!(jwks_key.ends_with(":alice"), "{jwks_key}");
    assert_ne!(consumer_key, jwks_key);
    assert_ne!(jwks_key, ldap_key);

    // Two providers of one mechanism (one multi-issuer `jwks_auth`) stay apart.
    let mut issuer_a = create_test_context();
    super::plugin_utils::commit_external_identity_with_authority(
        &mut issuer_a,
        "alice",
        "jwks_auth",
        Some([0x11; 32]),
    );
    let mut issuer_b = create_test_context();
    super::plugin_utils::commit_external_identity_with_authority(
        &mut issuer_b,
        "alice",
        "jwks_auth",
        Some([0x22; 32]),
    );
    let key_a = Principal::of_request(&issuer_a).expect("issuer a").key();
    let key_b = Principal::of_request(&issuer_b).expect("issuer b").key();
    assert_eq!(
        key_a,
        format!("external:jwks_auth:{}:alice", "11".repeat(32))
    );
    assert_ne!(key_a, key_b);

    // An unmapped identity without a committed realm is still never a
    // Consumer key.
    let mut bare = create_test_context();
    bare.identified_consumer = None;
    bare.authenticated_identity = Some("alice".to_string());
    assert_eq!(
        Principal::of_request(&bare).expect("bare").key(),
        "external:-:-:alice"
    );
    // A Consumer always wins over a stale external identity.
    let mut both = super::plugin_utils::consumer_context("bob");
    both.authenticated_identity = Some("alice".to_string());
    assert_eq!(
        Principal::of_request(&both).expect("both").key(),
        "consumer:bob"
    );
}
