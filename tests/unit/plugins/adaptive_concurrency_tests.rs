use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use ferrum_edge::_test_support::{
    AdaptiveConcurrencyBaselineHarness, AdaptiveConcurrencyDecreaseHarness,
    AdaptiveConcurrencyTransitionHarness, UploadPumpOutcomeForTest,
    adaptive_route_definition_computations_for_test, ai_federation_route_plan_resolutions_for_test,
    body_validator_descriptor_preload_required_for_test,
    direct_h2_upload_refusal_error_class_for_test, plugin_file_preload_scope_for_test,
};
use ferrum_edge::PluginCache;
use ferrum_edge::adaptive_concurrency::{
    AdaptiveConcurrencyAdmissionKind, AdaptiveConcurrencyConfig, AdaptiveConcurrencyKeyBy,
    AdaptiveConcurrencyLimiter, AdaptiveConcurrencySnapshot, AdaptiveConcurrencyTotals,
};
use ferrum_edge::config::db_backend::NamespacedResourceId;
use ferrum_edge::config::types::{GatewayConfig, Proxy, UpstreamTarget};
use ferrum_edge::plugins::adaptive_concurrency::AdaptiveConcurrency;
use ferrum_edge::plugins::{
    BackendAdmissionContext, BackendAdmissionDecision, BackendAdmissionOutcome,
    BackendAdmissionPermit, Plugin, PluginHttpClient, PluginResult, ProxyProtocol, RequestContext,
};
use ferrum_edge::proxy::body::RequestBodyOutcome;
use ferrum_edge::retry::ErrorClass;
use serde_json::json;

fn proxy() -> Proxy {
    serde_json::from_value(json!({
        "id": "proxy-1",
        "namespace": "default",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("minimal proxy should deserialize")
}

fn limiter_config(initial_limit: u64) -> Arc<AdaptiveConcurrencyConfig> {
    Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit,
        max_limit: initial_limit.max(1),
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    })
}

fn growth_config(initial_limit: u64, max_limit: u64) -> Arc<AdaptiveConcurrencyConfig> {
    Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit,
        max_limit,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    })
}

fn target(host: &str, port: u16) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port,
        service_port_policy_key: None,
        weight: 1,
        tags: Default::default(),
        locality: None,
        path: None,
    }
}

fn cache_config(scope: &str, plugin_config: serde_json::Value) -> GatewayConfig {
    let proxy_id = (scope == "proxy").then_some("proxy-1");
    let proxy_plugins = if scope == "global" {
        json!([])
    } else {
        json!([{"plugin_config_id": "adaptive-1"}])
    };
    serde_json::from_value(json!({
        "version": "1",
        "proxies": [{
            "id": "proxy-1",
            "namespace": "default",
            "listen_path": "/",
            "backend_host": "backend.local",
            "backend_port": 8080,
            "plugins": proxy_plugins
        }],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "adaptive-1",
            "namespace": "default",
            "plugin_name": "adaptive_concurrency",
            "scope": scope,
            "proxy_id": proxy_id,
            "enabled": true,
            "config": plugin_config
        }]
    }))
    .expect("adaptive cache config should deserialize")
}

fn acquire_from_cache(cache: &PluginCache, config: &GatewayConfig) -> BackendAdmissionDecision {
    let plugin = adaptive_plugin_for_proxy(cache, "proxy-1");
    acquire_from_plugin(&plugin, &config.proxies[0], None)
}

fn adaptive_plugin_from_cache(cache: &PluginCache) -> Arc<dyn Plugin> {
    adaptive_plugin_for_proxy(cache, "proxy-1")
}

fn adaptive_plugin_for_proxy(cache: &PluginCache, proxy_id: &str) -> Arc<dyn Plugin> {
    cache
        .get_plugins("default", proxy_id)
        .iter()
        .find(|plugin| plugin.name() == "adaptive_concurrency")
        .cloned()
        .expect("adaptive plugin should be cached")
}

fn acquire_from_plugin(
    plugin: &Arc<dyn Plugin>,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
) -> BackendAdmissionDecision {
    let ctx = RequestContext::new("192.0.2.10".to_string(), "GET".to_string(), "/".to_string());
    let admission = BackendAdmissionContext {
        proxy,
        upstream_target,
        protocol: ProxyProtocol::Http,
    };
    plugin.try_backend_admission(&ctx, &admission)
}

fn expect_admitted(decision: BackendAdmissionDecision) -> Arc<dyn BackendAdmissionPermit> {
    match decision {
        BackendAdmissionDecision::Admit(permit) => permit,
        _ => panic!("request should be admitted"),
    }
}

fn assert_rejected(decision: BackendAdmissionDecision) {
    match decision {
        BackendAdmissionDecision::Reject { status_code, .. } => assert_eq!(status_code, 503),
        _ => panic!("request should be rejected"),
    }
}

fn assert_generation_handoff_rejected_without_headers(decision: BackendAdmissionDecision) {
    match decision {
        BackendAdmissionDecision::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 503);
            assert_eq!(
                headers.get("x-gateway-error").map(String::as_str),
                Some("concurrency_limit"),
            );
            assert!(
                !headers.contains_key("x-adaptive-concurrency-limit"),
                "a generation handoff has no truthful per-target limit"
            );
            assert!(
                !headers.contains_key("x-adaptive-concurrency-inflight"),
                "a generation handoff has no truthful per-target in-flight count"
            );
        }
        _ => panic!("retired generation should be rejected"),
    }
}

#[test]
fn adaptive_concurrency_structural_reset_owner_is_exclusive() {
    let transition = AdaptiveConcurrencyTransitionHarness::new();
    let writer = transition.begin_structural_reset();
    assert!(
        transition.try_begin_structural_reset().is_none(),
        "a second writer must not replace the active reset owner"
    );
    assert!(
        !transition.is_active(),
        "admission must remain fail-closed until the reset owner commits"
    );
    assert!(transition.finish_reset(writer));
    assert!(transition.is_active());
}

#[test]
fn adaptive_concurrency_stale_reset_token_cannot_reactivate_newer_writer() {
    let transition = AdaptiveConcurrencyTransitionHarness::new();
    let first_writer = transition.begin_structural_reset();
    assert!(transition.finish_reset(first_writer));
    let newer_writer = transition.begin_structural_reset();
    assert!(
        !transition.finish_reset(first_writer),
        "an older epoch token must not reactivate a newer reset"
    );
    assert!(!transition.is_active());
    assert!(transition.finish_reset(newer_writer));
    assert!(transition.is_active());
}

#[test]
fn adaptive_concurrency_rejects_when_limit_is_full_and_releases_on_drop() {
    let plugin = AdaptiveConcurrency::new(
        &json!({
            "initial_limit": 1,
            "max_limit": 1
        }),
        PluginHttpClient::default(),
    )
    .expect("config should be valid");
    let proxy = proxy();
    let ctx = RequestContext::new("192.0.2.10".to_string(), "GET".to_string(), "/".to_string());
    let admission = BackendAdmissionContext {
        proxy: &proxy,
        upstream_target: None,
        protocol: ProxyProtocol::Http,
    };

    let first = match plugin.try_backend_admission(&ctx, &admission) {
        BackendAdmissionDecision::Admit(permit) => permit,
        _ => panic!("first request should be admitted"),
    };

    match plugin.try_backend_admission(&ctx, &admission) {
        BackendAdmissionDecision::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 503);
            assert_eq!(body, br#"{"error":"Upstream concurrency limit reached"}"#);
            assert_eq!(
                headers.get("x-gateway-error").map(String::as_str),
                Some("concurrency_limit"),
            );
        }
        _ => panic!("second concurrent request should be rejected"),
    }

    drop(first);

    match plugin.try_backend_admission(&ctx, &admission) {
        BackendAdmissionDecision::Admit(_) => {}
        _ => panic!("slot should be released when the permit drops"),
    }
}

#[test]
fn adaptive_concurrency_records_failure_by_shrinking_limit() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = limiter_config(4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    permit.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 503,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(5),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(snapshot.limit, 2);
    assert_eq!(snapshot.in_flight, 1);

    drop(permit);

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should still exist after release");
    assert_eq!(snapshot.in_flight, 0);
}

#[test]
fn adaptive_concurrency_concurrent_failures_each_apply_backoff() {
    let limiter = Arc::new(AdaptiveConcurrencyDecreaseHarness::new(100, 1, 100, 0.8));
    let observed_limit = limiter.limit();
    let start = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();

    for _ in 0..2 {
        let limiter = Arc::clone(&limiter);
        let start = Arc::clone(&start);
        workers.push(thread::spawn(move || {
            start.wait();
            limiter.decrease_from_observed_limit(observed_limit);
        }));
    }
    start.wait();
    for worker in workers {
        worker
            .join()
            .expect("concurrent failure callback should not panic");
    }

    assert_eq!(
        limiter.limit(),
        64,
        "two callbacks that observed 100 must each apply their 0.8 backoff"
    );
}

#[test]
fn adaptive_concurrency_concurrent_failure_backoff_stops_at_minimum() {
    let limiter = AdaptiveConcurrencyDecreaseHarness::new(5, 4, 5, 0.8);
    let observed_limit = limiter.limit();

    limiter.decrease_from_observed_limit(observed_limit);
    limiter.decrease_from_observed_limit(observed_limit);

    assert_eq!(limiter.limit(), 4);
}

#[test]
fn adaptive_concurrency_ignores_client_deadline_even_with_synthetic_5xx() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = limiter_config(4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    permit.record_backend_outcome(BackendAdmissionOutcome {
        // The gRPC dispatch error path uses a synthetic 502 for permit
        // accounting, but ClientDisconnect remains authoritative and must be
        // checked before the generic >= 500 shrink branch.
        response_status: 502,
        connection_error: true,
        error_class: Some(ErrorClass::ClientDisconnect),
        backend_elapsed: Duration::from_millis(50),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(snapshot.limit, 4);
    assert_eq!(snapshot.samples, 0);
}

#[test]
fn adaptive_concurrency_caps_tracked_target_keys() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Backend,
        max_tracked_keys: 1,
        min_limit: 1,
        initial_limit: 2,
        max_limit: 2,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    });
    let first_target = target("a1.example.com", 8080);
    let second_target = target("a2.example.com", 8080);

    let first = limiter
        .try_acquire(&proxy, Some(&first_target), Arc::clone(&config))
        .expect("first distinct backend key should be admitted");
    let same_key = limiter
        .try_acquire(&proxy, Some(&first_target), Arc::clone(&config))
        .expect("existing backend key should not consume another tracked-key slot");
    assert_eq!(limiter.tracked_keys_count(), 1);

    // A new target beyond the cap fails OPEN — admitted with an untracked permit
    // rather than rejected — so the key cap can never black-hole a new target.
    // The overflow key is not inserted, so tracked_keys stays at the cap.
    let overflow = limiter
        .try_acquire(&proxy, Some(&second_target), Arc::clone(&config))
        .expect("a new target beyond the cap must fail open, not reject");
    assert_eq!(limiter.tracked_keys_count(), 1);

    drop(first);
    drop(same_key);
    drop(overflow);
}

#[test]
fn adaptive_concurrency_supports_http_family_backend_admission() {
    let plugin = AdaptiveConcurrency::new(&json!({}), PluginHttpClient::default())
        .expect("default config should be valid");

    assert!(plugin.is_backend_admission_plugin());
    assert!(plugin.supported_protocols().contains(&ProxyProtocol::Http));
    assert!(plugin.supported_protocols().contains(&ProxyProtocol::Grpc));
    assert!(
        plugin
            .supported_protocols()
            .contains(&ProxyProtocol::WebSocket)
    );
    assert!(!plugin.supported_protocols().contains(&ProxyProtocol::Tcp));
}

#[test]
fn adaptive_concurrency_validates_bounds() {
    let err = match AdaptiveConcurrency::new(
        &json!({
            "min_limit": 4,
            "initial_limit": 2,
            "max_limit": 8
        }),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("invalid bounds should be rejected"),
        Err(err) => err,
    };
    assert!(err.contains("initial_limit"));

    let err = match AdaptiveConcurrency::new(
        &json!({
            "key_by": "consumer"
        }),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("unsupported key_by should be rejected"),
        Err(err) => err,
    };
    assert!(err.contains("unsupported `key_by`"));

    let err = match AdaptiveConcurrency::new(
        &json!({
            "baseline_window_samples": 0
        }),
        PluginHttpClient::default(),
    ) {
        Ok(_) => panic!("an empty baseline window should be rejected"),
        Err(err) => err,
    };
    assert!(err.contains("`baseline_window_samples` must be greater than 0"));
}

#[test]
fn adaptive_concurrency_ignores_request_body_too_large_samples() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = limiter_config(4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    // An oversized *client* upload surfaces as a gateway 413
    // (`RequestBodyTooLarge`): it is the request's fault, not the backend's, so
    // it must neither grow nor shrink the limit and must not record a sample.
    permit.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 413,
        connection_error: false,
        error_class: Some(ErrorClass::RequestBodyTooLarge),
        backend_elapsed: Duration::from_millis(50),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(snapshot.limit, 4);
    assert_eq!(snapshot.samples, 0);

    drop(permit);
}

#[test]
fn adaptive_concurrency_shrinks_on_oversized_backend_response() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = limiter_config(4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    // A backend response that overflows the configured max body size is a
    // backend fault even though the status line (200) looked healthy before the
    // overflow was detected: it must shrink the limit, not be counted as a fast
    // success. Mirrors the gateway sending a 502 to the client.
    permit.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: Some(ErrorClass::ResponseBodyTooLarge),
        backend_elapsed: Duration::from_millis(5),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(snapshot.limit, 2);
    assert_eq!(snapshot.samples, 0);

    drop(permit);
}

#[test]
fn adaptive_concurrency_completed_success_grows_limit_at_capacity() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = growth_config(1, 4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    // in_flight == limit == 1: a completed, fast success probes for more
    // capacity and grows the limit (standard additive increase). This is the
    // baseline that the WebSocket holding path below must NOT trigger.
    permit.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(
        snapshot.limit, 2,
        "a completed success at capacity grows the limit"
    );

    drop(permit);
}

#[test]
fn adaptive_concurrency_held_session_success_does_not_grow_limit() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = growth_config(1, 4);
    let permit = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("request should be admitted");

    // A WebSocket handshake records its outcome while the session's permit is
    // still held (in_flight stays 1 == limit). Growing here would ratchet the
    // limit up on every concurrent session and defeat the in-flight session
    // cap, so the holding variant records the latency sample but must NOT grow
    // the limit. Contrast with `..._completed_success_grows_limit_at_capacity`,
    // which uses the identical config and does grow.
    permit.record_backend_outcome_holding(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(
        snapshot.limit, 1,
        "a held (long-lived session) success must not grow the limit"
    );
    assert_eq!(
        snapshot.samples, 1,
        "the handshake latency sample is still recorded"
    );

    drop(permit);
}

#[test]
fn adaptive_concurrency_shrinks_on_high_latency_samples() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit: 4,
        max_limit: 4,
        min_samples: 2,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    });

    // Sample 1 establishes the baseline (1ms). Below min_samples, no decision.
    let first = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("first request admitted");
    first.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });
    drop(first);

    // Sample 2 is far above target (baseline * 1.5): the EWMA crosses the target
    // and the limit shrinks. This exercises the latency control path directly,
    // not a 5xx / oversized-body failure outcome.
    let second = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("second request admitted");
    second.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(100),
    });
    drop(second);

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(snapshot.samples, 2);
    assert_eq!(
        snapshot.limit, 2,
        "a high-latency healthy sample must shrink the limit via the EWMA path"
    );
}

#[test]
fn adaptive_concurrency_shadow_mode_admits_past_limit() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit: 1,
        max_limit: 1,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: true,
        expose_headers: false,
    });

    let first = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("first request admitted");
    // in_flight (1) >= limit (1), but shadow mode must never reject.
    let second = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("shadow mode must admit past the limit");

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("state should exist after acquire");
    assert_eq!(
        snapshot.in_flight, 2,
        "both requests are counted in shadow mode"
    );
    assert_eq!(snapshot.rejections, 0, "shadow mode records no rejections");

    drop(first);
    drop(second);
}

#[test]
fn adaptive_concurrency_shadow_mode_fails_open_at_key_cap() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Backend,
        max_tracked_keys: 1,
        min_limit: 1,
        initial_limit: 1,
        max_limit: 1,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: true,
        expose_headers: false,
    });
    let first_target = target("a1.example.com", 8080);
    let second_target = target("a2.example.com", 8080);

    let _first = limiter
        .try_acquire(&proxy, Some(&first_target), Arc::clone(&config))
        .expect("first key tracked");
    // The cap is exhausted; shadow mode must never reject, so the new target
    // fails open rather than emitting a 503.
    let _overflow = limiter
        .try_acquire(&proxy, Some(&second_target), Arc::clone(&config))
        .expect("shadow mode must never reject, even at the key cap");
    assert_eq!(limiter.tracked_keys_count(), 1);
}

#[test]
fn adaptive_concurrency_upstream_scope_shares_limit_across_proxies() {
    // Two distinct proxies sharing one upstream share a single upstream-scoped
    // limit for a given backend target.
    let proxy_a: Proxy = serde_json::from_value(json!({
        "id": "proxy-a",
        "namespace": "default",
        "upstream_id": "up-1",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("proxy a should deserialize");
    let proxy_b: Proxy = serde_json::from_value(json!({
        "id": "proxy-b",
        "namespace": "default",
        "upstream_id": "up-1",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("proxy b should deserialize");
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Upstream,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit: 1,
        max_limit: 1,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    });
    let tgt = target("backend.local", 8080);

    let first = limiter
        .try_acquire(&proxy_a, Some(&tgt), Arc::clone(&config))
        .expect("first admitted under the shared upstream scope");
    // Same upstream + same target via a different proxy resolves to the same key,
    // so it hits the shared limit and is rejected.
    let second = limiter.try_acquire(&proxy_b, Some(&tgt), Arc::clone(&config));
    assert!(
        second.is_err(),
        "a second proxy sharing the upstream must hit the shared limit"
    );
    // Exactly one tracked key — shared across both proxies, not one per proxy.
    assert_eq!(limiter.tracked_keys_count(), 1);

    drop(first);
}

#[test]
fn adaptive_concurrency_rejects_every_unknown_policy_key() {
    for unknown in [
        "key_byy",
        "max_tracked_key",
        "min_limt",
        "initial_limt",
        "max_limt",
        "min_sample",
        "baseline_window_sample",
        "target_latency_multipler",
        "decrease_raio",
        "increase_setp",
        "shadow_mod",
        "expose_header",
    ] {
        let mut config = serde_json::Map::new();
        config.insert(unknown.to_string(), json!(1));
        let error = AdaptiveConcurrency::new(
            &serde_json::Value::Object(config),
            PluginHttpClient::default(),
        )
        .err()
        .expect("unknown adaptive policy key must be rejected");
        assert!(
            error.contains(unknown),
            "unexpected validation error: {error}"
        );
        assert!(
            error.contains("unknown configuration key(s)"),
            "unexpected validation error: {error}"
        );
    }
}

#[test]
fn adaptive_concurrency_old_cohort_cannot_undo_failure_decrease() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit: 100,
        max_limit: 100,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.8,
        increase_step: 10,
        shadow_mode: false,
        expose_headers: false,
    });
    let mut old_cohort = Vec::new();
    for _ in 0..100 {
        old_cohort.push(
            limiter
                .try_acquire(&proxy, None, Arc::clone(&config))
                .expect("the initial cohort should fill the limit"),
        );
    }

    // A healthy completion ordered before the failure may observe saturation,
    // but cannot grow past max_limit. The following failure is the backoff
    // linearization point for every still-live member of this cohort.
    old_cohort[0].record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });
    old_cohort[1].record_backend_outcome(BackendAdmissionOutcome {
        response_status: 503,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });
    for permit in &old_cohort[2..12] {
        permit.record_backend_outcome(BackendAdmissionOutcome {
            response_status: 200,
            connection_error: false,
            error_class: None,
            backend_elapsed: Duration::from_millis(1),
        });
    }

    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("cohort state should exist");
    assert_eq!(snapshot.limit, 80);

    drop(old_cohort);
    let mut recovery_cohort = Vec::new();
    for _ in 0..80 {
        recovery_cohort.push(
            limiter
                .try_acquire(&proxy, None, Arc::clone(&config))
                .expect("the reduced limit should admit a new cohort"),
        );
    }
    recovery_cohort[0].record_backend_outcome(BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });
    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("recovery state should exist");
    assert_eq!(snapshot.limit, 90);
}

#[test]
fn adaptive_concurrency_incremental_reload_keeps_streaming_permit_accounted() {
    let config = cache_config(
        "proxy",
        json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1}),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let held = expect_admitted(acquire_from_cache(&cache, &config));
    held.record_backend_outcome_holding(BackendAdmissionOutcome {
        response_status: 101,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });

    let mut reloaded = config.clone();
    reloaded.proxies[0].name = Some("unrelated proxy rename".to_string());
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("unrelated proxy reload should rebuild the plugin list");

    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(held);
    let released = expect_admitted(acquire_from_cache(&cache, &reloaded));
    drop(released);
}

#[test]
fn adaptive_concurrency_global_rebuild_keeps_old_session_accounted() {
    let config = cache_config(
        "global",
        json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1}),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let held = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "logging-1",
            "namespace": "default",
            "plugin_name": "stdout_logging",
            "scope": "global",
            "enabled": true,
            "config": {}
        }))
        .expect("sibling global plugin should deserialize"),
    );
    cache
        .apply_delta(&reloaded, &HashSet::new(), &[], true)
        .expect("global plugin generation should rebuild");

    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(held);
    let released = expect_admitted(acquire_from_cache(&cache, &reloaded));
    drop(released);
}

#[tokio::test]
async fn adaptive_concurrency_global_route_refresh_preserves_unrelated_global_state() {
    let mut config = cache_config(
        "global",
        json!({
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2,
            "shadow_mode": true
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "rate-limit-1",
            "namespace": "default",
            "plugin_name": "rate_limiting",
            "scope": "global",
            "enabled": true,
            "config": {
                "limit_by": "ip",
                "limits": [{
                    "scope": "default",
                    "window_seconds": 60,
                    "max_requests": 1
                }]
            }
        }))
        .expect("rate limiting config should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let original_rate_limiter = cache
        .get_plugins("default", "proxy-1")
        .iter()
        .find(|plugin| plugin.name() == "rate_limiting")
        .cloned()
        .expect("global rate limiter should be cached");
    let mut original_request =
        RequestContext::new("192.0.2.20".to_string(), "GET".to_string(), "/".to_string());
    assert!(matches!(
        original_rate_limiter
            .on_request_received(&mut original_request)
            .await,
        PluginResult::Continue
    ));
    let held = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.proxies[0].backend_host = "replacement.local".to_string();
    cache
        .apply_delta(&reloaded, &HashSet::new(), &[], false)
        .expect("global adaptive route refresh should publish");

    let replacement_rate_limiter = cache
        .get_plugins("default", "proxy-1")
        .iter()
        .find(|plugin| plugin.name() == "rate_limiting")
        .cloned()
        .expect("global rate limiter should remain cached");
    assert!(
        Arc::ptr_eq(&original_rate_limiter, &replacement_rate_limiter),
        "adaptive-only route refresh must preserve unrelated global instances"
    );
    let mut replacement_request =
        RequestContext::new("192.0.2.20".to_string(), "GET".to_string(), "/".to_string());
    assert!(matches!(
        replacement_rate_limiter
            .on_request_received(&mut replacement_request)
            .await,
        PluginResult::Reject {
            status_code: 429,
            ..
        }
    ));
    let replacement_adaptive = expect_admitted(acquire_from_cache(&cache, &reloaded));
    drop(replacement_adaptive);
    drop(held);
}

#[test]
fn adaptive_concurrency_global_route_refresh_skips_unrelated_global_descriptor_preload() {
    let mut config = cache_config("global", json!({}));
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "body-validator-1",
            "namespace": "default",
            "plugin_name": "body_validator",
            "scope": "global",
            "enabled": true,
            "config": {
                "protobuf_descriptor_path": format!(
                    "{}/tests/fixtures/test_validator.bin",
                    env!("CARGO_MANIFEST_DIR")
                ),
                "protobuf_request_type": "test.HelloRequest"
            }
        }))
        .expect("body validator config should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");

    let mut reloaded = config.clone();
    reloaded.proxies[0].backend_host = "replacement.local".to_string();

    assert!(
        !body_validator_descriptor_preload_required_for_test(
            &cache,
            &reloaded,
            &HashSet::new(),
            false,
        ),
        "an adaptive-only global refresh preserves the body validator and must not preload its descriptor"
    );
}

#[test]
fn adaptive_concurrency_compatible_reload_keeps_pinned_old_view_admitted() {
    let config = cache_config(
        "proxy",
        json!({"min_limit": 1, "initial_limit": 2, "max_limit": 2}),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_view = adaptive_plugin_from_cache(&cache);

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["max_limit"] = json!(3);
    cache
        .rebuild(&reloaded)
        .expect("compatible bounds change should publish");

    let old_view_permit = expect_admitted(acquire_from_plugin(&old_view, &config.proxies[0], None));
    let new_view_permit = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(old_view_permit);
    drop(new_view_permit);
}

#[test]
fn adaptive_concurrency_pinned_old_view_uses_replacement_admission_bounds() {
    let config = cache_config(
        "proxy",
        json!({
            "min_limit": 10,
            "initial_limit": 10,
            "max_limit": 10,
            "shadow_mode": true
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_view = adaptive_plugin_from_cache(&cache);

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config = json!({
        "min_limit": 1,
        "initial_limit": 1,
        "max_limit": 1,
        "shadow_mode": false
    });
    cache
        .rebuild(&reloaded)
        .expect("compatible emergency limit decrease should publish");

    let held = expect_admitted(acquire_from_plugin(&old_view, &config.proxies[0], None));
    assert_rejected(acquire_from_plugin(&old_view, &config.proxies[0], None));
    drop(held);
}

#[test]
fn adaptive_concurrency_pinned_old_view_uses_replacement_header_policy() {
    let config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1,
            "expose_headers": true
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_view = adaptive_plugin_from_cache(&cache);

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["expose_headers"] = json!(false);
    cache
        .rebuild(&reloaded)
        .expect("compatible header policy change should publish");

    let held = expect_admitted(acquire_from_plugin(&old_view, &config.proxies[0], None));
    match acquire_from_plugin(&old_view, &config.proxies[0], None) {
        BackendAdmissionDecision::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 503);
            assert!(
                !headers.contains_key("x-adaptive-concurrency-limit"),
                "the replacement policy disabled adaptive limit headers"
            );
            assert!(
                !headers.contains_key("x-adaptive-concurrency-inflight"),
                "the replacement policy disabled adaptive in-flight headers"
            );
        }
        _ => panic!("the pinned old view should enforce the replacement limit"),
    }
    drop(held);
}

#[test]
fn adaptive_concurrency_scoped_detach_and_reattach_starts_fresh_state() {
    for scope in ["proxy", "proxy_group"] {
        let config = cache_config(
            scope,
            json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1}),
        );
        let cache = PluginCache::new(&config).expect("initial cache should build");
        let detached_generation = expect_admitted(acquire_from_cache(&cache, &config));

        let mut detached = config.clone();
        detached.proxies[0].plugins.clear();
        cache
            .apply_delta(
                &detached,
                &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
                &[],
                false,
            )
            .expect("last scoped association should detach");
        assert!(
            cache
                .get_plugins("default", "proxy-1")
                .iter()
                .all(|plugin| plugin.name() != "adaptive_concurrency"),
            "{scope} policy should be absent after its last association is removed"
        );

        cache
            .apply_delta(
                &config,
                &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
                &[],
                false,
            )
            .expect("scoped policy should reattach");
        let fresh_generation = expect_admitted(acquire_from_cache(&cache, &config));
        drop(fresh_generation);
        drop(detached_generation);
    }
}

#[test]
fn adaptive_concurrency_structural_config_change_does_not_wait_for_old_permits() {
    let config = cache_config(
        "proxy",
        json!({
            "key_by": "proxy_target",
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2,
            "shadow_mode": true,
            "expose_headers": true
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_view = adaptive_plugin_from_cache(&cache);
    let held = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["key_by"] = json!("backend_target");
    cache
        .rebuild(&reloaded)
        .expect("valid key-space change should publish");

    // The replacement has an independent tracking space. A long-lived permit
    // from the retired space must not pin the structural handoff.
    let new_generation = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_generation_handoff_rejected_without_headers(acquire_from_plugin(
        &old_view,
        &config.proxies[0],
        None,
    ));
    drop(new_generation);
    drop(held);
    drop(old_view);
}

#[test]
fn adaptive_concurrency_lower_key_cap_uses_independent_tracking_space() {
    let config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 2,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_view = adaptive_plugin_from_cache(&cache);
    let retired_permit = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["max_tracked_keys"] = json!(1);
    cache
        .rebuild(&reloaded)
        .expect("lower key cap should publish an independent tracking space");

    let replacement = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_plugin(&old_view, &config.proxies[0], None));
    drop(replacement);
    drop(retired_permit);
}

#[test]
fn adaptive_concurrency_replacement_uses_its_own_target_headers() {
    let config = cache_config(
        "proxy",
        json!({
            "key_by": "proxy_target",
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 100,
            "expose_headers": true
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let held = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["key_by"] = json!("backend_target");
    cache
        .rebuild(&reloaded)
        .expect("structural key-space change should publish");

    let replacement_permit = expect_admitted(acquire_from_cache(&cache, &reloaded));
    match acquire_from_cache(&cache, &reloaded) {
        BackendAdmissionDecision::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 503);
            assert_eq!(
                headers
                    .get("x-adaptive-concurrency-limit")
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(
                headers
                    .get("x-adaptive-concurrency-inflight")
                    .map(String::as_str),
                Some("1")
            );
        }
        _ => panic!("a genuine per-target limit rejection should expose target headers"),
    }
    drop(replacement_permit);
    drop(held);
}

#[test]
fn adaptive_concurrency_overlapping_structural_reloads_remain_independent() {
    let config = cache_config(
        "proxy",
        json!({
            "key_by": "proxy_target",
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let oldest_view = adaptive_plugin_from_cache(&cache);
    let retired_permit = expect_admitted(acquire_from_cache(&cache, &config));

    let mut first_reload = config.clone();
    first_reload.plugin_configs[0].config["key_by"] = json!("backend_target");
    cache
        .rebuild(&first_reload)
        .expect("first structural generation should publish");
    let middle_view = adaptive_plugin_from_cache(&cache);
    let middle_permit = expect_admitted(acquire_from_cache(&cache, &first_reload));

    let mut newest_reload = first_reload.clone();
    newest_reload.plugin_configs[0].config["key_by"] = json!("upstream_target");
    cache
        .rebuild(&newest_reload)
        .expect("overlapping structural generation should publish");
    let newest_permit = expect_admitted(acquire_from_cache(&cache, &newest_reload));
    assert_rejected(acquire_from_plugin(&oldest_view, &config.proxies[0], None));
    assert_rejected(acquire_from_plugin(
        &middle_view,
        &first_reload.proxies[0],
        None,
    ));
    assert_rejected(acquire_from_cache(&cache, &newest_reload));
    drop(newest_permit);
    drop(middle_permit);
    drop(retired_permit);
}

#[test]
fn adaptive_concurrency_direct_target_reload_reclaims_retired_key_capacity() {
    let config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let retired_permit = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.proxies[0].backend_host = "replacement.local".to_string();
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("direct target change should publish");

    let held = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(held);
    drop(retired_permit);
}

#[test]
fn adaptive_concurrency_upstream_target_reload_reclaims_retired_key_capacity() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1,
            "expose_headers": true
        }),
    );
    config.proxies[0].upstream_id = Some("upstream-1".to_string());
    config.upstreams.push(
        serde_json::from_value(json!({
            "id": "upstream-1",
            "namespace": "default",
            "targets": [{"host": "first.local", "port": 8080}]
        }))
        .expect("upstream should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let first_target = config.upstreams[0].targets[0].clone();
    let plugin = adaptive_plugin_from_cache(&cache);
    let retired_permit = expect_admitted(acquire_from_plugin(
        &plugin,
        &config.proxies[0],
        Some(&first_target),
    ));

    let mut reloaded = config.clone();
    reloaded.upstreams[0].targets[0].host = "replacement.local".to_string();
    cache
        .apply_delta(&reloaded, &HashSet::new(), &[], false)
        .expect("upstream-only target change should rebuild the adaptive policy");

    let replacement_target = &reloaded.upstreams[0].targets[0];
    let replacement_plugin = adaptive_plugin_from_cache(&cache);
    let held = expect_admitted(acquire_from_plugin(
        &replacement_plugin,
        &reloaded.proxies[0],
        Some(replacement_target),
    ));
    match acquire_from_plugin(
        &replacement_plugin,
        &reloaded.proxies[0],
        Some(replacement_target),
    ) {
        BackendAdmissionDecision::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 503);
            assert_eq!(
                headers
                    .get("x-adaptive-concurrency-limit")
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(
                headers
                    .get("x-adaptive-concurrency-inflight")
                    .map(String::as_str),
                Some("1")
            );
        }
        _ => panic!("replacement target should enforce its independent limit"),
    }
    drop(held);
    drop(retired_permit);
}

#[test]
fn adaptive_concurrency_configured_upstream_scale_out_keeps_old_permit_active() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 2,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    config.proxies[0].upstream_id = Some("upstream-1".to_string());
    config.upstreams.push(
        serde_json::from_value(json!({
            "id": "upstream-1",
            "namespace": "default",
            "targets": [{"host": "first.local", "port": 8080}]
        }))
        .expect("upstream should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let first_target = config.upstreams[0].targets[0].clone();
    let held_old_target = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &config.proxies[0],
        Some(&first_target),
    ));

    let mut reloaded = config.clone();
    reloaded.upstreams[0]
        .targets
        .push(target("second.local", 8080));
    cache
        .apply_delta(&reloaded, &HashSet::new(), &[], false)
        .expect("configured upstream scale-out should publish");

    let added_target = &reloaded.upstreams[0].targets[1];
    let added_target_permit = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &reloaded.proxies[0],
        Some(added_target),
    ));
    drop(added_target_permit);
    drop(held_old_target);
}

#[test]
fn adaptive_concurrency_proxy_group_association_growth_keeps_old_permit_active() {
    let config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": [
            {
                "id": "proxy-1",
                "namespace": "default",
                "listen_path": "/one",
                "backend_host": "first.local",
                "backend_port": 8080,
                "plugins": [{"plugin_config_id": "adaptive-1"}]
            },
            {
                "id": "proxy-2",
                "namespace": "default",
                "listen_path": "/two",
                "backend_host": "second.local",
                "backend_port": 8080,
                "plugins": []
            }
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "adaptive-1",
            "namespace": "default",
            "plugin_name": "adaptive_concurrency",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "max_tracked_keys": 2,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }
        }]
    }))
    .expect("proxy-group scale-out config should deserialize");
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let held_old_target = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_for_proxy(&cache, "proxy-1"),
        &config.proxies[0],
        None,
    ));

    let mut reloaded = config.clone();
    reloaded.proxies[1].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "adaptive-1"}))
            .expect("proxy-group association should deserialize"),
    );
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-2")]),
            &[],
            false,
        )
        .expect("proxy-group association scale-out should publish");

    let added_target_permit = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_for_proxy(&cache, "proxy-2"),
        &reloaded.proxies[1],
        None,
    ));
    drop(added_target_permit);
    drop(held_old_target);
}

#[test]
fn adaptive_concurrency_upstream_port_scope_change_resets_key_space() {
    let mut config = cache_config(
        "proxy",
        json!({
            "key_by": "backend_target",
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2,
            "shadow_mode": true,
            "expose_headers": true
        }),
    );
    config.proxies[0].upstream_id = Some("upstream-1".to_string());
    config.proxies[0].backend_port = 8080;
    config.upstreams.push(
        serde_json::from_value(json!({
            "id": "upstream-1",
            "namespace": "default",
            "targets": [
                {"host": "first.local", "port": 8080},
                {"host": "second.local", "port": 9090}
            ],
            "port_overrides": {
                "8080": {"connect_timeout_ms": 100},
                "9090": {"connect_timeout_ms": 100}
            }
        }))
        .expect("multi-port upstream should deserialize"),
    );
    config.resolve_dispatch_port_overrides();
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let retired_view = adaptive_plugin_from_cache(&cache);
    let first_target = config.upstreams[0].targets[0].clone();
    let held = expect_admitted(acquire_from_plugin(
        &retired_view,
        &config.proxies[0],
        Some(&first_target),
    ));

    let mut reloaded = config.clone();
    reloaded.proxies[0].backend_port = 9090;
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("effective upstream port lane change should publish");

    let second_target = &reloaded.upstreams[0].targets[1];
    assert_generation_handoff_rejected_without_headers(acquire_from_plugin(
        &retired_view,
        &config.proxies[0],
        Some(&first_target),
    ));
    let replacement_view = adaptive_plugin_from_cache(&cache);
    let first_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &reloaded.proxies[0],
        Some(second_target),
    ));
    let second_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &reloaded.proxies[0],
        Some(second_target),
    ));
    let shadow_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &reloaded.proxies[0],
        Some(second_target),
    ));
    drop(shadow_replacement);
    drop(first_replacement);
    drop(second_replacement);
    drop(held);
}

#[test]
fn adaptive_concurrency_global_inventory_excludes_scoped_overrides() {
    let config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": [
            {
                "id": "proxy-1",
                "namespace": "default",
                "listen_path": "/one",
                "backend_host": "one.local",
                "backend_port": 8080,
                "plugins": []
            },
            {
                "id": "proxy-2",
                "namespace": "default",
                "listen_path": "/two",
                "backend_host": "two.local",
                "backend_port": 8080,
                "plugins": []
            }
        ],
        "consumers": [],
        "upstreams": [],
        "plugin_configs": [{
            "id": "adaptive-global",
            "namespace": "default",
            "plugin_name": "adaptive_concurrency",
            "scope": "global",
            "enabled": true,
            "config": {
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }
        }]
    }))
    .expect("two-proxy global config should deserialize");
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let proxy_two_plugin = adaptive_plugin_for_proxy(&cache, "proxy-2");
    drop(expect_admitted(acquire_from_plugin(
        &proxy_two_plugin,
        &config.proxies[1],
        None,
    )));

    let mut reloaded = config.clone();
    reloaded.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "adaptive-proxy-two",
            "namespace": "default",
            "plugin_name": "adaptive_concurrency",
            "scope": "proxy",
            "proxy_id": "proxy-2",
            "enabled": true,
            "config": {
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }
        }))
        .expect("scoped override should deserialize"),
    );
    reloaded.proxies[1].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "adaptive-proxy-two"}))
            .expect("scoped association should deserialize"),
    );
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-2")]),
            &[],
            false,
        )
        .expect("scoped adaptive override should publish");

    let proxy_one_plugin = adaptive_plugin_for_proxy(&cache, "proxy-1");
    let held = expect_admitted(acquire_from_plugin(
        &proxy_one_plugin,
        &reloaded.proxies[0],
        None,
    ));
    assert_rejected(acquire_from_plugin(
        &proxy_one_plugin,
        &reloaded.proxies[0],
        None,
    ));
    drop(held);
}

#[test]
fn adaptive_concurrency_route_override_change_resets_target_key_space() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-dispatch-1",
            "namespace": "default",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "first-override.local",
                        "backend_port": 8080
                    }
                }]
            }
        }))
        .expect("route dispatch config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-dispatch-1"}))
            .expect("route dispatch association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let plugin = adaptive_plugin_from_cache(&cache);
    let mut first_effective_proxy = config.proxies[0].clone();
    first_effective_proxy.backend_host = "first-override.local".to_string();
    drop(expect_admitted(acquire_from_plugin(
        &plugin,
        &first_effective_proxy,
        None,
    )));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].config["rules"][0]["destination"]["backend_host"] =
        json!("replacement-override.local");
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("route override change should publish");

    let replacement_plugin = adaptive_plugin_from_cache(&cache);
    let mut replacement_effective_proxy = reloaded.proxies[0].clone();
    replacement_effective_proxy.backend_host = "replacement-override.local".to_string();
    let held = expect_admitted(acquire_from_plugin(
        &replacement_plugin,
        &replacement_effective_proxy,
        None,
    ));
    assert_rejected(acquire_from_plugin(
        &replacement_plugin,
        &replacement_effective_proxy,
        None,
    ));
    drop(held);
}

/// Issue #7387 review round 2 (sol F3 = dsf F1): a `mesh_route_dispatch`
/// config that carries only `weighted_splits` (no `rules` key) still makes
/// each leg a route-override destination, so replacing a leg's target resets
/// the tracked key space instead of leaving the new target untracked.
#[test]
fn adaptive_concurrency_weighted_leg_without_rules_resets_on_target_change() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    config.proxies[0].upstream_id = Some("split".to_string());
    for (id, host) in [("split", "split.local"), ("leg", "first-leg.local")] {
        config.upstreams.push(
            serde_json::from_value(json!({
                "id": id,
                "namespace": "default",
                "targets": [{"host": host, "port": 8080}]
            }))
            .expect("upstream should deserialize"),
        );
    }
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-dispatch-1",
            "namespace": "default",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "weighted_splits": [{
                    "upstream_id": "split",
                    "legs": [{"upstream_id": "leg", "weight": 1}]
                }]
            }
        }))
        .expect("route dispatch config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-dispatch-1"}))
            .expect("route dispatch association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut leg_proxy = config.proxies[0].clone();
    leg_proxy.upstream_id = Some("leg".to_string());
    let first_target = config.upstreams[1].targets[0].clone();
    drop(expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &leg_proxy,
        Some(&first_target),
    )));

    let mut reloaded = config.clone();
    reloaded.upstreams[1].targets[0].host = "replacement-leg.local".to_string();
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("leg target change should publish");

    let replacement_plugin = adaptive_plugin_from_cache(&cache);
    let mut replacement_proxy = reloaded.proxies[0].clone();
    replacement_proxy.upstream_id = Some("leg".to_string());
    let replacement_target = reloaded.upstreams[1].targets[0].clone();
    let held = expect_admitted(acquire_from_plugin(
        &replacement_plugin,
        &replacement_proxy,
        Some(&replacement_target),
    ));
    assert_rejected(acquire_from_plugin(
        &replacement_plugin,
        &replacement_proxy,
        Some(&replacement_target),
    ));
    drop(held);
}

#[test]
fn adaptive_concurrency_unchanged_upstream_subset_stays_compatible() {
    let mut config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2
        }),
    );
    config.proxies[0].upstream_id = Some("shared-upstream".to_string());
    config.proxies[0].upstream_subset = Some("blue".to_string());
    config.upstreams.push(
        serde_json::from_value(json!({
            "id": "shared-upstream",
            "namespace": "default",
            "targets": [
                {
                    "host": "blue.local",
                    "port": 8080,
                    "tags": {"version": "blue"}
                },
                {
                    "host": "green.local",
                    "port": 8080,
                    "tags": {"version": "green"}
                }
            ],
            "subsets": [
                {"name": "blue", "labels": {"version": "blue"}},
                {"name": "green", "labels": {"version": "green"}}
            ]
        }))
        .expect("shared upstream should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let blue_target = config.upstreams[0].targets[0].clone();
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &config.proxies[0],
        Some(&blue_target),
    ));

    let mut reloaded = config.clone();
    reloaded.upstreams[0].targets[1].host = "replacement-green.local".to_string();
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("unchanged subset reload should publish");

    let second = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &reloaded.proxies[0],
        Some(&blue_target),
    ));
    drop(second);
    drop(held);
}

#[test]
fn adaptive_concurrency_route_non_destination_change_stays_compatible() {
    let mut config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-dispatch-1",
            "namespace": "default",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "override.local",
                        "backend_port": 8080
                    }
                }]
            }
        }))
        .expect("route dispatch config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-dispatch-1"}))
            .expect("route dispatch association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut effective_proxy = config.proxies[0].clone();
    effective_proxy.backend_host = "override.local".to_string();
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_proxy,
        None,
    ));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].config["rules"][0]["rewrite"] = json!({"uri": "/rewritten"});
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("non-destination route edit should publish");

    let second = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_proxy,
        None,
    ));
    drop(second);
    drop(held);
}

#[test]
fn adaptive_concurrency_mesh_direct_host_normalization_stays_compatible() {
    let mut config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-dispatch-1",
            "namespace": "default",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "override.local",
                        "backend_port": 8080
                    }
                }]
            }
        }))
        .expect("route dispatch config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-dispatch-1"}))
            .expect("route dispatch association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut effective_proxy = config.proxies[0].clone();
    effective_proxy.backend_host = "override.local".to_string();
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_proxy,
        None,
    ));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].config["rules"][0]["destination"]["backend_host"] =
        json!("  OVERRIDE.Local  ");
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("normalized-equivalent direct host reload should publish");

    let replacement = adaptive_plugin_from_cache(&cache);
    let second = expect_admitted(acquire_from_plugin(&replacement, &effective_proxy, None));
    assert_rejected(acquire_from_plugin(&replacement, &effective_proxy, None));
    drop(second);
    drop(held);
}

#[test]
fn adaptive_concurrency_mesh_direct_tls_identity_change_resets_key_space() {
    let mut config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 2,
            "max_limit": 2,
            "shadow_mode": true,
            "expose_headers": true
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-dispatch-1",
            "namespace": "default",
            "plugin_name": "mesh_route_dispatch",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {
                        "backend_host": "override.local",
                        "backend_port": 443,
                        "backend_tls": {"sni": "FIRST.Route.Local"}
                    }
                }]
            }
        }))
        .expect("route dispatch config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-dispatch-1"}))
            .expect("route dispatch association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut effective_proxy = config.proxies[0].clone();
    effective_proxy.backend_host = "override.local".to_string();
    effective_proxy.backend_port = 443;
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_proxy,
        None,
    ));

    let mut normalized_equivalent = config.clone();
    normalized_equivalent.plugin_configs[1].config["rules"][0]["destination"]["backend_tls"]["sni"] =
        json!("first.route.local");
    cache
        .apply_delta(
            &normalized_equivalent,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("normalized-equivalent TLS identity should publish");
    drop(expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_proxy,
        None,
    )));
    let retired_view = adaptive_plugin_from_cache(&cache);

    let mut replacement = normalized_equivalent.clone();
    replacement.plugin_configs[1].config["rules"][0]["destination"]["backend_tls"]["sni"] =
        json!("second.route.local");
    cache
        .apply_delta(
            &replacement,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("changed TLS identity should publish");
    assert_generation_handoff_rejected_without_headers(acquire_from_plugin(
        &retired_view,
        &effective_proxy,
        None,
    ));
    let replacement_view = adaptive_plugin_from_cache(&cache);
    let first_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &effective_proxy,
        None,
    ));
    let second_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &effective_proxy,
        None,
    ));
    let shadow_replacement = expect_admitted(acquire_from_plugin(
        &replacement_view,
        &effective_proxy,
        None,
    ));
    drop(shadow_replacement);
    drop(first_replacement);
    drop(second_replacement);
    drop(held);
}

#[test]
fn adaptive_concurrency_ai_and_mcp_non_destination_changes_stay_compatible() {
    for (plugin_name, route_config, host, port) in [
        (
            "ai_stream_router",
            json!({
                "providers": [{
                    "name": "test",
                    "provider_type": "openai",
                    "endpoint": "https://ai.example/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }]
            }),
            "ai.example",
            443,
        ),
        (
            "mcp_gateway",
            json!({
                "mode": "transparent_proxy",
                "endpoint": {"path": "/mcp"},
                "servers": {
                    "tools": {
                        "upstream_url": "http://mcp.example:8081/mcp",
                        "namespace": "tools"
                    }
                }
            }),
            "mcp.example",
            8081,
        ),
    ] {
        let mut config = cache_config(
            "proxy",
            json!({
                "min_limit": 1,
                "initial_limit": 2,
                "max_limit": 2
            }),
        );
        config.plugin_configs.push(
            serde_json::from_value(json!({
                "id": "route-override-1",
                "namespace": "default",
                "plugin_name": plugin_name,
                "scope": "proxy_group",
                "enabled": true,
                "config": route_config
            }))
            .expect("route override config should deserialize"),
        );
        config.proxies[0].plugins.push(
            serde_json::from_value(json!({"plugin_config_id": "route-override-1"}))
                .expect("route override association should deserialize"),
        );
        let cache = PluginCache::new(&config).expect("initial cache should build");
        let mut effective_proxy = config.proxies[0].clone();
        effective_proxy.backend_host = host.to_string();
        effective_proxy.backend_port = port;
        let held = expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_proxy,
            None,
        ));

        let mut reloaded = config.clone();
        match plugin_name {
            "ai_stream_router" => {
                reloaded.plugin_configs[1].config["inject_usage_options"] = json!(false);
            }
            "mcp_gateway" => {
                reloaded.plugin_configs[1].config["observability"] =
                    json!({"emit_metadata": false});
            }
            _ => unreachable!("test cases cover only route-override plugins"),
        }
        cache
            .apply_delta(
                &reloaded,
                &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
                &[],
                false,
            )
            .unwrap_or_else(|error| {
                panic!("{plugin_name} non-destination edit should publish: {error}")
            });

        let second = expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_proxy,
            None,
        ));
        drop(second);
        drop(held);
    }
}

fn ai_federation_route_config(
    adaptive_config: serde_json::Value,
    federation_config: serde_json::Value,
) -> GatewayConfig {
    ai_federation_scoped_route_config("proxy", "proxy_group", adaptive_config, federation_config)
}

/// `adaptive_scope` is `proxy` or `global`; `federation_scope` is
/// `proxy_group` (attached to `proxy-1`) or `global`.
fn ai_federation_scoped_route_config(
    adaptive_scope: &str,
    federation_scope: &str,
    adaptive_config: serde_json::Value,
    federation_config: serde_json::Value,
) -> GatewayConfig {
    let mut config = cache_config(adaptive_scope, adaptive_config);
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "federation-1",
            "namespace": "default",
            "plugin_name": "ai_federation",
            "scope": federation_scope,
            "enabled": true,
            "config": federation_config
        }))
        .expect("ai_federation config should deserialize"),
    );
    if federation_scope != "global" {
        config.proxies[0].plugins.push(
            serde_json::from_value(json!({"plugin_config_id": "federation-1"}))
                .expect("ai_federation association should deserialize"),
        );
    }
    config
}

fn effective_route_proxy(config: &GatewayConfig, host: &str, port: u16) -> Proxy {
    let mut proxy = config.proxies[0].clone();
    proxy.backend_host = host.to_string();
    proxy.backend_port = port;
    proxy
}

#[test]
fn adaptive_concurrency_ai_federation_streaming_destination_change_resets_key_space() {
    // Each case moves the one destination a claimed stream would commit
    // through `route_override_*`, via a different ai_federation endpoint
    // input: an explicit `base_url` host or port, the provider-type default
    // endpoint, and the Azure resource that names the endpoint host.
    for (case, provider, replacement_provider, first, replacement) in [
        (
            "base_url host",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://first-ai.example/v1/chat/completions"
            }),
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://replacement-ai.example/v1/chat/completions"
            }),
            ("first-ai.example", 443),
            ("replacement-ai.example", 443),
        ),
        (
            "base_url port",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://ai.example:8443/v1/chat/completions"
            }),
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://ai.example:9443/v1/chat/completions"
            }),
            ("ai.example", 8443),
            ("ai.example", 9443),
        ),
        (
            "provider-type default endpoint",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test"
            }),
            json!({
                "name": "primary",
                "provider_type": "mistral",
                "api_key": "sk-test"
            }),
            ("api.openai.com", 443),
            ("api.mistral.ai", 443),
        ),
        (
            "azure resource",
            json!({
                "name": "primary",
                "provider_type": "azure_openai",
                "api_key": "azure-test",
                "azure_resource": "first",
                "azure_deployment": "gpt"
            }),
            json!({
                "name": "primary",
                "provider_type": "azure_openai",
                "api_key": "azure-test",
                "azure_resource": "replacement",
                "azure_deployment": "gpt"
            }),
            ("first.openai.azure.com", 443),
            ("replacement.openai.azure.com", 443),
        ),
        (
            // The constructor reads `aws_region` with the empty-as-absent rule,
            // so this provider is accepted and streams to its `base_url` host.
            // The plan must resolve it the same way, or both destinations
            // vanish from the route keys and the move goes unnoticed
            // (issue #7018).
            "empty aws_region on a non-AWS provider",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "aws_region": "",
                "base_url": "https://first-ai.example/v1/chat/completions"
            }),
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "aws_region": "",
                "base_url": "https://replacement-ai.example/v1/chat/completions"
            }),
            ("first-ai.example", 443),
            ("replacement-ai.example", 443),
        ),
        (
            "ipv6 base_url host",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://[2606:4700:4700::1111]/v1/chat/completions"
            }),
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://[2606:4700:4700::1001]/v1/chat/completions"
            }),
            ("2606:4700:4700::1111", 443),
            ("2606:4700:4700::1001", 443),
        ),
        (
            // IDNA hosts are keyed by their ASCII (punycode) dial form.
            "idna base_url host",
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://bücher.example/v1/chat/completions"
            }),
            json!({
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://café.example/v1/chat/completions"
            }),
            ("xn--bcher-kva.example", 443),
            ("xn--caf-dma.example", 443),
        ),
    ] {
        let config = ai_federation_route_config(
            json!({
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }),
            json!({"providers": [provider], "streaming": {"enabled": true}}),
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{case}: initial cache should build: {error}"));
        drop(expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_route_proxy(&config, first.0, first.1),
            None,
        )));

        let mut reloaded = config.clone();
        reloaded.plugin_configs[1].config["providers"][0] = replacement_provider;
        cache
            .apply_delta(
                &reloaded,
                &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
                &[],
                false,
            )
            .unwrap_or_else(|error| panic!("{case}: destination change should publish: {error}"));

        let replacement_plugin = adaptive_plugin_from_cache(&cache);
        let replacement_proxy = effective_route_proxy(&reloaded, replacement.0, replacement.1);
        let held = match acquire_from_plugin(&replacement_plugin, &replacement_proxy, None) {
            BackendAdmissionDecision::Admit(permit) => permit,
            _ => panic!("{case}: the replacement destination must start a fresh tracking space"),
        };
        assert_rejected(acquire_from_plugin(
            &replacement_plugin,
            &replacement_proxy,
            None,
        ));
        drop(held);
    }
}

#[test]
fn adaptive_concurrency_ai_federation_multimodal_mode_change_resets_key_space() {
    // Same destination set before and after: only which provider may take a
    // multimodal stream changes. Image streams first fall through `reject` on
    // the primary to the fallback; once the primary translates, they commit to
    // the primary instead.
    let provider = |name: &str, priority: u64, host: &str, mode: &str| {
        json!({
            "name": name,
            "provider_type": "openai",
            "api_key": "sk-test",
            "priority": priority,
            "base_url": format!("https://{host}/v1/chat/completions"),
            "multimodal_mode": mode
        })
    };
    let config = ai_federation_route_config(
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
        json!({
            "providers": [
                provider("primary", 1, "primary-ai.example", "reject"),
                provider("fallback", 2, "fallback-ai.example", "translate")
            ],
            "streaming": {"enabled": true}
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    drop(expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &effective_route_proxy(&config, "fallback-ai.example", 443),
        None,
    )));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].config["providers"][0]["multimodal_mode"] = json!("translate");
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("multimodal policy change should publish");

    let replacement_plugin = adaptive_plugin_from_cache(&cache);
    let primary = effective_route_proxy(&reloaded, "primary-ai.example", 443);
    let held = expect_admitted(acquire_from_plugin(&replacement_plugin, &primary, None));
    assert_rejected(acquire_from_plugin(&replacement_plugin, &primary, None));
    drop(held);
}

#[test]
fn adaptive_concurrency_route_override_trigger_change_resets_key_space() {
    // The destination set is the same before and after: only which requests
    // the federation claims changes. Streaming POSTs first miss a GET-only
    // trigger and reach the proxy backend; once the trigger admits POST, they
    // commit to the provider instead.
    let mut config = ai_federation_route_config(
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
        json!({
            "providers": [{
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://ai.example/v1/chat/completions"
            }],
            "streaming": {"enabled": true}
        }),
    );
    config.plugin_configs[1].trigger = Some(
        serde_json::from_value(json!({"when": {"match": {"method": ["GET"]}}}))
            .expect("trigger should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    drop(expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &config.proxies[0],
        None,
    )));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].trigger = Some(
        serde_json::from_value(json!({"when": {"match": {"method": ["POST"]}}}))
            .expect("trigger should deserialize"),
    );
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("trigger change should publish");

    let replacement_plugin = adaptive_plugin_from_cache(&cache);
    let provider = effective_route_proxy(&reloaded, "ai.example", 443);
    let held = expect_admitted(acquire_from_plugin(&replacement_plugin, &provider, None));
    assert_rejected(acquire_from_plugin(&replacement_plugin, &provider, None));
    drop(held);
}

#[test]
fn adaptive_concurrency_ai_federation_route_edits_without_stream_destination_stay_compatible() {
    let streaming_openai = json!({
        "providers": [{
            "name": "primary",
            "provider_type": "openai",
            "api_key": "sk-test",
            "base_url": "https://ai.example/v1/chat/completions"
        }],
        "streaming": {"enabled": true}
    });
    for (case, federation_config, edit) in [
        (
            // Buffered federation makes its own plugin-client call and never
            // reaches proxy dispatch, so its endpoint is not a limiter key.
            "buffered base_url",
            json!({
                "providers": [{
                    "name": "primary",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "base_url": "https://first-ai.example/v1/chat/completions"
                }]
            }),
            (
                "/providers/0/base_url",
                json!("https://replacement-ai.example/v1/chat/completions"),
            ),
        ),
        (
            "streaming disabled base_url",
            json!({
                "providers": [{
                    "name": "primary",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "base_url": "https://first-ai.example/v1/chat/completions"
                }],
                "streaming": {"enabled": false}
            }),
            (
                "/providers/0/base_url",
                json!("https://replacement-ai.example/v1/chat/completions"),
            ),
        ),
        (
            "streaming read timeout",
            streaming_openai.clone(),
            ("/providers/0/read_timeout_seconds", json!(120)),
        ),
        (
            "streaming event bound",
            streaming_openai.clone(),
            ("/streaming/max_event_bytes", json!(131_072)),
        ),
        (
            // Health-driven fallback is deliberately outside the route
            // definition: every provider a breaker could fail over to is
            // already a route key (issue #7018).
            "provider circuit_breaker added",
            streaming_openai.clone(),
            (
                "/providers/0/circuit_breaker",
                json!({"failure_threshold": 5, "cooldown_seconds": 30}),
            ),
        ),
        (
            // Only `fallback_enabled` is part of the plan; which statuses
            // trigger fallback is health-driven, like the breaker.
            "fallback status codes",
            streaming_openai.clone(),
            ("/fallback_on_status_codes", json!([429, 503])),
        ),
        (
            "same ipv6 destination spelled differently",
            json!({
                "providers": [{
                    "name": "primary",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "base_url": "https://[2606:4700:4700::1111]/v1/chat/completions"
                }],
                "streaming": {"enabled": true}
            }),
            (
                "/providers/0/base_url",
                json!("https://[2606:4700:4700:0:0:0:0:1111]:443/v1/other/path"),
            ),
        ),
        (
            "same idna destination spelled differently",
            json!({
                "providers": [{
                    "name": "primary",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "base_url": "https://bücher.example/v1/chat/completions"
                }],
                "streaming": {"enabled": true}
            }),
            (
                "/providers/0/base_url",
                json!("https://xn--bcher-kva.example/v1/chat/completions"),
            ),
        ),
        (
            "same destination spelled differently",
            streaming_openai,
            (
                "/providers/0/base_url",
                json!("https://AI.Example:443/v1/other/path"),
            ),
        ),
        (
            // Anthropic can never be committed for a stream, so only the
            // eligible provider is a dispatch destination.
            "streaming-ineligible provider endpoint",
            json!({
                "providers": [
                    {
                        "name": "primary",
                        "provider_type": "openai",
                        "api_key": "sk-test",
                        "base_url": "https://ai.example/v1/chat/completions"
                    },
                    {
                        "name": "claude",
                        "provider_type": "anthropic",
                        "api_key": "sk-ant-test",
                        "base_url": "https://first-claude.example/v1/messages"
                    }
                ],
                "streaming": {"enabled": true}
            }),
            (
                "/providers/1/base_url",
                json!("https://replacement-claude.example/v1/messages"),
            ),
        ),
    ] {
        let config = ai_federation_route_config(
            json!({
                "min_limit": 1,
                "initial_limit": 2,
                "max_limit": 2
            }),
            federation_config,
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{case}: initial cache should build: {error}"));
        let effective_proxy = match case {
            "buffered base_url" | "streaming disabled base_url" => config.proxies[0].clone(),
            "same ipv6 destination spelled differently" => {
                effective_route_proxy(&config, "2606:4700:4700::1111", 443)
            }
            "same idna destination spelled differently" => {
                effective_route_proxy(&config, "xn--bcher-kva.example", 443)
            }
            _ => effective_route_proxy(&config, "ai.example", 443),
        };
        let held = expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_proxy,
            None,
        ));

        let mut reloaded = config.clone();
        let (pointer, value) = edit;
        let (parent, field) = pointer
            .rsplit_once('/')
            .expect("edit pointer should name a field");
        reloaded.plugin_configs[1]
            .config
            .pointer_mut(parent)
            .and_then(serde_json::Value::as_object_mut)
            .unwrap_or_else(|| panic!("{case}: edit parent should exist"))
            .insert(field.to_string(), value);
        cache
            .apply_delta(
                &reloaded,
                &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
                &[],
                false,
            )
            .unwrap_or_else(|error| panic!("{case}: edit should publish: {error}"));

        let replacement = adaptive_plugin_from_cache(&cache);
        let second = match acquire_from_plugin(&replacement, &effective_proxy, None) {
            BackendAdmissionDecision::Admit(permit) => permit,
            _ => panic!("{case}: the shared limiter should still have one slot"),
        };
        match acquire_from_plugin(&replacement, &effective_proxy, None) {
            BackendAdmissionDecision::Reject { status_code, .. } => {
                assert_eq!(status_code, 503, "{case}");
            }
            _ => panic!("{case}: learned state must survive an edit that keeps every destination"),
        }
        drop(second);
        drop(held);
    }
}

fn reload_proxy_1(cache: &PluginCache, reloaded: &GatewayConfig, rebuild_globals: bool) {
    cache
        .apply_delta(
            reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            rebuild_globals,
        )
        .unwrap_or_else(|error| panic!("reload should publish: {error}"));
}

/// A limit-1, one-tracked-key policy: after a reset the replacement space
/// admits exactly one request on `destination`; without one, an untracked
/// destination is admitted past the full key table and the second request
/// gets through too.
fn assert_fresh_tracking_space(cache: &PluginCache, destination: &Proxy, case: &str) {
    let plugin = adaptive_plugin_from_cache(cache);
    let held = match acquire_from_plugin(&plugin, destination, None) {
        BackendAdmissionDecision::Admit(permit) => permit,
        _ => panic!("{case}: the first request must be admitted"),
    };
    match acquire_from_plugin(&plugin, destination, None) {
        BackendAdmissionDecision::Reject { status_code, .. } => {
            assert_eq!(status_code, 503, "{case}");
        }
        _ => panic!("{case}: the reload must start a fresh tracking space"),
    }
    drop(held);
}

#[test]
fn adaptive_concurrency_ai_federation_selection_edits_reset_key_space() {
    // The destination set is identical before and after each edit; only the
    // inputs that choose between destinations change, and the route plan
    // fingerprints every one of them. Streams first commit to the fallback,
    // then the probe moves to the primary, a destination the old space never
    // tracked.
    let provider = |name: &str, priority: u64, host: &str| {
        json!({
            "name": name,
            "provider_type": "openai",
            "api_key": "sk-test",
            "priority": priority,
            "base_url": format!("https://{host}/v1/chat/completions")
        })
    };
    for (case, pointer, value) in [
        ("priority", "/providers/0/priority", json!(3)),
        ("weight", "/providers/0/weight", json!(5)),
        (
            "model patterns",
            "/providers/0/model_patterns",
            json!(["gpt-*"]),
        ),
        ("fallback_enabled", "/fallback_enabled", json!(false)),
        (
            "fail_on_missing_model",
            "/fail_on_missing_model",
            json!(false),
        ),
        (
            "fail_on_no_matching_provider",
            "/fail_on_no_matching_provider",
            json!(false),
        ),
    ] {
        let config = ai_federation_route_config(
            json!({
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }),
            json!({
                "providers": [
                    provider("primary", 1, "primary-ai.example"),
                    provider("fallback", 2, "fallback-ai.example")
                ],
                "streaming": {"enabled": true}
            }),
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{case}: initial cache should build: {error}"));
        drop(expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_route_proxy(&config, "fallback-ai.example", 443),
            None,
        )));

        let mut reloaded = config.clone();
        let (parent, field) = pointer
            .rsplit_once('/')
            .expect("edit pointer should name a field");
        reloaded.plugin_configs[1]
            .config
            .pointer_mut(parent)
            .and_then(serde_json::Value::as_object_mut)
            .unwrap_or_else(|| panic!("{case}: edit parent should exist"))
            .insert(field.to_string(), value);
        reload_proxy_1(&cache, &reloaded, false);

        assert_fresh_tracking_space(
            &cache,
            &effective_route_proxy(&reloaded, "primary-ai.example", 443),
            case,
        );
    }
}

#[test]
fn adaptive_concurrency_ai_federation_streaming_toggle_resets_key_space_each_time() {
    // on -> off: the plugin stops writing route overrides and streams fall
    // back to the proxy backend. off -> on: the provider destination returns.
    // Each transition changes which destination a request dials, so each
    // starts a fresh tracking space.
    let config = ai_federation_route_config(
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
        json!({
            "providers": [{
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": "https://ai.example/v1/chat/completions"
            }],
            "streaming": {"enabled": true}
        }),
    );
    let provider = effective_route_proxy(&config, "ai.example", 443);
    let cache = PluginCache::new(&config).expect("initial cache should build");
    drop(expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &provider,
        None,
    )));

    let mut disabled = config.clone();
    disabled.plugin_configs[1].config["streaming"]["enabled"] = json!(false);
    reload_proxy_1(&cache, &disabled, false);
    assert_fresh_tracking_space(&cache, &disabled.proxies[0], "streaming on -> off");

    let mut reenabled = disabled.clone();
    reenabled.plugin_configs[1].config["streaming"]["enabled"] = json!(true);
    reload_proxy_1(&cache, &reenabled, false);
    assert_fresh_tracking_space(&cache, &provider, "streaming off -> on");
}

#[test]
fn adaptive_concurrency_ai_federation_global_scope_destination_change_resets_key_space() {
    // A global federation config is a route override on every proxy it is
    // effective on, whichever scope the adaptive policy has.
    for (adaptive_scope, federation_scope) in [
        ("proxy", "global"),
        ("global", "global"),
        ("global", "proxy_group"),
    ] {
        let case = format!("adaptive {adaptive_scope}, federation {federation_scope}");
        let federation = |host: &str| {
            json!({
                "providers": [{
                    "name": "primary",
                    "provider_type": "openai",
                    "api_key": "sk-test",
                    "base_url": format!("https://{host}/v1/chat/completions")
                }],
                "streaming": {"enabled": true}
            })
        };
        let config = ai_federation_scoped_route_config(
            adaptive_scope,
            federation_scope,
            json!({
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }),
            federation("first-ai.example"),
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{case}: initial cache should build: {error}"));
        drop(expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &effective_route_proxy(&config, "first-ai.example", 443),
            None,
        )));

        let mut reloaded = config.clone();
        reloaded.plugin_configs[1].config = federation("replacement-ai.example");
        reload_proxy_1(
            &cache,
            &reloaded,
            adaptive_scope == "global" || federation_scope == "global",
        );

        assert_fresh_tracking_space(
            &cache,
            &effective_route_proxy(&reloaded, "replacement-ai.example", 443),
            &case,
        );
    }
}

#[test]
fn adaptive_concurrency_route_override_trigger_change_resets_key_space_for_mcp_and_mesh() {
    // Same contract as the ai_federation trigger case: the destination set is
    // unchanged and only which requests the route plugin rewrites moves.
    for (plugin_name, route_config, host, port) in [
        (
            "mcp_gateway",
            json!({
                "mode": "transparent_proxy",
                "endpoint": {"path": "/mcp"},
                "servers": {
                    "tools": {
                        "upstream_url": "http://mcp.example:8081/mcp",
                        "namespace": "tools"
                    }
                }
            }),
            "mcp.example",
            8081,
        ),
        (
            "mesh_route_dispatch",
            json!({
                "rules": [{
                    "match": {"methods": ["POST"]},
                    "destination": {
                        "backend_host": "override.local",
                        "backend_port": 8080
                    }
                }]
            }),
            "override.local",
            8080,
        ),
    ] {
        let mut config = cache_config(
            "proxy",
            json!({
                "max_tracked_keys": 1,
                "min_limit": 1,
                "initial_limit": 1,
                "max_limit": 1
            }),
        );
        let mut route_plugin: ferrum_edge::config::types::PluginConfig =
            serde_json::from_value(json!({
                "id": "route-override-1",
                "namespace": "default",
                "plugin_name": plugin_name,
                "scope": "proxy_group",
                "enabled": true,
                "config": route_config
            }))
            .expect("route override config should deserialize");
        route_plugin.trigger = Some(
            serde_json::from_value(json!({"when": {"match": {"method": ["GET"]}}}))
                .expect("trigger should deserialize"),
        );
        config.plugin_configs.push(route_plugin);
        config.proxies[0].plugins.push(
            serde_json::from_value(json!({"plugin_config_id": "route-override-1"}))
                .expect("route override association should deserialize"),
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{plugin_name}: initial cache should build: {error}"));
        drop(expect_admitted(acquire_from_plugin(
            &adaptive_plugin_from_cache(&cache),
            &config.proxies[0],
            None,
        )));

        let mut reloaded = config.clone();
        reloaded.plugin_configs[1].trigger = Some(
            serde_json::from_value(json!({"when": {"match": {"method": ["POST"]}}}))
                .expect("trigger should deserialize"),
        );
        reload_proxy_1(&cache, &reloaded, false);

        assert_fresh_tracking_space(
            &cache,
            &effective_route_proxy(&reloaded, host, port),
            plugin_name,
        );
    }
}

#[test]
fn adaptive_concurrency_ai_stream_router_trigger_edit_is_refused() {
    // An enabled ai_stream_router publishes contextless response-trailer
    // ownership, so it can never carry an execution trigger: a trigger edit
    // cannot publish and therefore cannot move its traffic under carried-over
    // limits.
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    config.plugin_configs.push(
        serde_json::from_value(json!({
            "id": "route-override-1",
            "namespace": "default",
            "plugin_name": "ai_stream_router",
            "scope": "proxy_group",
            "enabled": true,
            "config": {
                "providers": [{
                    "name": "test",
                    "provider_type": "openai",
                    "endpoint": "https://ai.example/v1/chat/completions",
                    "api_key": "sk-test",
                    "model_patterns": ["gpt-*"]
                }]
            }
        }))
        .expect("route override config should deserialize"),
    );
    config.proxies[0].plugins.push(
        serde_json::from_value(json!({"plugin_config_id": "route-override-1"}))
            .expect("route override association should deserialize"),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].trigger = Some(
        serde_json::from_value(json!({"when": {"match": {"method": ["POST"]}}}))
            .expect("trigger should deserialize"),
    );
    let error = cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect_err("a triggered ai_stream_router must not publish");
    assert!(
        error.contains("cannot carry an execution trigger"),
        "{error}"
    );
}

#[test]
fn adaptive_concurrency_build_resolves_each_federation_plan_once() {
    // Several proxy-scoped adaptive policies, each on its own proxy, share one
    // global streaming federation config. Every policy's route definition
    // needs that config's plan, and a build must resolve it once for the whole
    // candidate generation, not once per policy, proxy, or pass (issue #7018).
    const POLICIES: usize = 3;
    let proxies: Vec<serde_json::Value> = (1..=POLICIES)
        .map(|index| {
            json!({
                "id": format!("proxy-{index}"),
                "namespace": "default",
                "listen_path": format!("/p{index}"),
                "backend_host": "backend.local",
                "backend_port": 8080,
                "plugins": [{"plugin_config_id": format!("adaptive-{index}")}]
            })
        })
        .collect();
    let mut plugin_configs: Vec<serde_json::Value> = (1..=POLICIES)
        .map(|index| {
            json!({
                "id": format!("adaptive-{index}"),
                "namespace": "default",
                "plugin_name": "adaptive_concurrency",
                "scope": "proxy",
                "proxy_id": format!("proxy-{index}"),
                "enabled": true,
                "config": {"min_limit": 1, "initial_limit": 1, "max_limit": 1}
            })
        })
        .collect();
    let federation = |host: &str| {
        json!({
            "providers": [{
                "name": "primary",
                "provider_type": "openai",
                "api_key": "sk-test",
                "base_url": format!("https://{host}/v1/chat/completions")
            }],
            "streaming": {"enabled": true}
        })
    };
    plugin_configs.push(json!({
        "id": "federation-1",
        "namespace": "default",
        "plugin_name": "ai_federation",
        "scope": "global",
        "enabled": true,
        "config": federation("first-ai.example")
    }));
    let config: GatewayConfig = serde_json::from_value(json!({
        "version": "1",
        "proxies": proxies,
        "consumers": [],
        "upstreams": [],
        "plugin_configs": plugin_configs
    }))
    .expect("multi-policy config should deserialize");

    let before = ai_federation_route_plan_resolutions_for_test();
    let cache = PluginCache::new(&config).expect("initial cache should build");
    assert_eq!(
        ai_federation_route_plan_resolutions_for_test() - before,
        1,
        "a full build must resolve the shared federation plan once"
    );

    // An incremental reload that moves the destination runs the rebuild-scope
    // expansion, the retain pass, and every policy's creation over one memo.
    let mut reloaded = config.clone();
    let federation_index = reloaded
        .plugin_configs
        .iter()
        .position(|pc| pc.id == "federation-1")
        .expect("federation config should exist");
    reloaded.plugin_configs[federation_index].config = federation("replacement-ai.example");
    let all_proxies: HashSet<NamespacedResourceId> = (1..=POLICIES)
        .map(|index| NamespacedResourceId::new("default", format!("proxy-{index}")))
        .collect();
    let before = ai_federation_route_plan_resolutions_for_test();
    cache
        .apply_delta(&reloaded, &all_proxies, &[], true)
        .expect("destination move should publish");
    assert_eq!(
        ai_federation_route_plan_resolutions_for_test() - before,
        1,
        "an incremental build must resolve the shared federation plan once"
    );

    // Every policy still limits the moved destination it learned from the
    // shared plan.
    for index in 1..=POLICIES {
        let proxy_id = format!("proxy-{index}");
        let mut destination = reloaded.proxies[index - 1].clone();
        destination.backend_host = "replacement-ai.example".to_string();
        destination.backend_port = 443;
        let plugin = adaptive_plugin_for_proxy(&cache, &proxy_id);
        let held = expect_admitted(acquire_from_plugin(&plugin, &destination, None));
        assert_rejected(acquire_from_plugin(&plugin, &destination, None));
        drop(held);
    }
}

#[test]
fn adaptive_concurrency_route_priority_change_resets_winning_destination() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    for (id, host, priority) in [
        ("route-dispatch-1", "first.local", 2994),
        ("route-dispatch-2", "second.local", 2996),
    ] {
        config.plugin_configs.push(
            serde_json::from_value(json!({
                "id": id,
                "namespace": "default",
                "plugin_name": "mesh_route_dispatch",
                "scope": "proxy_group",
                "enabled": true,
                "priority_override": priority,
                "config": {
                    "rules": [{
                        "match": {"methods": ["GET"]},
                        "destination": {
                            "backend_host": host,
                            "backend_port": 8080
                        }
                    }]
                }
            }))
            .expect("route dispatch config should deserialize"),
        );
        config.proxies[0].plugins.push(
            serde_json::from_value(json!({"plugin_config_id": id}))
                .expect("route dispatch association should deserialize"),
        );
    }
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut second_effective_proxy = config.proxies[0].clone();
    second_effective_proxy.backend_host = "second.local".to_string();
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &second_effective_proxy,
        None,
    ));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[1].priority_override = Some(2996);
    reloaded.plugin_configs[2].priority_override = Some(2994);
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("route priority change should publish");

    let mut first_effective_proxy = reloaded.proxies[0].clone();
    first_effective_proxy.backend_host = "first.local".to_string();
    let replacement = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &first_effective_proxy,
        None,
    ));
    assert_rejected(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &first_effective_proxy,
        None,
    ));
    drop(replacement);
    drop(held);
}

#[test]
/// Equal-priority route plugins order by plugin-config id, not association
/// order (issue #6614), so reordering associations changes neither the winning
/// destination nor the route definition, and live admission state is kept.
fn adaptive_concurrency_route_association_order_keeps_winning_destination_and_state() {
    let mut config = cache_config(
        "proxy",
        json!({
            "max_tracked_keys": 1,
            "min_limit": 1,
            "initial_limit": 1,
            "max_limit": 1
        }),
    );
    for (id, host) in [
        ("route-dispatch-1", "first.local"),
        ("route-dispatch-2", "second.local"),
    ] {
        config.plugin_configs.push(
            serde_json::from_value(json!({
                "id": id,
                "namespace": "default",
                "plugin_name": "mesh_route_dispatch",
                "scope": "proxy_group",
                "enabled": true,
                "config": {
                    "rules": [{
                        "match": {"methods": ["GET"]},
                        "destination": {
                            "backend_host": host,
                            "backend_port": 8080
                        }
                    }]
                }
            }))
            .expect("route dispatch config should deserialize"),
        );
        config.proxies[0].plugins.push(
            serde_json::from_value(json!({"plugin_config_id": id}))
                .expect("route dispatch association should deserialize"),
        );
    }
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let mut second_effective_proxy = config.proxies[0].clone();
    second_effective_proxy.backend_host = "second.local".to_string();
    let held = expect_admitted(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &second_effective_proxy,
        None,
    ));

    let mut reloaded = config.clone();
    reloaded.proxies[0].plugins.swap(1, 2);
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("default", "proxy-1")]),
            &[],
            false,
        )
        .expect("route association reorder should publish");

    // The held permit still counts: a reset would have admitted this.
    assert_rejected(acquire_from_plugin(
        &adaptive_plugin_from_cache(&cache),
        &second_effective_proxy,
        None,
    ));
    drop(held);
}

#[test]
fn adaptive_concurrency_limit_change_counts_and_clamps_old_permits() {
    let config = cache_config(
        "proxy",
        json!({"min_limit": 1, "initial_limit": 2, "max_limit": 2}),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let first = expect_admitted(acquire_from_cache(&cache, &config));
    let second = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config = json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1});
    cache
        .rebuild(&reloaded)
        .expect("valid limit decrease should publish");

    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(first);
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(second);
    let replacement = expect_admitted(acquire_from_cache(&cache, &reloaded));
    drop(replacement);
}

#[test]
fn adaptive_concurrency_stale_generation_feedback_cannot_mutate_new_bounds() {
    let config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 4,
            "max_limit": 4,
            "decrease_ratio": 0.5
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let old_generation = expect_admitted(acquire_from_cache(&cache, &config));

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config = json!({
        "min_limit": 4,
        "initial_limit": 4,
        "max_limit": 4,
        "decrease_ratio": 0.5
    });
    cache
        .rebuild(&reloaded)
        .expect("valid bounds change should publish");
    old_generation.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 503,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(1),
    });

    let mut new_generation = Vec::new();
    for _ in 0..3 {
        new_generation.push(expect_admitted(acquire_from_cache(&cache, &reloaded)));
    }
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(old_generation);
    drop(new_generation);
}

#[test]
fn adaptive_concurrency_invalid_reload_preserves_last_good_state() {
    let config = cache_config(
        "proxy",
        json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1}),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    let held = expect_admitted(acquire_from_cache(&cache, &config));

    let mut invalid = config.clone();
    invalid.plugin_configs[0].config["max_limt"] = json!(8);
    let error = cache
        .rebuild(&invalid)
        .expect_err("unknown adaptive key must reject reload");
    assert!(
        error.contains("max_limt"),
        "unexpected reload error: {error}"
    );

    assert_rejected(acquire_from_cache(&cache, &config));
    drop(held);
    let released = expect_admitted(acquire_from_cache(&cache, &config));
    drop(released);
}

/// A shared (global / proxy-group) `adaptive_concurrency` instance serves
/// proxies from every namespace through ONE limiter, and `key_by =
/// proxy_target` is the default. The `proxy`-scope cache used to be keyed by
/// the bare `proxy.id` while caching the namespace-qualified
/// `proxy:{namespace}:{id}` scope, so the first tenant to warm the cache handed
/// its own scope to a second tenant's same-id proxy and both were admitted
/// against a single limiter row (issue #3094). Independent rows — and
/// independent in-flight accounting — are the observable.
#[test]
fn proxy_scope_cache_keeps_same_id_proxies_in_two_namespaces_independent() {
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = limiter_config(4);

    let mut tenant_a = proxy();
    tenant_a.namespace = "tenant-a".to_string();
    tenant_a.id = "api".to_string();
    let mut tenant_b = proxy();
    tenant_b.namespace = "tenant-b".to_string();
    tenant_b.id = "api".to_string();

    let backend = target("backend.local", 8080);

    let permit_a = limiter
        .try_acquire(&tenant_a, Some(&backend), Arc::clone(&config))
        .expect("tenant-a request should be admitted");
    assert_eq!(limiter.tracked_keys_count(), 1);

    let permit_b = limiter
        .try_acquire(&tenant_b, Some(&backend), Arc::clone(&config))
        .expect("tenant-b request should be admitted");
    assert_eq!(
        limiter.tracked_keys_count(),
        2,
        "same proxy id in two namespaces must own independent limiter rows"
    );

    let snapshot_a = limiter
        .snapshot(&tenant_a, Some(&backend), AdaptiveConcurrencyKeyBy::Proxy)
        .expect("tenant-a state should exist after acquire");
    let snapshot_b = limiter
        .snapshot(&tenant_b, Some(&backend), AdaptiveConcurrencyKeyBy::Proxy)
        .expect("tenant-b state should exist after acquire");
    assert_eq!(snapshot_a.in_flight, 1);
    assert_eq!(
        snapshot_b.in_flight, 1,
        "tenant-b in-flight must not accumulate onto tenant-a's row"
    );

    // Feedback on one tenant's row must not shrink the other tenant's limit.
    permit_a.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 503,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(5),
    });
    let after_a = limiter
        .snapshot(&tenant_a, Some(&backend), AdaptiveConcurrencyKeyBy::Proxy)
        .expect("tenant-a state should still exist");
    let after_b = limiter
        .snapshot(&tenant_b, Some(&backend), AdaptiveConcurrencyKeyBy::Proxy)
        .expect("tenant-b state should still exist");
    assert_eq!(after_a.limit, 2, "tenant-a absorbs its own 503 backoff");
    assert_eq!(
        after_b.limit, 4,
        "tenant-b's limit must be untouched by tenant-a's backend failure"
    );

    drop(permit_a);
    drop(permit_b);
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({token: true}),
            "`config`",
            "unknown configuration key(s)",
        ),
        (json!({"key_by": token}), "`key_by`", "unsupported"),
        (
            json!({"min_limit": true}),
            "`min_limit`",
            "must be an integer",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("adaptive_concurrency", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

fn baseline_window_config(
    initial_limit: u64,
    max_limit: u64,
    min_samples: u64,
    baseline_window_samples: u64,
) -> Arc<AdaptiveConcurrencyConfig> {
    Arc::new(AdaptiveConcurrencyConfig {
        key_by: AdaptiveConcurrencyKeyBy::Proxy,
        max_tracked_keys: 10_000,
        min_limit: 1,
        initial_limit,
        max_limit,
        min_samples,
        baseline_window_samples,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.8,
        increase_step: 1,
        shadow_mode: false,
        expose_headers: false,
    })
}

fn healthy_outcome(latency_ms: u64) -> BackendAdmissionOutcome {
    BackendAdmissionOutcome {
        response_status: 200,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(latency_ms),
    }
}

fn target_snapshot(
    limiter: &AdaptiveConcurrencyLimiter,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
) -> AdaptiveConcurrencySnapshot {
    limiter
        .snapshot(proxy, upstream_target, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("target state should exist")
}

/// Acquire one request, complete it healthily with `latency_ms`, release it.
fn complete_healthy_request(
    limiter: &AdaptiveConcurrencyLimiter,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    config: &Arc<AdaptiveConcurrencyConfig>,
    latency_ms: u64,
) {
    let permit = limiter
        .try_acquire(proxy, upstream_target, Arc::clone(config))
        .expect("a sequential healthy request must be admitted");
    permit.record_backend_outcome(healthy_outcome(latency_ms));
    drop(permit);
}

/// Fill the current limit with concurrent requests, then complete them all
/// healthily. The first completion observes saturation, which is the only
/// point where a within-target success may grow the limit.
fn complete_saturated_cohort(
    limiter: &AdaptiveConcurrencyLimiter,
    proxy: &Proxy,
    config: &Arc<AdaptiveConcurrencyConfig>,
    latency_ms: u64,
) {
    let limit = target_snapshot(limiter, proxy, None).limit;
    let cohort: Vec<_> = (0..limit)
        .map(|_| {
            limiter
                .try_acquire(proxy, None, Arc::clone(config))
                .expect("the cohort fits within the current limit")
        })
        .collect();
    for permit in &cohort {
        permit.record_backend_outcome(healthy_outcome(latency_ms));
    }
    drop(cohort);
}

/// Acquire one request through the cached plugin, complete it healthily with
/// `latency_ms`, release it.
fn complete_cached_request(cache: &PluginCache, config: &GatewayConfig, latency_ms: u64) {
    let permit = expect_admitted(acquire_from_cache(cache, config));
    permit.record_backend_outcome(healthy_outcome(latency_ms));
    drop(permit);
}

/// Issue #5737: the latency baseline used to be an all-time minimum, so one
/// unusually fast success pinned a healthy target at `min_limit` forever and
/// concurrent traffic kept receiving 503s. The windowed baseline forgets the
/// outlier once two baseline windows close after it, and saturated healthy
/// traffic then regains capacity.
#[test]
fn adaptive_concurrency_relearns_obsolete_fast_outlier_baseline() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = baseline_window_config(32, 32, 20, 50);

    complete_healthy_request(&limiter, &proxy, None, &config, 1);
    // Samples 2..=40 are an ordinary, stable 10ms. Past `min_samples` the
    // EWMA is far above the 1.5ms target derived from the outlier, so every
    // healthy completion shrinks the limit.
    for _ in 2..=40 {
        complete_healthy_request(&limiter, &proxy, None, &config, 10);
    }
    let pinned = target_snapshot(&limiter, &proxy, None);
    assert_eq!(
        pinned.limit, 1,
        "the fast outlier drives a healthy target to min_limit"
    );
    assert_eq!(pinned.baseline_latency_us, 1_000);

    // While pinned, a concurrent request is shed.
    let held = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("the single slot admits one request");
    assert!(
        limiter
            .try_acquire(&proxy, None, Arc::clone(&config))
            .is_err(),
        "a pinned target sheds concurrent traffic"
    );
    held.record_backend_outcome(healthy_outcome(10));
    drop(held);

    // Samples 42..=100 close the outlier's window (sample 50) and the next
    // one (sample 100); only ordinary 10ms samples remain in the baseline.
    for _ in 42..=100 {
        complete_healthy_request(&limiter, &proxy, None, &config, 10);
    }
    let relearned = target_snapshot(&limiter, &proxy, None);
    assert_eq!(
        relearned.baseline_latency_us, 10_000,
        "the obsolete outlier must age out of the baseline within two windows"
    );
    assert_eq!(relearned.samples, 100);
    assert_eq!(
        relearned.in_flight, 0,
        "relearning keeps in-flight accounting"
    );

    // Saturated, within-target traffic now regains the full capacity.
    let mut cohorts = 0;
    while target_snapshot(&limiter, &proxy, None).limit < 32 {
        assert!(cohorts < 32, "capacity must recover in bounded cohorts");
        complete_saturated_cohort(&limiter, &proxy, &config, 10);
        cohorts += 1;
    }
    let concurrent: Vec<_> = (0..32)
        .map(|_| {
            limiter
                .try_acquire(&proxy, None, Arc::clone(&config))
                .expect("a recovered target admits concurrent traffic again")
        })
        .collect();

    // An explicit backend failure still backs off after relearning.
    concurrent[0].record_backend_outcome(BackendAdmissionOutcome {
        response_status: 503,
        connection_error: false,
        error_class: None,
        backend_elapsed: Duration::from_millis(10),
    });
    assert_eq!(target_snapshot(&limiter, &proxy, None).limit, 25);
    drop(concurrent);
    assert_eq!(target_snapshot(&limiter, &proxy, None).in_flight, 0);
}

/// A windowed baseline must not hide genuine congestion: a sustained latency
/// increase is measured against the older, faster window and still shrinks
/// admission.
#[test]
fn adaptive_concurrency_windowed_baseline_still_backs_off_sustained_latency_increase() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = baseline_window_config(32, 32, 20, 50);

    for _ in 0..40 {
        complete_healthy_request(&limiter, &proxy, None, &config, 10);
    }
    let steady = target_snapshot(&limiter, &proxy, None);
    assert_eq!(steady.limit, 32, "stable latency keeps the limit");
    assert_eq!(steady.baseline_latency_us, 10_000);

    // Samples 41..=50: sustained 100ms congestion, each above the 15ms target.
    for _ in 0..10 {
        complete_healthy_request(&limiter, &proxy, None, &config, 100);
    }
    let congested = target_snapshot(&limiter, &proxy, None);
    assert_eq!(
        congested.baseline_latency_us, 10_000,
        "the closed window keeps the pre-congestion baseline"
    );
    assert_eq!(
        congested.limit, 2,
        "every congested sample applies its multiplicative decrease"
    );

    let first = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("the reduced limit admits its first request");
    let second = limiter
        .try_acquire(&proxy, None, Arc::clone(&config))
        .expect("the reduced limit admits its second request");
    assert!(
        limiter
            .try_acquire(&proxy, None, Arc::clone(&config))
            .is_err(),
        "congestion backoff sheds traffic beyond the reduced limit"
    );
    drop(first);
    drop(second);
}

/// Baseline windows belong to one target key: an outlier on one target never
/// tightens another target's baseline, and each target relearns on its own
/// sample count.
#[test]
fn adaptive_concurrency_baseline_windows_are_isolated_per_target() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = baseline_window_config(8, 8, 5, 10);
    let fast_outlier_target = target("a1.example.com", 8080);
    let steady_target = target("a2.example.com", 8080);
    let outlier = Some(&fast_outlier_target);
    let steady = Some(&steady_target);

    complete_healthy_request(&limiter, &proxy, outlier, &config, 1);
    for _ in 2..=10 {
        complete_healthy_request(&limiter, &proxy, outlier, &config, 10);
    }
    for _ in 1..=10 {
        complete_healthy_request(&limiter, &proxy, steady, &config, 10);
    }

    let pinned = target_snapshot(&limiter, &proxy, outlier);
    assert_eq!(pinned.limit, 1);
    assert_eq!(pinned.baseline_latency_us, 1_000);
    let unaffected = target_snapshot(&limiter, &proxy, steady);
    assert_eq!(
        unaffected.baseline_latency_us, 10_000,
        "another target's outlier must not tighten this baseline"
    );
    assert_eq!(unaffected.limit, 8);

    // Samples 11..=20 on the outlier target close its second window; the
    // saturated completion at sample 20 already sees the relearned target.
    for _ in 11..=20 {
        complete_healthy_request(&limiter, &proxy, outlier, &config, 10);
    }
    let relearned = target_snapshot(&limiter, &proxy, outlier);
    assert_eq!(relearned.baseline_latency_us, 10_000);
    assert_eq!(
        relearned.limit, 2,
        "a saturated healthy success grows the relearned target"
    );
    let untouched = target_snapshot(&limiter, &proxy, steady);
    assert_eq!(untouched.samples, 10);
    assert_eq!(untouched.limit, 8);
}

/// Compatible reloads keep learned limits and baseline windows, so a pinned
/// target stays pinned across the reload and still relearns afterwards.
#[test]
fn adaptive_concurrency_compatible_reload_keeps_relearning_baseline() {
    let config = cache_config(
        "proxy",
        json!({
            "min_limit": 1,
            "initial_limit": 4,
            "max_limit": 4,
            "min_samples": 5,
            "baseline_window_samples": 10,
            "decrease_ratio": 0.5
        }),
    );
    let cache = PluginCache::new(&config).expect("initial cache should build");
    complete_cached_request(&cache, &config, 1);
    for _ in 2..=8 {
        complete_cached_request(&cache, &config, 10);
    }
    let held = expect_admitted(acquire_from_cache(&cache, &config));
    assert_rejected(acquire_from_cache(&cache, &config));
    held.record_backend_outcome(healthy_outcome(10));
    drop(held);

    let mut reloaded = config.clone();
    reloaded.plugin_configs[0].config["initial_limit"] = json!(3);
    reloaded.plugin_configs[0].config["max_limit"] = json!(3);
    cache
        .rebuild(&reloaded)
        .expect("compatible bounds change should publish");

    // A fresh tracking space would start at the new initial limit of 3; the
    // retained state is still pinned by the outlier.
    let held = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    held.record_backend_outcome(healthy_outcome(10));
    drop(held);

    // Samples 11..=20 close the window after the outlier's; the saturated
    // completion at sample 20 grows the relearned target.
    for _ in 11..=20 {
        complete_cached_request(&cache, &reloaded, 10);
    }
    let first = expect_admitted(acquire_from_cache(&cache, &reloaded));
    let second = expect_admitted(acquire_from_cache(&cache, &reloaded));
    assert_rejected(acquire_from_cache(&cache, &reloaded));
    drop(first);
    drop(second);
}

/// Issue #6309: closing a window and publishing it as the prior window are two
/// steps, and parallel feedback callbacks can interleave between them. A
/// rotation delayed past two newer nonempty rotations must not restore its
/// older, faster minimum as the baseline.
#[test]
fn adaptive_concurrency_delayed_rotation_cannot_restore_expired_window() {
    let windows = AdaptiveConcurrencyBaselineHarness::new();

    // Window 1 holds the 1ms outlier. Callback A closes it, then pauses
    // before publishing.
    windows.observe(1_000);
    windows.observe(10_000);
    let delayed = windows.close_window();
    assert!(!delayed.is_empty());

    // Two newer windows close and publish while A is paused.
    windows.observe(10_000);
    windows.observe(10_000);
    windows.rotate();
    windows.observe(10_000);
    windows.observe(10_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 10_000);

    // A resumes. Its window is older than the published one, so the store is
    // discarded rather than re-pinning the expired 1ms baseline.
    windows.publish_closed_window(delayed);
    assert_eq!(
        windows.effective_us(),
        10_000,
        "a delayed rotation must not republish an expired window"
    );

    // Ordinary rotation continues to publish newer windows (repair path).
    windows.observe(20_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 20_000);
    windows.observe(5_000);
    assert_eq!(
        windows.effective_us(),
        5_000,
        "the current window still lowers the baseline"
    );
}

/// Issue #6309 review: publication order alone does not bound the horizon.
/// Newer windows can have closed while their own publications are still
/// pending, so an older window that publishes first must not become the
/// baseline once two windows have closed after it.
#[test]
fn adaptive_concurrency_expired_window_is_ignored_while_newer_publications_are_pending() {
    let windows = AdaptiveConcurrencyBaselineHarness::new();
    // Warmup window 0 publishes a 10ms baseline.
    windows.observe(10_000);
    windows.observe(10_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 10_000);

    // A closes window 1, which holds the 1ms outlier, and pauses before
    // publishing.
    windows.observe(1_000);
    windows.observe(10_000);
    let a = windows.close_window();
    // B and C close windows 2 and 3 and pause before publishing too.
    windows.observe(10_000);
    windows.observe(10_000);
    let b = windows.close_window();
    windows.observe(10_000);
    windows.observe(10_000);
    let c = windows.close_window();
    assert!(!a.is_empty() && !b.is_empty() && !c.is_empty());
    assert_eq!(
        windows.effective_us(),
        0,
        "window 0 expired once windows 2 and 3 closed after it"
    );

    // A resumes first. Its sequence is newer than the published window 0, but
    // window 1 is itself already two closures old, so it does not publish.
    windows.publish_closed_window(a);
    assert_eq!(
        windows.effective_us(),
        0,
        "an expired 1ms window must not become an effective baseline"
    );
    windows.observe(12_000);
    assert_eq!(
        windows.effective_us(),
        12_000,
        "only the open window trains feedback while newer publications are pending"
    );

    // B and C land: window 2 trails the latest closed window by one and is in
    // force, and window 3 replaces it.
    windows.publish_closed_window(b);
    assert_eq!(windows.effective_us(), 10_000);
    windows.publish_closed_window(c);
    assert_eq!(windows.effective_us(), 10_000);
}

/// Publications are ordered by the rotation that closed each window, not by
/// the order the stores land in; an empty window publishes nothing.
#[test]
fn adaptive_concurrency_rotation_publication_is_ordered_not_blocked() {
    let windows = AdaptiveConcurrencyBaselineHarness::new();
    windows.observe(3_000);
    let first = windows.close_window();
    windows.observe(7_000);
    let second = windows.close_window();

    // Window 2 publishes before window 1; window 1 is then stale.
    windows.publish_closed_window(second);
    windows.publish_closed_window(first);
    assert_eq!(windows.effective_us(), 7_000);

    // In-order publication is accepted.
    windows.observe(4_000);
    let third = windows.close_window();
    windows.publish_closed_window(third);
    assert_eq!(windows.effective_us(), 4_000);

    // An empty window leaves the prior window in place.
    let empty = windows.close_window();
    assert!(empty.is_empty());
    windows.publish_closed_window(empty);
    assert_eq!(windows.effective_us(), 4_000);
}

/// The window sequence wraps inside the packed word; ordering must survive the
/// wrap so a long-lived target keeps rotating.
#[test]
fn adaptive_concurrency_rotation_order_survives_sequence_wrap() {
    const SEQUENCE_SPACE: u64 = 1 << 24;
    let windows = AdaptiveConcurrencyBaselineHarness::new();
    // Advance to two sequences before the wrap with empty windows, which
    // publish nothing.
    for _ in 0..SEQUENCE_SPACE - 2 {
        assert!(windows.close_window().is_empty());
    }
    windows.observe(9_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 9_000);
    windows.observe(12_000);
    let delayed = windows.close_window();
    assert!(!delayed.is_empty());

    // The next window is sequence 0 after the wrap and is newer.
    windows.observe(11_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 11_000);
    windows.publish_closed_window(delayed);
    assert_eq!(
        windows.effective_us(),
        11_000,
        "a pre-wrap window must stay older than a post-wrap window"
    );
}

/// PR #6328 review: a callback that stalls for half the 24-bit sequence space
/// must not alias as newer than the windows published meanwhile. Publication
/// is aged against the open window, so the stale store is dropped and the
/// windows that follow keep publishing.
#[test]
fn adaptive_concurrency_half_range_delayed_publication_is_rejected() {
    const HALF_SEQUENCE_SPACE: u64 = 1 << 23;
    let windows = AdaptiveConcurrencyBaselineHarness::new();

    // Callback A closes window 0, which holds the 1ms outlier, and stalls.
    windows.observe(1_000);
    let delayed = windows.close_window();
    assert!(!delayed.is_empty());

    // Half the sequence space of empty windows closes while A is stalled,
    // then two nonempty windows publish: the prior is window 2^23 + 1.
    for _ in 1..HALF_SEQUENCE_SPACE {
        assert!(windows.close_window().is_empty());
    }
    windows.observe(10_000);
    windows.rotate();
    windows.observe(10_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 10_000);

    // A resumes. Serial comparison against the prior would read it as less
    // than half the range ahead; its age against the open window is 2^23 + 2.
    windows.publish_closed_window(delayed);
    assert_eq!(
        windows.effective_us(),
        10_000,
        "a half-range delayed publication must not replace the prior window"
    );

    // Later publications and recovery proceed.
    windows.observe(20_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 20_000);
    windows.observe(30_000);
    windows.rotate();
    assert_eq!(
        windows.effective_us(),
        30_000,
        "rotation keeps advancing the baseline after the stale store"
    );
}

/// A prior window that expired more than half the sequence space ago must not
/// block a recent publication; serial comparison would read the recent window
/// as older than the expired one and leave the baseline empty.
#[test]
fn adaptive_concurrency_recent_publication_replaces_half_range_expired_prior() {
    const HALF_SEQUENCE_SPACE: u64 = 1 << 23;
    let windows = AdaptiveConcurrencyBaselineHarness::new();

    // Window 0 publishes, then expires as more than half the sequence space
    // of empty windows closes after it.
    windows.observe(5_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 5_000);
    for _ in 0..=HALF_SEQUENCE_SPACE {
        assert!(windows.close_window().is_empty());
    }
    assert_eq!(windows.effective_us(), 0);

    // The next nonempty window is recent and replaces the expired prior.
    windows.observe(10_000);
    windows.rotate();
    assert_eq!(
        windows.effective_us(),
        10_000,
        "a recent window must replace a prior that expired half the range ago"
    );
    windows.observe(15_000);
    windows.rotate();
    assert_eq!(windows.effective_us(), 15_000);
}

/// The sequence counts rotations, not samples, so a compatible reload that
/// changes `baseline_window_samples` keeps rotation ordered and relearns.
#[test]
fn adaptive_concurrency_baseline_relearns_after_window_size_change() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let small = baseline_window_config(32, 32, 1, 2);
    let large = baseline_window_config(32, 32, 1, 5);

    // Ten samples at window 2: five rotations, baseline 10ms.
    for _ in 0..10 {
        complete_healthy_request(&limiter, &proxy, None, &small, 10);
    }
    assert_eq!(
        target_snapshot(&limiter, &proxy, None).baseline_latency_us,
        10_000
    );

    // Window 5 rotates at samples 15 and 20: both closed windows publish.
    for _ in 11..=15 {
        complete_healthy_request(&limiter, &proxy, None, &large, 20);
    }
    for _ in 16..=20 {
        complete_healthy_request(&limiter, &proxy, None, &large, 20);
    }
    let relearned = target_snapshot(&limiter, &proxy, None);
    assert_eq!(relearned.samples, 20);
    assert_eq!(
        relearned.baseline_latency_us, 20_000,
        "windows closed after a window-size change must still publish"
    );
}

/// The production rotation path still relearns through the limiter API with a
/// tiny window, so the ordered publication keeps the two-window horizon.
#[test]
fn adaptive_concurrency_small_window_relearns_after_two_rotations() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let config = baseline_window_config(32, 32, 1, 2);

    complete_healthy_request(&limiter, &proxy, None, &config, 1);
    complete_healthy_request(&limiter, &proxy, None, &config, 10);
    assert_eq!(
        target_snapshot(&limiter, &proxy, None).baseline_latency_us,
        1_000
    );
    for _ in 3..=6 {
        complete_healthy_request(&limiter, &proxy, None, &config, 10);
    }
    let relearned = target_snapshot(&limiter, &proxy, None);
    assert_eq!(relearned.samples, 6);
    assert_eq!(
        relearned.baseline_latency_us, 10_000,
        "the 1ms window must expire after two newer windows close"
    );
    assert_eq!(relearned.in_flight, 0);
}

/// Settle one admitted request with a fail-closed 502 of `class` and return the
/// target's state once its permit is released.
fn settle_upload_refusal(
    proxy: &Proxy,
    config: &Arc<AdaptiveConcurrencyConfig>,
    class: ErrorClass,
) -> AdaptiveConcurrencySnapshot {
    let limiter = AdaptiveConcurrencyLimiter::new(16);
    let permit = limiter
        .try_acquire(proxy, None, Arc::clone(config))
        .expect("request should be admitted");
    assert_eq!(target_snapshot(&limiter, proxy, None).in_flight, 1);
    permit.record_backend_outcome(BackendAdmissionOutcome {
        response_status: 502,
        connection_error: false,
        error_class: Some(class),
        backend_elapsed: Duration::from_millis(5),
    });
    let settled = target_snapshot(&limiter, proxy, None);
    drop(permit);
    assert_eq!(target_snapshot(&limiter, proxy, None).in_flight, 0);
    settled
}

/// Issue #6314: when a direct-H2 backend answers before the client upload
/// finishes and the client's own upload stream then fails, the gateway still
/// refuses the early response (502), but a surviving handler that settles the
/// permit must not train the backend's limit. That holds whether or not a
/// gateway-owned pump fed the adapter: an unauthenticated upload with
/// `backend_write_timeout_ms = 0` has none, and its adapter's `Errored` outcome
/// is the client body's own. Other indeterminate terminals keep counting as
/// backend protocol failures.
#[test]
fn adaptive_concurrency_client_upload_refusal_is_neutral_but_backend_terminals_back_off() {
    use UploadPumpOutcomeForTest as Pump;

    let proxy = proxy();
    let config = limiter_config(4);

    let client_failures = [
        (
            Some(RequestBodyOutcome::Errored),
            true,
            Some(Pump::SourceError),
        ),
        (None, true, Some(Pump::SourceError)),
        (Some(RequestBodyOutcome::Errored), false, None),
    ];
    for (body, pumped, pump) in client_failures {
        let class = direct_h2_upload_refusal_error_class_for_test(body, pumped, pump);
        assert_eq!(
            class,
            ErrorClass::ClientDisconnect,
            "body {body:?}, pumped {pumped}, pump {pump:?} is a client source failure"
        );
        let settled = settle_upload_refusal(&proxy, &config, class);
        assert_eq!(settled.limit, 4, "a client upload failure must not shrink");
        assert_eq!(settled.samples, 0, "nor feed a latency sample");
    }

    // A pumped adapter's `Errored` may be any pump terminal surfaced through
    // the bridge, and an abandoned or unreported upload proves nothing about
    // the client, so these still back the backend off.
    let backend_terminals = [
        (Some(RequestBodyOutcome::Errored), true, None),
        (
            Some(RequestBodyOutcome::Errored),
            true,
            Some(Pump::Cancelled),
        ),
        (
            Some(RequestBodyOutcome::Errored),
            true,
            Some(Pump::ConsumerGone),
        ),
        (
            Some(RequestBodyOutcome::Abandoned),
            true,
            Some(Pump::Completed),
        ),
        (None, true, None),
        (Some(RequestBodyOutcome::Abandoned), false, None),
        (None, false, None),
    ];
    for (body, pumped, pump) in backend_terminals {
        let class = direct_h2_upload_refusal_error_class_for_test(body, pumped, pump);
        assert_eq!(
            class,
            ErrorClass::ProtocolError,
            "body {body:?}, pumped {pumped}, pump {pump:?} is not a client source failure"
        );
        let settled = settle_upload_refusal(&proxy, &config, class);
        assert_eq!(
            settled.limit, 2,
            "body {body:?}, pumped {pumped}, pump {pump:?} refusal still backs the backend off"
        );
    }
}

fn keyed_config(
    key_by: AdaptiveConcurrencyKeyBy,
    max_tracked_keys: usize,
    initial_limit: u64,
    shadow_mode: bool,
) -> Arc<AdaptiveConcurrencyConfig> {
    Arc::new(AdaptiveConcurrencyConfig {
        key_by,
        max_tracked_keys,
        min_limit: 1,
        initial_limit,
        max_limit: initial_limit,
        min_samples: 1,
        baseline_window_samples: 1000,
        target_latency_multiplier: 1.5,
        decrease_ratio: 0.5,
        increase_step: 1,
        shadow_mode,
        expose_headers: false,
    })
}

fn upstream_proxy(id: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": "default",
        "upstream_id": "up-1",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("upstream proxy should deserialize")
}

/// Admission to an already-tracked target must only need a shared READ of its
/// DashMap shard. The old path took the shard's exclusive `entry` lock on every
/// admission, so concurrent requests for one popular target serialized on it;
/// with another reader holding the shard, that admission blocked until the
/// reader let go. Covered for every scope, including the per-call
/// `upstream_target` scope.
#[test]
fn adaptive_concurrency_existing_target_admits_while_its_shard_is_read_held() {
    let backend_target = target("10.0.0.5", 9000);
    for (key_by, proxy, upstream_target) in [
        (AdaptiveConcurrencyKeyBy::Proxy, proxy(), None),
        (
            AdaptiveConcurrencyKeyBy::Upstream,
            upstream_proxy("proxy-up"),
            Some(backend_target.clone()),
        ),
        (
            AdaptiveConcurrencyKeyBy::Backend,
            proxy(),
            Some(backend_target.clone()),
        ),
    ] {
        let limiter = Arc::new(AdaptiveConcurrencyLimiter::new(4));
        let config = keyed_config(key_by, 10_000, 8, false);
        drop(
            limiter
                .try_acquire(&proxy, upstream_target.as_ref(), Arc::clone(&config))
                .expect("warm the target"),
        );

        let (admitted, worker) = limiter
            .hold_target_read_guard_for_test(&proxy, upstream_target.as_ref(), key_by, || {
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = {
                    let limiter = Arc::clone(&limiter);
                    let proxy = proxy.clone();
                    let upstream_target = upstream_target.clone();
                    let config = Arc::clone(&config);
                    thread::spawn(move || {
                        let admitted = limiter
                            .try_acquire(&proxy, upstream_target.as_ref(), config)
                            .is_ok();
                        let _ = tx.send(admitted);
                    })
                };
                (rx.recv_timeout(Duration::from_secs(5)), worker)
            })
            .expect("the warmed target is tracked");
        worker.join().expect("admission worker should not panic");
        assert!(
            matches!(admitted, Ok(true)),
            "{key_by:?}: an existing target must admit while another reader holds its shard: {admitted:?}"
        );
        assert_eq!(limiter.tracked_keys_count(), 1, "{key_by:?}");
    }
}

/// The read-guard fast path must not weaken first-insert accounting: racing
/// first admissions for one new target at a one-key cap all land on the single
/// tracked state (none falls back to an untracked bypass state).
#[test]
fn adaptive_concurrency_racing_first_admissions_insert_one_tracked_target() {
    const RACERS: usize = 8;
    let proxy = proxy();
    let limiter = Arc::new(AdaptiveConcurrencyLimiter::new(4));
    let config = keyed_config(AdaptiveConcurrencyKeyBy::Proxy, 1, 64, false);
    let barrier = Arc::new(Barrier::new(RACERS));
    let workers = (0..RACERS)
        .map(|_| {
            let limiter = Arc::clone(&limiter);
            let proxy = proxy.clone();
            let config = Arc::clone(&config);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                limiter
                    .try_acquire(&proxy, None, config)
                    .expect("a racing first admission is under the limit")
            })
        })
        .collect::<Vec<_>>();
    let permits = workers
        .into_iter()
        .map(|worker| worker.join().expect("racer should not panic"))
        .collect::<Vec<_>>();

    assert_eq!(limiter.tracked_keys_count(), 1);
    assert!(
        permits
            .iter()
            .all(|permit| permit.admission_kind() == AdaptiveConcurrencyAdmissionKind::WithinLimit),
        "every racer must be admitted on the one tracked state"
    );
    let snapshot = limiter
        .snapshot(&proxy, None, AdaptiveConcurrencyKeyBy::Proxy)
        .expect("the racing target is tracked");
    assert_eq!(snapshot.in_flight, RACERS as u64);
    drop(permits);
}

fn decision_total(
    proxy_id: &str,
    decision: ferrum_edge::plugins::prometheus_metrics::AdaptiveConcurrencyDecision,
) -> u64 {
    ferrum_edge::plugins::prometheus_metrics::global_registry()
        .adaptive_concurrency_decision_total(proxy_id, decision)
}

fn proxy_with_id(id: &str) -> Proxy {
    serde_json::from_value(json!({
        "id": id,
        "namespace": "default",
        "backend_host": "backend.local",
        "backend_port": 8080
    }))
    .expect("proxy should deserialize")
}

/// SOL-3 / DEEPSEEK-FLASH-1: shed, shadow would-reject, and key-cap bypass
/// decisions are exported per proxy on the fixed-label
/// `ferrum_adaptive_concurrency_decisions_total` family. Ordinary admissions
/// record nothing. Each scenario uses its own proxy id because the registry is
/// process-global.
#[test]
fn adaptive_concurrency_exports_shed_shadow_and_bypass_decisions() {
    use ferrum_edge::plugins::prometheus_metrics::AdaptiveConcurrencyDecision::{
        Rejected, UntrackedBypass, WouldReject,
    };

    // Enforcing: the second concurrent request is shed.
    let enforcing: Arc<dyn Plugin> = Arc::new(
        AdaptiveConcurrency::new(
            &json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1}),
            PluginHttpClient::default(),
        )
        .expect("enforcing config"),
    );
    let shed_proxy = proxy_with_id("adaptive-metrics-shed");
    let held = expect_admitted(acquire_from_plugin(&enforcing, &shed_proxy, None));
    assert_eq!(decision_total(&shed_proxy.id, Rejected), 0);
    assert_rejected(acquire_from_plugin(&enforcing, &shed_proxy, None));
    assert_eq!(decision_total(&shed_proxy.id, Rejected), 1);
    assert_eq!(decision_total(&shed_proxy.id, WouldReject), 0);
    drop(held);

    // Shadow: the same over-limit request is admitted and counted as would-reject.
    let shadow: Arc<dyn Plugin> = Arc::new(
        AdaptiveConcurrency::new(
            &json!({"min_limit": 1, "initial_limit": 1, "max_limit": 1, "shadow_mode": true}),
            PluginHttpClient::default(),
        )
        .expect("shadow config"),
    );
    let shadow_proxy = proxy_with_id("adaptive-metrics-shadow");
    let first = expect_admitted(acquire_from_plugin(&shadow, &shadow_proxy, None));
    assert_eq!(decision_total(&shadow_proxy.id, WouldReject), 0);
    let second = expect_admitted(acquire_from_plugin(&shadow, &shadow_proxy, None));
    assert_eq!(decision_total(&shadow_proxy.id, WouldReject), 1);
    assert_eq!(decision_total(&shadow_proxy.id, Rejected), 0);
    drop((first, second));

    // Key cap: a second target beyond `max_tracked_keys` bypasses limiting.
    let capped: Arc<dyn Plugin> = Arc::new(
        AdaptiveConcurrency::new(
            &json!({"key_by": "backend_target", "max_tracked_keys": 1}),
            PluginHttpClient::default(),
        )
        .expect("key-cap config"),
    );
    let cap_proxy = proxy_with_id("adaptive-metrics-cap");
    let tracked_target = target("tracked.example.com", 8080);
    let overflow_target = target("overflow.example.com", 8080);
    let tracked = expect_admitted(acquire_from_plugin(
        &capped,
        &cap_proxy,
        Some(&tracked_target),
    ));
    assert_eq!(decision_total(&cap_proxy.id, UntrackedBypass), 0);
    let overflow = expect_admitted(acquire_from_plugin(
        &capped,
        &cap_proxy,
        Some(&overflow_target),
    ));
    assert_eq!(decision_total(&cap_proxy.id, UntrackedBypass), 1);
    drop((tracked, overflow));

    let exposition = ferrum_edge::plugins::prometheus_metrics::global_registry().render_uncached();
    for (proxy_id, decision) in [
        ("adaptive-metrics-shed", "rejected"),
        ("adaptive-metrics-shadow", "would_reject"),
        ("adaptive-metrics-cap", "untracked_bypass"),
    ] {
        let series = format!(
            "ferrum_adaptive_concurrency_decisions_total{{proxy_id=\"{proxy_id}\",decision=\"{decision}\""
        );
        assert!(
            exposition.contains(&series),
            "missing {series} in /metrics exposition"
        );
    }
}

/// The limiter reports why it admitted each permit, so the plugin can count
/// shadow would-rejects and key-cap bypasses without a second lookup.
#[test]
fn adaptive_concurrency_permit_reports_admission_kind() {
    let proxy = proxy();
    let limiter = AdaptiveConcurrencyLimiter::new(4);
    let shadow = keyed_config(AdaptiveConcurrencyKeyBy::Backend, 1, 1, true);
    let tracked_target = target("tracked.example.com", 8080);
    let overflow_target = target("overflow.example.com", 8080);

    let within = limiter
        .try_acquire(&proxy, Some(&tracked_target), Arc::clone(&shadow))
        .expect("first admission");
    assert_eq!(
        within.admission_kind(),
        AdaptiveConcurrencyAdmissionKind::WithinLimit
    );
    let over = limiter
        .try_acquire(&proxy, Some(&tracked_target), Arc::clone(&shadow))
        .expect("shadow admits past the limit");
    assert_eq!(
        over.admission_kind(),
        AdaptiveConcurrencyAdmissionKind::ShadowWouldReject
    );
    let bypass = limiter
        .try_acquire(&proxy, Some(&overflow_target), Arc::clone(&shadow))
        .expect("over-cap target fails open");
    assert_eq!(
        bypass.admission_kind(),
        AdaptiveConcurrencyAdmissionKind::UntrackedBypass
    );
}

/// SOL-3 / DEEPSEEK-FLASH-1: `/admin/metrics` reads live limiter state summed
/// across every policy at read time.
#[test]
fn adaptive_concurrency_totals_sum_tracked_limits_and_in_flight() {
    let config = cache_config(
        "proxy",
        json!({"min_limit": 1, "initial_limit": 4, "max_limit": 8}),
    );
    let cache = PluginCache::new(&config).expect("cache should build");
    let (policies, idle) = cache.adaptive_concurrency_totals();
    assert_eq!(policies, 1);
    assert_eq!(idle, AdaptiveConcurrencyTotals::default());

    let first = expect_admitted(acquire_from_cache(&cache, &config));
    let second = expect_admitted(acquire_from_cache(&cache, &config));
    let (policies, busy) = cache.adaptive_concurrency_totals();
    assert_eq!(policies, 1);
    assert_eq!(
        busy,
        AdaptiveConcurrencyTotals {
            tracked_targets: 1,
            limit: 4,
            in_flight: 2,
        }
    );
    drop((first, second));
    let (_, released) = cache.adaptive_concurrency_totals();
    assert_eq!(released.in_flight, 0);
    assert_eq!(released.tracked_targets, 1);
}

/// Issue #8268: the four node-local file prechecks share one route expansion,
/// and run none when no active plugin needs a file.
#[test]
fn adaptive_concurrency_file_preload_prechecks_share_one_route_expansion() {
    const PROXIES: usize = 4;

    let kinds = [
        (
            "geo_restriction",
            json!({"db_path": "/missing.mmdb", "allow_countries": ["SE"]}),
        ),
        (
            "body_validator",
            json!({"protobuf_descriptor_path": "/missing.bin"}),
        ),
        (
            "ai_response_guard",
            json!({"grpc": {"descriptor_path": "/missing.bin"}}),
        ),
        (
            "ai_transcript_audit",
            json!({"grpc": {"descriptor_path": "/missing.bin"}}),
        ),
    ];

    // One global adaptive policy over proxies that each use their own
    // upstream, plus the `selected` file-dependent plugins on `proxy-1`.
    let build = |selected: &[usize]| -> GatewayConfig {
        let mut plugin_configs = vec![json!({
            "id": "adaptive-1",
            "namespace": "default",
            "plugin_name": "adaptive_concurrency",
            "scope": "global",
            "enabled": true,
            "config": {}
        })];
        let mut associations = Vec::new();
        for &kind in selected {
            let (name, config) = &kinds[kind];
            plugin_configs.push(json!({
                "id": name,
                "namespace": "default",
                "plugin_name": name,
                "scope": "proxy",
                "proxy_id": "proxy-1",
                "enabled": true,
                "config": config
            }));
            associations.push(json!({"plugin_config_id": name}));
        }
        let proxies: Vec<_> = (1..=PROXIES)
            .map(|index| {
                json!({
                    "id": format!("proxy-{index}"),
                    "namespace": "default",
                    "listen_path": format!("/{index}"),
                    "backend_host": "unused.local",
                    "backend_port": 8080,
                    "upstream_id": format!("upstream-{index}"),
                    "plugins": if index == 1 { associations.clone() } else { Vec::new() }
                })
            })
            .collect();
        let upstreams: Vec<_> = (1..=PROXIES)
            .map(|index| {
                json!({
                    "id": format!("upstream-{index}"),
                    "namespace": "default",
                    "targets": [{"host": format!("backend-{index}.local"), "port": 8080}]
                })
            })
            .collect();
        serde_json::from_value(json!({
            "version": "1",
            "proxies": proxies,
            "consumers": [],
            "upstreams": upstreams,
            "plugin_configs": plugin_configs
        }))
        .expect("file preload config should deserialize")
    };

    let cache = PluginCache::new(&build(&[])).expect("initial cache should build");
    let precheck = |config: &GatewayConfig, rebuild: &HashSet<NamespacedResourceId>| {
        let before = adaptive_route_definition_computations_for_test();
        let decisions = plugin_file_preload_scope_for_test(&cache, config, rebuild, false);
        (
            decisions,
            adaptive_route_definition_computations_for_test() - before,
        )
    };

    // A consumer-only update rebuilds no proxy.
    let nothing = HashSet::new();
    assert_eq!(precheck(&build(&[]), &nothing), ([false; 4], 0));

    let proxy_one = HashSet::from([NamespacedResourceId::new("default", "proxy-1")]);
    let proxy_two = HashSet::from([NamespacedResourceId::new("default", "proxy-2")]);
    for selected in [&[0][..], &[1], &[2], &[3], &[0, 1, 2, 3]] {
        let config = build(selected);
        let mut expected = [false; 4];
        for &kind in selected {
            expected[kind] = true;
        }
        assert_eq!(precheck(&config, &nothing), ([false; 4], 1), "{selected:?}");
        assert_eq!(precheck(&config, &proxy_one), (expected, 1), "{selected:?}");
        assert_eq!(
            precheck(&config, &proxy_two),
            ([false; 4], 1),
            "{selected:?}"
        );

        // Moving another proxy's upstream target changes the global policy's
        // route definition, which rebuilds every proxy it protects.
        let mut moved = config;
        moved.upstreams[PROXIES - 1].targets[0].host = "moved.local".to_string();
        assert_eq!(precheck(&moved, &nothing), (expected, 1), "{selected:?}");
    }
}
