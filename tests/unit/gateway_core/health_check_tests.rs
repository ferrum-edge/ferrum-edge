//! Tests for health check module

use ferrum_edge::config::types::{
    ActiveHealthCheck, BackendTlsConfig, DEFAULT_NAMESPACE, GatewayConfig, HealthCheckConfig,
    HealthProbeType, LoadBalancerAlgorithm, PassiveHealthCheck, Upstream, UpstreamTarget,
    default_namespace,
};
use ferrum_edge::health_check::HealthChecker;
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const TEST_PROXY: &str = "test-proxy";

/// Namespace-qualified runtime key (`ferrum|id`) for the default test namespace.
fn rk(id: &str) -> String {
    ferrum_edge::config::db_backend::namespaced_runtime_key("ferrum", id)
}

fn make_target(host: &str, port: u16) -> UpstreamTarget {
    UpstreamTarget {
        host: host.to_string(),
        port,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }
}

/// Check if a target is passively unhealthy for a given proxy via the two-level index.
fn is_passive_unhealthy(checker: &HealthChecker, proxy_id: &str, host_port: &str) -> bool {
    let key = rk(proxy_id);
    checker
        .passive_health
        .get(&key)
        .is_some_and(|ps| ps.unhealthy.contains_key(host_port))
}

fn consecutive_ejection_generation(
    checker: &HealthChecker,
    proxy_id: &str,
    host_port: &str,
) -> Option<u64> {
    checker
        .passive_health
        .get(&rk(proxy_id))?
        .unhealthy
        .get(host_port)
        .and_then(|ejection| ejection.consecutive_generation)
}

/// Count total passive unhealthy entries across all proxies.
fn passive_unhealthy_count(checker: &HealthChecker) -> usize {
    checker
        .passive_health
        .iter()
        .map(|entry| entry.value().unhealthy.len())
        .sum()
}

fn ring_len(checker: &HealthChecker, proxy_id: &str, host_port: &str) -> usize {
    checker.passive_recent_failure_len_for_test(DEFAULT_NAMESPACE, proxy_id, host_port)
}

fn ring_slot_cap(checker: &HealthChecker, proxy_id: &str, host_port: &str) -> usize {
    checker.passive_recent_failure_slot_cap_for_test(DEFAULT_NAMESPACE, proxy_id, host_port)
}

fn report_failures(
    checker: &HealthChecker,
    proxy_id: &str,
    target: &UpstreamTarget,
    config: &PassiveHealthCheck,
    n: usize,
) {
    for _ in 0..n {
        checker.report_response(
            DEFAULT_NAMESPACE,
            proxy_id,
            "test-upstream",
            target,
            500,
            false,
            Some(config),
        );
    }
}

#[test]
fn test_passive_health_marks_unhealthy() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500, 502, 503],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..3 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }

    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[test]
fn test_passive_health_recovers() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[test]
fn test_success_does_not_mark_unhealthy() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..100 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            200,
            false,
            Some(&config),
        );
    }

    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[test]
fn test_connection_error_counts_as_failure_regardless_of_status_codes() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            502,
            true,
            Some(&config),
        );
    }

    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Connection errors should mark target unhealthy even if status code is not in unhealthy list"
    );
}

#[test]
fn test_connection_error_recovery_on_success() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            502,
            true,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[test]
fn test_remove_stale_passive_targets_for_proxy_cleans_unhealthy() {
    let checker = HealthChecker::new();
    let target1 = make_target("backend1", 8080);
    let target2 = make_target("backend2", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target1,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target2,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend2:8080"));

    // Remove backend2 from the upstream for this proxy.
    checker.remove_stale_passive_targets_for_proxy(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        std::slice::from_ref(&target1),
    );

    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend2:8080"));
}

#[test]
fn test_remove_stale_passive_targets_for_proxy_empty_list_clears_all() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    checker.remove_stale_passive_targets_for_proxy(DEFAULT_NAMESPACE, TEST_PROXY, &[]);
    assert_eq!(passive_unhealthy_count(&checker), 0);
}

#[test]
fn test_remove_stale_targets_no_op_when_all_present() {
    let checker = HealthChecker::new();
    let target1 = make_target("backend1", 8080);
    let target2 = make_target("backend2", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target1,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target2,
            500,
            false,
            Some(&config),
        );
    }

    checker.remove_stale_passive_targets_for_proxy(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        &[target1, target2],
    );
    assert_eq!(passive_unhealthy_count(&checker), 2);
}

/// Core test: two proxies sharing the same upstream with identical targets
/// must have fully independent passive health state.
#[test]
fn test_passive_health_isolated_across_proxies_sharing_upstream() {
    let checker = HealthChecker::new();
    let target = make_target("shared-backend", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Proxy-A sends large payloads → backend returns 500s
    for _ in 0..2 {
        checker.report_response(
            "ferrum",
            "proxy-a",
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }

    assert!(
        is_passive_unhealthy(&checker, "proxy-a", "shared-backend:8080"),
        "proxy-a should see target as unhealthy after its own failures"
    );
    assert!(
        !is_passive_unhealthy(&checker, "proxy-b", "shared-backend:8080"),
        "proxy-b must not be affected by proxy-a's failures"
    );

    // Proxy-B sends small payloads → backend returns 200s
    checker.report_response(
        "ferrum",
        "proxy-b",
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );

    assert!(
        is_passive_unhealthy(&checker, "proxy-a", "shared-backend:8080"),
        "proxy-b's success must not recover proxy-a's health state"
    );
    assert!(
        !is_passive_unhealthy(&checker, "proxy-b", "shared-backend:8080"),
        "proxy-b should remain healthy"
    );
}

/// Active health state (probe-based) is independent of passive health state.
#[test]
fn test_active_and_passive_health_are_independent() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    for _ in 0..2 {
        checker.report_response(
            "ferrum",
            "proxy-a",
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, "proxy-a", "backend1:8080"));
    assert!(checker.active_unhealthy_targets.is_empty());
}

// ── gRPC probe type tests ────────────────────────────────────────────────────

#[test]
fn test_grpc_probe_type_deserializes_from_grpc() {
    let json = r#""grpc""#;
    let probe_type: HealthProbeType = serde_json::from_str(json).unwrap();
    assert_eq!(probe_type, HealthProbeType::Grpc);
}

#[test]
fn test_grpc_probe_type_serializes_to_grpc() {
    let probe_type = HealthProbeType::Grpc;
    let serialized = serde_json::to_string(&probe_type).unwrap();
    assert_eq!(serialized, r#""grpc""#);
}

#[test]
fn test_active_health_check_grpc_service_name_defaults_to_none() {
    let config = ActiveHealthCheck::default();
    assert_eq!(config.grpc_service_name, None);
}

#[test]
fn test_active_health_check_grpc_service_name_deserializes() {
    let json = r#"{"grpc_service_name": "my.Service"}"#;
    let config: ActiveHealthCheck = serde_json::from_str(json).unwrap();
    assert_eq!(config.grpc_service_name, Some("my.Service".to_string()));
}

#[test]
fn test_active_health_check_grpc_service_name_omitted_gives_none() {
    let json = r#"{}"#;
    let config: ActiveHealthCheck = serde_json::from_str(json).unwrap();
    assert_eq!(config.grpc_service_name, None);
}

// ── Proxy pruning tests ──────────────────────────────────────────────────

#[test]
fn test_prune_removed_proxies() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Insert passive health state for 3 proxies by reporting responses
    for _ in 0..2 {
        checker.report_response(
            "ferrum",
            "proxy1",
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            "ferrum",
            "proxy2",
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            "ferrum",
            "proxy3",
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert_eq!(checker.passive_health.len(), 3);

    // Remove proxy1 and proxy3
    checker.prune_removed_proxies(&[
        ferrum_edge::config::db_backend::NamespacedResourceId::new("ferrum", "proxy1"),
        ferrum_edge::config::db_backend::NamespacedResourceId::new("ferrum", "proxy3"),
    ]);

    assert_eq!(checker.passive_health.len(), 1);
    assert!(checker.passive_health.contains_key(&rk("proxy2")));
    assert!(!checker.passive_health.contains_key(&rk("proxy1")));
    assert!(!checker.passive_health.contains_key(&rk("proxy3")));
}

#[tokio::test]
async fn test_grpc_probe_returns_false_for_nonexistent_host() {
    use ferrum_edge::health_check::grpc_probe_for_test;
    use std::time::Duration;

    let result = grpc_probe_for_test(
        "grpc-probe-test-nonexistent-host-12345.invalid",
        50099,
        Duration::from_millis(100),
        false,
        "",
    )
    .await;
    assert!(!result, "probe should return false for a non-existent host");
}

// ─── Passive Health Window Semantics ────────────────────────────────────────

#[test]
fn test_passive_window_only_counts_recent_failures() {
    // With window_seconds=1, failures older than 1s should not count.
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 1, // 1 second window
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Record 2 failures (under threshold)
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Should not be unhealthy with only 2 failures"
    );

    // Sleep past the window
    std::thread::sleep(std::time::Duration::from_millis(1100));

    // Record 1 more failure — the old 2 should have expired from the window
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Old failures outside window should not count toward threshold"
    );
}

#[test]
fn test_passive_window_failures_within_window_accumulate() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // All 3 failures within the 60s window
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Should be unhealthy after 3 failures within window"
    );
}

#[test]
fn test_passive_failure_ring_matches_threshold_sequences() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 1);
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 2);
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 3);
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "third in-window failure must trip the same threshold as before"
    );
}

#[test]
fn test_passive_failure_ring_stays_capped_past_max() {
    use ferrum_edge::config::types::MAX_RECENT_FAILURES_PER_TARGET;

    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(
        &checker,
        TEST_PROXY,
        &target,
        &config,
        MAX_RECENT_FAILURES_PER_TARGET * 5,
    );
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert_eq!(
        ring_len(&checker, TEST_PROXY, "backend1:8080"),
        MAX_RECENT_FAILURES_PER_TARGET,
    );
    assert_eq!(
        ring_slot_cap(&checker, TEST_PROXY, "backend1:8080"),
        MAX_RECENT_FAILURES_PER_TARGET,
    );

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert_eq!(
        ring_len(&checker, TEST_PROXY, "backend1:8080"),
        MAX_RECENT_FAILURES_PER_TARGET,
        "further failures must overwrite, not grow"
    );
}

#[test]
fn test_passive_failure_ring_is_isolated_per_proxy() {
    use ferrum_edge::config::types::MAX_RECENT_FAILURES_PER_TARGET;

    let checker = HealthChecker::new();
    let target = make_target("shared-backend", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(
        &checker,
        "proxy-a",
        &target,
        &config,
        MAX_RECENT_FAILURES_PER_TARGET + 25,
    );
    report_failures(&checker, "proxy-b", &target, &config, 1);

    assert!(is_passive_unhealthy(
        &checker,
        "proxy-a",
        "shared-backend:8080",
    ));
    assert!(
        !is_passive_unhealthy(&checker, "proxy-b", "shared-backend:8080"),
        "proxy-b must not inherit proxy-a's failure ring"
    );
    assert_eq!(
        ring_len(&checker, "proxy-a", "shared-backend:8080"),
        MAX_RECENT_FAILURES_PER_TARGET,
    );
    assert_eq!(ring_len(&checker, "proxy-b", "shared-backend:8080"), 1);
}

#[test]
fn test_passive_failure_ring_clears_on_success_recovery() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(&checker, TEST_PROXY, &target, &config, 5);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 5);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert_eq!(
        ring_len(&checker, TEST_PROXY, "backend1:8080"),
        0,
        "success recovery must clear the ring so stale failures cannot re-trip"
    );
}

#[test]
fn test_remove_stale_passive_targets_drops_failure_ring() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let kept = make_target("backend2", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(&checker, TEST_PROXY, &target, &config, 4);
    report_failures(&checker, TEST_PROXY, &kept, &config, 2);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 4);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend2:8080"), 2);

    checker.remove_stale_passive_targets_for_proxy(DEFAULT_NAMESPACE, TEST_PROXY, &[kept]);
    assert_eq!(
        ring_len(&checker, TEST_PROXY, "backend1:8080"),
        0,
        "removed target must drop its ring with the TargetHealth row"
    );
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend2:8080"), 2);
}

#[test]
fn test_passive_failure_ring_clears_on_timer_recovery() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 1,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    report_failures(&checker, TEST_PROXY, &target, &config, 4);
    assert_eq!(ring_len(&checker, TEST_PROXY, "backend1:8080"), 4);
    {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get_mut("backend1:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert_eq!(
        ring_len(&checker, TEST_PROXY, "backend1:8080"),
        0,
        "timer recovery must clear the ring with the ejection"
    );
}

#[test]
fn test_passive_health_threshold_1_immediate_unhealthy() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500, 502],
        unhealthy_threshold: 1,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Threshold of 1 should mark unhealthy on first failure"
    );
}

#[test]
fn wall_clock_jumps_do_not_change_passive_window_or_recovery_deadline() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 10,
        healthy_after_seconds: 5,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    let report_at = |tick_ms, wall_ms| {
        checker.report_response_at_for_test(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
            tick_ms,
            wall_ms,
        );
    };

    // Backward and forward wall jumps cannot keep expired failures in the
    // window: at tick 12_001 only that newest failure remains.
    report_at(1_000, 50_000);
    report_at(2_000, 1);
    report_at(12_001, 9_000_000_000_000);
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    report_at(12_002, 2);
    report_at(12_003, 77);
    let (ejected_tick, recovery_tick, ejected_wall) = {
        let proxy = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        let ejection = proxy.unhealthy.get("backend1:8080").unwrap();
        (
            ejection.ejected_at_tick_ms,
            ejection.recover_at_tick_ms,
            ejection.ejected_at_ms,
        )
    };
    assert_eq!(ejected_tick, 12_003);
    assert_eq!(recovery_tick, 17_003);
    assert_eq!(ejected_wall, 77, "operator timestamp must follow wall time");

    // Another qualifying failure cannot double-publish or move the deadline.
    report_at(12_004, 99_000_000);
    {
        let proxy = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        let ejection = proxy.unhealthy.get("backend1:8080").unwrap();
        assert_eq!(ejection.ejected_at_tick_ms, ejected_tick);
        assert_eq!(ejection.recover_at_tick_ms, recovery_tick);
        assert_eq!(ejection.ejected_at_ms, ejected_wall);
    }

    checker.recover_due_passive_ejections_at_for_test(17_002);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    checker.recover_due_passive_ejections_at_for_test(17_003);
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    checker.recover_due_passive_ejections_at_for_test(17_003);
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[test]
fn overflowing_passive_deadline_disables_timer_recovery() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 1,
        unhealthy_window_seconds: 10,
        healthy_after_seconds: 1,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    checker.report_response_at_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        u64::MAX - 500,
        123,
    );
    {
        let proxy = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        let ejection = proxy.unhealthy.get("backend1:8080").unwrap();
        assert!(!ejection.auto_recover);
        assert_eq!(ejection.recover_at_tick_ms, u64::MAX);
        assert_eq!(ejection.ejected_at_ms, 123);
    }

    checker.recover_due_passive_ejections_at_for_test(u64::MAX);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

// ─── Connection Error Tests ─────────────────────────────────────────────────

#[test]
fn test_connection_error_ignores_status_code_list() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500], // Only 500 in the list
        unhealthy_threshold: 1,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Status code 200 with connection_error=true should still count as failure
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        true,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Connection errors should trigger failure regardless of status code"
    );
}

// ─── Multi-Target Isolation ─────────────────────────────────────────────────

#[test]
fn test_passive_health_per_target_isolation() {
    let checker = HealthChecker::new();
    let target_a = make_target("backend-a", 8080);
    let _target_b = make_target("backend-b", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Fail target_a only
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target_a,
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target_a,
        500,
        false,
        Some(&config),
    );

    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend-a:8080"));
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-b:8080"),
        "target_b should remain healthy"
    );
}

// ─── Recovery Clears Failure History ────────────────────────────────────────

#[test]
fn test_recovery_clears_failures_then_re_threshold() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_status_codes: vec![500],
        unhealthy_threshold: 3,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: false,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    };

    // Mark unhealthy
    for _ in 0..3 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    // Recover with a success
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    // Now it should take a full 3 failures again to mark unhealthy
    // (failure history was cleared on recovery)
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "Should need full threshold after recovery"
    );

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

// ─── No Config Means No Tracking ────────────────────────────────────────────

#[test]
fn test_no_passive_config_is_noop() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);

    // Report with no passive config
    for _ in 0..100 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            None,
        );
    }

    assert_eq!(
        checker.passive_health.len(),
        0,
        "No passive state should be created without config"
    );
}

// ─── Probe-task lifecycle on config reload ──────────────────────────────────

/// Build an `Upstream` whose targets get an active TCP probe spawned on
/// `start_with_shutdown` / `restart_with_shutdown`. TCP probe is used so the
/// task spawns regardless of whether the test environment can actually
/// reach a backend — we only care about handle lifecycle here, not probe
/// outcomes.
fn make_upstream_with_active_probe(
    id: &str,
    targets: Vec<UpstreamTarget>,
    interval_seconds: u64,
) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: default_namespace(),
        name: Some(format!("upstream-{}", id)),
        targets,
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: Some(HealthCheckConfig {
            active: Some(ActiveHealthCheck {
                http_path: "/health".to_string(),
                interval_seconds,
                timeout_ms: 100,
                healthy_threshold: 2,
                unhealthy_threshold: 2,
                healthy_status_codes: vec![200],
                use_tls: false,
                probe_type: HealthProbeType::Tcp,
                udp_probe_payload: None,
                grpc_service_name: None,
            }),
            passive: None,
        }),
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn config_with_upstreams(upstreams: Vec<Upstream>) -> GatewayConfig {
    GatewayConfig {
        quarantined_plugin_configs: Vec::new(),
        quarantined_jwt_shared_secrets: Default::default(),
        version: "1".to_string(),
        proxies: Vec::new(),
        consumers: Vec::new(),
        plugin_configs: Vec::new(),
        upstreams,
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        frontend_tls_cert_path: None,
        frontend_tls_key_path: None,
        frontend_tls_source_namespace: None,
        frontend_tls_certificate_sources: Vec::new(),
        trust_bundles: None,
        mesh: None,
        http_tls_listen_ports: Default::default(),
        stream_tls_alpn_disabled_ports: Default::default(),
        mesh_revision: None,
        node_waypoint_udp_steer_destinations: Vec::new(),
        node_waypoint_udp_destination_routes: Vec::new(),
        k8s_mesh_overlay: Default::default(),
        k8s_granted_references: Default::default(),
        k8s_mesh_slice_source: None,
        validated_country_mmdb_generation: None,
        plugin_configs_before_local_injection: None,
        gateway_trust_bundles: Vec::new(),
    }
}

#[tokio::test]
async fn test_restart_aborts_handles_for_removed_upstream() {
    // Two upstreams, one target each. After restart with only one upstream,
    // the active task count should drop accordingly and the removed
    // upstream's stale entries in `active_unhealthy_targets` must be pruned.
    let checker = HealthChecker::new();

    let initial = config_with_upstreams(vec![
        make_upstream_with_active_probe("up-keep", vec![make_target("keep-host", 9001)], 60),
        make_upstream_with_active_probe("up-remove", vec![make_target("remove-host", 9002)], 60),
    ]);
    checker.start(&initial);
    assert_eq!(
        checker.active_task_count(),
        2,
        "two upstreams x one target each = two probe tasks"
    );

    // Simulate the unhealthy state for the to-be-removed upstream so we can
    // assert the restart prunes it.
    checker
        .active_unhealthy_targets
        .insert("ferrum|up-remove::remove-host:9002".to_string(), 12345);
    checker
        .active_unhealthy_targets
        .insert("ferrum|up-keep::keep-host:9001".to_string(), 67890);

    let after_remove = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-keep",
        vec![make_target("keep-host", 9001)],
        60,
    )]);
    checker.restart_with_shutdown(&after_remove, None);

    assert_eq!(
        checker.active_task_count(),
        1,
        "removed upstream's probe task should be aborted on restart"
    );
    assert!(
        !checker
            .active_unhealthy_targets
            .contains_key("ferrum|up-remove::remove-host:9002"),
        "stale unhealthy entry for removed upstream should be pruned"
    );
    assert!(
        checker
            .active_unhealthy_targets
            .contains_key("ferrum|up-keep::keep-host:9001"),
        "kept upstream's unhealthy state must survive the restart"
    );
}

/// Dispatch keeps honoring a failure mark, and only a probe clears it, so a mark
/// must not outlive the active check that set it.
#[tokio::test]
async fn test_restart_clears_marks_of_an_upstream_that_lost_its_active_check() {
    let checker = HealthChecker::new();
    let checked = make_upstream_with_active_probe("up", vec![make_target("host", 9001)], 60);
    checker.start(&config_with_upstreams(vec![checked.clone()]));
    checker
        .active_unhealthy_targets
        .insert("ferrum|up::host:9001".to_string(), 1);

    checker.restart_with_shutdown(&config_with_upstreams(vec![checked.clone()]), None);
    assert!(
        checker
            .active_unhealthy_targets
            .contains_key("ferrum|up::host:9001"),
        "a mark survives while the target is still probed"
    );

    let mut unchecked = checked;
    unchecked
        .health_checks
        .as_mut()
        .expect("active check")
        .active = None;
    checker.restart_with_shutdown(&config_with_upstreams(vec![unchecked]), None);
    assert_eq!(checker.active_task_count(), 0);
    assert!(checker.active_unhealthy_targets.is_empty());
}

#[tokio::test]
async fn test_restart_spawns_handles_for_new_upstream() {
    // Start with one upstream, then restart with an additional one. The
    // active task count should grow accordingly so the new upstream's
    // targets actually get probed.
    let checker = HealthChecker::new();

    let initial = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-original",
        vec![make_target("orig-host", 9100)],
        60,
    )]);
    checker.start(&initial);
    assert_eq!(checker.active_task_count(), 1);

    let after_add = config_with_upstreams(vec![
        make_upstream_with_active_probe("up-original", vec![make_target("orig-host", 9100)], 60),
        make_upstream_with_active_probe(
            "up-new",
            vec![
                make_target("new-host-a", 9101),
                make_target("new-host-b", 9102),
            ],
            60,
        ),
    ]);
    checker.restart_with_shutdown(&after_add, None);

    assert_eq!(
        checker.active_task_count(),
        3,
        "1 task for the existing upstream + 2 for the new one's two targets"
    );
}

#[tokio::test]
async fn test_restart_picks_up_changed_interval() {
    // Same upstream, changed interval. The old task is aborted and a new
    // one is spawned with the new parameters — without a restart, the old
    // 60s interval would persist forever. We can't directly observe the
    // interval value (it's owned by the spawned task) but we can confirm
    // the handle was replaced: aborting the old task is observable via the
    // replaced JoinHandle in `active_check_handles`. We check this via
    // `active_task_count` invariance + Tokio's JoinHandle::is_finished()
    // semantics on the original handle.
    let checker = HealthChecker::new();

    let initial = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-iv",
        vec![make_target("iv-host", 9200)],
        60,
    )]);
    checker.start(&initial);
    assert_eq!(checker.active_task_count(), 1);

    // Restart with a different interval (same upstream id and target so
    // the diff is purely "probe parameters changed").
    let after_change = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-iv",
        vec![make_target("iv-host", 9200)],
        5,
    )]);
    checker.restart_with_shutdown(&after_change, None);

    assert_eq!(
        checker.active_task_count(),
        1,
        "still one upstream-target → one task, but the underlying handle was replaced"
    );

    // Yield so the abort signal propagates to the original task. The
    // replacement task is still running with the new interval.
    tokio::task::yield_now().await;
}

#[tokio::test]
async fn test_restart_when_all_upstreams_removed() {
    // Going from N upstreams to zero must abort every probe task and
    // leave `active_unhealthy_targets` empty (no leak).
    let checker = HealthChecker::new();

    let initial = config_with_upstreams(vec![
        make_upstream_with_active_probe("a", vec![make_target("host-a", 9301)], 60),
        make_upstream_with_active_probe("b", vec![make_target("host-b", 9302)], 60),
    ]);
    checker.start(&initial);
    assert_eq!(checker.active_task_count(), 2);

    checker
        .active_unhealthy_targets
        .insert("a::host-a:9301".to_string(), 1);
    checker
        .active_unhealthy_targets
        .insert("b::host-b:9302".to_string(), 2);

    let empty = config_with_upstreams(vec![]);
    checker.restart_with_shutdown(&empty, None);

    assert_eq!(
        checker.active_task_count(),
        0,
        "all probe tasks must be aborted when upstreams go to zero"
    );
    assert!(
        checker.active_unhealthy_targets.is_empty(),
        "active unhealthy entries must be pruned when no upstreams remain"
    );
}

/// Issue #7206: the per-upstream probe generation map keeps a cell only for
/// upstreams that still have an active check, so generated upstream ids do
/// not accumulate for the process lifetime.
#[tokio::test]
async fn test_restart_prunes_probe_generation_for_removed_upstreams() {
    let checker = HealthChecker::new();

    let initial = config_with_upstreams(vec![
        make_upstream_with_active_probe("gen-keep", vec![make_target("gen-keep-host", 9401)], 60),
        make_upstream_with_active_probe(
            "gen-remove",
            vec![make_target("gen-remove-host", 9402)],
            60,
        ),
    ]);
    checker.start(&initial);
    assert_eq!(checker.upstream_probe_generation_len_for_test(), 2);

    let after_remove = config_with_upstreams(vec![make_upstream_with_active_probe(
        "gen-keep",
        vec![make_target("gen-keep-host", 9401)],
        60,
    )]);
    checker.restart_with_shutdown(&after_remove, None);
    assert_eq!(
        checker.upstream_probe_generation_len_for_test(),
        1,
        "the removed upstream's generation cell must be pruned on reload"
    );
    assert_eq!(checker.active_task_count(), 1);

    checker.restart_with_shutdown(&config_with_upstreams(vec![]), None);
    assert_eq!(checker.upstream_probe_generation_len_for_test(), 0);
    assert_eq!(checker.active_task_count(), 0);
}

// ─── Production start → take → restart ownership (issue #2383) ───────────────

/// TCP accept counter used to observe whether a drained startup generation
/// keeps probing after reload.
async fn counting_tcp_server() -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicU64::new(0));
    let count_task = count.clone();
    tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            count_task.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, count)
}

async fn wait_for_min_probes(count: &AtomicU64, min: u64, timeout: Duration) {
    let started = Instant::now();
    loop {
        if count.load(Ordering::SeqCst) >= min {
            return;
        }
        if started.elapsed() > timeout {
            panic!(
                "timed out waiting for {min} probes; saw {}",
                count.load(Ordering::SeqCst)
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Await every drained `JoinHandle` of a retired generation and assert the
/// task actually ended.
///
/// Awaiting (rather than polling `is_finished()` a fixed number of times) keeps
/// the assertion deterministic on a busy hosted runner. A retired task ends
/// either because `HealthChecker` aborted it through its retained AbortHandle
/// (`JoinError::is_cancelled`) or because it observed the generation fence and
/// returned cleanly.
async fn assert_generation_retired(taken: Vec<tokio::task::JoinHandle<()>>, context: &str) {
    for handle in taken {
        let join = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap_or_else(|_| panic!("{context}: retired task did not finish"));
        assert!(
            join.is_ok() || join.as_ref().err().is_some_and(|e| e.is_cancelled()),
            "{context}: retired task must end via abort cancel or fence exit: {join:?}"
        );
    }
}

fn make_upstream_with_active_probe_tls(
    id: &str,
    targets: Vec<UpstreamTarget>,
    interval_seconds: u64,
    use_tls: bool,
) -> Upstream {
    let mut upstream = make_upstream_with_active_probe(id, targets, interval_seconds);
    if let Some(hc) = upstream.health_checks.as_mut()
        && let Some(active) = hc.active.as_mut()
    {
        active.use_tls = use_tls;
    }
    upstream
}

#[tokio::test]
async fn test_take_retains_cancel_visibility_for_reload() {
    // Production ownership: ProxyState::new starts tasks then immediately
    // drains JoinHandles. Cancel ownership must remain with HealthChecker.
    let checker = HealthChecker::new();
    let initial = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-take",
        vec![make_target("take-host", 9400)],
        60,
    )]);
    checker.start_with_shutdown(&initial, None);
    assert_eq!(checker.active_task_count(), 1);

    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        checker.active_task_count(),
        1,
        "take must not hide the startup generation from reload/drop cancel"
    );
    assert!(
        !taken[0].is_finished(),
        "drained JoinHandle must remain awaitable for graceful shutdown"
    );
}

#[tokio::test]
async fn test_take_then_restart_stops_probes_for_removed_target() {
    // Reproduces the production sequence that previously orphaned the
    // startup generation: start_with_shutdown → take → restart.
    let (addr_keep, count_keep) = counting_tcp_server().await;
    let (addr_remove, count_remove) = counting_tcp_server().await;

    let checker = HealthChecker::new();
    let initial = config_with_upstreams(vec![
        make_upstream_with_active_probe(
            "up-keep",
            vec![make_target(&addr_keep.ip().to_string(), addr_keep.port())],
            1,
        ),
        make_upstream_with_active_probe(
            "up-remove",
            vec![make_target(
                &addr_remove.ip().to_string(),
                addr_remove.port(),
            )],
            1,
        ),
    ]);
    checker.start_with_shutdown(&initial, None);
    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 2);

    wait_for_min_probes(&count_keep, 1, Duration::from_secs(5)).await;
    wait_for_min_probes(&count_remove, 1, Duration::from_secs(5)).await;

    let after_remove = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-keep",
        vec![make_target(&addr_keep.ip().to_string(), addr_keep.port())],
        1,
    )]);
    checker.restart_with_shutdown(&after_remove, None);

    assert_generation_retired(taken, "restart must abort the drained startup generation").await;
    assert_eq!(checker.active_task_count(), 1);

    let remove_baseline = count_remove.load(Ordering::SeqCst);
    let keep_baseline = count_keep.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2200)).await;

    assert_eq!(
        count_remove.load(Ordering::SeqCst),
        remove_baseline,
        "removed target must not receive probes from an orphaned startup generation"
    );
    assert!(
        count_keep.load(Ordering::SeqCst) > keep_baseline,
        "kept target must still be probed by the replacement generation"
    );
    assert!(
        !checker.active_unhealthy_targets.contains_key(&format!(
            "{}::{}:{}",
            rk("up-remove"),
            addr_remove.ip(),
            addr_remove.port()
        )),
        "stale unhealthy state for the removed upstream must be pruned"
    );
    assert!(
        !checker.has_active_target_state_for_test(&format!(
            "{}::{}:{}",
            rk("up-remove"),
            addr_remove.ip(),
            addr_remove.port()
        )),
        "retired mid-flight probes must not re-insert pruned target_states keys"
    );
}

#[tokio::test]
async fn test_take_then_restart_picks_up_interval_change() {
    // Same target, slower interval after reload. If the drained 1s generation
    // survived, accepts would keep arriving every second.
    let (addr, count) = counting_tcp_server().await;
    let checker = HealthChecker::new();
    let initial = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-iv",
        vec![make_target(&addr.ip().to_string(), addr.port())],
        1,
    )]);
    checker.start_with_shutdown(&initial, None);
    let taken = checker.take_active_check_handles();
    wait_for_min_probes(&count, 1, Duration::from_secs(5)).await;

    let after_change = config_with_upstreams(vec![make_upstream_with_active_probe(
        "up-iv",
        vec![make_target(&addr.ip().to_string(), addr.port())],
        3600,
    )]);
    checker.restart_with_shutdown(&after_change, None);

    assert_generation_retired(
        taken,
        "interval change must retire the drained 1s generation",
    )
    .await;

    // Replacement generation fires one immediate interval tick, then sleeps
    // for 3600s. An orphaned 1s generation would add ~2 more probes here.
    let baseline = count.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let after = count.load(Ordering::SeqCst);
    assert!(
        after <= baseline + 1,
        "interval change must retire the drained 1s generation; baseline={baseline} after={after}"
    );
    assert_eq!(checker.active_task_count(), 1);
}

#[tokio::test]
async fn test_take_then_restart_picks_up_tls_policy_change() {
    // use_tls flip must abort the drained generation and spawn a replacement
    // under the new probe client policy (same host/port).
    let checker = HealthChecker::new();
    let initial = config_with_upstreams(vec![make_upstream_with_active_probe_tls(
        "up-tls",
        vec![make_target("tls-host", 9443)],
        60,
        false,
    )]);
    checker.start_with_shutdown(&initial, None);
    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 1);
    assert_eq!(checker.active_task_count(), 1);

    let after_tls = config_with_upstreams(vec![make_upstream_with_active_probe_tls(
        "up-tls",
        vec![make_target("tls-host", 9443)],
        60,
        true,
    )]);
    checker.restart_with_shutdown(&after_tls, None);

    assert_generation_retired(
        taken,
        "TLS policy reload must abort the drained startup probe task",
    )
    .await;
    assert_eq!(
        checker.active_task_count(),
        1,
        "replacement generation must own exactly one probe task"
    );
}

#[tokio::test]
async fn test_take_then_restart_stops_stale_passive_recovery() {
    // Drained passive-recovery scanner must exit after reload removes recovery
    // with no pending auto-recover ejection (AbortHandle cancel + generation
    // fence). Adapted from the pre-#3128 per-upstream timer ownership test.
    let checker = HealthChecker::new();
    let initial = config_with_upstreams(vec![make_upstream_passive_only(
        "up-passive",
        vec![make_target("passive-host", 9500)],
        30,
    )]);
    checker.start_with_shutdown(&initial, None);
    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 1, "passive recovery scanner must be spawned");
    assert_eq!(
        checker.active_task_count(),
        1,
        "take must retain cancel visibility for the recovery scanner"
    );

    checker.restart_with_shutdown(&config_with_upstreams(vec![]), None);

    assert_generation_retired(
        taken,
        "reload must retire the drained passive-recovery scanner",
    )
    .await;
    assert_eq!(
        checker.active_task_count(),
        0,
        "no pending auto-recover ejection and no passive policy must not spawn a scanner"
    );
}

#[tokio::test]
async fn test_take_then_shutdown_signal_drains_taken_handles_cleanly() {
    // Graceful shutdown path: modes await the drained JoinHandles while the
    // watch channel — not abort — retires the tasks. Retaining AbortHandles
    // must not detach or pre-abort them, so every join here has to come back
    // clean (never `JoinError::Cancelled`).
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let checker = HealthChecker::new();
    let config = config_with_upstreams(vec![
        make_upstream_with_active_probe("up-sd", vec![make_target("sd-host", 9600)], 3600),
        make_upstream_passive_only("up-sd-passive", vec![make_target("sd-host", 9601)], 30),
    ]);
    checker.start_with_shutdown(&config, Some(shutdown_rx));

    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 2, "one active probe + one recovery scanner");

    shutdown_tx.send(true).expect("shutdown receiver alive");

    for handle in taken {
        let join = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("shutdown signal must drain the taken handle");
        join.expect("graceful shutdown must not abort a drained task");
    }
}

// ─── Passive recovery scoping (#2388 / #2943) ─────────────────────────────────

fn make_upstream_passive_only(
    id: &str,
    targets: Vec<UpstreamTarget>,
    healthy_after_seconds: u64,
) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: default_namespace(),
        name: Some(format!("upstream-{}", id)),
        targets,
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: Some(HealthCheckConfig {
            active: None,
            passive: Some(PassiveHealthCheck {
                unhealthy_threshold: 1,
                healthy_after_seconds,
                ..PassiveHealthCheck::default()
            }),
        }),
        service_discovery: None,
        subsets: None,
        port_overrides: HashMap::new(),
        source_locality: None,
        source_labels: Default::default(),
        locality_lb_strict: false,
        locality_lb_setting: None,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        backend_tls_sni: None,
        backend_tls_san_allow_list: Vec::new(),
        resolved_subset_tls: HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    }
}

fn eject_once(
    checker: &HealthChecker,
    proxy: &str,
    upstream: &str,
    target: &UpstreamTarget,
    healthy_after: u64,
) {
    let config = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: healthy_after,
        ..PassiveHealthCheck::default()
    };
    checker.report_response(
        DEFAULT_NAMESPACE,
        proxy,
        upstream,
        target,
        500,
        false,
        Some(&config),
    );
}

#[tokio::test]
async fn per_port_only_passive_policy_recovers_via_entry_deadline() {
    // Upstream has NO base passive policy; only a per-port overlay. Recovery
    // must still fire from the ejection's stored deadline.
    use ferrum_edge::config::types::UpstreamPortOverride;

    let target = make_target("10.0.0.8", 8443);
    let port_passive = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 5,
        ..PassiveHealthCheck::default()
    };
    let mut upstream = make_upstream_passive_only("up1", vec![target.clone()], 0);
    // Clear base passive — port-only.
    upstream.health_checks = None;
    upstream.port_overrides.insert(
        8443,
        UpstreamPortOverride {
            passive_health_check: Some(port_passive.clone()),
            ..Default::default()
        },
    );

    let checker = HealthChecker::new();
    let cfg = config_with_upstreams(vec![upstream]);
    checker.start_with_shutdown(&cfg, None);
    assert_eq!(
        checker.active_task_count(),
        1,
        "per-port-only healthy_after>0 must spawn the recovery scanner"
    );

    checker.report_response(
        DEFAULT_NAMESPACE,
        "proxy-port",
        "up1",
        &target,
        500,
        false,
        Some(&port_passive),
    );
    assert!(is_passive_unhealthy(
        &checker,
        "proxy-port",
        "10.0.0.8:8443"
    ));

    // Backdate the entry deadline and recover synchronously (deterministic).
    {
        let ps = checker.passive_health.get(&rk("proxy-port")).unwrap();
        let mut entry = ps.unhealthy.get_mut("10.0.0.8:8443").unwrap();
        entry.recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(
        !is_passive_unhealthy(&checker, "proxy-port", "10.0.0.8:8443"),
        "per-port-only ejection must auto-recover from its stored deadline"
    );
}

#[tokio::test]
async fn subset_only_passive_policy_recovers_via_entry_deadline() {
    use ferrum_edge::config::types::ResolvedSubsetTrafficPolicy;

    let target = make_target("10.0.0.9", 8080);
    let subset_passive = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 7,
        ..PassiveHealthCheck::default()
    };
    let mut upstream = make_upstream_passive_only("up-sub", vec![target.clone()], 0);
    upstream.health_checks = None;
    upstream.resolved_subset_tls.insert(
        "v1".to_string(),
        ResolvedSubsetTrafficPolicy {
            tls: None,
            passive_health_check: Some(subset_passive.clone()),
            ..Default::default()
        },
    );

    let checker = HealthChecker::new();
    checker.start_with_shutdown(&config_with_upstreams(vec![upstream]), None);
    assert_eq!(checker.active_task_count(), 1);

    checker.report_response(
        DEFAULT_NAMESPACE,
        "proxy-sub",
        "up-sub",
        &target,
        500,
        false,
        Some(&subset_passive),
    );
    assert!(is_passive_unhealthy(&checker, "proxy-sub", "10.0.0.9:8080"));

    {
        let ps = checker.passive_health.get(&rk("proxy-sub")).unwrap();
        let mut entry = ps.unhealthy.get_mut("10.0.0.9:8080").unwrap();
        entry.recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(!is_passive_unhealthy(
        &checker,
        "proxy-sub",
        "10.0.0.9:8080"
    ));
}

#[test]
fn shared_endpoint_independent_cooldowns_across_proxies() {
    // Proxy A (5s) and proxy B (300s) share host:port. A's recovery must not
    // clear B's ejection.
    let target = make_target("10.0.0.8", 8443);
    let short = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 5,
        ..PassiveHealthCheck::default()
    };
    let long = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 300,
        ..PassiveHealthCheck::default()
    };

    let checker = HealthChecker::new();
    checker.report_response(
        DEFAULT_NAMESPACE,
        "proxy-a",
        "up-a",
        &target,
        500,
        false,
        Some(&short),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        "proxy-b",
        "up-b",
        &target,
        500,
        false,
        Some(&long),
    );
    assert!(is_passive_unhealthy(&checker, "proxy-a", "10.0.0.8:8443"));
    assert!(is_passive_unhealthy(&checker, "proxy-b", "10.0.0.8:8443"));

    {
        let ps = checker.passive_health.get(&rk("proxy-a")).unwrap();
        let entry = ps.unhealthy.get("10.0.0.8:8443").unwrap();
        assert_eq!(entry.recover_at_tick_ms - entry.ejected_at_tick_ms, 5_000);
    }
    {
        let ps = checker.passive_health.get(&rk("proxy-b")).unwrap();
        let entry = ps.unhealthy.get("10.0.0.8:8443").unwrap();
        assert_eq!(entry.recover_at_tick_ms - entry.ejected_at_tick_ms, 300_000);
    }

    // Only A's deadline is due.
    {
        let ps = checker.passive_health.get(&rk("proxy-a")).unwrap();
        ps.unhealthy
            .get_mut("10.0.0.8:8443")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(!is_passive_unhealthy(&checker, "proxy-a", "10.0.0.8:8443"));
    assert!(
        is_passive_unhealthy(&checker, "proxy-b", "10.0.0.8:8443"),
        "proxy-b must retain its independent 300s cooldown"
    );
}

#[tokio::test]
async fn passive_recovery_deadline_survives_policy_reload() {
    let target = make_target("backend1", 8080);
    let checker = HealthChecker::new();

    // Eject under a 30s policy, then reload to a 1s policy — the original
    // deadline must still govern this ejection.
    eject_once(&checker, TEST_PROXY, "up1", &target, 30);
    let original_deadline = {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        let entry = ps.unhealthy.get("backend1:8080").unwrap();
        assert_eq!(entry.recover_at_tick_ms - entry.ejected_at_tick_ms, 30_000);
        entry.recover_at_tick_ms
    };

    let reloaded = make_upstream_passive_only("up1", vec![target.clone()], 1);
    checker.restart_with_shutdown(&config_with_upstreams(vec![reloaded]), None);

    let after_reload = {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get("backend1:8080")
            .unwrap()
            .recover_at_tick_ms
    };
    assert_eq!(
        after_reload, original_deadline,
        "reload must not rewrite an in-flight ejection's recovery deadline"
    );

    // Premature scan (deadline still in the future) must not recover.
    checker.recover_due_passive_ejections();
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));

    {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get_mut("backend1:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[tokio::test]
async fn in_flight_passive_recovery_scanner_survives_policy_removal() {
    let target = make_target("backend1", 8080);
    let checker = HealthChecker::new();
    eject_once(&checker, TEST_PROXY, "up1", &target, 30);

    let mut reloaded = make_upstream_passive_only("up1", vec![target], 0);
    reloaded.health_checks = None;
    checker.restart_with_shutdown(&config_with_upstreams(vec![reloaded]), None);

    assert_eq!(
        checker.active_task_count(),
        1,
        "an in-flight auto-recovery deadline must retain a scanner after its policy is removed"
    );
}

#[tokio::test]
async fn service_discovery_only_target_recovers_after_passive_ejection() {
    // Target is not in the static upstream.targets list used at scanner spawn —
    // recovery must still clear it because deadlines live on the entry.
    let static_target = make_target("static-a", 8080);
    let sd_target = make_target("sd-only-b", 8080);
    let mut upstream = make_upstream_passive_only("up-sd", vec![static_target], 1);

    let checker = HealthChecker::new();
    checker.start_with_shutdown(&config_with_upstreams(vec![upstream.clone()]), None);

    let pasv = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 1,
        ..PassiveHealthCheck::default()
    };
    // Simulate SD publish: report failures for a target never present in static config.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "up-sd",
        &sd_target,
        500,
        false,
        Some(&pasv),
    );
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "sd-only-b:8080"));

    {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get_mut("sd-only-b:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "sd-only-b:8080"),
        "SD-only targets must recover; recovery must not freeze keys from static targets"
    );

    // Ensure scanner still runs after SD-style target set growth on reload.
    upstream.targets.push(sd_target);
    checker.restart_with_shutdown(&config_with_upstreams(vec![upstream]), None);
    assert_eq!(checker.active_task_count(), 1);
}

#[test]
fn success_based_recovery_still_clears_passive_ejection() {
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 300,
        ..PassiveHealthCheck::default()
    };
    let checker = HealthChecker::new();
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "up1",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "up1",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
}

#[tokio::test]
async fn passive_recovery_scanner_exits_on_generation_fence_after_take() {
    // Modes drain JoinHandles via take_active_check_handles at startup.
    // AbortHandles retain cancel ownership across take (issue #2383), and the
    // generation fence still forces a stale scanner to exit on its next tick.
    let checker = HealthChecker::new();
    let upstream = make_upstream_passive_only("up-fence", vec![make_target("fence-a", 8080)], 30);
    checker.start_with_shutdown(&config_with_upstreams(vec![upstream]), None);
    assert_eq!(checker.active_task_count(), 1);

    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        checker.active_task_count(),
        1,
        "take must not hide the scanner from reload/drop cancel ownership"
    );

    checker.restart_with_shutdown(&config_with_upstreams(vec![]), None);
    assert_eq!(
        checker.active_task_count(),
        0,
        "disabled passive recovery must not spawn a replacement scanner"
    );

    let handle = taken.into_iter().next().expect("taken scanner handle");
    let join = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("stale scanner must exit after abort and/or generation fence");
    // AbortHandle cancel yields JoinError::Cancelled; a pure fence exit is Ok(()).
    assert!(
        join.is_ok() || join.as_ref().err().is_some_and(|e| e.is_cancelled()),
        "scanner task should finish via abort cancel or clean fence exit: {join:?}"
    );
}

#[tokio::test]
async fn passive_recovery_scanner_replaces_taken_generation_on_reload() {
    let checker = HealthChecker::new();
    let upstream = make_upstream_passive_only("up-fence2", vec![make_target("fence-b", 8080)], 30);
    checker.start_with_shutdown(&config_with_upstreams(vec![upstream.clone()]), None);

    let taken = checker.take_active_check_handles();
    assert_eq!(taken.len(), 1);
    assert_eq!(
        checker.active_task_count(),
        1,
        "take must retain cancel visibility for the drained scanner"
    );

    // Reload still needs passive recovery: spawn a fresh scanner and
    // fence/abort the taken one.
    checker.restart_with_shutdown(&config_with_upstreams(vec![upstream]), None);
    assert_eq!(checker.active_task_count(), 1);

    let stale = taken.into_iter().next().expect("taken scanner handle");
    let join = tokio::time::timeout(Duration::from_secs(3), stale)
        .await
        .expect("previous generation scanner must exit after reload fence/abort");
    assert!(
        join.is_ok() || join.as_ref().err().is_some_and(|e| e.is_cancelled()),
        "scanner task should finish via abort cancel or clean fence exit: {join:?}"
    );
    assert_eq!(
        checker.active_task_count(),
        1,
        "current generation scanner must remain registered"
    );
}

#[tokio::test]
async fn active_probes_do_not_start_for_empty_static_targets() {
    let checker = HealthChecker::new();
    let upstream = make_upstream_with_active_probe("sd-empty", vec![], 60);
    checker.start(&config_with_upstreams(vec![upstream]));
    assert_eq!(
        checker.active_task_count(),
        0,
        "SD-only upstreams have no static targets to probe at start"
    );
    assert!(!checker.has_running_active_probes(DEFAULT_NAMESPACE, "sd-empty"));
}

#[tokio::test]
async fn restart_upstream_probes_starts_and_shrinks_discovered_targets() {
    let checker = HealthChecker::new();
    let upstream = make_upstream_with_active_probe("sd-up", vec![], 60);
    checker.start(&config_with_upstreams(vec![upstream.clone()]));
    assert_eq!(checker.active_task_count(), 0);

    let active = upstream
        .health_checks
        .as_ref()
        .and_then(|hc| hc.active.clone())
        .expect("active health check");
    let tls = BackendTlsConfig::from_upstream(&upstream);

    checker.restart_upstream_probes(
        DEFAULT_NAMESPACE,
        "sd-up",
        &[make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)],
        active.clone(),
        tls.clone(),
    );
    assert_eq!(checker.active_task_count(), 2);
    assert!(checker.has_running_active_probes(DEFAULT_NAMESPACE, "sd-up"));

    checker.restart_upstream_probes(
        DEFAULT_NAMESPACE,
        "sd-up",
        &[make_target("10.0.0.1", 8080), make_target("10.0.0.2", 8080)],
        active.clone(),
        tls.clone(),
    );
    assert_eq!(
        checker.active_task_count(),
        2,
        "unchanged discovered set must not respawn probes"
    );

    checker.restart_upstream_probes(
        DEFAULT_NAMESPACE,
        "sd-up",
        &[make_target("10.0.0.1", 8080)],
        active.clone(),
        tls.clone(),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(checker.active_task_count(), 1);

    checker.restart_upstream_probes(DEFAULT_NAMESPACE, "sd-up", &[], active, tls);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(checker.active_task_count(), 0);
    assert!(!checker.has_running_active_probes(DEFAULT_NAMESPACE, "sd-up"));
}

#[tokio::test]
async fn restart_upstream_probes_does_not_cancel_other_upstreams() {
    let checker = HealthChecker::new();
    let up_a = make_upstream_with_active_probe("up-a", vec![make_target("a.local", 9001)], 60);
    let up_b = make_upstream_with_active_probe("up-b", vec![make_target("b.local", 9002)], 60);
    checker.start(&config_with_upstreams(vec![up_a.clone(), up_b.clone()]));
    assert_eq!(checker.active_task_count(), 2);

    let active = up_a
        .health_checks
        .as_ref()
        .and_then(|hc| hc.active.clone())
        .expect("active health check");
    let tls = BackendTlsConfig::from_upstream(&up_a);
    checker.restart_upstream_probes(
        DEFAULT_NAMESPACE,
        "up-a",
        &[make_target("a1.local", 9001), make_target("a2.local", 9002)],
        active,
        tls,
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(checker.active_task_count(), 3);
    assert!(checker.has_running_active_probes(DEFAULT_NAMESPACE, "up-b"));
}

// ── Istio consecutive-error semantics (issue #4292) ────────────────────────

fn consecutive_policy(threshold: u32) -> PassiveHealthCheck {
    PassiveHealthCheck {
        unhealthy_status_codes: vec![500, 502, 503, 504],
        unhealthy_threshold: threshold,
        // Deliberately wide: under consecutive semantics the window must not
        // participate in the decision at all.
        unhealthy_window_seconds: 600,
        healthy_after_seconds: 30,
        max_ejection_percent: None,
        consecutive_error_mode: true,
        consecutive_5xx_ejection_disabled: false,
        ..Default::default()
    }
}

/// The test the windowed model could not express: a target alternating
/// success/failure must NEVER reach the threshold under Istio
/// `consecutive5xxErrors` semantics, even though the sliding window would have
/// counted far more than `unhealthy_threshold` failures.
#[test]
fn alternating_failures_never_eject_under_consecutive_semantics() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(5);

    for _ in 0..50 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            200,
            false,
            Some(&config),
        );
    }

    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "a success between failures resets the streak, so no ejection may occur"
    );
}

/// A true consecutive streak still ejects at exactly the threshold.
#[test]
fn true_consecutive_failures_eject_at_the_threshold() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(5);

    report_failures(&checker, TEST_PROXY, &target, &config, 4);
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "must not eject below the consecutive threshold"
    );

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "the fifth consecutive failure must eject"
    );
}

/// The same alternating pattern DOES eject under Ferrum's native windowed
/// model — the two semantics stay distinct, and the default is unchanged.
#[test]
fn windowed_mode_still_ejects_on_alternating_failures() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 5,
        unhealthy_window_seconds: 600,
        ..PassiveHealthCheck::default()
    };
    assert!(!config.consecutive_error_mode, "windowed is the default");

    // Interleaved, ending on a failure: a trailing success would re-admit the
    // target through on-success recovery and hide the windowed decision.
    for index in 0..5 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        if index < 4 {
            checker.report_response(
                DEFAULT_NAMESPACE,
                TEST_PROXY,
                "test-upstream",
                &target,
                200,
                false,
                Some(&config),
            );
        }
    }

    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "windowed semantics count every in-window failure regardless of streaks"
    );
}

/// Istio `consecutive5xxErrors: 0` disables the consecutive-5xx detector.
/// Matching HTTP 5xx and locally originated connection failures (the Envoy
/// 5xx bucket when split mode is off) must not eject. Native windowed
/// policies never set this sentinel.
#[test]
fn disabled_consecutive_5xx_detector_never_ejects_on_status_errors() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        consecutive_error_mode: true,
        consecutive_5xx_ejection_disabled: true,
        unhealthy_threshold: 1,
        ..consecutive_policy(1)
    };

    report_failures(&checker, TEST_PROXY, &target, &config, 100);
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "consecutive5xxErrors: 0 must not eject on HTTP 5xx"
    );
}

#[test]
fn disabled_consecutive_5xx_detector_never_ejects_on_connection_errors() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        consecutive_error_mode: true,
        consecutive_5xx_ejection_disabled: true,
        unhealthy_threshold: 1,
        ..consecutive_policy(1)
    };

    for _ in 0..100 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            0,
            true,
            Some(&config),
        );
    }
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "consecutive5xxErrors: 0 must not eject on locally originated connection errors"
    );
    assert_eq!(
        checker.consecutive_failures_for_test(DEFAULT_NAMESPACE, TEST_PROXY, "backend1:8080"),
        0,
        "a disabled 5xx detector must not increment the consecutive streak"
    );
}

#[test]
fn native_windowed_connection_errors_still_eject_when_5xx_detector_is_enabled() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        ..PassiveHealthCheck::default()
    };
    assert!(!config.consecutive_error_mode);
    assert!(!config.consecutive_5xx_ejection_disabled);

    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "native windowed policy must not eject below threshold"
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "native windowed policy still counts connection errors when the Istio disable sentinel is unset"
    );
}

/// Top-level `consecutive5xxErrors: 0` sets the disable sentinel without
/// flipping `consecutive_error_mode`. Connection errors must still be ignored.
#[test]
fn disabled_5xx_detector_without_consecutive_mode_still_ignores_connection_errors() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = PassiveHealthCheck {
        consecutive_5xx_ejection_disabled: true,
        unhealthy_threshold: 1,
        ..PassiveHealthCheck::default()
    };
    assert!(!config.consecutive_error_mode);

    for _ in 0..50 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            0,
            true,
            Some(&config),
        );
    }
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "explicit 0 must disable the 5xx bucket even when consecutive_error_mode is unset"
    );
}

/// Explicit nonzero consecutive thresholds still eject under consecutive mode.
#[test]
fn explicit_nonzero_consecutive_threshold_still_wins_over_disable_sentinel() {
    let checker = HealthChecker::new();
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(7);

    report_failures(&checker, TEST_PROXY, &target, &config, 6);
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "must not eject below the explicit consecutive threshold"
    );

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "the seventh consecutive failure must eject"
    );
}

/// Deterministic consecutive-mode stale-insert proof: a threshold failure
/// increments the streak, a later success resets it and observes no ejection,
/// then the older failure would have inserted from its cached count. The
/// live epoch/streak must win so the endpoint is not left ejected.
#[test]
fn consecutive_mode_success_wins_over_stale_threshold_insert() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(5);

    report_failures(&checker, TEST_PROXY, &target, &config, 4);
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "must not eject below the consecutive threshold"
    );

    let checker_for_success = Arc::clone(&checker);
    let target_for_success = target.clone();
    let config_for_success = config.clone();
    let mut success_observed_ejection = false;
    let mut hook = || {
        checker_for_success.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_success,
            200,
            false,
            Some(&config_for_success),
        );
        success_observed_ejection =
            is_passive_unhealthy(&checker_for_success, TEST_PROXY, "backend1:8080");
    };
    checker.report_response_with_after_consecutive_failure_count_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        &mut hook,
    );

    assert!(
        !success_observed_ejection,
        "the later success must observe no ejection (insert has not happened yet)"
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "a stale threshold insert must not leave the endpoint ejected after the later success"
    );
    assert_eq!(
        checker.consecutive_failures_for_test(DEFAULT_NAMESPACE, TEST_PROXY, "backend1:8080"),
        0,
        "the later success must own the live streak"
    );

    report_failures(&checker, TEST_PROXY, &target, &config, 5);
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "a fresh consecutive streak after the interleaved success must still eject"
    );
}

/// F1 publishes at generation G, then a later success plus a complete
/// post-success streak publish generation G+1 before F1's stale retract.
/// Retract must use the owned generation token and leave G+1 in place.
#[test]
fn consecutive_mode_stale_cleanup_cannot_retract_fresh_post_success_ejection() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(5);

    report_failures(&checker, TEST_PROXY, &target, &config, 4);
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "must not eject below the consecutive threshold"
    );

    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook_saw_new_generation = false;
    let mut hook = || {
        assert!(
            is_passive_unhealthy(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            "F1 must have published before the interleaving hook"
        );
        assert_eq!(
            consecutive_ejection_generation(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            Some(0),
            "F1 owns generation 0"
        );

        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            200,
            false,
            Some(&config_for_hook),
        );
        report_failures(
            &checker_for_hook,
            TEST_PROXY,
            &target_for_hook,
            &config_for_hook,
            5,
        );
        assert!(
            is_passive_unhealthy(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            "the fresh post-success streak must publish a newer ejection"
        );
        assert_eq!(
            consecutive_ejection_generation(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            Some(1),
            "the newer ejection must carry generation 1"
        );
        hook_saw_new_generation = true;
    };
    checker.report_response_with_after_consecutive_ejection_insert_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        &mut hook,
    );

    assert!(
        hook_saw_new_generation,
        "the insert hook must run so the race is deterministic"
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "stale F1 cleanup must not retract a fresh post-success ejection"
    );
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(1),
        "the live ejection must still be the post-success generation"
    );
}

/// Threshold 1: a failure CAS-increments, then a success retires that
/// generation before publication. Linearizable order is failure-then-success:
/// no ejection, packed streak 0. The two-atomic sequence could leave streak 1
/// while suppressing the failure as stale.
#[test]
fn consecutive_mode_overlapping_success_does_not_leave_orphan_streak_at_threshold_one() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(1);

    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook = || {
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            200,
            false,
            Some(&config_for_hook),
        );
    };
    checker.report_response_with_after_consecutive_failure_count_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        &mut hook,
    );

    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "success linearized after the overlapping failure must not leave an ejection"
    );
    assert_eq!(
        checker.consecutive_failures_for_test(DEFAULT_NAMESPACE, TEST_PROXY, "backend1:8080"),
        0,
        "packed CAS must not leave streak 1 after the success retired that generation"
    );
}

/// Success retires generation G, then a fresh threshold streak publishes G+1
/// before success `remove_if`. Cleanup must not delete the newer token.
#[test]
fn consecutive_mode_success_cleanup_cannot_retract_fresh_post_success_ejection() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(1);

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(0)
    );

    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook = || {
        report_failures(
            &checker_for_hook,
            TEST_PROXY,
            &target_for_hook,
            &config_for_hook,
            1,
        );
        assert_eq!(
            consecutive_ejection_generation(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            Some(1),
            "the post-success failure must publish generation 1 before success cleanup"
        );
    };
    checker.report_response_with_after_consecutive_success_reset_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
        &mut hook,
    );

    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "success cleanup must not retract a newer generation"
    );
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(1)
    );
}

/// Timer snapshots a due generation-0 ejection, then a success plus a fresh
/// streak publish generation 1 with the same backdated deadline. Deadline
/// equality alone would delete the newer record; the generation token must
/// keep it.
#[test]
fn consecutive_mode_timer_recovery_cannot_retract_fresh_post_success_ejection() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(5);

    report_failures(&checker, TEST_PROXY, &target, &config, 5);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get_mut("backend1:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(0)
    );

    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook = || {
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            200,
            false,
            Some(&config_for_hook),
        );
        report_failures(
            &checker_for_hook,
            TEST_PROXY,
            &target_for_hook,
            &config_for_hook,
            5,
        );
        {
            let ps = checker_for_hook
                .passive_health
                .get(&rk(TEST_PROXY))
                .unwrap();
            ps.unhealthy
                .get_mut("backend1:8080")
                .unwrap()
                .recover_at_tick_ms = 0;
        }
        assert_eq!(
            consecutive_ejection_generation(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            Some(1)
        );
    };
    checker.recover_due_passive_ejections_with_after_scan_hook_for_test(&mut hook);

    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "timer recovery must not retract a newer generation with the same deadline"
    );
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(1)
    );
}

/// Timer used to `remove_if` generation G, drop the DashMap lock, then retire
/// packed G. In that gap a concurrent failure could increment still-live G,
/// see a vacant map, republish G, and then the timer would advance packed
/// state to G+1 — stranding a stale G ejection.
///
/// The coupled retire-under-entry-lock closes that gap. This hook runs after
/// removal (lock released) and is the exact observation of the old
/// remove-before-retire window: the map is vacant, but packed G must already
/// be retired. A threshold failure in the hook therefore publishes G+1, never
/// a leftover G.
#[test]
fn consecutive_mode_timer_cannot_strand_republished_generation_after_remove() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend1", 8080);
    let config = consecutive_policy(1);

    report_failures(&checker, TEST_PROXY, &target, &config, 1);
    assert!(is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"));
    {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get_mut("backend1:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(0)
    );
    assert_eq!(
        checker.consecutive_packed_state_for_test(DEFAULT_NAMESPACE, TEST_PROXY, "backend1:8080",),
        (0, 1),
        "threshold-1 ejection owns packed generation 0"
    );

    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook_ran = false;
    let mut hook = || {
        assert_eq!(
            checker_for_hook.consecutive_packed_state_for_test(
                DEFAULT_NAMESPACE,
                TEST_PROXY,
                "backend1:8080",
            ),
            (1, 0),
            "packed G must already be retired before the map lock is released"
        );
        assert!(
            !is_passive_unhealthy(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            "generation 0 must already be gone from the map"
        );

        report_failures(
            &checker_for_hook,
            TEST_PROXY,
            &target_for_hook,
            &config_for_hook,
            1,
        );
        assert_eq!(
            consecutive_ejection_generation(&checker_for_hook, TEST_PROXY, "backend1:8080"),
            Some(1),
            "a post-retirement failure must publish the new generation"
        );
        assert_eq!(
            checker_for_hook.consecutive_packed_state_for_test(
                DEFAULT_NAMESPACE,
                TEST_PROXY,
                "backend1:8080",
            ),
            (1, 1),
            "the post-retirement failure must increment packed generation 1"
        );
        hook_ran = true;
    };
    checker.recover_due_passive_ejections_with_after_consecutive_remove_hook_for_test(&mut hook);

    assert!(
        hook_ran,
        "the remove hook must run so the race is deterministic"
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend1:8080"),
        "the post-retirement publication must remain"
    );
    assert_eq!(
        consecutive_ejection_generation(&checker, TEST_PROXY, "backend1:8080"),
        Some(1),
        "no stale generation-0 ejection may remain after packed retirement"
    );
    assert_eq!(
        checker.consecutive_packed_state_for_test(DEFAULT_NAMESPACE, TEST_PROXY, "backend1:8080",),
        (1, 1)
    );
}

// ── Active-probe timer: jitter + MissedTickBehavior::Delay (issue #4518) ─────
//
// One probe task is spawned per (upstream, target). Before #4518 the task used
// a bare `tokio::time::interval(interval)`: every target fired at t=0 and on an
// exact grid (a synchronised burst, re-formed on every reload), and the default
// `Burst` behaviour handed back every missed tick to a probe that outlived its
// interval, collapsing the `threshold x interval` ejection window.

fn probe_target_key(index: usize) -> String {
    format!("ferrum|api-upstream::backend-{index}.example.com:8080")
}

#[test]
fn active_probe_offsets_are_distinct_and_bounded_by_one_interval() {
    let interval = Duration::from_secs(10);
    let offsets: Vec<Duration> = (0..8)
        .map(|i| {
            ferrum_edge::health_check::probe_timer_for_test::start_offset(
                &probe_target_key(i),
                interval,
            )
        })
        .collect();

    for (i, offset) in offsets.iter().enumerate() {
        assert!(
            *offset < interval,
            "target {i} offset {offset:?} must land inside one interval"
        );
    }

    let mut sorted = offsets.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        offsets.len(),
        "8 targets must not share a first-probe instant: {offsets:?}"
    );
}

#[test]
fn active_probe_offset_is_stable_across_reconstructions() {
    // A reload re-spawns every probe task. The offset must be re-derived, not
    // re-drawn, or the whole fleet re-synchronises on a different grid.
    let interval = Duration::from_secs(10);
    let key = probe_target_key(3);
    let first = ferrum_edge::health_check::probe_timer_for_test::start_offset(&key, interval);
    let second = ferrum_edge::health_check::probe_timer_for_test::start_offset(&key, interval);
    assert_eq!(first, second);

    // Distinct keys, same interval: a different phase, still deterministic.
    let other = ferrum_edge::health_check::probe_timer_for_test::start_offset(
        &probe_target_key(4),
        interval,
    );
    assert_ne!(first, other);
}

#[test]
fn active_probe_offset_is_zero_for_a_zero_interval() {
    assert_eq!(
        ferrum_edge::health_check::probe_timer_for_test::start_offset(
            &probe_target_key(0),
            Duration::ZERO
        ),
        Duration::ZERO
    );
}

#[tokio::test(start_paused = true)]
async fn active_probe_first_tick_is_delayed_by_the_targets_offset() {
    let interval = Duration::from_secs(10);
    let key = probe_target_key(0);
    let offset = ferrum_edge::health_check::probe_timer_for_test::start_offset(&key, interval);
    assert!(!offset.is_zero(), "fixture key must produce a real offset");

    let start = tokio::time::Instant::now();
    let mut timer = ferrum_edge::health_check::probe_timer_for_test::timer(&key, interval);
    timer.tick().await;
    // Unjittered, this first tick would complete at t=0.
    assert_eq!(tokio::time::Instant::now() - start, offset);
}

#[tokio::test(start_paused = true)]
async fn slow_active_probe_yields_one_follow_up_tick_not_a_burst() {
    let interval = Duration::from_secs(10);
    let key = probe_target_key(1);
    let mut timer = ferrum_edge::health_check::probe_timer_for_test::timer(&key, interval);

    timer.tick().await;

    // A probe that runs for 2 x interval misses one scheduled tick.
    tokio::time::advance(interval * 2).await;

    // Delay hands back exactly one tick immediately...
    let resumed = tokio::time::Instant::now();
    timer.tick().await;
    assert_eq!(tokio::time::Instant::now(), resumed);

    // ...and then re-anchors a full interval out. Under `Burst` this second
    // tick would also be immediate, and `consecutive_failures` would reach
    // `unhealthy_threshold` in far less than `threshold x interval`.
    assert!(
        tokio::time::timeout(Duration::from_millis(1), timer.tick())
            .await
            .is_err(),
        "Burst catch-up tick leaked through: probes ran back to back"
    );

    tokio::time::advance(interval).await;
    timer.tick().await;
}

// ─── HTTP probe body drain and keep-alive reuse (issue #5791) ────────────────

const PROBE_BODY: &[u8] = b"{\"status\":\"ok\"}";

#[derive(Clone, Copy)]
enum ProbeBodyMode {
    /// `Content-Length` body written 10 ms after the response head.
    Delayed,
    /// `Content-Length: 0`.
    Empty,
    /// Declares a 15-byte body but never sends it.
    Stalled,
    /// Chunked body that never ends.
    Endless,
}

/// Persistent-connection HTTP/1.1 health server that counts accepted TCP
/// connections.
async fn keep_alive_health_server(
    status: &'static str,
    mode: ProbeBodyMode,
) -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicU64::new(0));
    let accepted_task = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            accepted_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = serve_health_requests(&mut stream, status, mode).await;
            });
        }
    });
    (addr, accepted)
}

async fn serve_health_requests(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    mode: ProbeBodyMode,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = Vec::new();
    let mut read = [0u8; 1024];
    loop {
        // Probes are bodiless GETs, so a request ends at its head.
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match stream.read(&mut read).await? {
                0 => return Ok(()),
                n => buf.extend_from_slice(&read[..n]),
            }
        };
        buf.drain(..head_end);

        match mode {
            ProbeBodyMode::Delayed => {
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    PROBE_BODY.len()
                );
                stream.write_all(head.as_bytes()).await?;
                stream.flush().await?;
                tokio::time::sleep(Duration::from_millis(10)).await;
                stream.write_all(PROBE_BODY).await?;
            }
            ProbeBodyMode::Empty => {
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await?;
            }
            ProbeBodyMode::Stalled => {
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: 15\r\n\r\n");
                stream.write_all(head.as_bytes()).await?;
                tokio::time::sleep(Duration::from_secs(60)).await;
                return Ok(());
            }
            ProbeBodyMode::Endless => {
                let head = format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n\r\n");
                stream.write_all(head.as_bytes()).await?;
                let chunk = [b'x'; 1024];
                loop {
                    stream.write_all(b"400\r\n").await?;
                    stream.write_all(&chunk).await?;
                    stream.write_all(b"\r\n").await?;
                }
            }
        }
    }
}

fn plain_probe_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

/// Runs six sequential probes 30 ms apart and returns the accepted connection
/// count.
async fn sequential_probe_connections(
    status: &'static str,
    mode: ProbeBodyMode,
    expect_healthy: bool,
) -> u64 {
    use ferrum_edge::health_check::http_probe_for_test;

    let (addr, accepted) = keep_alive_health_server(status, mode).await;
    let client = plain_probe_client();
    let url = format!("http://{addr}/health");
    for _ in 0..6 {
        let (healthy, failure) =
            http_probe_for_test(&client, &url, Duration::from_secs(2), &[200]).await;
        assert_eq!(healthy, expect_healthy, "unexpected verdict: {failure:?}");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    accepted.load(Ordering::SeqCst)
}

#[tokio::test]
async fn http_probe_reuses_connection_when_body_follows_headers() {
    let connections = sequential_probe_connections("200 OK", ProbeBodyMode::Delayed, true).await;
    assert_eq!(
        connections, 1,
        "probes must drain a small delayed body so the keep-alive connection is reused"
    );
}

#[tokio::test]
async fn http_probe_reuses_connection_for_unhealthy_status_with_body() {
    let status = "503 Service Unavailable";
    let connections = sequential_probe_connections(status, ProbeBodyMode::Delayed, false).await;
    assert_eq!(
        connections, 1,
        "unhealthy responses must also release the connection"
    );
}

#[tokio::test]
async fn http_probe_reuses_connection_for_empty_body() {
    let connections = sequential_probe_connections("200 OK", ProbeBodyMode::Empty, true).await;
    assert_eq!(connections, 1);
}

#[tokio::test]
async fn http_probe_stalled_body_keeps_status_verdict_and_is_time_bounded() {
    use ferrum_edge::health_check::http_probe_verdict_for_test;

    let (addr, _accepted) = keep_alive_health_server("200 OK", ProbeBodyMode::Stalled).await;
    let client = plain_probe_client();
    let url = format!("http://{addr}/health");
    let started = Instant::now();
    let (healthy, failure) =
        http_probe_verdict_for_test(&client, &url, Duration::from_secs(10), &[200]).await;
    let elapsed = started.elapsed();

    assert!(
        healthy,
        "a stalled body must not override the status verdict: {failure:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "a stalled response body must not delay the header-time verdict, took {elapsed:?}"
    );
}

#[tokio::test]
async fn http_probe_endless_body_keeps_status_verdict_and_is_byte_bounded() {
    use ferrum_edge::health_check::http_probe_for_test;

    let (addr, _accepted) = keep_alive_health_server("200 OK", ProbeBodyMode::Endless).await;
    let client = plain_probe_client();
    let url = format!("http://{addr}/health");
    let started = Instant::now();
    let (healthy, failure) =
        http_probe_for_test(&client, &url, Duration::from_secs(10), &[200]).await;
    let elapsed = started.elapsed();

    assert!(
        healthy,
        "an oversized body must not override the status verdict: {failure:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "body drain must stop at its byte limit, took {elapsed:?}"
    );
}

#[test]
fn consecutive_gateway_errors_ejects_on_502_503_504_and_resets_on_500() {
    let checker = HealthChecker::new();
    let target = make_target("backend-gw", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 5,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };

    // 502 increments both 5xx (1) and gateway (1).
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw:8080"
    ));

    // 500 increments 5xx (2) and resets gateway back to 0.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw:8080"
    ));

    // 503 increments 5xx (3) and gateway (1).
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        503,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw:8080"
    ));

    // 504 increments 5xx (4 < 5) and gateway (2 == threshold) -> ejects via gateway bucket!
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        504,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-gw:8080"),
        "two consecutive gateway errors (503, 504) must eject even when 5xx streak is below threshold"
    );

    // A 200 success recovers the target and clears streaks.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw:8080"
    ));
}

#[test]
fn consecutive_gateway_errors_works_when_5xx_disabled_and_counts_connection_errors_unless_split() {
    let checker = HealthChecker::new();
    let target = make_target("backend-gw-only", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 5,
        consecutive_error_mode: true,
        consecutive_5xx_ejection_disabled: true,
        consecutive_gateway_errors: Some(2),
        split_external_local_origin_errors: false,
        ..PassiveHealthCheck::default()
    };

    // 500 is not a gateway error and 5xx detector is disabled -> never ejects.
    for _ in 0..10 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw-only:8080"
    ));

    // With split=false, locally originated connection errors count as gateway errors.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw-only:8080"
    ));
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-gw-only:8080"),
        "connection_error + 502 must hit consecutiveGatewayErrors=2 when split=false"
    );
}

#[test]
fn split_external_local_origin_errors_isolates_connection_errors_from_5xx_and_gateway() {
    let checker = HealthChecker::new();
    let target = make_target("backend-split", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(2),
        consecutive_local_origin_failures: Some(3),
        split_external_local_origin_errors: true,
        ..PassiveHealthCheck::default()
    };

    // External 502: 5xx=1, gateway=1, local=0.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-split:8080"
    ));

    // Two local-origin connection errors: local=2 (<3), external 5xx and gateway untouched.
    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            0,
            true,
            Some(&config),
        );
        assert!(
            !is_passive_unhealthy(&checker, TEST_PROXY, "backend-split:8080"),
            "local-origin errors must not spill into 5xx or gateway buckets when split=true"
        );
    }

    // External 500 resets local-origin streak to 0 and advances 5xx from 1 -> 2 -> ejects!
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-split:8080"),
        "external 5xx streak must survive interleaved local-origin failures and eject at 2"
    );

    // Recover via 200.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-split:8080"
    ));

    // Now 3 consecutive local-origin failures eject via local-origin bucket.
    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            0,
            true,
            Some(&config),
        );
        assert!(!is_passive_unhealthy(
            &checker,
            TEST_PROXY,
            "backend-split:8080"
        ));
    }
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-split:8080"),
        "three consecutive local-origin failures must eject when split=true"
    );

    // Disabling local-origin bucket (Some(0)) with split=true ignores connection errors.
    let disabled_local = PassiveHealthCheck {
        consecutive_local_origin_failures: Some(0),
        ..config
    };
    let target2 = make_target("backend-split-disabled", 8080);
    for _ in 0..10 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target2,
            0,
            true,
            Some(&disabled_local),
        );
    }
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-split-disabled:8080"),
        "consecutiveLocalOriginFailures=0 with split=true must not eject on connection errors"
    );
}

#[test]
fn partial_streak_reset_does_not_orphan_gateway_or_local_origin_ejection_from_success_recovery() {
    let checker = HealthChecker::new();

    // Gateway ejection -> non-gateway 500 (resets gateway streak) -> 200 must recover
    // even with timer recovery disabled (`healthy_after_seconds: 0`).
    let gw_target = make_target("backend-gw-orphan", 8080);
    let gw_config = PassiveHealthCheck {
        unhealthy_threshold: 10,
        healthy_after_seconds: 0,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &gw_target,
        502,
        false,
        Some(&gw_config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &gw_target,
        503,
        false,
        Some(&gw_config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw-orphan:8080"
    ));
    // Intervening 500 resets the gateway streak without recovering the ejection.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &gw_target,
        500,
        false,
        Some(&gw_config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-gw-orphan:8080"
    ));
    // Subsequent 200 must still retire the ejection.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &gw_target,
        200,
        false,
        Some(&gw_config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-gw-orphan:8080"),
        "a partial gateway reset (500) must not orphan an existing gateway ejection from 200 recovery"
    );

    // Local-origin ejection -> external 500 (resets local-origin streak) -> 200 must recover.
    let local_target = make_target("backend-local-orphan", 8080);
    let local_config = PassiveHealthCheck {
        unhealthy_threshold: 10,
        healthy_after_seconds: 0,
        consecutive_error_mode: true,
        split_external_local_origin_errors: true,
        consecutive_local_origin_failures: Some(2),
        ..PassiveHealthCheck::default()
    };
    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &local_target,
            0,
            true,
            Some(&local_config),
        );
    }
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-local-orphan:8080"
    ));
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &local_target,
        500,
        false,
        Some(&local_config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-local-orphan:8080"
    ));
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &local_target,
        200,
        false,
        Some(&local_config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-local-orphan:8080"),
        "an external 500 must not orphan an existing local-origin ejection from 200 recovery"
    );
}

#[test]
fn multi_bucket_success_and_concurrent_502_are_target_wide_linearizable() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-linearizable", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 3,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };

    // Seed both 5xx=1 and gateway=1.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );

    // Interleave a concurrent 502 right after the 200's reset point: the 200
    // must have reset BOTH 5xx and gateway atomically before the hook ran.
    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook = || {
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            502,
            false,
            Some(&config_for_hook),
        );
    };
    checker.report_response_with_after_consecutive_success_reset_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
        &mut hook,
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-linearizable:8080"),
        "one post-200 502 must leave both buckets at streak 1"
    );

    // A second post-200 502 must hit gateway threshold 2 and eject immediately.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
    );
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-linearizable:8080"),
        "second post-200 502 must eject via gateway bucket (200 must not reset gateway after concurrent 502)"
    );
}

#[test]
fn native_windowed_split_mode_isolates_connection_errors_even_without_positive_consecutive_thresholds()
 {
    let checker = HealthChecker::new();

    // Windowed policy with split=true and consecutive_local_origin_failures=0 (or None)
    // must ignore connection errors completely.
    for (host, local_cfg) in [
        ("backend-win-split-zero", Some(0)),
        ("backend-win-split-none", None),
    ] {
        let target = make_target(host, 8080);
        let config = PassiveHealthCheck {
            unhealthy_threshold: 2,
            consecutive_error_mode: false,
            split_external_local_origin_errors: true,
            consecutive_local_origin_failures: local_cfg,
            ..PassiveHealthCheck::default()
        };
        for _ in 0..5 {
            checker.report_response(
                DEFAULT_NAMESPACE,
                TEST_PROXY,
                "test-upstream",
                &target,
                0,
                true,
                Some(&config),
            );
        }
        assert!(
            !is_passive_unhealthy(&checker, TEST_PROXY, &format!("{host}:8080")),
            "windowed split=true with disabled local-origin must not eject on connection errors"
        );
    }

    // With a positive local-origin threshold on a windowed policy, connection errors
    // eject via the local-origin bucket without polluting the windowed 5xx ring.
    let target = make_target("backend-win-split-pos", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        consecutive_error_mode: false,
        split_external_local_origin_errors: true,
        consecutive_local_origin_failures: Some(2),
        ..PassiveHealthCheck::default()
    };
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert_eq!(
        checker.passive_recent_failure_len_for_test(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "backend-win-split-pos:8080"
        ),
        0
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        0,
        true,
        Some(&config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-win-split-pos:8080"
    ));
}

#[test]
fn mixed_windowed_and_consecutive_detectors_share_timer_recovery_and_preserve_deadline() {
    let checker = HealthChecker::new();
    let target = make_target("backend-mixed", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        healthy_after_seconds: 30,
        consecutive_error_mode: false,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };

    // 500 then 502 triggers windowed ejection (gateway streak is 1).
    checker.report_response_at_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        1_000,
        1_000,
    );
    checker.report_response_at_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
        1_100,
        1_100,
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-mixed:8080"
    ));
    let original_deadline = {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get("backend-mixed:8080")
            .unwrap()
            .recover_at_tick_ms
    };

    // Another 502 at a later tick hits gateway threshold 2 while the windowed
    // ejection is live -> must preserve original recovery deadline.
    checker.report_response_at_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
        5_000,
        5_000,
    );
    let after_deadline = {
        let ps = checker.passive_health.get(&rk(TEST_PROXY)).unwrap();
        ps.unhealthy
            .get("backend-mixed:8080")
            .unwrap()
            .recover_at_tick_ms
    };
    assert_eq!(
        after_deadline, original_deadline,
        "hitting a consecutive threshold during a live windowed ejection must preserve its original deadline"
    );

    // Timer recovery must clear BOTH windowed history and gateway streak.
    checker.recover_due_passive_ejections_at_for_test(original_deadline);
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-mixed:8080"
    ));

    // One subsequent 502 must NOT immediately re-eject via a stale pre-recovery gateway streak.
    checker.report_response_at_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
        original_deadline + 100,
        original_deadline + 100,
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-mixed:8080"),
        "timer recovery of a windowed ejection must clear consecutive gateway streak too"
    );
}

#[test]
fn disabled_gateway_detector_preserves_custom_unhealthy_status_codes_recovery() {
    let checker = HealthChecker::new();
    for (host, gw_cfg) in [
        ("backend-custom-none", None),
        ("backend-custom-zero", Some(0)),
    ] {
        let target = make_target(host, 8080);
        let config = PassiveHealthCheck {
            unhealthy_status_codes: vec![500],
            unhealthy_threshold: 1,
            healthy_after_seconds: 0,
            consecutive_error_mode: true,
            consecutive_gateway_errors: gw_cfg,
            ..PassiveHealthCheck::default()
        };
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
        assert!(is_passive_unhealthy(
            &checker,
            TEST_PROXY,
            &format!("{host}:8080")
        ));

        // 502 is excluded from `unhealthy_status_codes` and gateway detection is disabled,
        // so 502 is a passive-health success and must recover the target.
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            502,
            false,
            Some(&config),
        );
        assert!(
            !is_passive_unhealthy(&checker, TEST_PROXY, &format!("{host}:8080")),
            "502 must recover when excluded from unhealthy_status_codes and gateway detector is disabled"
        );
    }
}

#[test]
fn disabling_gateway_or_local_origin_detector_across_reload_does_not_leak_stale_streaks() {
    let checker = HealthChecker::new();
    let target = make_target("backend-reload-streak", 8080);

    let gw_enabled = PassiveHealthCheck {
        unhealthy_threshold: 10,
        consecutive_error_mode: false,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };
    let gw_disabled = PassiveHealthCheck {
        consecutive_gateway_errors: None,
        ..gw_enabled.clone()
    };

    // Seed gateway streak = 1 under enabled policy.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_enabled),
    );
    // Reload disables gateway detector; target serves a healthy 200.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&gw_disabled),
    );
    // Re-enable gateway detector; a single 502 must NOT eject using the pre-200 streak.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_enabled),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-reload-streak:8080"),
        "intervening 200 while gateway detector was disabled must have cleared the stale gateway streak"
    );
}

#[test]
fn partial_streak_reset_during_publish_race_cannot_suppress_earned_gateway_ejection() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-gw-race", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 10,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(1),
        ..PassiveHealthCheck::default()
    };

    // Request A reports 502 (reaches gateway threshold 1) and pauses before
    // publication while Request B reports 500 (resetting the gateway streak).
    // In either serial ordering the 502 must eject because 500 cannot recover.
    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook_ran = false;
    let mut hook = || {
        hook_ran = true;
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            500,
            false,
            Some(&config_for_hook),
        );
    };
    checker.report_response_with_after_consecutive_failure_count_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&config),
        &mut hook,
    );
    assert!(hook_ran, "interleave hook must execute");
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-gw-race:8080"),
        "intervening 500 must not suppress an already-earned gateway ejection"
    );
}

#[test]
fn windowed_success_recovery_interleaved_with_single_failure_does_not_immediately_reeject() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-win-race", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 60,
        consecutive_error_mode: false,
        ..PassiveHealthCheck::default()
    };

    // Two 500s eject the target in epoch 0.
    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-win-race:8080"
    ));

    // A 200 retires epoch 0 and clears the ring atomically before the hook runs;
    // a single post-recovery 500 inside the hook must see count 1 (< 2) and must
    // neither immediately re-eject nor be erased when the 200 finishes removing epoch 0.
    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook_ran = false;
    let mut hook = || {
        hook_ran = true;
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            500,
            false,
            Some(&config_for_hook),
        );
    };
    checker.report_response_with_after_consecutive_success_reset_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
        &mut hook,
    );
    assert!(hook_ran, "success-reset hook must execute");
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-win-race:8080"),
        "a single post-recovery 500 must not immediately re-eject using stale pre-recovery ring entries"
    );
    assert_eq!(
        checker.passive_recent_failure_len_for_test(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "backend-win-race:8080"
        ),
        1,
        "the post-recovery 500 must be preserved in the failure ring (not wiped by a delayed clear)"
    );
}

#[test]
fn disabling_all_detectors_still_clears_stale_gateway_streak_on_500() {
    let checker = HealthChecker::new();
    let target = make_target("backend-all-disabled", 8080);

    let gw_only = PassiveHealthCheck {
        consecutive_error_mode: true,
        consecutive_5xx_ejection_disabled: true,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };
    let all_disabled = PassiveHealthCheck {
        consecutive_gateway_errors: None,
        ..gw_only.clone()
    };

    // Seed gateway streak = 1.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_only),
    );
    // Reload disables gateway detector; intervening 500 must still clear stale streak.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&all_disabled),
    );
    // Re-enable gateway detector; a single 502 must not eject from pre-reload streak.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_only),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-all-disabled:8080"),
        "intervening 500 while all detectors were disabled must clear stale gateway streak"
    );
}

#[test]
fn retired_target_instance_cannot_publish_orphaned_ejection_after_prune() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-pruned", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 0,
        consecutive_error_mode: true,
        ..PassiveHealthCheck::default()
    };

    // Advance target recovery epoch to 1 via one eject + recover cycle.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
    );
    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-pruned:8080"
    ));

    // In-flight failure counts in epoch 1 and pauses before publishing while
    // discovery prunes the endpoint from this proxy.
    let checker_for_hook = Arc::clone(&checker);
    let mut hook_ran = false;
    let mut hook = || {
        hook_ran = true;
        checker_for_hook.remove_stale_passive_targets_for_proxy(DEFAULT_NAMESPACE, TEST_PROXY, &[]);
    };
    checker.report_response_with_after_consecutive_failure_count_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        &mut hook,
    );
    assert!(hook_ran, "prune hook must execute");
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-pruned:8080"),
        "a pruned/retired TargetHealth instance must abort publication instead of leaving an orphaned ejection"
    );
}

#[test]
fn healthy_sibling_target_stays_on_fast_path_when_another_target_is_ejected() {
    let checker = HealthChecker::new();
    let bad = make_target("backend-bad-sibling", 8080);
    let good = make_target("backend-good-sibling", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 1,
        consecutive_error_mode: true,
        ..PassiveHealthCheck::default()
    };

    // Eject bad sibling.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &bad,
        500,
        false,
        Some(&config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-bad-sibling:8080"
    ));

    // Healthy sibling has zero passive activity and is not unhealthy: 200 must
    // take the per-target fast path without advancing its recovery epoch.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &good,
        200,
        false,
        Some(&config),
    );
    assert_eq!(
        checker.consecutive_packed_state_for_test(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "backend-good-sibling:8080"
        ),
        (0, 0),
        "an unrelated ejected target in the same proxy must not push healthy siblings onto the synchronized recovery path"
    );
}

#[test]
fn stale_retired_instance_post_insert_cleanup_cannot_retract_replacement_ejection() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-readded", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 0,
        consecutive_error_mode: true,
        ..PassiveHealthCheck::default()
    };

    // Failure publishes epoch 0, pauses at `after_ejection_insert` while discovery
    // prunes the target and a fresh replacement instance re-ejects at epoch 0.
    // The stale retired instance must NOT retract the replacement's ejection.
    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook_ran = false;
    let mut hook = || {
        hook_ran = true;
        checker_for_hook.remove_stale_passive_targets_for_proxy(DEFAULT_NAMESPACE, TEST_PROXY, &[]);
        assert!(!is_passive_unhealthy(
            &checker_for_hook,
            TEST_PROXY,
            "backend-readded:8080"
        ));
        // Endpoint returns with a brand-new TargetHealth at epoch 0 and ejects.
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            500,
            false,
            Some(&config_for_hook),
        );
        assert!(is_passive_unhealthy(
            &checker_for_hook,
            TEST_PROXY,
            "backend-readded:8080"
        ));
    };
    checker.report_response_with_after_consecutive_ejection_insert_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
        &mut hook,
    );
    assert!(hook_ran, "post-insert hook must execute");
    assert!(
        is_passive_unhealthy(&checker, TEST_PROXY, "backend-readded:8080"),
        "a retired instance's post-insert cleanup must never retract a replacement instance's epoch-0 ejection"
    );
}

#[test]
fn removing_passive_policy_clears_stale_gateway_streak_before_restoration() {
    let checker = HealthChecker::new();
    let target = make_target("backend-policy-removed", 8080);
    let gw_config = PassiveHealthCheck {
        unhealthy_threshold: 10,
        consecutive_error_mode: true,
        consecutive_gateway_errors: Some(2),
        ..PassiveHealthCheck::default()
    };

    // Seed gateway streak = 1.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_config),
    );
    // Reload removes passive health configuration completely; target serves 200.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        None,
    );
    // Restore original policy; a single 502 must not eject from the pre-removal streak.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        502,
        false,
        Some(&gw_config),
    );
    assert!(
        !is_passive_unhealthy(&checker, TEST_PROXY, "backend-policy-removed:8080"),
        "removing passive policy and serving responses must clear stale detector streaks before policy restoration"
    );
}

#[test]
fn overlapping_successes_preserve_post_recovery_windowed_failure() {
    let checker = Arc::new(HealthChecker::new());
    let target = make_target("backend-overlap-win", 8080);
    let config = PassiveHealthCheck {
        unhealthy_threshold: 2,
        unhealthy_window_seconds: 60,
        healthy_after_seconds: 60,
        consecutive_error_mode: false,
        ..PassiveHealthCheck::default()
    };

    // Two 500s eject the target in epoch 0.
    for _ in 0..2 {
        checker.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target,
            500,
            false,
            Some(&config),
        );
    }
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-overlap-win:8080"
    ));

    // Success A recovers epoch 0; inside its hook, a fresh 500 records one
    // failure in epoch 1 AND an overlapping Success B runs in epoch 1.
    // Success B must NOT discard epoch 1's sub-threshold windowed failure!
    let checker_for_hook = Arc::clone(&checker);
    let target_for_hook = target.clone();
    let config_for_hook = config.clone();
    let mut hook = || {
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            500,
            false,
            Some(&config_for_hook),
        );
        checker_for_hook.report_response(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "test-upstream",
            &target_for_hook,
            200,
            false,
            Some(&config_for_hook),
        );
    };
    checker.report_response_with_after_consecutive_success_reset_hook_for_test(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        200,
        false,
        Some(&config),
        &mut hook,
    );

    assert!(!is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-overlap-win:8080"
    ));
    assert_eq!(
        checker.passive_recent_failure_len_for_test(
            DEFAULT_NAMESPACE,
            TEST_PROXY,
            "backend-overlap-win:8080"
        ),
        1,
        "an overlapping success observing a stale ejection epoch must not discard a post-recovery windowed failure"
    );
    // One more 500 hits threshold 2 within the window and ejects.
    checker.report_response(
        DEFAULT_NAMESPACE,
        TEST_PROXY,
        "test-upstream",
        &target,
        500,
        false,
        Some(&config),
    );
    assert!(is_passive_unhealthy(
        &checker,
        TEST_PROXY,
        "backend-overlap-win:8080"
    ));
}
