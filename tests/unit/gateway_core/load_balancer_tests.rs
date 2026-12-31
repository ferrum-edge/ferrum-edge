//! Tests for load balancer module

use ferrum_edge::config::types::{
    GatewayConfig, LoadBalancerAlgorithm, Upstream, UpstreamPortOverride, UpstreamTarget,
};
use ferrum_edge::health_check::ActiveUnhealthyTargets;
use ferrum_edge::load_balancer::{
    HealthContext, LoadBalancer, LoadBalancerCache, RetryCandidateFilter, target_host_port_key,
    target_key,
};
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashMap;
use std::net::IpAddr;

const TEST_UPSTREAM: &str = "test-upstream";

/// Helper to build a HealthContext for tests that only need active unhealthy filtering.
fn active_health_ctx(active: &ActiveUnhealthyTargets) -> HealthContext<'_> {
    HealthContext {
        active_unhealthy: active,
        proxy_passive: None,
        max_ejection_percent: None,
        min_health_percent: None,
    }
}

fn make_targets(n: usize) -> Vec<UpstreamTarget> {
    (0..n)
        .map(|i| UpstreamTarget {
            host: format!("host{}", i),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        })
        .collect()
}

fn make_weighted_targets() -> Vec<UpstreamTarget> {
    vec![
        UpstreamTarget {
            host: "heavy".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 5,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "light".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
    ]
}

#[test]
fn test_round_robin_distributes_evenly() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let mut counts = HashMap::new();
    for _ in 0..300 {
        let sel = lb.select("", None).unwrap();
        assert!(!sel.is_fallback);
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    assert_eq!(counts.len(), 3);
    for count in counts.values() {
        assert_eq!(*count, 100);
    }
}

#[test]
fn test_weighted_round_robin_respects_weights() {
    let targets = make_weighted_targets();
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::WeightedRoundRobin,
        &targets,
        None,
    );

    let mut counts = HashMap::new();
    for _ in 0..600 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    let heavy = counts.get("heavy").copied().unwrap_or(0);
    let light = counts.get("light").copied().unwrap_or(0);
    // heavy should get ~5x more than light
    assert!(heavy > light * 3, "heavy={} light={}", heavy, light);
}

#[test]
fn test_consistent_hash_same_key_same_target() {
    let targets = make_targets(5);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        None,
    );

    let first = lb.select("user-123", None).unwrap();
    for _ in 0..100 {
        let sel = lb.select("user-123", None).unwrap();
        assert_eq!(sel.target.host, first.target.host);
    }
}

#[test]
fn test_least_connections_prefers_least_loaded() {
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastConnections,
        &targets,
        None,
    );

    // Simulate 5 connections to host0
    for _ in 0..5 {
        lb.record_connection_start(&targets[0]);
    }

    // Next selection should prefer host1
    let sel = lb.select("", None).unwrap();
    assert_eq!(sel.target.host, "host1");
}

#[test]
fn test_unhealthy_targets_filtered() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);

    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
        assert!(
            !sel.is_fallback,
            "Should not be fallback when healthy targets exist"
        );
        seen.insert(sel.target.host.clone());
    }

    assert!(!seen.contains("host0"));
    assert!(seen.contains("host1"));
    assert!(seen.contains("host2"));
}

#[test]
fn test_all_unhealthy_falls_back_to_all() {
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);
    unhealthy.insert(format!("{}::host1:8080", TEST_UPSTREAM), 0);

    // Should still return a target (fallback) and mark it as degraded
    let sel = lb.select("", Some(&active_health_ctx(&unhealthy)));
    assert!(sel.is_some());
    assert!(
        sel.unwrap().is_fallback,
        "All-unhealthy selection should be marked as fallback"
    );
}

#[test]
fn test_select_excluding_skips_target() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let exclude = targets[0].clone();
    for _ in 0..100 {
        let t = lb.select_excluding("", &exclude, None).unwrap();
        assert_ne!(t.host, "host0");
    }
}

#[test]
fn test_empty_targets() {
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::RoundRobin, &[], None);
    assert!(lb.select("", None).is_none());
}

#[test]
fn test_load_balancer_cache() {
    let config = GatewayConfig {
        version: "1".to_string(),
        upstreams: vec![Upstream {
            labels: Default::default(),
            id: "us1".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            name: Some("test".into()),
            targets: make_targets(2),
            algorithm: LoadBalancerAlgorithm::RoundRobin,
            hash_on: None,
            hash_on_cookie_config: None,
            health_checks: None,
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
        }],
        ..Default::default()
    };

    let cache = LoadBalancerCache::new(&config);
    let t = LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "us1", "", None);
    assert!(t.is_some());

    let t = LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "nonexistent", "", None);
    assert!(t.is_none());
}

// ─── Least Latency Tests ────────────────────────────────────────────────────

#[test]
fn test_least_latency_warmup_uses_round_robin() {
    // During the warm-up phase (< 5 samples per target), least-latency
    // should distribute traffic via round-robin to collect baselines.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Record only 2 samples for host0 — not enough for warm-up to complete
    for _ in 0..2 {
        lb.record_latency(&targets[0], 1000);
    }

    // All targets should still get traffic (round-robin during warm-up)
    let mut counts = HashMap::new();
    for _ in 0..300 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    // All 3 targets should have received traffic
    assert_eq!(
        counts.len(),
        3,
        "All targets should get traffic during warm-up"
    );
    for count in counts.values() {
        assert_eq!(
            *count, 100,
            "Traffic should be evenly distributed during warm-up"
        );
    }
}

#[test]
fn test_least_latency_prefers_lowest_latency_after_warmup() {
    // After warm-up completes, traffic should go to the lowest-latency target.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Complete warm-up for all targets with distinct latencies:
    // host0: 10ms (10000μs), host1: 1ms (1000μs), host2: 5ms (5000μs)
    let latencies_us = [10_000u64, 1_000, 5_000];
    for (i, &latency) in latencies_us.iter().enumerate() {
        for _ in 0..10 {
            lb.record_latency(&targets[i], latency);
        }
    }

    // After warm-up, all selections should prefer host1 (lowest latency)
    let mut counts = HashMap::new();
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    let host1_count = counts.get("host1").copied().unwrap_or(0);
    assert_eq!(
        host1_count, 100,
        "All traffic should go to lowest-latency target (host1), got {:?}",
        counts
    );
}

#[test]
fn test_least_latency_ewma_adapts_to_changes() {
    // EWMA should adapt when a target's latency changes, eventually
    // shifting traffic to the new lowest-latency target.
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Phase 1: host0 is fast (1ms), host1 is slow (10ms)
    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_000); // 1ms
        lb.record_latency(&targets[1], 10_000); // 10ms
    }

    // Verify host0 is preferred
    let sel = lb.select("", None).unwrap();
    assert_eq!(
        sel.target.host, "host0",
        "host0 should be preferred when it's faster"
    );

    // Phase 2: host0 becomes slow (50ms), host1 becomes fast (1ms)
    // Need enough samples for EWMA to cross over
    for _ in 0..30 {
        lb.record_latency(&targets[0], 50_000); // 50ms
        lb.record_latency(&targets[1], 1_000); // 1ms
    }

    // Now host1 should be preferred
    let sel = lb.select("", None).unwrap();
    assert_eq!(
        sel.target.host, "host1",
        "host1 should be preferred after latency shift"
    );
}

#[test]
fn test_least_latency_with_unhealthy_targets() {
    // Least-latency should respect unhealthy target filtering and select
    // the lowest-latency among healthy targets only.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // host0: 1ms (fastest), host1: 5ms, host2: 10ms
    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_000);
        lb.record_latency(&targets[1], 5_000);
        lb.record_latency(&targets[2], 10_000);
    }

    // Mark host0 (fastest) as unhealthy
    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);

    // Should select host1 (next lowest latency) among healthy targets
    let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
    assert!(!sel.is_fallback);
    assert_eq!(
        sel.target.host, "host1",
        "Should prefer host1 (lowest latency among healthy), got {}",
        sel.target.host
    );
}

#[test]
fn test_least_latency_fallback_when_all_unhealthy() {
    // When all targets are unhealthy, least-latency should still select
    // a target (fallback mode) and mark it as degraded.
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Record some latency data
    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_000);
        lb.record_latency(&targets[1], 5_000);
    }

    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);
    unhealthy.insert(format!("{}::host1:8080", TEST_UPSTREAM), 0);

    let sel = lb.select("", Some(&active_health_ctx(&unhealthy)));
    assert!(
        sel.is_some(),
        "Should return a target even when all unhealthy"
    );
    assert!(
        sel.unwrap().is_fallback,
        "Should be marked as fallback when all unhealthy"
    );
}

#[test]
fn test_least_latency_select_excluding() {
    // select_excluding should work correctly with least-latency, skipping
    // the excluded target and selecting the next-lowest-latency target.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // host0: 1ms (fastest), host1: 5ms, host2: 10ms
    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_000);
        lb.record_latency(&targets[1], 5_000);
        lb.record_latency(&targets[2], 10_000);
    }

    // Exclude host0 (fastest) — should select host1 (next lowest)
    let sel = lb.select_excluding("", &targets[0], None).unwrap();
    assert_eq!(
        sel.host, "host1",
        "Should select host1 when host0 is excluded, got {}",
        sel.host
    );
}

#[test]
fn test_least_latency_record_latency_first_sample_seeds_ewma() {
    // The first latency sample should set the EWMA directly, not smooth it.
    let targets = make_targets(1);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    lb.record_latency(&targets[0], 5_000); // 5ms

    let ewma = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert_eq!(ewma, 5_000, "First sample should seed EWMA directly");

    let count = lb
        .target_runtime_state(&targets[0])
        .unwrap()
        .latency_sample_count();
    assert_eq!(count, 1, "Sample count should be 1 after first record");
}

#[test]
fn test_least_latency_ewma_smoothing() {
    // Verify that the EWMA smoothing formula works correctly.
    // EWMA = 0.3 * new + 0.7 * old (using fixed-point: 300/1000 and 700/1000)
    let targets = make_targets(1);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Seed: 10000μs
    lb.record_latency(&targets[0], 10_000);

    // Second sample: 20000μs
    // Expected EWMA = (300 * 20000 + 700 * 10000) / 1000 = (6000000 + 7000000) / 1000 = 13000
    lb.record_latency(&targets[0], 20_000);

    let ewma = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert_eq!(ewma, 13_000, "EWMA should be 13000μs after second sample");

    // Third sample: 10000μs
    // Expected EWMA = (300 * 10000 + 700 * 13000) / 1000 = (3000000 + 9100000) / 1000 = 12100
    lb.record_latency(&targets[0], 10_000);

    let ewma = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert_eq!(ewma, 12_100, "EWMA should be 12100μs after third sample");
}

#[test]
fn test_least_latency_reset_recovered_target() {
    // When a target recovers from unhealthy, its EWMA should be reset to the
    // current minimum, giving it a fair chance at traffic.
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // host0: 50ms (slow), host1: 5ms (fast)
    for _ in 0..10 {
        lb.record_latency(&targets[0], 50_000);
        lb.record_latency(&targets[1], 5_000);
    }

    // Verify host0 has a high EWMA
    let host0_ewma_before = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert!(
        host0_ewma_before > 40_000,
        "host0 EWMA should be high before reset: {}",
        host0_ewma_before
    );

    // Reset host0 (simulating recovery from unhealthy)
    lb.reset_recovered_target_latency(&targets[0]);

    // host0's EWMA should now be near host1's (the minimum)
    let host0_ewma_after = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    let host1_ewma = lb
        .target_runtime_state(&targets[1])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert_eq!(
        host0_ewma_after, host1_ewma,
        "Recovered target EWMA should match the current minimum"
    );

    // Sample count should be set to the warm-up threshold (5) so the recovered
    // target immediately participates in latency-based selection without forcing
    // the entire upstream back into round-robin warm-up mode.
    let count = lb
        .target_runtime_state(&targets[0])
        .unwrap()
        .latency_sample_count();
    assert_eq!(
        count, 5,
        "Sample count should be set to warm-up threshold after recovery"
    );
}

#[test]
fn test_least_latency_cache_record_and_select() {
    // Test the LoadBalancerCache pass-through for record_latency.
    let targets = make_targets(2);
    let config = GatewayConfig {
        version: "1".to_string(),
        upstreams: vec![Upstream {
            labels: Default::default(),
            id: "us1".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            name: Some("test".into()),
            targets: targets.clone(),
            algorithm: LoadBalancerAlgorithm::LeastLatency,
            hash_on: None,
            hash_on_cookie_config: None,
            health_checks: None,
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
        }],
        ..Default::default()
    };

    let cache = LoadBalancerCache::new(&config);

    // Record latencies via the cache interface
    for _ in 0..10 {
        cache.record_latency("ferrum", "us1", &targets[0], 10_000); // host0: 10ms
        cache.record_latency("ferrum", "us1", &targets[1], 2_000); // host1: 2ms
    }

    // Should prefer host1 (lower latency)
    let sel =
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "us1", "", None).unwrap();
    assert_eq!(
        sel.target.host, "host1",
        "Cache should route to lowest-latency target"
    );
}

#[test]
fn cache_record_failed_attempt_is_scoped_to_its_namespace() {
    // Two tenants reuse the bare upstream id `u1`. Recording failed attempts
    // through the cache must reach exactly the recording tenant's balancer:
    // a bare-id lookup would miss the namespace-qualified map entirely (no
    // penalty anywhere), and an unqualified match would penalize both.
    let targets = make_targets(2);
    let mut tenant_a = make_upstream("u1", targets.clone());
    tenant_a.namespace = "tenant-a".to_string();
    tenant_a.algorithm = LoadBalancerAlgorithm::LeastLatency;
    let mut tenant_b = make_upstream("u1", targets.clone());
    tenant_b.namespace = "tenant-b".to_string();
    tenant_b.algorithm = LoadBalancerAlgorithm::LeastLatency;
    let config = GatewayConfig {
        upstreams: vec![tenant_a, tenant_b],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // Warm host0 in both tenants so host1 is the only warm-up candidate.
    for _ in 0..5 {
        cache.record_latency("tenant-a", "u1", &targets[0], 10_000);
        cache.record_latency("tenant-b", "u1", &targets[0], 10_000);
    }

    // Penalize host1 in tenant-a only.
    for _ in 0..5 {
        cache.record_failed_attempt("tenant-a", "u1", &targets[1]);
    }

    let host1_hits = |namespace: &str| {
        let mut hits = 0usize;
        for _ in 0..200 {
            let selection =
                LoadBalancerCache::select_target_from(&cache.load(), namespace, "u1", "", None)
                    .expect("a target must be selectable");
            if selection.target.host == "host1" {
                hits += 1;
            }
        }
        hits
    };

    assert_eq!(
        host1_hits("tenant-a"),
        0,
        "the penalized tenant's failing target must lose steady-state traffic"
    );
    assert!(
        host1_hits("tenant-b") > 0,
        "the other tenant's same-id upstream must keep exploring its own host1"
    );
}

#[test]
fn mesh_tcp_egress_connection_accounting_uses_namespaced_balancer() {
    let tenant_a_target = UpstreamTarget {
        host: "10.0.0.1".into(),
        port: 15008,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    let tenant_b_target = UpstreamTarget {
        host: "10.0.0.2".into(),
        port: 15008,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    let mut tenant_a = make_upstream("shared", vec![tenant_a_target.clone()]);
    tenant_a.namespace = "tenant-a".to_string();
    tenant_a.algorithm = LoadBalancerAlgorithm::LeastConnections;
    let mut tenant_b = make_upstream("shared", vec![tenant_b_target.clone()]);
    tenant_b.namespace = "tenant-b".to_string();
    tenant_b.algorithm = LoadBalancerAlgorithm::LeastConnections;
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![tenant_a, tenant_b],
        ..Default::default()
    });

    assert_eq!(
        ferrum_edge::_test_support::mesh_tcp_egress_connection_accounting_for_test(
            &cache,
            "tenant-a",
            "shared",
            &tenant_a_target,
        ),
        Some((1, 0)),
        "tenant A's raw-TCP session must increment and release its own balancer"
    );
    assert_eq!(
        ferrum_edge::_test_support::mesh_tcp_egress_connection_accounting_for_test(
            &cache,
            "tenant-b",
            "shared",
            &tenant_b_target,
        ),
        Some((1, 0)),
        "tenant B's same-ID upstream must retain independent accounting"
    );
    assert_eq!(
        ferrum_edge::_test_support::mesh_tcp_egress_connection_accounting_for_test(
            &cache,
            "tenant-c",
            "shared",
            &tenant_a_target,
        ),
        None,
        "an absent namespace must fail closed instead of matching a bare upstream id"
    );
}

#[test]
fn test_least_latency_no_data_falls_back_to_round_robin() {
    // When latency_ewma has been initialized but no samples recorded (all UNSET),
    // warm-up round-robin should be used.
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // No latency data recorded — should use round-robin
    let mut counts = HashMap::new();
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    assert_eq!(
        counts.len(),
        2,
        "Both targets should receive traffic with no latency data"
    );
    assert_eq!(
        counts.get("host0").copied().unwrap_or(0),
        50,
        "Traffic should be evenly distributed with no latency data"
    );
}

#[test]
fn test_least_latency_empty_targets() {
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &[],
        None,
    );
    assert!(lb.select("", None).is_none());
}

#[test]
fn test_least_latency_single_target() {
    // With a single target, least-latency should always return it.
    let targets = make_targets(1);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    for _ in 0..5 {
        lb.record_latency(&targets[0], 5_000);
    }

    for _ in 0..10 {
        let sel = lb.select("", None).unwrap();
        assert_eq!(sel.target.host, "host0");
    }
}

#[test]
fn test_least_latency_target_unhealthy_at_startup_then_recovers() {
    // If a target is unhealthy at startup, the other targets should complete
    // warm-up and enter latency-based selection without being blocked.
    // When the unhealthy target later recovers and joins the healthy pool,
    // it should NOT force the entire upstream back into round-robin warm-up,
    // and must not pin 100% of traffic via an unconditional warm-up bias.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Mark host2 as unhealthy from the start
    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host2:8080", TEST_UPSTREAM), 0);

    // Complete warm-up for host0 and host1 only (host2 is unhealthy, gets no traffic)
    // host0: 10ms, host1: 2ms
    for _ in 0..10 {
        lb.record_latency(&targets[0], 10_000);
        lb.record_latency(&targets[1], 2_000);
    }

    // With host2 unhealthy, latency-based selection should work for host0/host1
    let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
    assert_eq!(
        sel.target.host, "host1",
        "Should prefer host1 (lowest latency among healthy targets)"
    );

    // Now host2 recovers — remove from unhealthy set
    unhealthy.remove(&format!("{}::host2:8080", TEST_UPSTREAM));

    // host2 has 0 samples, but host0/host1 are warmed up. Bounded exploration
    // gives the late joiner a minority share; majority stays on warmed peers.
    let n = 200;
    let mut host2_hits = 0usize;
    let mut host1_hits = 0usize;
    for _ in 0..n {
        let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
        if sel.target.host == "host2" {
            host2_hits += 1;
        } else if sel.target.host == "host1" {
            host1_hits += 1;
        }
    }
    assert!(
        host2_hits > 0 && host2_hits < n / 2,
        "recovered late joiner gets bounded exploration, not a pin (hits={host2_hits})"
    );
    assert!(
        host1_hits > n / 2,
        "warmed lowest-latency target should keep the majority share"
    );

    // After host2 gets enough samples (simulate warm-up completing), the
    // algorithm should use its real EWMA for selection.
    // Give host2 a latency higher than host1 so host1 wins again.
    for _ in 0..10 {
        lb.record_latency(&targets[2], 8_000); // 8ms > host1's 2ms
    }

    let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
    assert_eq!(
        sel.target.host, "host1",
        "After host2 warms up with higher latency, host1 should be preferred again"
    );
}

#[test]
fn test_least_latency_late_joiner_does_not_disrupt_routing() {
    // When a new target joins (e.g., added via service discovery or config
    // reload), the existing latency-based routing should continue uninterrupted.
    // The new target receives bounded exploration, not an unconditional preference.
    let targets = make_targets(2);
    let mut upstream = make_upstream(TEST_UPSTREAM, targets[1..].to_vec());
    upstream.algorithm = LoadBalancerAlgorithm::LeastLatency;
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let ns = ferrum_edge::config::types::default_namespace();
    let before = cache.load().get_balancer(&ns, TEST_UPSTREAM).unwrap();

    // Complete warm-up for host1 (5ms) before host0 exists.
    for _ in 0..10 {
        before.record_latency(&targets[1], 5_000);
    }
    let sel = before.select("", None).unwrap();
    assert_eq!(sel.target.host, "host1");

    // host0 joins through service discovery: the rebuilt balancer keeps
    // host1's warmed state and starts host0 unsampled.
    cache.update_targets(
        &ns,
        TEST_UPSTREAM,
        targets.clone(),
        LoadBalancerAlgorithm::LeastLatency,
        None,
    );
    let lb = cache.load().get_balancer(&ns, TEST_UPSTREAM).unwrap();
    let joiner = lb.target_runtime_state(&targets[0]).unwrap();
    assert_eq!(joiner.latency_sample_count(), 0);
    assert_eq!(joiner.latency_ewma_us(), None);

    let n = 200;
    let mut host0_hits = 0usize;
    let mut host1_hits = 0usize;
    for _ in 0..n {
        let sel = lb.select("", None).unwrap();
        if sel.target.host == "host0" {
            host0_hits += 1;
        } else {
            host1_hits += 1;
        }
    }
    assert!(
        host0_hits > 0 && host0_hits < n / 2,
        "late joiner gets bounded exploration (hits={host0_hits})"
    );
    assert!(
        host1_hits > n / 2,
        "warmed preferred target keeps majority share"
    );

    // After host0 re-warms with its real (higher) latency, host1 should win again.
    for _ in 0..10 {
        lb.record_latency(&targets[0], 20_000); // 20ms > host1's 5ms
    }

    let sel = lb.select("", None).unwrap();
    assert_eq!(
        sel.target.host, "host1",
        "After late joiner warms up with higher latency, host1 should be preferred"
    );
}

#[test]
fn test_least_latency_unsampled_target_gets_bounded_exploration_not_pin() {
    // Mixed warm-up must explore unsampled targets without pinning all traffic.
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    // Warm up host0 and host1 with low latencies (1.5ms and 2ms).
    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_500); // 1.5ms
        lb.record_latency(&targets[1], 2_000); // 2ms
    }

    let n = 200;
    let mut host2_hits = 0usize;
    let mut host0_hits = 0usize;
    for _ in 0..n {
        let sel = lb.select("", None).unwrap();
        match sel.target.host.as_str() {
            "host2" => host2_hits += 1,
            "host0" => host0_hits += 1,
            _ => {}
        }
    }
    assert!(
        host2_hits > 0 && host2_hits < n,
        "unsampled host2 must receive some exploration without pinning all traffic"
    );
    assert!(
        host0_hits > host2_hits,
        "warmed lowest-EWMA target should outpace unsampled exploration"
    );

    let host0_ewma = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert!(
        host0_ewma >= 1_000,
        "host0 EWMA should be at least 1000 us, got {}",
        host0_ewma
    );
}

#[test]
fn test_least_latency_exploration_reaches_multiple_unsampled_targets() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    for _ in 0..10 {
        lb.record_latency(&targets[0], 1_500);
    }

    let mut host1_hits = 0usize;
    let mut host2_hits = 0usize;
    for _ in 0..400 {
        let selected = lb.select("", None).unwrap();
        match selected.target.host.as_str() {
            "host1" => host1_hits += 1,
            "host2" => host2_hits += 1,
            _ => {}
        }
    }
    assert!(
        host1_hits > 0 && host2_hits > 0,
        "bounded exploration must reach every unsampled peer (host1={host1_hits}, host2={host2_hits})"
    );
}

#[test]
fn test_least_latency_failed_attempts_exit_warmup_without_pinning() {
    // A never-successful peer that accumulates failure penalties must leave
    // warm-up and stop receiving exploration-driven preference.
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    for _ in 0..10 {
        lb.record_latency(&targets[0], 500);
    }
    for _ in 0..5 {
        lb.record_failed_attempt(&targets[1]);
    }

    let mut host1_hits = 0usize;
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        if sel.target.host == "host1" {
            host1_hits += 1;
        }
    }
    assert_eq!(
        host1_hits, 0,
        "failure-penalized target must not win steady-state selection"
    );
}

#[test]
fn test_least_latency_record_for_nonexistent_target() {
    // Recording latency for a target not in the balancer should be a no-op.
    let targets = make_targets(1);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    let phantom = UpstreamTarget {
        host: "nonexistent".into(),
        port: 9999,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };

    // Should not panic or error
    lb.record_latency(&phantom, 5_000);

    // Original target should still work fine
    lb.record_latency(&targets[0], 1_000);
    let ewma = lb
        .target_runtime_state(&targets[0])
        .and_then(|state| state.latency_ewma_us())
        .unwrap();
    assert_eq!(ewma, 1_000);
}

// ─── HashOnStrategy Tests ───────────────────────────────────────────────────

use ferrum_edge::config::db_backend::NamespacedResourceId;
use ferrum_edge::load_balancer::HashOnStrategy;

#[test]
fn test_hash_on_strategy_parse_defaults_to_ip() {
    assert_eq!(HashOnStrategy::parse(None), HashOnStrategy::Ip);
    assert_eq!(HashOnStrategy::parse(Some("")), HashOnStrategy::Ip);
    assert_eq!(HashOnStrategy::parse(Some("ip")), HashOnStrategy::Ip);
    assert_eq!(HashOnStrategy::parse(Some("unknown")), HashOnStrategy::Ip);
}

#[test]
fn test_hash_on_strategy_parse_header() {
    assert_eq!(
        HashOnStrategy::parse(Some("header:X-User-Id")),
        HashOnStrategy::Header("x-user-id".to_string())
    );
    assert_eq!(
        HashOnStrategy::parse(Some("header:x-session")),
        HashOnStrategy::Header("x-session".to_string())
    );
    // Empty header name falls back to IP
    assert_eq!(HashOnStrategy::parse(Some("header:")), HashOnStrategy::Ip);
    assert_eq!(HashOnStrategy::parse(Some("header:  ")), HashOnStrategy::Ip);
    assert_eq!(
        HashOnStrategy::parse(Some("header:x name")),
        HashOnStrategy::Ip
    );
    assert_eq!(
        HashOnStrategy::parse(Some("header:x:name")),
        HashOnStrategy::Ip
    );
}

#[test]
fn test_hash_on_strategy_parse_cookie() {
    assert_eq!(
        HashOnStrategy::parse(Some("cookie:session")),
        HashOnStrategy::Cookie("session".to_string())
    );
    assert_eq!(
        HashOnStrategy::parse(Some("cookie:srv_id")),
        HashOnStrategy::Cookie("srv_id".to_string())
    );
    // Empty cookie name falls back to IP
    assert_eq!(HashOnStrategy::parse(Some("cookie:")), HashOnStrategy::Ip);
    assert_eq!(
        HashOnStrategy::parse(Some("cookie:sid; Secure")),
        HashOnStrategy::Ip
    );
    assert_eq!(
        HashOnStrategy::parse(Some("cookie:sid=other")),
        HashOnStrategy::Ip
    );
}

#[test]
fn test_hash_on_strategy_stored_in_load_balancer() {
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        Some("header:x-tenant".to_string()),
    );
    assert_eq!(
        lb.hash_on_strategy,
        HashOnStrategy::Header("x-tenant".to_string())
    );
}

#[test]
fn test_consistent_hash_different_keys_different_targets() {
    // With consistent hashing and enough targets, different hash keys should
    // (with high probability) map to different targets.
    let targets = make_targets(10);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        Some("header:x-user".to_string()),
    );

    let mut selected = std::collections::HashSet::new();
    for i in 0..50 {
        let key = format!("user-{}", i);
        let sel = lb.select(&key, None).unwrap();
        selected.insert(sel.target.host.clone());
    }
    // With 10 targets and 50 diverse keys, we should hit multiple different targets
    assert!(
        selected.len() > 1,
        "Expected multiple different targets, got {:?}",
        selected
    );
}

#[test]
fn test_consistent_hash_sticky_same_key_same_target() {
    let targets = make_targets(5);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        None,
    );

    // Same key should always map to the same target
    let first = lb.select("sticky-user-123", None).unwrap();
    for _ in 0..100 {
        let sel = lb.select("sticky-user-123", None).unwrap();
        assert_eq!(sel.target.host, first.target.host);
        assert_eq!(sel.target.port, first.target.port);
    }
}

#[test]
fn test_load_balancer_cache_get_hash_on_strategy() {
    let config = GatewayConfig {
        version: "1".to_string(),
        upstreams: vec![Upstream {
            labels: Default::default(),
            id: "us1".into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            name: Some("test".into()),
            targets: make_targets(2),
            algorithm: LoadBalancerAlgorithm::ConsistentHashing,
            hash_on: Some("cookie:srv".to_string()),
            hash_on_cookie_config: None,
            health_checks: None,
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
        }],
        ..Default::default()
    };

    let cache = LoadBalancerCache::new(&config);
    assert_eq!(
        LoadBalancerCache::get_hash_on_strategy_from(&cache.load(), "ferrum", "us1"),
        HashOnStrategy::Cookie("srv".to_string())
    );
    // Non-existent upstream returns Ip default
    assert_eq!(
        LoadBalancerCache::get_hash_on_strategy_from(&cache.load(), "ferrum", "nonexistent"),
        HashOnStrategy::Ip
    );
}

#[test]
fn test_load_balancer_cache_get_subset_hash_on_strategy() {
    use ferrum_edge::config::types::{SubsetDefinition, SubsetTrafficPolicy};

    let mut upstream = make_upstream("us-subset", make_targets(2));
    upstream.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    upstream.hash_on = Some("header:x-parent".to_string());
    upstream.subsets = Some(vec![
        SubsetDefinition {
            name: "stable".into(),
            labels: HashMap::from([("version".into(), "v1".into())]),
            traffic_policy: Some(SubsetTrafficPolicy {
                load_balancer_algorithm: Some(LoadBalancerAlgorithm::ConsistentHashing),
                hash_on: None,
                tls: None,
                connect_timeout_ms: None,
                h2_upgrade_policy: None,
                max_retries: None,
                http1_max_pending_requests: None,
                http_idle_timeout_ms: None,
                http2_max_requests: None,
                h2_max_concurrent_streams: None,
                passive_health_check: None,
            }),
        },
        SubsetDefinition {
            name: "canary".into(),
            labels: HashMap::from([("version".into(), "v2".into())]),
            traffic_policy: Some(SubsetTrafficPolicy {
                load_balancer_algorithm: Some(LoadBalancerAlgorithm::ConsistentHashing),
                hash_on: Some("cookie:canary-session".into()),
                tls: None,
                connect_timeout_ms: None,
                h2_upgrade_policy: None,
                max_retries: None,
                http1_max_pending_requests: None,
                http_idle_timeout_ms: None,
                http2_max_requests: None,
                h2_max_concurrent_streams: None,
                passive_health_check: None,
            }),
        },
    ]);

    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();

    assert_eq!(
        LoadBalancerCache::get_hash_on_strategy_for_selection_from(
            &snapshot,
            "ferrum",
            "us-subset",
            None,
            Some("stable"),
        ),
        HashOnStrategy::Header("x-parent".to_string())
    );
    assert_eq!(
        LoadBalancerCache::get_hash_on_strategy_for_selection_from(
            &snapshot,
            "ferrum",
            "us-subset",
            None,
            Some("canary"),
        ),
        HashOnStrategy::Cookie("canary-session".to_string())
    );
}

// ─── LoadBalancerCache apply_delta Tests ─────────────────────────────────────

fn make_upstream(id: &str, targets: Vec<UpstreamTarget>) -> Upstream {
    Upstream {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: Some(format!("upstream-{}", id)),
        targets,
        algorithm: LoadBalancerAlgorithm::RoundRobin,
        hash_on: None,
        hash_on_cookie_config: None,
        health_checks: None,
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

#[test]
fn port_override_lanes_use_target_policy_port_not_dial_port() {
    let mut upstream = make_upstream(
        "u1",
        vec![
            UpstreamTarget {
                host: "10.0.0.1".into(),
                port: 8080,
                service_port_policy_key: Some(80),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
            UpstreamTarget {
                host: "10.0.0.1".into(),
                port: 8080,
                service_port_policy_key: Some(81),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
        ],
    );
    upstream.port_overrides = HashMap::from([
        (
            80,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
                ..UpstreamPortOverride::default()
            },
        ),
        (
            81,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
                ..UpstreamPortOverride::default()
            },
        ),
    ]);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();

    assert!(LoadBalancerCache::has_port_override_state_from(
        &snapshot, "ferrum", "u1", 80
    ));
    assert!(LoadBalancerCache::has_port_override_state_from(
        &snapshot, "ferrum", "u1", 81
    ));

    let p80 =
        LoadBalancerCache::select_target_for_port_from(&snapshot, "ferrum", "u1", "", 80, None)
            .unwrap();
    let p81 =
        LoadBalancerCache::select_target_for_port_from(&snapshot, "ferrum", "u1", "", 81, None)
            .unwrap();

    assert_eq!(p80.target.port, 8080);
    assert_eq!(p81.target.port, 8080);
    assert_eq!(p80.target.service_port_policy_key, Some(80));
    assert_eq!(p81.target.service_port_policy_key, Some(81));
}

#[test]
fn port_override_retry_exclusion_uses_policy_port_identity() {
    let mut upstream = make_upstream(
        "u1",
        vec![
            UpstreamTarget {
                host: "10.0.0.1".into(),
                port: 8080,
                service_port_policy_key: Some(80),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
            UpstreamTarget {
                host: "10.0.0.1".into(),
                port: 8080,
                service_port_policy_key: Some(81),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
        ],
    );
    upstream.port_overrides = HashMap::from([
        (
            80,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
                ..UpstreamPortOverride::default()
            },
        ),
        (
            81,
            UpstreamPortOverride {
                algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
                ..UpstreamPortOverride::default()
            },
        ),
    ]);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let failed = UpstreamTarget {
        host: "10.0.0.1".into(),
        port: 8080,
        service_port_policy_key: Some(81),
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };

    assert!(
        LoadBalancerCache::select_next_target_for_port_from(
            &snapshot, "ferrum", "u1", "retry", 81, &failed, None,
        )
        .is_none(),
        "the failed target is the only target in policy lane 81"
    );
    let other_lane = LoadBalancerCache::select_next_target_for_port_from(
        &snapshot, "ferrum", "u1", "retry", 80, &failed, None,
    )
    .expect("the sibling policy lane remains selectable");
    assert_eq!(other_lane.port, 8080);
    assert_eq!(other_lane.service_port_policy_key, Some(80));
}

#[test]
fn retry_exclusion_returns_none_when_only_alternate_is_unhealthy() {
    let targets = make_targets(2);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![make_upstream("u1", targets.clone())],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(target_key("ferrum|u1", &targets[1]), 1);

    let retry = LoadBalancerCache::select_next_target_from(
        &snapshot,
        "ferrum",
        "u1",
        "retry",
        &targets[0],
        Some(&active_health_ctx(&unhealthy)),
    );

    assert!(
        retry.is_none(),
        "retry selection must not synthesize an unhealthy alternate fallback"
    );
}

#[test]
fn port_retry_exclusion_returns_none_when_only_alternate_is_unhealthy() {
    let targets = make_targets(2);
    let mut upstream = make_upstream("u1", targets.clone());
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
            ..UpstreamPortOverride::default()
        },
    );
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(target_key("ferrum|u1", &targets[1]), 1);

    let retry = LoadBalancerCache::select_next_target_for_port_from(
        &snapshot,
        "ferrum",
        "u1",
        "retry",
        8080,
        &targets[0],
        Some(&active_health_ctx(&unhealthy)),
    );

    assert!(
        retry.is_none(),
        "port-scoped retry selection must not synthesize an unhealthy alternate fallback"
    );
}

#[test]
fn test_apply_delta_add_upstream() {
    let config = GatewayConfig::default();
    let cache = LoadBalancerCache::new(&config);

    // Initially no upstreams
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_none()
    );

    let added = vec![make_upstream("u1", make_targets(2))];
    let new_config = GatewayConfig {
        upstreams: added.clone(),
        ..Default::default()
    };
    cache.apply_delta(&new_config, &added, &[], &[]);

    // Now u1 should be available
    let sel = LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None);
    assert!(sel.is_some(), "Upstream u1 should be selectable after add");
}

#[test]
fn test_apply_delta_remove_upstream() {
    let u1 = make_upstream("u1", make_targets(2));
    let config = GatewayConfig {
        upstreams: vec![u1],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // u1 exists
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_some()
    );

    let new_config = GatewayConfig::default();
    cache.apply_delta(
        &new_config,
        &[],
        &[NamespacedResourceId::new("ferrum", "u1")],
        &[],
    );

    // u1 should be gone
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_none(),
        "Upstream u1 should be gone after removal"
    );
}

#[test]
fn test_apply_delta_modify_upstream_targets() {
    let u1 = make_upstream("u1", make_targets(2));
    let config = GatewayConfig {
        upstreams: vec![u1],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // Modify u1 to have a single target on port 9999
    let new_target = UpstreamTarget {
        host: "new-backend".into(),
        port: 9999,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    let modified_u1 = make_upstream("u1", vec![new_target]);
    let new_config = GatewayConfig {
        upstreams: vec![modified_u1.clone()],
        ..Default::default()
    };
    cache.apply_delta(&new_config, &[], &[], &[modified_u1]);

    let sel =
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).unwrap();
    assert_eq!(sel.target.host, "new-backend");
    assert_eq!(sel.target.port, 9999);
}

#[test]
fn test_apply_delta_mixed_add_remove_modify() {
    let u1 = make_upstream("u1", make_targets(2));
    let u2 = make_upstream("u2", make_targets(1));
    let config = GatewayConfig {
        upstreams: vec![u1, u2],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // Verify both exist
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_some()
    );
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u2", "", None).is_some()
    );

    // Add u3, remove u1, modify u2
    let u3 = make_upstream("u3", make_targets(3));
    let modified_u2 = Upstream {
        algorithm: LoadBalancerAlgorithm::Random,
        ..make_upstream("u2", make_targets(1))
    };
    let new_config = GatewayConfig {
        upstreams: vec![modified_u2.clone(), u3.clone()],
        ..Default::default()
    };
    cache.apply_delta(
        &new_config,
        &[u3],
        &[NamespacedResourceId::new("ferrum", "u1")],
        &[modified_u2],
    );

    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_none(),
        "u1 should be removed"
    );
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u2", "", None).is_some(),
        "u2 should still exist (modified)"
    );
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u3", "", None).is_some(),
        "u3 should be added"
    );
}

#[test]
fn test_apply_delta_empty_is_noop() {
    let u1 = make_upstream("u1", make_targets(2));
    let config = GatewayConfig {
        upstreams: vec![u1],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // Empty delta should be a no-op
    cache.apply_delta(&config, &[], &[], &[]);

    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_some(),
        "u1 should still exist after empty delta"
    );
}

#[test]
fn test_apply_delta_preserves_unaffected_upstreams() {
    let u1 = make_upstream("u1", make_targets(2));
    let u2 = make_upstream("u2", make_targets(3));
    let config = GatewayConfig {
        upstreams: vec![u1, u2],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    // Only add u3 — u1 and u2 should be preserved
    let u3 = make_upstream("u3", make_targets(1));
    let new_config = GatewayConfig {
        upstreams: vec![
            make_upstream("u1", make_targets(2)),
            make_upstream("u2", make_targets(3)),
            u3.clone(),
        ],
        ..Default::default()
    };
    cache.apply_delta(&new_config, &[u3], &[], &[]);

    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u1", "", None).is_some()
    );
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u2", "", None).is_some()
    );
    assert!(
        LoadBalancerCache::select_target_from(&cache.load(), "ferrum", "u3", "", None).is_some()
    );
}

// ─── Random Algorithm Tests ─────────────────────────────────────────────────

#[test]
fn test_random_selects_from_all_targets() {
    let targets = make_targets(5);
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &targets, None);

    let mut seen = std::collections::HashSet::new();
    for _ in 0..500 {
        let sel = lb.select("", None).unwrap();
        assert!(!sel.is_fallback);
        seen.insert(sel.target.host.clone());
    }
    // With 500 selections across 5 targets, we should hit all of them
    assert_eq!(
        seen.len(),
        5,
        "Random should distribute across all targets, got {:?}",
        seen
    );
}

#[test]
fn test_random_filters_unhealthy() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &targets, None);

    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);

    for _ in 0..100 {
        let sel = lb.select("", Some(&active_health_ctx(&unhealthy))).unwrap();
        assert_ne!(
            sel.target.host, "host0",
            "Unhealthy target should be skipped"
        );
    }
}

#[test]
fn test_random_all_unhealthy_falls_back() {
    let targets = make_targets(2);
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &targets, None);

    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{}::host0:8080", TEST_UPSTREAM), 0);
    unhealthy.insert(format!("{}::host1:8080", TEST_UPSTREAM), 0);

    let sel = lb.select("", Some(&active_health_ctx(&unhealthy)));
    assert!(sel.is_some(), "Should return a fallback target");
    assert!(sel.unwrap().is_fallback, "Should be marked as fallback");
}

#[test]
fn test_random_empty_targets() {
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &[], None);
    assert!(lb.select("", None).is_none());
}

#[test]
fn test_random_single_target() {
    let targets = make_targets(1);
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &targets, None);

    for _ in 0..50 {
        let sel = lb.select("", None).unwrap();
        assert_eq!(sel.target.host, "host0");
    }
}

// ─── WRR Weight=0 Tests ─────────────────────────────────────────────────────

#[test]
fn test_wrr_all_zero_weights_falls_back_to_round_robin() {
    let targets = vec![
        UpstreamTarget {
            host: "a".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 0,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "b".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 0,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::WeightedRoundRobin,
        &targets,
        None,
    );

    let mut counts = HashMap::new();
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    // With all-zero weights, should round-robin evenly
    assert_eq!(counts.len(), 2);
    assert_eq!(counts.get("a").copied().unwrap_or(0), 50);
    assert_eq!(counts.get("b").copied().unwrap_or(0), 50);
}

#[test]
fn test_wrr_mixed_zero_and_nonzero_weights() {
    let targets = vec![
        UpstreamTarget {
            host: "weighted".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 10,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "zero".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 0,
            tags: HashMap::new(),
            locality: None,
            path: None,
        },
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::WeightedRoundRobin,
        &targets,
        None,
    );

    let mut counts = HashMap::new();
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }

    // Weight-0 target should get zero or negligible traffic
    let weighted_count = counts.get("weighted").copied().unwrap_or(0);
    assert_eq!(
        weighted_count,
        100,
        "All traffic should go to the weighted target, got weighted={} zero={}",
        weighted_count,
        counts.get("zero").copied().unwrap_or(0)
    );
}

// ─── select_excluding for Multiple Algorithms ───────────────────────────────

#[test]
fn test_select_excluding_consistent_hash() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        None,
    );

    let exclude = targets[0].clone();
    for _ in 0..50 {
        let t = lb.select_excluding("user-1", &exclude, None).unwrap();
        assert_ne!(t.host, "host0", "Excluded target should never be returned");
    }
}

#[test]
fn test_select_excluding_least_connections() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastConnections,
        &targets,
        None,
    );

    let exclude = targets[1].clone();
    for _ in 0..50 {
        let t = lb.select_excluding("", &exclude, None).unwrap();
        assert_ne!(t.host, "host1");
    }
}

#[test]
fn test_select_excluding_wrr() {
    let targets = make_weighted_targets();
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::WeightedRoundRobin,
        &targets,
        None,
    );

    // Exclude "heavy" — should only return "light"
    let exclude = targets[0].clone();
    for _ in 0..20 {
        let t = lb.select_excluding("", &exclude, None).unwrap();
        assert_eq!(t.host, "light");
    }
}

#[test]
fn test_select_excluding_random() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(TEST_UPSTREAM, LoadBalancerAlgorithm::Random, &targets, None);

    let exclude = targets[2].clone();
    for _ in 0..100 {
        let t = lb.select_excluding("", &exclude, None).unwrap();
        assert_ne!(t.host, "host2");
    }
}

#[test]
fn test_select_excluding_only_target_returns_none() {
    let targets = make_targets(1);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let result = lb.select_excluding("", &targets[0], None);
    assert!(
        result.is_none(),
        "Excluding the only target should return None"
    );
}

// ─── Consistent Hashing with Unhealthy Targets ─────────────────────────────

#[test]
fn test_consistent_hash_with_unhealthy_target() {
    let targets = make_targets(5);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        &targets,
        None,
    );

    // Get initial selection for a key
    let initial = lb.select("test-key", None).unwrap();

    // Mark a different target as unhealthy
    let unhealthy: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let unhealthy_host = if initial.target.host == "host0" {
        "host1"
    } else {
        "host0"
    };
    unhealthy.insert(format!("{}::{}:8080", TEST_UPSTREAM, unhealthy_host), 0);

    // Same key should still map to same target (healthy target unchanged)
    let after = lb
        .select("test-key", Some(&active_health_ctx(&unhealthy)))
        .unwrap();
    assert_eq!(
        initial.target.host, after.target.host,
        "Consistent hash should be stable when selected target is still healthy"
    );
}

// ─── Passive Health Context Tests ───────────────────────────────────────────

#[test]
fn test_passive_health_filters_targets() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    // Use HealthChecker to create passive state via report_response
    let checker = HealthChecker::new();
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

    // Mark host1 as passively unhealthy
    checker.report_response(
        "ferrum",
        "test-proxy",
        "test-upstream",
        &targets[1],
        500,
        false,
        Some(&config),
    );

    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    // Passive health is keyed by the namespace-qualified proxy identity.
    let proxy_key = "ferrum|test-proxy";
    let proxy_passive = checker.passive_health.get(proxy_key).map(|e| e.clone());

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: None,
        min_health_percent: None,
    };

    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select("", Some(&ctx)).unwrap();
        seen.insert(sel.target.host.clone());
    }

    assert!(
        !seen.contains("host1"),
        "Passively unhealthy target should be filtered"
    );
    assert!(seen.contains("host0"));
    assert!(seen.contains("host2"));
}

// ─── Ejection Cap Tests ──────────────────────────────────────────────────────

#[test]
fn ejection_cap_readmits_when_too_many_passively_ejected() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    // 4 targets, max_ejection_percent = 50 → at most 2 ejected
    let targets = make_targets(4);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let checker = HealthChecker::new();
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

    // Eject 3 targets (host0, host1, host2) — exceeds 50% cap (max 2)
    checker.report_response(
        "ferrum",
        "test-proxy",
        "test-upstream",
        &targets[0],
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        "ferrum",
        "test-proxy",
        "test-upstream",
        &targets[1],
        500,
        false,
        Some(&config),
    );
    checker.report_response(
        "ferrum",
        "test-proxy",
        "test-upstream",
        &targets[2],
        500,
        false,
        Some(&config),
    );
    // Passive health is keyed by the namespace-qualified proxy identity.
    let proxy_key = "ferrum|test-proxy";
    let proxy_passive = checker.passive_health.get(proxy_key).map(|e| e.clone());
    let proxy_passive = proxy_passive.expect("passive state should be created");
    proxy_passive.unhealthy.insert(
        target_host_port_key(&targets[0]),
        ferrum_edge::health_check::PassiveEjection {
            ejected_at_ms: 100,
            ejected_at_tick_ms: 100,
            recover_at_tick_ms: 100,
            auto_recover: false,
            upstream_id: TEST_UPSTREAM.to_string(),
            host: targets[0].host.clone(),
            port: targets[0].port,
            consecutive_generation: None,
            consecutive_bucket: None,
        },
    );
    proxy_passive.unhealthy.insert(
        target_host_port_key(&targets[1]),
        ferrum_edge::health_check::PassiveEjection {
            ejected_at_ms: 200,
            ejected_at_tick_ms: 200,
            recover_at_tick_ms: 200,
            auto_recover: false,
            upstream_id: TEST_UPSTREAM.to_string(),
            host: targets[1].host.clone(),
            port: targets[1].port,
            consecutive_generation: None,
            consecutive_bucket: None,
        },
    );
    proxy_passive.unhealthy.insert(
        target_host_port_key(&targets[2]),
        ferrum_edge::health_check::PassiveEjection {
            ejected_at_ms: 300,
            ejected_at_tick_ms: 300,
            recover_at_tick_ms: 300,
            auto_recover: false,
            upstream_id: TEST_UPSTREAM.to_string(),
            host: targets[2].host.clone(),
            port: targets[2].port,
            consecutive_generation: None,
            consecutive_bucket: None,
        },
    );

    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive: Some(proxy_passive),
        max_ejection_percent: Some(50),
        min_health_percent: None,
    };

    // With cap=50%, only 2 of 4 targets can be ejected.
    // The earliest ejection (host0) should be re-admitted first.
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let sel = lb.select("", Some(&ctx)).unwrap();
        seen.insert(sel.target.host.clone());
    }

    assert_eq!(
        seen,
        std::collections::HashSet::from(["host0".to_string(), "host3".to_string()]),
        "host0 should be re-admitted and host3 was never ejected"
    );
    assert!(
        seen.contains("host3"),
        "host3 was never ejected and should be available"
    );
}

#[test]
fn ejection_cap_zero_percent_readmits_all() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    let checker = HealthChecker::new();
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

    // Eject all 3 targets
    for t in &targets {
        checker.report_response(
            "ferrum",
            "test-proxy",
            "test-upstream",
            t,
            500,
            false,
            Some(&config),
        );
    }

    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    // Passive health is keyed by the namespace-qualified proxy identity.
    let proxy_key = "ferrum|test-proxy";
    let proxy_passive = checker.passive_health.get(proxy_key).map(|e| e.clone());

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: Some(0), // 0% cap → no ejections allowed,
        min_health_percent: None,
    };

    // All targets should be re-admitted
    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select("", Some(&ctx)).unwrap();
        assert!(
            !sel.is_fallback,
            "Should not be fallback when cap re-admits all"
        );
        seen.insert(sel.target.host.clone());
    }

    assert_eq!(
        seen.len(),
        3,
        "All 3 targets should be available with 0% ejection cap"
    );
}

#[test]
fn ejection_cap_rounds_down_like_envoy_for_small_pools() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let checker = HealthChecker::new();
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
    checker.report_response(
        "ferrum",
        "test-proxy",
        TEST_UPSTREAM,
        &targets[0],
        500,
        false,
        Some(&config),
    );

    let active = ActiveUnhealthyTargets::new();
    let proxy_passive = checker
        .passive_health
        .get("ferrum|test-proxy")
        .map(|entry| entry.clone());
    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: Some(10),
        min_health_percent: None,
    };

    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        seen.insert(lb.select("", Some(&ctx)).unwrap().target.host.clone());
    }
    assert_eq!(
        seen.len(),
        3,
        "Envoy's integer 10% gate permits zero ejections in a three-target pool"
    );
}

#[test]
fn ejection_cap_matches_envoy_integer_boundary() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let checker = HealthChecker::new();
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
    checker.report_response(
        "ferrum",
        "test-proxy",
        TEST_UPSTREAM,
        &targets[0],
        500,
        false,
        Some(&config),
    );

    let active = ActiveUnhealthyTargets::new();
    let proxy_passive = checker
        .passive_health
        .get("ferrum|test-proxy")
        .map(|entry| entry.clone());
    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: Some(33),
        min_health_percent: None,
    };

    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        seen.insert(lb.select("", Some(&ctx)).unwrap().target.host.clone());
    }
    assert_eq!(
        seen.len(),
        2,
        "Envoy's integer gate permits one of three ejections at 33%"
    );
}

#[test]
fn ejection_cap_does_not_affect_active_health_ejections() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    // Actively eject host0 (genuine unreachable — not subject to cap)
    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let key = ferrum_edge::load_balancer::target_key(TEST_UPSTREAM, &targets[0]);
    active.insert(key, 1);

    // Passively eject host1
    let checker = HealthChecker::new();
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
    checker.report_response(
        "ferrum",
        "test-proxy",
        "test-upstream",
        &targets[1],
        500,
        false,
        Some(&config),
    );

    // Passive health is keyed by the namespace-qualified proxy identity.
    let proxy_key = "ferrum|test-proxy";
    let proxy_passive = checker.passive_health.get(proxy_key).map(|e| e.clone());

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: Some(100), // 100% cap for passive → host1 stays ejected,
        min_health_percent: None,
    };

    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select("", Some(&ctx)).unwrap();
        seen.insert(sel.target.host.clone());
    }

    // host0 actively ejected, host1 passively ejected
    assert!(
        !seen.contains("host0"),
        "Actively ejected target should remain ejected regardless of cap"
    );
    assert!(
        !seen.contains("host1"),
        "Passively ejected target within cap should stay ejected"
    );
    assert!(seen.contains("host2"));
}

/// PASSTHROUGH (loadBalancer.simple=PASSTHROUGH) must size the passive
/// `max_ejection_percent` cap against the SAME candidate pool the orig-dst
/// match is scoped to — NOT the whole upstream. Otherwise ejections OUTSIDE
/// the selected subset/port pool dilute the cap and can readmit (or keep
/// ejected) the matched in-pool orig-dst target against the outlier policy.
///
/// Regression for the F5.7 finding: the match was subset-scoped but the health
/// computation used the whole upstream. Here the in-subset orig-dst target is
/// passively ejected; the assertion is that out-of-pool ejections do NOT change
/// whether it is dialed. With a 1-target subset and a 25% cap, the in-pool
/// target is re-admitted (`floor(1*25/100)=0`, so the pool permits no ejections)
/// regardless of how many out-of-pool targets are ejected. Under a whole-upstream
/// cap (`floor(4*25/100)=1`), ejecting only the in-pool target would instead keep
/// it ejected, so out-of-pool pool size would change the decision.
#[test]
fn passthrough_ejection_cap_scoped_to_candidate_pool_not_whole_upstream() {
    use ferrum_edge::config::types::{PassiveHealthCheck, SubsetDefinition};
    use ferrum_edge::health_check::HealthChecker;

    // idx0 is the only v1 (in-pool) target; idx1..=3 are v2 (out-of-pool).
    // IP-literal hosts so orig-dst matching can fire.
    let mut t0 = UpstreamTarget {
        host: "10.0.0.1".into(),
        port: 8080,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    };
    t0.tags.insert("version".into(), "v1".into());
    let targets = {
        let mut v = vec![t0];
        for i in 2..=4u8 {
            let mut t = UpstreamTarget {
                host: format!("10.0.0.{i}"),
                port: 8080,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            };
            t.tags.insert("version".into(), "v2".into());
            v.push(t);
        }
        v
    };
    let subsets = vec![
        SubsetDefinition {
            name: "v1".into(),
            labels: HashMap::from([("version".into(), "v1".into())]),
            traffic_policy: None,
        },
        SubsetDefinition {
            name: "v2".into(),
            labels: HashMap::from([("version".into(), "v2".into())]),
            traffic_policy: None,
        },
    ];
    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::Passthrough,
        &targets,
        None,
        Some(&subsets),
    );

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
    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let in_pool: std::net::SocketAddr = "10.0.0.1:8080".parse().unwrap();

    // Helper: passthrough-select the in-subset orig-dst with the given passive
    // ejections (host:port → monotonic ejection tick) and a 25% cap scoped to subset v1.
    let dial_decision = |ejected: &[(&UpstreamTarget, u64)]| -> bool {
        let checker = HealthChecker::new();
        for (t, _) in ejected {
            checker.report_response(
                "ferrum",
                "test-proxy",
                "test-upstream",
                t,
                500,
                false,
                Some(&config),
            );
        }
        let proxy_passive = checker
            .passive_health
            .get("ferrum|test-proxy")
            .map(|e| e.clone())
            .expect("passive state should be created");
        // Deterministic ejection ticks (earliest = the in-pool target).
        for (t, ts) in ejected {
            proxy_passive.unhealthy.insert(
                target_host_port_key(t),
                ferrum_edge::health_check::PassiveEjection {
                    ejected_at_ms: *ts,
                    ejected_at_tick_ms: *ts,
                    recover_at_tick_ms: *ts,
                    auto_recover: false,
                    upstream_id: "test-upstream".to_string(),
                    host: t.host.clone(),
                    port: t.port,
                    consecutive_generation: None,
                    consecutive_bucket: None,
                },
            );
        }
        let ctx = HealthContext {
            active_unhealthy: &active,
            proxy_passive: Some(proxy_passive),
            max_ejection_percent: Some(25),
            min_health_percent: None,
        };
        lb.select_passthrough(in_pool, None, Some("v1"), Some(&ctx))
            .is_some()
    };

    // Only the in-pool target ejected (earliest ts): the one-target pool permits
    // zero ejections at 25%, so it is re-admitted and dialed.
    let only_in_pool = dial_decision(&[(&targets[0], 100)]);
    // Additionally eject all 3 out-of-pool targets (later ts). Pool-scoped, the
    // v1 pool is unchanged (still just the ejected in-pool target) → identical.
    let plus_out_of_pool = dial_decision(&[
        (&targets[0], 100),
        (&targets[1], 200),
        (&targets[2], 300),
        (&targets[3], 400),
    ]);

    assert!(
        only_in_pool,
        "a 25% cap permits zero ejections in a one-target subset, so the target is re-admitted"
    );
    assert_eq!(
        only_in_pool, plus_out_of_pool,
        "ejections OUTSIDE the candidate pool must NOT change whether the \
         in-pool orig-dst target is dialed (cap denominator is the candidate \
         pool, not the whole upstream)"
    );
}

// ─── Subset Routing Tests ────────────────────────────────────────────────────

fn make_tagged_targets() -> Vec<UpstreamTarget> {
    vec![
        UpstreamTarget {
            host: "v1-a".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::from([("version".to_string(), "v1".to_string())]),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "v1-b".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::from([("version".to_string(), "v1".to_string())]),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "v2-a".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::from([("version".to_string(), "v2".to_string())]),
            locality: None,
            path: None,
        },
        UpstreamTarget {
            host: "v2-b".into(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::from([
                ("version".to_string(), "v2".to_string()),
                ("region".to_string(), "us-east".to_string()),
            ]),
            locality: None,
            path: None,
        },
    ]
}

#[test]
fn subset_routing_selects_only_matching_targets() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![
        SubsetDefinition {
            name: "stable".into(),
            labels: HashMap::from([("version".into(), "v1".into())]),
            traffic_policy: None,
        },
        SubsetDefinition {
            name: "canary".into(),
            labels: HashMap::from([("version".into(), "v2".into())]),
            traffic_policy: None,
        },
    ];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    // Select from "stable" subset — should only return v1-a and v1-b
    let mut seen_stable = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select_from_subset("", "stable", None).unwrap();
        seen_stable.insert(sel.target.host.clone());
    }
    assert_eq!(seen_stable.len(), 2);
    assert!(seen_stable.contains("v1-a"));
    assert!(seen_stable.contains("v1-b"));

    // Select from "canary" subset — should only return v2-a and v2-b
    let mut seen_canary = std::collections::HashSet::new();
    for _ in 0..100 {
        let sel = lb.select_from_subset("", "canary", None).unwrap();
        seen_canary.insert(sel.target.host.clone());
    }
    assert_eq!(seen_canary.len(), 2);
    assert!(seen_canary.contains("v2-a"));
    assert!(seen_canary.contains("v2-b"));
}

#[test]
fn subset_traffic_policy_overrides_parent_algorithm() {
    use ferrum_edge::config::types::{SubsetDefinition, SubsetTrafficPolicy};

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "canary".into(),
        labels: HashMap::from([("version".into(), "v2".into())]),
        traffic_policy: Some(SubsetTrafficPolicy {
            load_balancer_algorithm: Some(LoadBalancerAlgorithm::LeastConnections),
            hash_on: None,
            tls: None,
            connect_timeout_ms: None,
            h2_upgrade_policy: None,
            max_retries: None,
            http1_max_pending_requests: None,
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
            passive_health_check: None,
        }),
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    for _ in 0..10 {
        lb.record_connection_start(&targets[2]);
    }

    for _ in 0..20 {
        let sel = lb.select_from_subset("", "canary", None).unwrap();
        assert_eq!(
            sel.target.host, "v2-b",
            "subset traffic policy should use least-connections instead of parent round-robin"
        );
    }
}

#[test]
fn subset_routing_multi_label_selector() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "v2-east".into(),
        labels: HashMap::from([
            ("version".into(), "v2".into()),
            ("region".into(), "us-east".into()),
        ]),
        traffic_policy: None,
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    // Only v2-b has both version=v2 and region=us-east
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let sel = lb.select_from_subset("", "v2-east", None).unwrap();
        seen.insert(sel.target.host.clone());
    }
    assert_eq!(seen.len(), 1);
    assert!(seen.contains("v2-b"));
}

#[test]
fn subset_routing_undefined_subset_returns_none() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "stable".into(),
        labels: HashMap::from([("version".into(), "v1".into())]),
        traffic_policy: None,
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    assert!(
        lb.select_from_subset("", "nonexistent", None).is_none(),
        "Undefined subset must not silently route to the full upstream"
    );
}

#[test]
fn subset_routing_intersects_with_health() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "stable".into(),
        labels: HashMap::from([("version".into(), "v1".into())]),
        traffic_policy: None,
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    // Mark v1-a as actively unhealthy
    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let key = target_host_port_key(&targets[0]); // v1-a:8080
    let full_key = format!("{}::{}", TEST_UPSTREAM, key);
    active.insert(full_key, 1);

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive: None,
        max_ejection_percent: None,
        min_health_percent: None,
    };

    // "stable" subset has v1-a and v1-b, but v1-a is unhealthy
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let sel = lb.select_from_subset("", "stable", Some(&ctx)).unwrap();
        seen.insert(sel.target.host.clone());
    }
    assert_eq!(seen.len(), 1);
    assert!(
        seen.contains("v1-b"),
        "Only healthy subset targets should be selected"
    );
}

#[test]
fn subset_routing_all_unhealthy_returns_none() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "stable".into(),
        labels: HashMap::from([("version".into(), "v1".into())]),
        traffic_policy: None,
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    // Mark both v1-a and v1-b as actively unhealthy
    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    for t in &targets[0..2] {
        let key = format!("{}::{}", TEST_UPSTREAM, target_host_port_key(t));
        active.insert(key, 1);
    }

    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive: None,
        max_ejection_percent: None,
        min_health_percent: None,
    };

    assert!(
        lb.select_from_subset("", "stable", Some(&ctx)).is_none(),
        "All subset targets unhealthy must not route to the parent upstream"
    );
}

#[test]
fn subset_retry_does_not_fall_back_to_parent_upstream() {
    use ferrum_edge::config::types::SubsetDefinition;

    let targets = make_tagged_targets();
    let subsets = vec![SubsetDefinition {
        name: "v2-east".into(),
        labels: HashMap::from([
            ("version".into(), "v2".into()),
            ("region".into(), "us-east".into()),
        ]),
        traffic_policy: None,
    }];

    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );

    let selected = lb
        .select_from_subset("", "v2-east", None)
        .expect("single subset target exists");
    assert_eq!(selected.target.host, "v2-b");

    assert!(
        lb.select_filtered_from_subset(
            "",
            "v2-east",
            RetryCandidateFilter::excluding(&selected.target),
            None,
        )
        .is_none(),
        "Retry must stay inside the configured subset instead of falling back to parent"
    );
}

#[test]
fn subset_no_subsets_defined_select_from_subset_returns_none() {
    let targets = make_targets(3);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );

    assert!(
        lb.select_from_subset("", "anything", None).is_none(),
        "Unknown subset without definitions must not route to the full upstream"
    );
}

#[test]
fn apply_delta_preserves_subset_indices() {
    use ferrum_edge::config::types::SubsetDefinition;

    let mut upstream = make_upstream("u1", make_tagged_targets());
    upstream.subsets = Some(vec![SubsetDefinition {
        name: "canary".into(),
        labels: HashMap::from([("version".into(), "v2".into())]),
        traffic_policy: None,
    }]);
    let config = GatewayConfig {
        upstreams: vec![upstream.clone()],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);

    let mut modified = upstream.clone();
    modified.name = Some("renamed".into());
    let new_config = GatewayConfig {
        upstreams: vec![modified.clone()],
        ..Default::default()
    };
    cache.apply_delta(&new_config, &[], &[], &[modified]);

    let snapshot = cache.load();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let sel = LoadBalancerCache::select_target_subset_from(
            &snapshot, "ferrum", "u1", "", "canary", None,
        )
        .unwrap();
        seen.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen,
        std::collections::HashSet::from(["v2-a".to_string(), "v2-b".to_string()])
    );
}

#[test]
fn update_targets_preserves_existing_subsets() {
    use ferrum_edge::config::types::SubsetDefinition;

    let mut upstream = make_upstream("u1", make_tagged_targets());
    upstream.subsets = Some(vec![SubsetDefinition {
        name: "canary".into(),
        labels: HashMap::from([("version".into(), "v2".into())]),
        traffic_policy: None,
    }]);
    let config = GatewayConfig {
        upstreams: vec![upstream],
        ..Default::default()
    };
    let cache = LoadBalancerCache::new(&config);
    let mut refreshed = make_tagged_targets();
    refreshed.push(UpstreamTarget {
        host: "v2-c".into(),
        port: 8080,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::from([("version".to_string(), "v2".to_string())]),
        locality: None,
        path: None,
    });

    cache.update_targets(
        "ferrum",
        "u1",
        refreshed,
        LoadBalancerAlgorithm::RoundRobin,
        None,
    );

    let snapshot = cache.load();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..90 {
        let sel = LoadBalancerCache::select_target_subset_from(
            &snapshot, "ferrum", "u1", "", "canary", None,
        )
        .unwrap();
        seen.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen,
        std::collections::HashSet::from([
            "v2-a".to_string(),
            "v2-b".to_string(),
            "v2-c".to_string()
        ])
    );
}

// ─── LeastLatency warm-up / passive recovery (#2942) ────────────────────────

#[test]
fn least_latency_persistent_failure_does_not_pin_all_traffic() {
    // Warm target A with real samples; never-sampled failing target B must not
    // win every selection (bounded exploration + failure accounting).
    let targets = make_targets(2);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::LeastLatency,
        &targets,
        None,
    );

    for _ in 0..5 {
        lb.record_latency(&targets[0], 10_000); // 10ms
    }

    // Simulate persistent failure on B without ever recording a success sample.
    // Even without failures recorded, bounded exploration must not pin 100%.
    let n = 200;
    let mut b_hits = 0usize;
    for _ in 0..n {
        let sel = lb.select("", None).unwrap();
        if sel.target.host == "host1" {
            b_hits += 1;
        }
    }
    assert!(
        b_hits < n,
        "unsampled target must not pin all {n} selections (got {b_hits})"
    );
    assert!(
        b_hits > 0,
        "healthy late-joiner / unsampled peer still receives bounded exploration"
    );

    // After enough failure penalties, B exits warm-up with a poor EWMA and
    // should receive ~0 steady-state traffic vs warmed A.
    for _ in 0..5 {
        lb.record_failed_attempt(&targets[1]);
    }
    let mut b_hits_after = 0usize;
    for _ in 0..100 {
        let sel = lb.select("", None).unwrap();
        if sel.target.host == "host1" {
            b_hits_after += 1;
        }
    }
    assert_eq!(
        b_hits_after, 0,
        "after failure penalties, persistently failing target must not win steady-state selection"
    );
}

#[test]
fn least_latency_passive_recovery_does_not_restore_warmup_bias() {
    use ferrum_edge::config::types::{HealthCheckConfig, PassiveHealthCheck};
    use ferrum_edge::health_check::HealthChecker;
    use std::sync::Arc;

    let targets = make_targets(2);
    let config = GatewayConfig {
        upstreams: vec![Upstream {
            labels: Default::default(),
            id: TEST_UPSTREAM.into(),
            namespace: ferrum_edge::config::types::default_namespace(),
            name: Some("ll".into()),
            targets: targets.clone(),
            algorithm: LoadBalancerAlgorithm::LeastLatency,
            hash_on: None,
            hash_on_cookie_config: None,
            health_checks: Some(HealthCheckConfig {
                active: None,
                passive: Some(PassiveHealthCheck {
                    unhealthy_threshold: 1,
                    healthy_after_seconds: 1,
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
        }],
        ..Default::default()
    };

    let lb_cache = Arc::new(LoadBalancerCache::new(&config));
    let mut checker = HealthChecker::new();
    checker.set_load_balancer_cache(Arc::clone(&lb_cache));

    // Warm A; leave B unsampled, then eject+recover B via passive timer path.
    let balancer = lb_cache
        .load()
        .get_balancer("ferrum", TEST_UPSTREAM)
        .unwrap();
    for _ in 0..5 {
        balancer.record_latency(&targets[0], 10_000);
    }

    let pasv = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 1,
        ..PassiveHealthCheck::default()
    };
    checker.report_response(
        "ferrum",
        "p1",
        TEST_UPSTREAM,
        &targets[1],
        500,
        false,
        Some(&pasv),
    );
    assert!(
        checker
            .passive_health
            .get("ferrum|p1")
            .unwrap()
            .unhealthy
            .contains_key("host1:8080")
    );

    {
        let ps = checker.passive_health.get("ferrum|p1").unwrap();
        ps.unhealthy
            .get_mut("host1:8080")
            .unwrap()
            .recover_at_tick_ms = 0;
    }
    checker.recover_due_passive_ejections();
    assert!(
        !checker
            .passive_health
            .get("ferrum|p1")
            .unwrap()
            .unhealthy
            .contains_key("host1:8080")
    );

    // Post-recovery: B must participate as a warmed peer (sample count seeded),
    // not as biased-best warm-up. With no real latency yet it shares A's min EWMA
    // seed — selections should not be 100% B.
    let mut b_hits = 0usize;
    let n = 100;
    for _ in 0..n {
        let sel = balancer.select("", None).unwrap();
        if sel.target.host == "host1" {
            b_hits += 1;
        }
    }
    assert!(
        b_hits < n,
        "passive recovery must not restore unconditional warm-up preference for B (hits={b_hits})"
    );
}

fn family_ip_target(host: &str) -> UpstreamTarget {
    UpstreamTarget {
        host: host.into(),
        port: 8080,
        service_port_policy_key: None,
        weight: 1,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }
}

fn family_dest_v4() -> IpAddr {
    "10.96.36.42".parse().expect("ipv4 dest")
}

#[test]
fn family_eligibility_round_robin_walks_same_family_only() {
    let targets = vec![
        family_ip_target("10.244.2.9"),
        family_ip_target("fd00:10:244:2::9"),
        family_ip_target("10.244.2.10"),
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let mut seen = std::collections::HashSet::new();
    for _ in 0..30 {
        let sel = lb
            .select_matching_family("client|dest", None, family_dest_v4())
            .expect("same-family backends exist");
        assert!(
            sel.target
                .host
                .parse::<IpAddr>()
                .expect("literal")
                .is_ipv4(),
            "IPv4 dest must not select {}",
            sel.target.host
        );
        seen.insert(sel.target.host.clone());
    }
    assert!(seen.contains("10.244.2.9") && seen.contains("10.244.2.10"));
    assert!(!seen.contains("fd00:10:244:2::9"));
}

#[test]
fn family_eligibility_skips_active_unhealthy_same_family_target() {
    let targets = vec![
        family_ip_target("10.244.2.9"),
        family_ip_target("fd00:10:244:2::9"),
        family_ip_target("10.244.2.10"),
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let active = ActiveUnhealthyTargets::new();
    active.insert(target_key(TEST_UPSTREAM, &targets[0]), 1);
    let ctx = active_health_ctx(&active);
    for _ in 0..12 {
        let sel = lb
            .select_matching_family("", Some(&ctx), family_dest_v4())
            .expect("healthy IPv4 backend remains");
        assert_eq!(sel.target.host, "10.244.2.10");
        assert!(!sel.is_fallback);
    }
}

#[test]
fn family_eligibility_skips_passively_ejected_same_family_target() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = vec![
        family_ip_target("10.244.2.9"),
        family_ip_target("fd00:10:244:2::9"),
        family_ip_target("10.244.2.10"),
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let checker = HealthChecker::new();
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
    checker.report_response(
        "ferrum",
        "test-proxy",
        TEST_UPSTREAM,
        &targets[0],
        500,
        false,
        Some(&config),
    );
    let active: ActiveUnhealthyTargets = ActiveUnhealthyTargets::new();
    let proxy_passive = checker
        .passive_health
        .get("ferrum|test-proxy")
        .map(|e| e.clone());
    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: None,
        min_health_percent: None,
    };
    for _ in 0..12 {
        let sel = lb
            .select_matching_family("", Some(&ctx), family_dest_v4())
            .expect("healthy IPv4 backend remains");
        assert_eq!(sel.target.host, "10.244.2.10");
    }
}

#[test]
fn family_eligibility_fails_closed_without_same_family_backend() {
    let targets = vec![family_ip_target("fd00:10:244:2::9")];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    assert!(
        lb.select_matching_family("", None, family_dest_v4())
            .is_none(),
        "no eligible-family backend must fail closed"
    );
}

#[test]
fn family_eligibility_admits_hostnames_for_later_dns_filter() {
    let targets = vec![
        family_ip_target("echo.svc.cluster.local"),
        family_ip_target("fd00:10:244:2::9"),
    ];
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let sel = lb
        .select_matching_family("", None, family_dest_v4())
        .expect("hostname stays eligible at selection time");
    assert_eq!(sel.target.host, "echo.svc.cluster.local");
}

#[test]
fn family_eligibility_vec_fallback_honors_health_and_family() {
    let mut targets: Vec<UpstreamTarget> = (0..128)
        .map(|i| family_ip_target(&format!("fd00:10::{i}")))
        .collect();
    targets.push(family_ip_target("10.244.2.9"));
    targets.push(family_ip_target("10.244.2.10"));
    assert!(targets.len() > 128);

    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let active = ActiveUnhealthyTargets::new();
    active.insert(
        target_key(TEST_UPSTREAM, &family_ip_target("10.244.2.9")),
        1,
    );
    let ctx = active_health_ctx(&active);
    for _ in 0..8 {
        let sel = lb
            .select_matching_family("", Some(&ctx), family_dest_v4())
            .expect(">128 family pool must still select");
        assert_eq!(sel.target.host, "10.244.2.10");
    }

    let v6_only = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets[..128],
        None,
    );
    assert!(
        v6_only
            .select_matching_family("", None, family_dest_v4())
            .is_none(),
        ">128 IPv6-only pool must fail closed for an IPv4 destination"
    );
}

#[test]
fn family_eligibility_port_lane_keeps_port_algorithm_and_family() {
    let mut upstream = make_upstream(
        "u1",
        vec![
            family_ip_target("10.244.2.9"),
            UpstreamTarget {
                host: "fd00:10:244:2::9".into(),
                port: 8080,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
            family_ip_target("10.244.2.10"),
        ],
    );
    upstream.algorithm = LoadBalancerAlgorithm::RoundRobin;
    upstream.port_overrides = HashMap::from([(
        8080,
        UpstreamPortOverride {
            algorithm: Some(LoadBalancerAlgorithm::ConsistentHashing),
            ..UpstreamPortOverride::default()
        },
    )]);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let dest = family_dest_v4();
    let first = LoadBalancerCache::select_target_for_port_matching_family_from(
        &snapshot,
        "ferrum",
        "u1",
        "client|dest",
        8080,
        None,
        dest,
    )
    .expect("port∩family pool is non-empty");
    assert!(
        first
            .target
            .host
            .parse::<IpAddr>()
            .expect("literal")
            .is_ipv4()
    );
    for _ in 0..8 {
        let again = LoadBalancerCache::select_target_for_port_matching_family_from(
            &snapshot,
            "ferrum",
            "u1",
            "client|dest",
            8080,
            None,
            dest,
        )
        .expect("stable hash");
        assert_eq!(again.target.host, first.target.host);
    }
}

#[test]
fn family_eligibility_port_lane_vec_fallback_stays_in_family() {
    let mut targets: Vec<UpstreamTarget> = (0..128)
        .map(|i| family_ip_target(&format!("fd00:10::{i}")))
        .collect();
    targets.push(family_ip_target("10.244.2.9"));
    targets.push(family_ip_target("10.244.2.10"));
    let mut upstream = make_upstream("u1", targets);
    upstream.port_overrides = HashMap::from([(
        8080,
        UpstreamPortOverride {
            algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
            ..UpstreamPortOverride::default()
        },
    )]);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let dest = family_dest_v4();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..16 {
        let sel = LoadBalancerCache::select_target_for_port_matching_family_from(
            &snapshot, "ferrum", "u1", "rr-key", 8080, None, dest,
        )
        .expect(">128 port∩family pool must select");
        assert!(
            sel.target
                .host
                .parse::<IpAddr>()
                .expect("literal")
                .is_ipv4(),
            "port-lane vec fallback must not cross family: {}",
            sel.target.host
        );
        seen.insert(sel.target.host.clone());
    }
    assert!(seen.contains("10.244.2.9") && seen.contains("10.244.2.10"));
    assert_eq!(seen.len(), 2);
}

#[test]
fn min_health_percent_disables_passive_ejections_when_pool_drops_below_floor_bitset() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(4);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let checker = HealthChecker::new();
    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        ..Default::default()
    };
    let active = ActiveUnhealthyTargets::new();

    // Eject 2 of 4 targets -> 2/4 = 50% healthy, which satisfies minHealthPercent=50.
    for t in &targets[0..2] {
        checker.report_response(
            "ferrum",
            "p1",
            TEST_UPSTREAM,
            t,
            500,
            false,
            Some(&passive_cfg),
        );
    }
    let proxy_passive = checker.passive_health.get("ferrum|p1").map(|e| e.clone());
    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive: proxy_passive.clone(),
        max_ejection_percent: None,
        min_health_percent: Some(50),
    };
    let mut seen = std::collections::HashSet::new();
    for _ in 0..16 {
        let sel = lb.select("", Some(&ctx)).expect("target");
        seen.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen.len(),
        2,
        "at exact 50% floor, 2 ejected targets stay excluded: {seen:?}"
    );
    assert!(seen.contains(&targets[2].host) && seen.contains(&targets[3].host));

    // Eject 3rd target -> 1/4 = 25% healthy < 50% floor -> panic mode disables passive ejections.
    checker.report_response(
        "ferrum",
        "p1",
        TEST_UPSTREAM,
        &targets[2],
        500,
        false,
        Some(&passive_cfg),
    );
    let mut seen_panic = std::collections::HashSet::new();
    for _ in 0..32 {
        let sel = lb.select("", Some(&ctx)).expect("target");
        seen_panic.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen_panic.len(),
        4,
        "dropping below minHealthPercent=50 must re-admit all passively ejected targets: {seen_panic:?}"
    );
}

#[test]
fn min_health_percent_interacts_with_active_unhealthy_and_max_ejection_percent() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    // Case A: Active-unhealthy reduces healthy count toward min_health_percent,
    // but panic re-admission only restores passive-only ejections (never active-unhealthy).
    let targets4 = make_targets(4);
    let lb4 = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets4,
        None,
    );
    let active4 = ActiveUnhealthyTargets::new();
    active4.insert(target_key(TEST_UPSTREAM, &targets4[0]), 1);
    let checker4 = HealthChecker::new();
    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        ..Default::default()
    };
    checker4.report_response(
        "ferrum",
        "p1",
        TEST_UPSTREAM,
        &targets4[1],
        500,
        false,
        Some(&passive_cfg),
    );
    let proxy_passive4 = checker4.passive_health.get("ferrum|p1").map(|e| e.clone());

    // 2/4 = 50% healthy < 60% floor -> passive target 1 re-admitted, active target 0 stays out.
    let ctx60 = HealthContext {
        active_unhealthy: &active4,
        proxy_passive: proxy_passive4,
        max_ejection_percent: None,
        min_health_percent: Some(60),
    };
    let mut seen = std::collections::HashSet::new();
    for _ in 0..24 {
        let sel = lb4.select("", Some(&ctx60)).expect("target");
        seen.insert(sel.target.host.clone());
    }
    assert!(
        !seen.contains(&targets4[0].host),
        "active-unhealthy host must stay excluded"
    );
    assert_eq!(
        seen.len(),
        3,
        "passive host 1 must be re-admitted: {seen:?}"
    );

    // Case B: 10 targets, maxEjectionPercent=20 caps passive ejections at 2 (leaving 80% healthy),
    // so minHealthPercent=70 is satisfied even if 5 targets recorded passive ejections.
    let targets10 = make_targets(10);
    let lb10 = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets10,
        None,
    );
    let active10 = ActiveUnhealthyTargets::new();
    let checker10 = HealthChecker::new();
    for t in &targets10[0..5] {
        checker10.report_response(
            "ferrum",
            "p1",
            TEST_UPSTREAM,
            t,
            500,
            false,
            Some(&passive_cfg),
        );
    }
    let proxy_passive10 = checker10.passive_health.get("ferrum|p1").map(|e| e.clone());
    let ctx_combo = HealthContext {
        active_unhealthy: &active10,
        proxy_passive: proxy_passive10,
        max_ejection_percent: Some(20),
        min_health_percent: Some(70),
    };
    let mut seen10 = std::collections::HashSet::new();
    for _ in 0..40 {
        let sel = lb10.select("", Some(&ctx_combo)).expect("target");
        seen10.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen10.len(),
        8,
        "maxEjectionPercent=20 caps ejections at 2 (80% healthy >= 70% floor): {seen10:?}"
    );
}

#[test]
fn min_health_percent_disables_passive_ejections_on_vec_path_above_128_targets() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let targets = make_targets(130);
    let lb = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
    );
    let active = ActiveUnhealthyTargets::new();
    let checker = HealthChecker::new();
    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        ..Default::default()
    };

    // Eject 26 of 130 targets -> 104/130 = 80% healthy >= 80% floor -> 26 remain excluded.
    for t in &targets[0..26] {
        checker.report_response(
            "ferrum",
            "p1",
            TEST_UPSTREAM,
            t,
            500,
            false,
            Some(&passive_cfg),
        );
    }
    let proxy_passive = checker.passive_health.get("ferrum|p1").map(|e| e.clone());
    let ctx = HealthContext {
        active_unhealthy: &active,
        proxy_passive,
        max_ejection_percent: None,
        min_health_percent: Some(80),
    };
    let mut seen_ok = std::collections::HashSet::new();
    for _ in 0..260 {
        let sel = lb.select("", Some(&ctx)).expect("target");
        seen_ok.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen_ok.len(),
        104,
        "104/130 meets 80% floor on >128 Vec path"
    );

    // Eject 27th target -> 103/130 = 79.23% < 80% -> panic mode restores all 130 targets.
    checker.report_response(
        "ferrum",
        "p1",
        TEST_UPSTREAM,
        &targets[26],
        500,
        false,
        Some(&passive_cfg),
    );
    let mut seen_panic = std::collections::HashSet::new();
    for _ in 0..260 {
        let sel = lb.select("", Some(&ctx)).expect("target");
        seen_panic.insert(sel.target.host.clone());
    }
    assert_eq!(
        seen_panic.len(),
        130,
        "103/130 drops below 80% floor and must re-admit all 130 targets on Vec path"
    );
}

#[test]
fn passive_ejection_bounds_resolved_from_follows_port_subset_upstream_precedence() {
    use ferrum_edge::config::types::{
        HealthCheckConfig, PassiveHealthCheck, Proxy, ResolvedSubsetTrafficPolicy,
    };

    let targets = vec![UpstreamTarget {
        host: "10.0.0.1".to_string(),
        port: 8080,
        weight: 1,
        tags: std::collections::HashMap::new(),
        locality: None,
        service_port_policy_key: None,
        path: None,
    }];
    let mut upstream = make_upstream("u-bounds", targets);
    upstream.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(PassiveHealthCheck {
            max_ejection_percent: Some(10),
            min_health_percent: Some(25),
            ..Default::default()
        }),
    });
    upstream.resolved_subset_tls.insert(
        "v1".to_string(),
        ResolvedSubsetTrafficPolicy {
            passive_health_check: Some(PassiveHealthCheck {
                max_ejection_percent: Some(30),
                min_health_percent: Some(40),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    upstream.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            passive_health_check: Some(PassiveHealthCheck {
                max_ejection_percent: Some(50),
                min_health_percent: Some(60),
                ..Default::default()
            }),
            ..Default::default()
        },
    );

    let proxy_v1: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p-v1",
        "listen_path": "/v1",
        "backend_host": "10.0.0.1",
        "backend_port": 8080,
        "upstream_id": "u-bounds",
        "upstream_subset": "v1"
    }))
    .expect("proxy_v1");
    let proxy_plain: Proxy = serde_json::from_value(serde_json::json!({
        "id": "p-plain",
        "listen_path": "/plain",
        "backend_host": "10.0.0.1",
        "backend_port": 8080,
        "upstream_id": "u-bounds"
    }))
    .expect("proxy_plain");

    let mut config = GatewayConfig {
        upstreams: vec![upstream],
        proxies: vec![proxy_v1, proxy_plain],
        ..GatewayConfig::default()
    };
    config.resolve_dispatch_port_overrides();
    let proxy_v1 = &config.proxies[0];
    let proxy_plain = &config.proxies[1];

    let cache = LoadBalancerCache::new(&config);
    let snapshot = cache.load();

    // Per-port wins over subset and upstream.
    assert_eq!(
        LoadBalancerCache::passive_ejection_bounds_resolved_from(
            &snapshot,
            "ferrum",
            "u-bounds",
            proxy_v1,
            Some(8080),
        ),
        (Some(50), Some(60))
    );
    // Subset wins over upstream when no port override matches.
    assert_eq!(
        LoadBalancerCache::passive_ejection_bounds_resolved_from(
            &snapshot,
            "ferrum",
            "u-bounds",
            proxy_v1,
            Some(9090),
        ),
        (Some(30), Some(40))
    );
    // Upstream fallback when neither port nor subset matches.
    assert_eq!(
        LoadBalancerCache::passive_ejection_bounds_resolved_from(
            &snapshot,
            "ferrum",
            "u-bounds",
            proxy_plain,
            None,
        ),
        (Some(10), Some(25))
    );
}

#[test]
fn min_health_percent_respects_healthy_srv_failover_tier_bitset_and_vec() {
    use ferrum_edge::config::types::PassiveHealthCheck;
    use ferrum_edge::health_check::HealthChecker;

    let srv_tag = ferrum_edge::_test_support::srv_priority_tag_for_test();
    let make_srv_target = |host: &str, prio: &str| UpstreamTarget {
        host: host.to_string(),
        port: 8080,
        weight: 1,
        tags: std::collections::HashMap::from([(srv_tag.to_string(), prio.to_string())]),
        locality: None,
        service_port_policy_key: None,
        path: None,
    };

    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        ..Default::default()
    };

    // Bitset path (<= 128 targets): 3 priority-0 primaries all passively ejected,
    // 1 priority-1 secondary healthy (25% overall < 50% floor, but secondary tier is 100% healthy).
    let targets4 = vec![
        make_srv_target("p0-a.internal", "0"),
        make_srv_target("p0-b.internal", "0"),
        make_srv_target("p0-c.internal", "0"),
        make_srv_target("p1-healthy.internal", "1"),
    ];
    let lb4 = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets4,
        None,
    );
    let active4 = ActiveUnhealthyTargets::new();
    let checker4 = HealthChecker::new();
    for t in &targets4[0..3] {
        checker4.report_response(
            "ferrum",
            "p1",
            TEST_UPSTREAM,
            t,
            500,
            false,
            Some(&passive_cfg),
        );
    }
    let ctx4 = HealthContext {
        active_unhealthy: &active4,
        proxy_passive: checker4.passive_health.get("ferrum|p1").map(|e| e.clone()),
        max_ejection_percent: Some(100),
        min_health_percent: Some(50),
    };
    for _ in 0..16 {
        let sel = lb4.select("", Some(&ctx4)).expect("secondary target");
        assert_eq!(
            sel.target.host, "p1-healthy.internal",
            "healthy SRV priority-1 failover tier must receive traffic instead of panic-readmitting failed priority-0 primaries"
        );
    }

    // Vec path (> 128 targets): 129 priority-0 primaries ejected, 1 priority-1 secondary healthy.
    let mut targets130: Vec<UpstreamTarget> = (0..129)
        .map(|i| make_srv_target(&format!("vec-p0-{i}.internal"), "0"))
        .collect();
    targets130.push(make_srv_target("vec-p1-healthy.internal", "1"));
    let lb130 = LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets130,
        None,
    );
    let active130 = ActiveUnhealthyTargets::new();
    let checker130 = HealthChecker::new();
    for t in &targets130[0..129] {
        checker130.report_response(
            "ferrum",
            "p1",
            TEST_UPSTREAM,
            t,
            500,
            false,
            Some(&passive_cfg),
        );
    }
    let ctx130 = HealthContext {
        active_unhealthy: &active130,
        proxy_passive: checker130
            .passive_health
            .get("ferrum|p1")
            .map(|e| e.clone()),
        max_ejection_percent: Some(100),
        min_health_percent: Some(50),
    };
    for _ in 0..16 {
        let sel = lb130.select("", Some(&ctx130)).expect("secondary target");
        assert_eq!(
            sel.target.host, "vec-p1-healthy.internal",
            "Vec path must route to healthy SRV priority-1 failover tier instead of panic-readmitting failed primaries"
        );
    }
}

#[test]
fn min_health_percent_respects_healthy_locality_failover_priority_bitset_and_vec() {
    use ferrum_edge::config::types::{
        HealthCheckConfig, PassiveHealthCheck, UpstreamLocalityLbSetting,
    };
    use ferrum_edge::health_check::HealthChecker;
    use ferrum_edge::load_balancer::sticky_session_token;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    // Use label-based `failoverPriority` with NO geographic `source_locality`
    // and populated `source_labels`, so `failover_priority_ranks` (not default
    // region/zone locality) drives tiering.
    let make_tier_target = |ip: &str, tier: &str| UpstreamTarget {
        host: ip.to_string(),
        port: 8080,
        weight: 1,
        tags: std::collections::HashMap::from([(
            "app.kubernetes.io/tier".to_string(),
            tier.to_string(),
        )]),
        locality: None,
        service_port_policy_key: None,
        path: None,
    };
    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        max_ejection_percent: Some(100),
        min_health_percent: Some(50),
        ..Default::default()
    };
    let source_labels = std::collections::HashMap::from([(
        "app.kubernetes.io/tier".to_string(),
        "primary".to_string(),
    )]);

    // Bitset path (4 targets): port-only `failoverPriority` on 8080 (upstream has NO
    // locality_lb_setting). 3 primary targets ejected, 1 secondary healthy.
    let targets4 = vec![
        make_tier_target("10.10.0.1", "primary"),
        make_tier_target("10.10.0.2", "primary"),
        make_tier_target("10.10.0.3", "primary"),
        make_tier_target("10.10.0.4", "secondary"),
    ];
    let mut up4 = make_upstream("u-fp4", targets4.clone());
    up4.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    up4.hash_on = Some("cookie:session".to_string());
    up4.source_labels = source_labels.clone();
    up4.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            passive_health_check: Some(passive_cfg.clone()),
            locality_lb_setting: Some(UpstreamLocalityLbSetting {
                enabled: true,
                distribute: Vec::new(),
                failover: Vec::new(),
                failover_priority: vec!["app.kubernetes.io/tier".to_string()],
            }),
            ..Default::default()
        },
    );
    let cache4 = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![up4],
        ..GatewayConfig::default()
    });
    let snap4 = cache4.load();
    let active4 = ActiveUnhealthyTargets::new();
    let checker4 = HealthChecker::new();
    for t in &targets4[0..3] {
        checker4.report_response("ferrum", "p1", "u-fp4", t, 500, false, Some(&passive_cfg));
    }
    let ctx4 = HealthContext {
        active_unhealthy: &active4,
        proxy_passive: checker4.passive_health.get("ferrum|p1").map(|e| e.clone()),
        max_ejection_percent: Some(100),
        min_health_percent: Some(50),
    };
    for _ in 0..16 {
        let sel = LoadBalancerCache::select_target_for_port_from(
            &snap4,
            "ferrum",
            "u-fp4",
            "",
            8080,
            Some(&ctx4),
        )
        .expect("failover target");
        assert_eq!(
            sel.target.host, "10.10.0.4",
            "port-only failoverPriority secondary must receive traffic instead of panic-readmitting dead primaries"
        );
    }
    // Sticky and passthrough lookups on port 8080 must also honor port-only
    // failoverPriority (refuse ejected primary, accept healthy secondary).
    let primary_tok4 = sticky_session_token("ferrum|u-fp4", &targets4[0]).expect("primary token");
    let secondary_tok4 =
        sticky_session_token("ferrum|u-fp4", &targets4[3]).expect("secondary token");
    assert!(
        LoadBalancerCache::select_sticky_from(
            &snap4,
            "ferrum",
            "u-fp4",
            &primary_tok4,
            Some(8080),
            None,
            Some(&ctx4),
        )
        .is_none(),
        "sticky lookup must not panic-readmit ejected primary when port-only failoverPriority secondary is healthy (bitset)"
    );
    assert_eq!(
        LoadBalancerCache::select_sticky_from(
            &snap4,
            "ferrum",
            "u-fp4",
            &secondary_tok4,
            Some(8080),
            None,
            Some(&ctx4),
        )
        .expect("healthy secondary sticky")
        .host,
        "10.10.0.4"
    );
    assert!(
        LoadBalancerCache::select_passthrough_from(
            &snap4,
            "ferrum",
            "u-fp4",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 8080),
            Some(8080),
            None,
            Some(&ctx4),
        )
        .is_none(),
        "passthrough lookup must not panic-readmit ejected primary when port-only failoverPriority secondary is healthy (bitset)"
    );
    assert_eq!(
        LoadBalancerCache::select_passthrough_from(
            &snap4,
            "ferrum",
            "u-fp4",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 8080),
            Some(8080),
            None,
            Some(&ctx4),
        )
        .expect("healthy secondary passthrough")
        .host,
        "10.10.0.4"
    );

    // Vec path (130 targets): 129 primary targets ejected, 1 secondary healthy,
    // with port-only failoverPriority on 8080.
    let mut targets130: Vec<UpstreamTarget> = (0..129)
        .map(|i| make_tier_target(&format!("10.20.{}.{}", i / 250, (i % 250) + 1), "primary"))
        .collect();
    targets130.push(make_tier_target("10.20.9.9", "secondary"));
    let mut up130 = make_upstream("u-fp130", targets130.clone());
    up130.algorithm = LoadBalancerAlgorithm::ConsistentHashing;
    up130.hash_on = Some("cookie:session".to_string());
    up130.source_labels = source_labels;
    up130.health_checks = Some(HealthCheckConfig {
        active: None,
        passive: Some(passive_cfg.clone()),
    });
    up130.port_overrides.insert(
        8080,
        UpstreamPortOverride {
            passive_health_check: Some(passive_cfg.clone()),
            locality_lb_setting: Some(UpstreamLocalityLbSetting {
                enabled: true,
                distribute: Vec::new(),
                failover: Vec::new(),
                failover_priority: vec!["app.kubernetes.io/tier".to_string()],
            }),
            ..Default::default()
        },
    );
    let cache130 = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![up130],
        ..GatewayConfig::default()
    });
    let snap130 = cache130.load();
    let active130 = ActiveUnhealthyTargets::new();
    let checker130 = HealthChecker::new();
    for t in &targets130[0..129] {
        checker130.report_response("ferrum", "p1", "u-fp130", t, 500, false, Some(&passive_cfg));
    }
    let ctx130 = HealthContext {
        active_unhealthy: &active130,
        proxy_passive: checker130
            .passive_health
            .get("ferrum|p1")
            .map(|e| e.clone()),
        max_ejection_percent: Some(100),
        min_health_percent: Some(50),
    };
    for _ in 0..16 {
        let sel = LoadBalancerCache::select_target_for_port_from(
            &snap130,
            "ferrum",
            "u-fp130",
            "",
            8080,
            Some(&ctx130),
        )
        .expect("failover target");
        assert_eq!(
            sel.target.host, "10.20.9.9",
            "Vec path must route to healthy port-only failoverPriority secondary instead of panic-readmitting dead primaries"
        );
    }
    let primary_tok130 =
        sticky_session_token("ferrum|u-fp130", &targets130[0]).expect("primary token");
    let secondary_tok130 =
        sticky_session_token("ferrum|u-fp130", &targets130[129]).expect("secondary token");
    assert!(
        LoadBalancerCache::select_sticky_from(
            &snap130,
            "ferrum",
            "u-fp130",
            &primary_tok130,
            Some(8080),
            None,
            Some(&ctx130),
        )
        .is_none(),
        "sticky lookup must refuse ejected primary on Vec path when port-only failoverPriority secondary is healthy"
    );
    assert_eq!(
        LoadBalancerCache::select_sticky_from(
            &snap130,
            "ferrum",
            "u-fp130",
            &secondary_tok130,
            Some(8080),
            None,
            Some(&ctx130),
        )
        .expect("healthy secondary sticky vec")
        .host,
        "10.20.9.9"
    );
    assert!(
        LoadBalancerCache::select_passthrough_from(
            &snap130,
            "ferrum",
            "u-fp130",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)), 8080),
            Some(8080),
            None,
            Some(&ctx130),
        )
        .is_none(),
        "passthrough lookup must refuse ejected primary on Vec path when port-only failoverPriority secondary is healthy"
    );
}

// ─── Weighted consistent hashing (issue #8058) ─────────────────────────────

fn ch_target(host: &str, weight: u32) -> UpstreamTarget {
    UpstreamTarget {
        host: host.into(),
        port: 8080,
        service_port_policy_key: None,
        weight,
        tags: HashMap::new(),
        locality: None,
        path: None,
    }
}

/// Distinct client-IP-shaped keys, like the `hash_on: ip` fallback a
/// session-persistence route uses for a request without its cookie.
fn ch_client_key(n: u32) -> String {
    format!("10.{}.{}.{}", (n >> 16) & 255, (n >> 8) & 255, n & 255)
}

fn ch_counts(
    lb: &LoadBalancer,
    keys: u32,
    health: Option<&HealthContext<'_>>,
) -> HashMap<String, u32> {
    let mut counts = HashMap::new();
    for n in 0..keys {
        let sel = lb
            .select(&ch_client_key(n), health)
            .expect("consistent hashing must select a target");
        *counts.entry(sel.target.host.clone()).or_insert(0) += 1;
    }
    counts
}

fn ch_lb(targets: &[UpstreamTarget]) -> LoadBalancer {
    LoadBalancer::new(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::ConsistentHashing,
        targets,
        None,
    )
}

#[test]
fn test_consistent_hash_splits_new_keys_by_weight_90_10() {
    // A weighted Gateway API split with session persistence becomes a
    // consistent-hash upstream. Before #8058 the ring ignored weights and a
    // 90/10 split served about 50/50.
    let lb = ch_lb(&[ch_target("stable", 90), ch_target("canary", 10)]);
    let counts = ch_counts(&lb, 20_000, None);
    let canary = f64::from(counts.get("canary").copied().unwrap_or(0)) / 20_000.0;
    assert!(
        (0.07..=0.13).contains(&canary),
        "canary (weight 10 of 100) must receive about 10% of new keys, got {canary:.4} ({counts:?})"
    );
}

#[test]
fn test_consistent_hash_weights_need_not_divide_evenly() {
    // Gateway API translation rescales backendRef weights to
    // `weight * 65535 / max_weight`, so 90/10 arrives as 65535/7281. The ring
    // anchors on the smallest weight, so this is the same 1350/150 ring.
    let rescaled = ch_lb(&[ch_target("stable", 65_535), ch_target("canary", 7_281)]);
    let reduced = ch_lb(&[ch_target("stable", 9), ch_target("canary", 1)]);
    assert_eq!(rescaled.consistent_hash_ring_len_for_tests(), 1_500);
    assert_eq!(reduced.consistent_hash_ring_len_for_tests(), 1_500);
    for n in 0..5_000 {
        let key = ch_client_key(n);
        assert_eq!(
            rescaled.select(&key, None).unwrap().target.host,
            reduced.select(&key, None).unwrap().target.host,
            "proportional weights must build the same ring"
        );
    }
}

#[test]
fn test_consistent_hash_equal_weights_keep_150_points_per_target() {
    // Equal weights of any value keep the historical 150-per-target ring, so
    // upgrading does not remap keys on equal-weight upstreams.
    let ones = ch_lb(&[ch_target("a", 1), ch_target("b", 1), ch_target("c", 1)]);
    let sevens = ch_lb(&[ch_target("a", 7), ch_target("b", 7), ch_target("c", 7)]);
    assert_eq!(ones.consistent_hash_ring_len_for_tests(), 450);
    assert_eq!(sevens.consistent_hash_ring_len_for_tests(), 450);
    for n in 0..5_000 {
        let key = ch_client_key(n);
        assert_eq!(
            ones.select(&key, None).unwrap().target.host,
            sevens.select(&key, None).unwrap().target.host
        );
    }
}

#[test]
fn test_consistent_hash_zero_weight_gets_no_new_keys_while_positive_eligible() {
    let targets = [ch_target("a", 1), ch_target("b", 1), ch_target("drain", 0)];
    let lb = ch_lb(&targets);
    assert_eq!(lb.consistent_hash_ring_len_for_tests(), 300);
    let counts = ch_counts(&lb, 5_000, None);
    assert_eq!(
        counts.get("drain").copied().unwrap_or(0),
        0,
        "a weight-0 target must not receive new keys: {counts:?}"
    );

    // When every positive-weight target is unhealthy, the weight-0 targets
    // still serve, spread by the key's hash rather than all on one target.
    let targets = [
        ch_target("a", 1),
        ch_target("b", 1),
        ch_target("drain1", 0),
        ch_target("drain2", 0),
    ];
    let lb = ch_lb(&targets);
    let unhealthy = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{TEST_UPSTREAM}::a:8080"), 0);
    unhealthy.insert(format!("{TEST_UPSTREAM}::b:8080"), 0);
    let health = active_health_ctx(&unhealthy);
    let counts = ch_counts(&lb, 2_000, Some(&health));
    assert_eq!(counts.get("a"), None, "{counts:?}");
    assert_eq!(counts.get("b"), None, "{counts:?}");
    assert!(
        counts.get("drain1").copied().unwrap_or(0) > 0
            && counts.get("drain2").copied().unwrap_or(0) > 0,
        "keys must spread over the remaining weight-0 targets: {counts:?}"
    );
    let key = ch_client_key(42);
    assert_eq!(
        lb.select(&key, Some(&health)).unwrap().target.host,
        lb.select(&key, Some(&health)).unwrap().target.host,
        "the weight-0 fallback stays sticky per key"
    );
}

#[test]
fn test_consistent_hash_all_zero_weights_use_equal_shares() {
    let lb = ch_lb(&[ch_target("a", 0), ch_target("b", 0)]);
    assert_eq!(lb.consistent_hash_ring_len_for_tests(), 300);
    let counts = ch_counts(&lb, 2_000, None);
    assert!(
        counts.get("a").copied().unwrap_or(0) > 0 && counts.get("b").copied().unwrap_or(0) > 0,
        "an all-zero ring must still serve every target: {counts:?}"
    );
}

#[test]
fn test_consistent_hash_weight_shift_keeps_light_target_keys() {
    // Shifting 90/10 to 80/20 only removes heavy-target ring points (the
    // light target stays the 150-point anchor), so no key on the light
    // target moves and only the share difference moves the other way.
    let before = ch_lb(&[ch_target("stable", 90), ch_target("canary", 10)]);
    let after = ch_lb(&[ch_target("stable", 80), ch_target("canary", 20)]);
    let mut moved = 0u32;
    for n in 0..20_000 {
        let key = ch_client_key(n);
        let old = before.select(&key, None).unwrap().target.host.clone();
        let new = after.select(&key, None).unwrap().target.host.clone();
        if old == "canary" {
            assert_eq!(
                new, "canary",
                "a canary key must not move when its weight grows"
            );
        }
        if old != new {
            moved += 1;
        }
    }
    let moved = f64::from(moved) / 20_000.0;
    assert!(
        moved < 0.2,
        "a 10-point share shift must move roughly 10% of keys, got {moved:.4}"
    );
}

#[test]
fn test_consistent_hash_ring_size_is_capped_for_extreme_weights() {
    // 65535:1 would be ~9.8M proportional points; the ring is apportioned
    // to the 16,384-point cap (one reserved point per positive target, so the
    // floors never push it past the cap) and the light target stays reachable.
    let lb = ch_lb(&[ch_target("heavy", 65_535), ch_target("light", 1)]);
    let len = lb.consistent_hash_ring_len_for_tests();
    assert!(
        (16_000..=16_384).contains(&len),
        "extreme weights must be apportioned within the ring cap, got {len}"
    );
    let three = ch_lb(&[
        ch_target("heavy", 65_535),
        ch_target("light1", 1),
        ch_target("light2", 1),
    ]);
    assert!(
        three.consistent_hash_ring_len_for_tests() <= 16_384,
        "per-target floors must not exceed the cap, got {}",
        three.consistent_hash_ring_len_for_tests()
    );
    // Reserved floor: the light target owns a ring point of its own, so it
    // is reachable through the ring (not only through the no-point fallback).
    assert!(lb.consistent_hash_target_points_for_tests(1) >= 1);
    assert_eq!(
        lb.consistent_hash_target_points_for_tests(0)
            + lb.consistent_hash_target_points_for_tests(1),
        len
    );
    for idx in 0..3 {
        assert!(
            three.consistent_hash_target_points_for_tests(idx) >= 1,
            "every positive-weight target keeps a ring point"
        );
    }

    // With the heavy target unhealthy, keys walk past its long runs of
    // points (skip table) to the light targets' points, and both light
    // targets of the three-target ring receive keys.
    let unhealthy = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{TEST_UPSTREAM}::heavy:8080"), 0);
    let health = active_health_ctx(&unhealthy);
    assert_eq!(
        lb.select("any-key", Some(&health)).unwrap().target.host,
        "light"
    );
    let counts = ch_counts(&three, 2_000, Some(&health));
    assert_eq!(counts.get("heavy"), None, "{counts:?}");
    assert!(
        counts.get("light1").copied().unwrap_or(0) > 0
            && counts.get("light2").copied().unwrap_or(0) > 0,
        "both light targets must receive keys: {counts:?}"
    );

    // Many equal-weight targets are never shrunk below 150 points each.
    let many: Vec<UpstreamTarget> = (0..200).map(|i| ch_target(&format!("h{i}"), 1)).collect();
    assert_eq!(ch_lb(&many).consistent_hash_ring_len_for_tests(), 30_000);
}

#[test]
fn test_consistent_hash_subset_ring_is_weighted_within_subset() {
    use ferrum_edge::config::types::{SubsetDefinition, SubsetTrafficPolicy};
    let mut stable = ch_target("stable", 90);
    stable.tags.insert("pool".into(), "web".into());
    let mut canary = ch_target("canary", 10);
    canary.tags.insert("pool".into(), "web".into());
    let other = ch_target("other", 1);
    let targets = [stable, canary, other];
    let subsets = [SubsetDefinition {
        name: "web".into(),
        labels: HashMap::from([("pool".to_string(), "web".to_string())]),
        traffic_policy: Some(SubsetTrafficPolicy {
            load_balancer_algorithm: Some(LoadBalancerAlgorithm::ConsistentHashing),
            hash_on: None,
            tls: None,
            connect_timeout_ms: None,
            h2_upgrade_policy: None,
            max_retries: None,
            http1_max_pending_requests: None,
            http_idle_timeout_ms: None,
            http2_max_requests: None,
            h2_max_concurrent_streams: None,
            passive_health_check: None,
        }),
    }];
    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );
    let mut canary_hits = 0u32;
    for n in 0..20_000 {
        let sel = lb
            .select_from_subset(&ch_client_key(n), "web", None)
            .expect("subset selection");
        assert_ne!(sel.target.host, "other");
        if sel.target.host == "canary" {
            canary_hits += 1;
        }
    }
    let share = f64::from(canary_hits) / 20_000.0;
    assert!(
        (0.07..=0.13).contains(&share),
        "subset ring must weight its own members, canary share {share:.4}"
    );
}

#[test]
fn test_consistent_hash_duplicate_endpoints_get_distinct_ring_points() {
    // Two backendRefs can resolve to the same `host:port` through different
    // Services (distinct policy lanes). Each entry must own its own weighted
    // points; identical point keys would hand every key to the first entry.
    let mut first = ch_target("10.1.0.10", 90);
    first.service_port_policy_key = Some(80);
    let mut second = ch_target("10.1.0.10", 10);
    second.service_port_policy_key = Some(81);
    let lb = ch_lb(&[first, second]);
    assert_eq!(lb.consistent_hash_ring_len_for_tests(), 1_500);
    let mut second_hits = 0u32;
    for n in 0..20_000 {
        let sel = lb.select(&ch_client_key(n), None).unwrap();
        if sel.target.service_port_policy_key == Some(81) {
            second_hits += 1;
        }
    }
    let share = f64::from(second_hits) / 20_000.0;
    assert!(
        (0.07..=0.13).contains(&share),
        "the second entry for a shared endpoint must get its weighted share, got {share:.4}"
    );
}

#[test]
fn test_consistent_hash_bounded_walk_falls_back_to_weighted_eligible_pick() {
    // Two interleaved heavy targets both unhealthy: the light targets hold
    // one point each in a ~16k-point ring, so walking to them could take
    // thousands of steps. The walk is bounded and then picks among the
    // eligible candidates by the key's hash and weight: every key still lands
    // on an eligible target, deterministically, and both light targets serve.
    let lb = ch_lb(&[
        ch_target("a", 65_535),
        ch_target("b", 65_535),
        ch_target("c", 1),
        ch_target("d", 1),
    ]);
    let unhealthy = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{TEST_UPSTREAM}::a:8080"), 0);
    unhealthy.insert(format!("{TEST_UPSTREAM}::b:8080"), 0);
    let health = active_health_ctx(&unhealthy);
    let counts = ch_counts(&lb, 2_000, Some(&health));
    assert_eq!(counts.get("a"), None, "{counts:?}");
    assert_eq!(counts.get("b"), None, "{counts:?}");
    assert!(
        counts.get("c").copied().unwrap_or(0) > 0 && counts.get("d").copied().unwrap_or(0) > 0,
        "both eligible light targets must serve: {counts:?}"
    );
    for n in 0..200 {
        let key = ch_client_key(n);
        assert_eq!(
            lb.select(&key, Some(&health)).unwrap().target.host,
            lb.select(&key, Some(&health)).unwrap().target.host,
            "the bounded-walk fallback must stay sticky per key"
        );
    }
}

#[test]
fn test_consistent_hash_fallback_minimal_remapping_bitset() {
    // Eligible targets hold 4 points out of ~16k (~0.024% of the ring), so
    // ~94% of keys hit the 128-step bound and take the bitset HRW fallback.
    // Removing one eligible target must move ONLY the keys that were on it,
    // and adding one must move ONLY keys to the new target.
    let lb = ch_lb(&[
        ch_target("heavy-a", 65_535),
        ch_target("heavy-b", 65_535),
        ch_target("light-0", 1),
        ch_target("light-1", 1),
        ch_target("light-2", 1),
        ch_target("light-3", 1),
        ch_target("light-4", 1),
    ]);
    for idx in 2..7 {
        assert_eq!(
            lb.consistent_hash_target_points_for_tests(idx),
            1,
            "each light target holds 1 point on the capped ring, forcing fallback"
        );
    }

    let unhealthy = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{TEST_UPSTREAM}::heavy-a:8080"), 0);
    unhealthy.insert(format!("{TEST_UPSTREAM}::heavy-b:8080"), 0);
    unhealthy.insert(format!("{TEST_UPSTREAM}::light-4:8080"), 0);
    let health = active_health_ctx(&unhealthy);

    let keys = 4_000u32;
    let before: Vec<String> = (0..keys)
        .map(|n| {
            lb.select(&ch_client_key(n), Some(&health))
                .expect("eligible light target")
                .target
                .host
                .clone()
        })
        .collect();
    let light1_before = before.iter().filter(|h| *h == "light-1").count();
    assert!(
        light1_before > 0,
        "light-1 must serve keys before removal so removal is exercised"
    );

    // Removing light-1 must not remap any key that was on light-0/2/3.
    unhealthy.insert(format!("{TEST_UPSTREAM}::light-1:8080"), 0);
    for (n, old) in before.iter().enumerate() {
        let after = lb
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("remaining light target")
            .target
            .host
            .clone();
        assert_ne!(after, "light-1");
        if old != "light-1" {
            assert_eq!(
                &after, old,
                "removing light-1 must not remap key {n} away from {old} to {after}"
            );
        }
    }

    // Restoring light-1 and adding light-4 must move keys only to light-4.
    unhealthy.remove(&format!("{TEST_UPSTREAM}::light-1:8080"));
    unhealthy.remove(&format!("{TEST_UPSTREAM}::light-4:8080"));
    let mut moved_to_new = 0usize;
    for (n, old) in before.iter().enumerate() {
        let after = lb
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("expanded light target set")
            .target
            .host
            .clone();
        if after == "light-4" {
            moved_to_new += 1;
        } else {
            assert_eq!(
                &after, old,
                "adding light-4 must not remap key {n} from {old} to {after}"
            );
        }
    }
    assert!(
        moved_to_new > 0,
        "newly eligible target light-4 must attract keys"
    );
}

#[test]
fn test_consistent_hash_fallback_minimal_remapping_vec_and_rebuild_index_shift() {
    // 250 equal-weight targets (> MAX_BITSET_TARGETS -> Vec path) with 4
    // eligible targets (1.6% of the ring), so ~13% of keys hit the 128-step
    // walk bound and take the Vec HRW fallback. Rebuilding with target 0
    // removed or a new target prepended shifts every surviving target's index,
    // verifying that HRW seeds follow target identity rather than index.
    let mut base_targets: Vec<UpstreamTarget> = (0..4)
        .map(|i| ch_target(&format!("local-{i}"), 1))
        .collect();
    base_targets.extend((0..246).map(|i| ch_target(&format!("remote-{i}"), 1)));
    assert_eq!(base_targets.len(), 250);

    let unhealthy = ActiveUnhealthyTargets::new();
    for i in 0..246 {
        unhealthy.insert(format!("{TEST_UPSTREAM}::remote-{i}:8080"), 0);
    }
    let health = active_health_ctx(&unhealthy);

    let lb_base = ch_lb(&base_targets);
    let keys = 4_000u32;
    let before: Vec<String> = (0..keys)
        .map(|n| {
            lb_base
                .select(&ch_client_key(n), Some(&health))
                .expect("local target")
                .target
                .host
                .clone()
        })
        .collect();
    assert!(
        before.iter().any(|h| h == "local-0"),
        "local-0 must own keys before removal"
    );

    // Drop local-0 from the front (shifts every remaining index by -1).
    let lb_removed = ch_lb(&base_targets[1..]);
    for (n, old) in before.iter().enumerate() {
        let after = lb_removed
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("surviving local target")
            .target
            .host
            .clone();
        assert_ne!(after, "local-0");
        if old != "local-0" {
            assert_eq!(
                &after, old,
                "removing local-0 on Vec rebuild must not move key {n} from {old} to {after}"
            );
        }
    }

    // Prepend local-new at index 0 (shifts every existing index by +1).
    let mut added_targets = Vec::with_capacity(base_targets.len() + 1);
    added_targets.push(ch_target("local-new", 1));
    added_targets.extend_from_slice(&base_targets);
    let lb_added = ch_lb(&added_targets);
    let mut moved_to_new = 0usize;
    for (n, old) in before.iter().enumerate() {
        let after = lb_added
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("expanded local targets")
            .target
            .host
            .clone();
        if after == "local-new" {
            moved_to_new += 1;
        } else {
            assert_eq!(
                &after, old,
                "adding local-new on Vec rebuild must not move key {n} from {old} to {after}"
            );
        }
    }
    assert!(
        moved_to_new > 0,
        "newly added target local-new must attract keys"
    );
}

#[test]
fn test_consistent_hash_fallback_respects_weights_bitset_and_vec() {
    // Bitset path: 4 heavy targets (all unhealthy) plus two light targets
    // weighted 9:1 that each own only 1 point on the ~16k ring. The ring
    // itself gives them a 1:1 point ratio and resolves only ~2% of keys; ~98%
    // take the weighted HRW fallback, which must produce a ~90/10 split.
    let lb_bitset = ch_lb(&[
        ch_target("heavy-0", 65_535),
        ch_target("heavy-1", 65_535),
        ch_target("heavy-2", 65_535),
        ch_target("heavy-3", 65_535),
        ch_target("light-major", 9),
        ch_target("light-minor", 1),
    ]);
    assert_eq!(lb_bitset.consistent_hash_target_points_for_tests(4), 1);
    assert_eq!(lb_bitset.consistent_hash_target_points_for_tests(5), 1);

    let unhealthy_bitset = ActiveUnhealthyTargets::new();
    for i in 0..4 {
        unhealthy_bitset.insert(format!("{TEST_UPSTREAM}::heavy-{i}:8080"), 0);
    }
    let health_bitset = active_health_ctx(&unhealthy_bitset);
    let counts = ch_counts(&lb_bitset, 20_000, Some(&health_bitset));
    for i in 0..4 {
        assert_eq!(counts.get(&format!("heavy-{i}")), None, "{counts:?}");
    }
    let minor_share = f64::from(counts.get("light-minor").copied().unwrap_or(0)) / 20_000.0;
    assert!(
        (0.07..=0.15).contains(&minor_share),
        "bitset HRW fallback must follow 9:1 weights (minor ~10%), got {minor_share:.4} ({counts:?})"
    );

    // Vec path (> MAX_BITSET_TARGETS): 128 unhealthy heavy targets plus three
    // light targets weighted 9:4:1 (1 point each on the ~19.6k ring -> >98%
    // take the Vec weighted HRW fallback).
    let mut vec_targets: Vec<UpstreamTarget> = (0..128)
        .map(|i| ch_target(&format!("heavy-{i}"), 65_535))
        .collect();
    vec_targets.push(ch_target("light-major", 9));
    vec_targets.push(ch_target("light-mid", 4));
    vec_targets.push(ch_target("light-minor", 1));
    let lb_vec = ch_lb(&vec_targets);
    assert_eq!(lb_vec.consistent_hash_target_points_for_tests(128), 1);
    assert_eq!(lb_vec.consistent_hash_target_points_for_tests(129), 1);
    assert_eq!(lb_vec.consistent_hash_target_points_for_tests(130), 1);

    let unhealthy_vec = ActiveUnhealthyTargets::new();
    for i in 0..128 {
        unhealthy_vec.insert(format!("{TEST_UPSTREAM}::heavy-{i}:8080"), 0);
    }
    let health_vec = active_health_ctx(&unhealthy_vec);
    let counts = ch_counts(&lb_vec, 20_000, Some(&health_vec));
    let major = f64::from(counts.get("light-major").copied().unwrap_or(0)) / 20_000.0;
    let mid = f64::from(counts.get("light-mid").copied().unwrap_or(0)) / 20_000.0;
    let minor = f64::from(counts.get("light-minor").copied().unwrap_or(0)) / 20_000.0;
    assert!(
        (0.58..=0.70).contains(&major)
            && (0.23..=0.34).contains(&mid)
            && (0.04..=0.11).contains(&minor),
        "Vec HRW fallback must follow 9:4:1 weights, got major={major:.4} mid={mid:.4} minor={minor:.4} ({counts:?})"
    );
}

#[test]
fn test_consistent_hash_zero_weight_fallback_minimal_remapping() {
    // When every positive-weight target is unhealthy, 100% of keys hit the
    // all-zero unweighted HRW fallback. Removing or prepending a weight-0
    // target across a balancer rebuild must still preserve minimal remapping.
    let base = vec![
        ch_target("pos-a", 1),
        ch_target("pos-b", 1),
        ch_target("drain-0", 0),
        ch_target("drain-1", 0),
        ch_target("drain-2", 0),
        ch_target("drain-3", 0),
    ];
    let unhealthy = ActiveUnhealthyTargets::new();
    unhealthy.insert(format!("{TEST_UPSTREAM}::pos-a:8080"), 0);
    unhealthy.insert(format!("{TEST_UPSTREAM}::pos-b:8080"), 0);
    let health = active_health_ctx(&unhealthy);

    let lb_base = ch_lb(&base);
    let keys = 4_000u32;
    let before: Vec<String> = (0..keys)
        .map(|n| {
            lb_base
                .select(&ch_client_key(n), Some(&health))
                .expect("weight-0 fallback target")
                .target
                .host
                .clone()
        })
        .collect();
    assert!(before.iter().any(|h| h == "drain-0"));

    // Remove drain-0 (shifts drain-1..3 indices down by 1).
    let removed = vec![
        ch_target("pos-a", 1),
        ch_target("pos-b", 1),
        ch_target("drain-1", 0),
        ch_target("drain-2", 0),
        ch_target("drain-3", 0),
    ];
    let lb_removed = ch_lb(&removed);
    for (n, old) in before.iter().enumerate() {
        let after = lb_removed
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("surviving weight-0 target")
            .target
            .host
            .clone();
        assert_ne!(after, "drain-0");
        if old != "drain-0" {
            assert_eq!(
                &after, old,
                "removing drain-0 must not move key {n} from {old} to {after}"
            );
        }
    }

    // Prepend drain-new at index 0 (shifts every existing target index by +1).
    let mut added = vec![ch_target("drain-new", 0)];
    added.extend_from_slice(&base);
    let lb_added = ch_lb(&added);
    let mut moved_to_new = 0usize;
    for (n, old) in before.iter().enumerate() {
        let after = lb_added
            .select(&ch_client_key(n as u32), Some(&health))
            .expect("expanded weight-0 targets")
            .target
            .host
            .clone();
        if after == "drain-new" {
            moved_to_new += 1;
        } else {
            assert_eq!(
                &after, old,
                "adding drain-new must not move key {n} from {old} to {after}"
            );
        }
    }
    assert!(
        moved_to_new > 0,
        "newly added weight-0 target drain-new must attract keys"
    );
}

// ─── Retry selection above the 128-target bitset limit ─────────────────────

/// A retry on a per-port lane must stay on that lane, skip the target that just
/// failed, and skip unhealthy targets. Upstreams above 128 targets take the
/// `Vec` path, which has its own copy of those rules.
#[test]
fn port_lane_retry_above_128_targets_honors_exclusion_health_and_lane() {
    let mut targets = make_targets(130);
    for i in 0..2 {
        targets.push(UpstreamTarget {
            host: format!("off-lane{i}"),
            port: 9090,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        });
    }
    let mut upstream = make_upstream("u1", targets.clone());
    upstream.port_overrides = HashMap::from([(
        8080,
        UpstreamPortOverride {
            algorithm: Some(LoadBalancerAlgorithm::RoundRobin),
            ..UpstreamPortOverride::default()
        },
    )]);
    let cache = LoadBalancerCache::new(&GatewayConfig {
        upstreams: vec![upstream],
        ..GatewayConfig::default()
    });
    let snapshot = cache.load();
    let failed = &targets[0];

    // host0 just failed but is not marked unhealthy; host1 and host2 are the
    // only other healthy targets on the lane.
    let active = ActiveUnhealthyTargets::new();
    for target in &targets[3..130] {
        active.insert(target_key("ferrum|u1", target), 1);
    }
    let retry = |active: &ActiveUnhealthyTargets| {
        LoadBalancerCache::select_next_target_for_port_from(
            &snapshot,
            "ferrum",
            "u1",
            "retry-key",
            8080,
            failed,
            Some(&active_health_ctx(active)),
        )
        .map(|target| target.host.clone())
    };

    let seen: std::collections::BTreeSet<String> =
        (0..16).map(|_| retry(&active).expect("survivor")).collect();
    assert_eq!(
        seen,
        std::collections::BTreeSet::from(["host1".to_string(), "host2".to_string()]),
        "a retry must rotate over the healthy lane survivors only"
    );

    for target in &targets[1..3] {
        active.insert(target_key("ferrum|u1", target), 1);
    }
    assert_eq!(
        retry(&active),
        None,
        "with no healthy survivor the retry must not return the failed target, \
         an unhealthy one, or one from another port"
    );
}

/// The subset counterpart: a retry pinned to a subset must never leave it.
#[test]
fn subset_retry_above_128_targets_honors_exclusion_health_and_subset() {
    use ferrum_edge::config::types::SubsetDefinition;

    let mut targets = make_targets(132);
    for (i, target) in targets.iter_mut().enumerate() {
        let version = if i < 130 { "v1" } else { "v2" };
        target.tags = HashMap::from([("version".to_string(), version.to_string())]);
    }
    let subsets = vec![SubsetDefinition {
        name: "stable".into(),
        labels: HashMap::from([("version".into(), "v1".into())]),
        traffic_policy: None,
    }];
    let lb = LoadBalancer::with_subsets(
        TEST_UPSTREAM,
        LoadBalancerAlgorithm::RoundRobin,
        &targets,
        None,
        Some(&subsets),
    );
    let failed = &targets[0];
    let active = ActiveUnhealthyTargets::new();
    for target in &targets[3..130] {
        active.insert(target_key(TEST_UPSTREAM, target), 1);
    }
    let retry = |filter: RetryCandidateFilter<'_>, active: &ActiveUnhealthyTargets| {
        lb.select_filtered_from_subset("", "stable", filter, Some(&active_health_ctx(active)))
            .map(|target| target.host.clone())
    };

    let seen: std::collections::BTreeSet<String> = (0..16)
        .map(|_| retry(RetryCandidateFilter::excluding(failed), &active).expect("survivor"))
        .collect();
    assert_eq!(
        seen,
        std::collections::BTreeSet::from(["host1".to_string(), "host2".to_string()]),
        "a retry must rotate over the healthy subset survivors only"
    );

    // An additional eligibility rule narrows the same candidate list. It admits
    // the failed target and one outside the subset, so the rule itself does not
    // hide a missing exclusion.
    let eligible =
        |target: &UpstreamTarget| ["host0", "host2", "host131"].contains(&target.host.as_str());
    for _ in 0..8 {
        assert_eq!(
            retry(
                RetryCandidateFilter::excluding_eligible(failed, &eligible),
                &active
            )
            .as_deref(),
            Some("host2")
        );
    }

    for target in &targets[1..3] {
        active.insert(target_key(TEST_UPSTREAM, target), 1);
    }
    assert_eq!(
        retry(RetryCandidateFilter::excluding(failed), &active),
        None,
        "an exhausted subset must not fail over to healthy v2 targets"
    );
}

// ─── min_health_percent is judged on the winning locality tier ──────────────

/// `min_health_percent` is "evaluated priority-aware: if a healthy SRV or
/// locality failover tier still satisfies the floor, traffic fails over instead
/// of panic-readmitting failed primaries" (docs/load_balancing.md).
///
/// In every case below the pool as a whole is far under the 50% floor, so an
/// evaluation that ignored locality would readmit ejected targets. The winning
/// tier always has three targets: with one ejected it holds the floor (2/3) and
/// the ejection must stand; with two ejected (1/3) it does not, and the panic
/// readmission must happen. Each case runs below and above the 128-target
/// bitset limit.
#[test]
fn min_health_percent_is_evaluated_on_the_winning_locality_tier() {
    use ferrum_edge::config::types::{
        LocalityDistribute, LocalityFailover, PassiveHealthCheck, UpstreamLocalityLbSetting,
    };
    use ferrum_edge::health_check::HealthChecker;

    const LOCAL: &str = "us-east/1a/x";
    const FAILOVER: &str = "us-west/2a/y";
    const OTHER: &str = "eu-west/3a/z";

    struct Case {
        label: &'static str,
        setting: Option<UpstreamLocalityLbSetting>,
        /// Locality of the three-target tier that must win.
        winning: &'static str,
        /// Locality of the targets that get traffic once panic readmits all.
        after_panic: &'static str,
    }

    let cases = [
        Case {
            label: "default region/zone tiers",
            setting: None,
            winning: LOCAL,
            after_panic: LOCAL,
        },
        Case {
            label: "distribute",
            setting: Some(UpstreamLocalityLbSetting {
                distribute: vec![LocalityDistribute {
                    from: "us-east/*".to_string(),
                    to: [("us-west/*".to_string(), 100)].into_iter().collect(),
                }],
                ..Default::default()
            }),
            winning: FAILOVER,
            after_panic: FAILOVER,
        },
        Case {
            label: "region failover",
            setting: Some(UpstreamLocalityLbSetting {
                failover: vec![LocalityFailover {
                    from: "us-east".to_string(),
                    to: "us-west".to_string(),
                }],
                ..Default::default()
            }),
            winning: FAILOVER,
            after_panic: LOCAL,
        },
    ];
    let passive_cfg = PassiveHealthCheck {
        unhealthy_threshold: 1,
        healthy_after_seconds: 60,
        ..Default::default()
    };

    for case in &cases {
        for (path, other_count) in [("bitset", 6), ("vec", 130)] {
            let mut targets = make_targets(6 + other_count);
            for (i, target) in targets.iter_mut().enumerate() {
                target.locality = Some(
                    match i {
                        0..3 => LOCAL,
                        3..6 => FAILOVER,
                        _ => OTHER,
                    }
                    .to_string(),
                );
            }
            let hosts_in = |locality: &str| -> Vec<String> {
                targets
                    .iter()
                    .filter(|target| target.locality.as_deref() == Some(locality))
                    .map(|target| target.host.clone())
                    .collect()
            };
            let mut upstream = make_upstream("u1", targets.clone());
            upstream.source_locality = Some(LOCAL.to_string());
            upstream.locality_lb_setting = case.setting.clone();
            let cache = LoadBalancerCache::new(&GatewayConfig {
                upstreams: vec![upstream],
                ..GatewayConfig::default()
            });
            let snapshot = cache.load();

            let checker = HealthChecker::new();
            let eject = |target: &UpstreamTarget| {
                checker.report_response(
                    "ferrum",
                    "p1",
                    "u1",
                    target,
                    500,
                    false,
                    Some(&passive_cfg),
                );
            };
            let active = ActiveUnhealthyTargets::new();
            let selected = || -> std::collections::BTreeSet<String> {
                let ctx = HealthContext {
                    active_unhealthy: &active,
                    proxy_passive: checker.passive_health.get("ferrum|p1").map(|e| e.clone()),
                    max_ejection_percent: None,
                    min_health_percent: Some(50),
                };
                (0..32)
                    .map(|_| {
                        let selection = LoadBalancerCache::select_target_from(
                            &snapshot,
                            "ferrum",
                            "u1",
                            "",
                            Some(&ctx),
                        )
                        .expect("a target must be selected");
                        // The all-unhealthy fallback can pick the same hosts as
                        // a panic readmission, but reports degraded routing.
                        assert!(!selection.is_fallback, "{} ({path})", case.label);
                        selection.target.host.clone()
                    })
                    .collect()
            };

            // Everything outside the winning tier is ejected, plus one inside.
            let winning = hosts_in(case.winning);
            for target in &targets {
                if !winning.contains(&target.host) || target.host == winning[0] {
                    eject(target);
                }
            }
            assert_eq!(
                selected(),
                winning[1..].iter().cloned().collect(),
                "{} ({path}): 2/3 of the winning tier is healthy, so nothing may be readmitted",
                case.label
            );

            let second = targets
                .iter()
                .find(|target| target.host == winning[1])
                .expect("second winning target");
            eject(second);
            assert_eq!(
                selected(),
                hosts_in(case.after_panic).into_iter().collect(),
                "{} ({path}): 1/3 is under the floor, so passive ejections are lifted",
                case.label
            );
        }
    }
}
