//! Tests for prometheus_metrics plugin

use ferrum_edge::PluginCache;
use ferrum_edge::config::types::{GatewayConfig, PluginConfig, PluginScope};
use ferrum_edge::config_delta::ConfigDelta;
use ferrum_edge::ebpf::NodeAgentMetrics;
use ferrum_edge::k8s_controller::metrics::ControllerMetrics;
use ferrum_edge::modes::mesh::MeshTrafficDirection;
use ferrum_edge::plugins::mesh::prometheus_helpers;
use ferrum_edge::plugins::mesh::workload_metrics::WorkloadMetrics;
use ferrum_edge::plugins::prometheus_metrics::{
    ClientDisconnectKey, CounterKey, HboneRelayFailureKey, MeshTcpEgressConnKey, MetricsRegistry,
    PrometheusMetrics, StreamDisconnectKey, global_registry,
};
use ferrum_edge::plugins::{
    ALL_PROTOCOLS, AiCost, AiUsageExport, Direction, Plugin, RequestContext,
    StreamTransactionSummary, TransactionSummary, WsDisconnectContext,
    ai_token_metrics::AiTokenMetrics, builtin_plugin_parity_meta, validate_plugin_config,
};
use ferrum_edge::proxy::tcp_proxy::StreamIoSide;
use ferrum_edge::retry::{
    ErrorClass, HTTP_METRICS_ERROR_CLASS_BOUND, HTTP_METRICS_GATEWAY_ERROR_CLASSES,
    HTTP_OBSERVABILITY_ERROR_CLASSES, OBS_CIRCUIT_BREAKER_OPEN, OBS_CONCURRENCY_LIMIT,
    OBS_CONFIG_STALE, OBS_OVERLOAD, intern_http_metrics_error_class,
    intern_http_observability_error_class,
};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;
use serial_test::serial;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn make_summary(
    proxy_id: &str,
    method: &str,
    status: u16,
    total_ms: f64,
    backend_ms: f64,
) -> TransactionSummary {
    TransactionSummary {
        // Terminal-log trigger carrier: stamped centrally by
        // `log_with_mirror` from the authoritative RequestContext.
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        timestamp_received: "2025-01-01T00:00:00Z".to_string(),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        http_method: method.to_string(),
        request_path: "/test".to_string(),
        proxy_id: Some(proxy_id.to_string()),
        proxy_name: Some("Test".to_string()),
        backend_target: Some("http://localhost:3000".to_string()),
        backend_resolved_ip: None,
        response_status_code: status,
        latency_total_ms: total_ms,
        latency_gateway_processing_ms: 5.0,
        latency_backend_ttfb_ms: total_ms - 5.0,
        latency_backend_total_ms: backend_ms,
        latency_plugin_execution_ms: 2.0,
        latency_plugin_external_io_ms: 0.0,
        latency_gateway_overhead_ms: 3.0,
        request_user_agent: Some("test-agent".to_string()),
        response_streamed: false,
        client_disconnected: false,
        error_class: None,
        body_error_class: None,
        body_completed: false,
        response_delivery: Default::default(),
        bytes_sent: 0,
        bytes_received: 0,
        grpc_request_messages: 0,
        grpc_response_messages: 0,
        mirror: false,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
        ai_usage_export: None,
        proxy_lifecycle_generation: None,
    }
}

fn make_stream_summary(proxy_id: &str, protocol: &str) -> StreamTransactionSummary {
    StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        proxy_id: proxy_id.to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("Stream Test".to_string()),
        client_ip: "127.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        backend_target: "127.0.0.1:9000".to_string(),
        backend_resolved_ip: None,
        protocol: protocol.to_string(),
        listen_port: 8080,
        duration_ms: 15.0,
        bytes_sent: 128,
        bytes_received: 256,
        connection_error: None,
        error_class: None,
        disconnect_direction: None,
        disconnect_cause: None,
        timestamp_connected: "2025-01-01T00:00:00Z".to_string(),
        timestamp_disconnected: "2025-01-01T00:00:01Z".to_string(),
        sni_hostname: None,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
    }
}

/// Families rendered from process-static state and appended by `render()`
/// *outside* the render cache: NodeWaypoint ADR series plus the mesh
/// observability block (federation / remote discovery / mesh identity / xDS).
///
/// None of these are owned by `MetricsRegistry`, so none of them invalidate
/// `render_cache`, and several are wall-clock age gauges that legitimately move
/// between two scrapes in the same test. Cache-stability assertions must ignore
/// them; they are not evidence about the cached body.
const LIVE_UNCACHED_METRIC_PREFIXES: &[&str] = &[
    "ferrum_mesh_node_waypoint_",
    "ferrum_mesh_ca_health",
    "ferrum_mesh_cert_",
    "ferrum_mesh_config_",
    "ferrum_mesh_federation_",
    "ferrum_mesh_inbound_plaintext_allowed",
    "ferrum_mesh_mtls_handshake_failures_total",
    "ferrum_mesh_remote_discovery_",
    "ferrum_mesh_subscribe_audience_rejections_total",
    "ferrum_mesh_trust_bundle_version",
    "ferrum_xds_",
];

fn is_live_uncached_metric_line(line: &str) -> bool {
    LIVE_UNCACHED_METRIC_PREFIXES
        .iter()
        .any(|family| line.contains(family))
}

/// Strip the live process-static series appended outside the render cache.
fn metrics_without_live_node_waypoint_series(output: &str) -> String {
    output
        .lines()
        .filter(|line| !is_live_uncached_metric_line(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn make_ws_summary(proxy_id: &str) -> WsDisconnectContext {
    WsDisconnectContext {
        namespace: "ferrum".to_string(),
        proxy_id: proxy_id.to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("WebSocket Test".to_string()),
        client_ip: "127.0.0.1".to_string(),
        backend_target: "ws://backend.test/socket".to_string(),
        http_method: "GET".to_string(),
        request_path: "/".to_string(),
        handshake_status_code: 101,
        listen_port: 8080,
        duration_ms: 125.0,
        frames_client_to_backend: 3,
        frames_backend_to_client: 5,
        bytes_client_to_backend: 30,
        bytes_backend_to_client: 50,
        timestamp_connected: "2026-01-01T00:00:00+00:00".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01+00:00".to_string(),
        direction: None,
        io_side: None,
        error_class: None,
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        connection_id: 0,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
    }
}

#[tokio::test]
async fn test_prometheus_plugin_creation() {
    let config = json!({});
    let plugin = PrometheusMetrics::new(&config, "ferrum").unwrap();
    assert_eq!(plugin.name(), "prometheus_metrics");
    assert_eq!(plugin.priority(), 9300);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
    assert!(plugin.requires_ws_disconnect_hooks());
}

/// Issue #7117: terminal delivery builds the mesh RED key only for plugins that
/// declare they read it, not by matching plugin names.
#[test]
fn only_mesh_observability_sinks_use_the_mesh_request_key() {
    let prometheus = PrometheusMetrics::new(&json!({}), "ferrum").unwrap();
    assert!(prometheus.uses_mesh_request_key());
    let workload = WorkloadMetrics::new(&json!({})).expect("workload_metrics config");
    assert!(workload.uses_mesh_request_key());
    let token_metrics = AiTokenMetrics::new(&json!({})).expect("ai_token_metrics config");
    assert!(!token_metrics.uses_mesh_request_key());
}

#[tokio::test]
async fn test_prometheus_plugin_rejects_invalid_config_shapes() {
    let cases = [
        json!("bad"),
        json!({"render_cache_ttl_seconds": "5"}),
        json!({"stale_entry_ttl_seconds": -1}),
        json!({"cache_invalidation_min_age_ms": true}),
        json!({"mesh_series_budget_per_family": 0}),
        json!({"mesh_series_budget_per_family": 1_000_001}),
        json!({"mesh_series_budget_per_family": -1}),
        json!({"mesh_series_budget_per_family": "10000"}),
        json!({"schema": {}}),
        json!({"schema_ref": "x"}),
        json!({"render_cache_ttl_seconds": -1}),
        json!({"cache_invalidation_min_age_ms": -1}),
    ];

    for config in cases {
        assert!(
            PrometheusMetrics::new(&config, "ferrum").is_err(),
            "expected invalid config to be rejected: {config}"
        );
    }
}

#[tokio::test]
async fn test_prometheus_plugin_accepts_null_config_as_defaults() {
    let plugin = PrometheusMetrics::new(&serde_json::Value::Null, "ferrum")
        .expect("null config should use defaults");
    assert_eq!(plugin.name(), "prometheus_metrics");
    assert_eq!(plugin.priority(), 9300);
    assert_eq!(plugin.supported_protocols(), ALL_PROTOCOLS);
}

#[test]
fn test_prometheus_plugin_rejects_unknown_render_cache_ttl_secnds_key() {
    let err = PrometheusMetrics::new(
        &json!({
            "render_cache_ttl_seconds": 5,
            "render_cache_ttl_secnds": 10
        }),
        "ferrum",
    )
    .err()
    .unwrap_or_else(|| panic!("typo render_cache_ttl_secnds must fail construction"));
    assert!(err.contains("unknown configuration key"), "{err}");
    assert!(err.contains("render_cache_ttl_secnds"), "{err}");
    assert!(
        err.contains("did you mean `render_cache_ttl_seconds`?"),
        "{err}"
    );
}

#[tokio::test]
async fn test_registry_records_request_counter() {
    let registry = MetricsRegistry::new();
    let summary = make_summary("proxy-1", "GET", 200, 50.0, 40.0);

    registry.record(&summary);

    let key = CounterKey {
        proxy_id: Arc::from("proxy-1"),
        method: "GET",
        status_code: 200,
        grpc_status: None,
        error_class: None,
    };
    assert!(registry.request_counter.contains_key(&key));
    let count = registry.request_counter.get(&key).unwrap();
    assert_eq!(count.value.load(Ordering::Relaxed), 1);
}

#[test]
fn test_registry_bounds_hostile_http_methods_to_other() {
    let registry = MetricsRegistry::new();
    for index in 0..100 {
        let method = format!("X-HOSTILE-{index}-{}", "x".repeat(2048));
        registry.record(&make_summary("method-bounded", &method, 200, 1.0, 1.0));
    }

    let key = CounterKey {
        proxy_id: Arc::from("method-bounded"),
        method: "OTHER",
        status_code: 200,
        grpc_status: None,
        error_class: None,
    };
    assert_eq!(registry.request_counter.len(), 1);
    assert_eq!(
        registry
            .request_counter
            .get(&key)
            .expect("all extension methods share one bounded series")
            .value
            .load(Ordering::Relaxed),
        100
    );
    let output = registry.render_uncached();
    assert!(output.contains("method=\"OTHER\""));
    assert!(!output.contains("X-HOSTILE"));
}

#[test]
fn test_registry_distinguishes_bounded_grpc_terminal_statuses() {
    let registry = MetricsRegistry::new();
    for status in ["0", "14", "99", "malformed"] {
        let mut summary = make_summary("grpc-status", "POST", 200, 1.0, 1.0);
        summary
            .metadata
            .insert("grpc_status".to_string(), status.to_string());
        registry.record(&summary);
    }

    let output = registry.render_uncached();
    assert!(
        output
            .contains(r#"proxy_id="grpc-status",method="POST",status_code="200",grpc_status="0""#)
    );
    assert!(
        output
            .contains(r#"proxy_id="grpc-status",method="POST",status_code="200",grpc_status="14""#)
    );
    let other_key = CounterKey {
        proxy_id: Arc::from("grpc-status"),
        method: "POST",
        status_code: 200,
        grpc_status: Some("OTHER"),
        error_class: None,
    };
    assert_eq!(
        registry
            .request_counter
            .get(&other_key)
            .expect("non-standard and malformed status values share OTHER")
            .value
            .load(Ordering::Relaxed),
        2
    );
}

#[test]
fn test_registry_records_websocket_completion_metrics() {
    let registry = MetricsRegistry::new();
    registry.record_ws_session(&make_ws_summary("ws-metrics"));

    let mut failed = make_ws_summary("ws-metrics");
    failed.duration_ms = 250.0;
    failed.direction = Some(Direction::BackendToClient);
    failed.io_side = Some(StreamIoSide::Read);
    failed.error_class = Some(ErrorClass::ConnectionReset);
    registry.record_ws_session(&failed);

    let output = registry.render_uncached();
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-metrics",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="normal_peer_close"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-metrics",result="error",direction="backend_to_client",io_side="read",error_class="connection_reset",termination_reason="relay_error"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_bytes_total{proxy_id="ws-metrics",direction="client_to_backend"} 60"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_frames_total{proxy_id="ws-metrics",direction="backend_to_client"} 10"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_session_duration_ms_count{proxy_id="ws-metrics",result="error",direction="backend_to_client",io_side="read",error_class="connection_reset",termination_reason="relay_error"} 1"#
    ));
}

/// Every closed `WsTerminationReason` must appear as its own
/// `termination_reason` label on both the session counter and duration
/// histogram. Gateway-initiated policy closes stay on `result="success"` /
/// `error_class="none"` so `result="error"` still means a transport/hook
/// failure. `trust_withdrawn` is distinct from ordinary peer close.
const WS_TERMINATION_REASON_LABELS: &[&str] = &[
    "credential_expired",
    "trust_withdrawn",
    "max_lifetime",
    "idle_timeout",
    "drain",
    "normal_peer_close",
    "relay_error",
];

const WS_POLICY_SUCCESS_REASONS: &[&str] = &[
    "credential_expired",
    "trust_withdrawn",
    "max_lifetime",
    "drain",
];

#[test]
fn test_registry_records_every_websocket_termination_reason() {
    let registry = MetricsRegistry::new();
    for reason in WS_TERMINATION_REASON_LABELS {
        let mut session = make_ws_summary("ws-reason");
        session.metadata.insert(
            "websocket.termination_reason".to_string(),
            reason.to_string(),
        );
        if *reason == "relay_error" {
            session.error_class = Some(ErrorClass::ConnectionReset);
            session.direction = Some(Direction::BackendToClient);
            session.io_side = Some(StreamIoSide::Read);
        }
        registry.record_ws_session(&session);
    }

    let output = registry.render_uncached();
    for reason in WS_POLICY_SUCCESS_REASONS {
        let counter = format!(
            r#"ferrum_websocket_sessions_total{{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="{reason}"}} 1"#
        );
        let histogram = format!(
            r#"ferrum_websocket_session_duration_ms_count{{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="{reason}"}} 1"#
        );
        assert!(
            output.contains(&counter),
            "missing success counter for {reason}"
        );
        assert!(
            output.contains(&histogram),
            "missing success histogram for {reason}"
        );
    }
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="idle_timeout"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_session_duration_ms_count{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="idle_timeout"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="normal_peer_close"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_session_duration_ms_count{proxy_id="ws-reason",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="normal_peer_close"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-reason",result="error",direction="backend_to_client",io_side="read",error_class="connection_reset",termination_reason="relay_error"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_session_duration_ms_count{proxy_id="ws-reason",result="error",direction="backend_to_client",io_side="read",error_class="connection_reset",termination_reason="relay_error"} 1"#
    ));
}

#[test]
fn test_registry_does_not_label_trust_withdrawal_as_normal_peer_close() {
    let registry = MetricsRegistry::new();
    let mut trust_withdrawn = make_ws_summary("ws-trust");
    trust_withdrawn.metadata.insert(
        "websocket.termination_reason".to_string(),
        "trust_withdrawn".to_string(),
    );
    registry.record_ws_session(&trust_withdrawn);

    let output = registry.render_uncached();
    assert!(output.contains(
        r#"ferrum_websocket_sessions_total{proxy_id="ws-trust",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="trust_withdrawn"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_websocket_session_duration_ms_count{proxy_id="ws-trust",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="trust_withdrawn"} 1"#
    ));
    assert!(
        !output.contains(
            r#"proxy_id="ws-trust",result="success",direction="unknown",io_side="unknown",error_class="none",termination_reason="normal_peer_close""#
        ),
        "trust withdrawal must not increment the ordinary peer-close series"
    );
    assert!(!output.contains(r#"proxy_id="ws-trust",result="error""#));
}

#[tokio::test]
async fn test_registry_ignores_mirror_summary() {
    let registry = MetricsRegistry::new();
    let mut summary = make_summary("proxy-1", "GET", 503, 777.0, 777.0);
    summary.mirror = true;

    registry.record(&summary);

    let key = CounterKey {
        proxy_id: Arc::from("proxy-1"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: None,
    };
    assert!(!registry.request_counter.contains_key(&key));
    assert!(registry.request_duration_buckets.is_empty());
    assert!(registry.backend_duration_buckets.is_empty());
    assert!(registry.gateway_overhead_buckets.is_empty());
}

#[tokio::test]
async fn test_registry_renders_mesh_red_metrics_when_metadata_present() {
    let registry = MetricsRegistry::new();
    let mut summary = make_summary("payments-proxy", "GET", 200, 42.0, 35.0);
    summary.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.source.namespace".to_string(), "default".to_string()),
        (
            "mesh.source.principal".to_string(),
            "spiffe://cluster.local/ns/default/sa/frontend".to_string(),
        ),
        ("mesh.source.app".to_string(), "frontend".to_string()),
        ("mesh.source.service".to_string(), "frontend".to_string()),
        (
            "mesh.destination.workload".to_string(),
            "payments".to_string(),
        ),
        (
            "mesh.destination.namespace".to_string(),
            "default".to_string(),
        ),
        (
            "mesh.destination.service".to_string(),
            "payments".to_string(),
        ),
        ("mesh.request_protocol".to_string(), "http".to_string()),
        (
            "mesh.connection_security_policy".to_string(),
            "mutual_tls".to_string(),
        ),
    ]);

    registry.record(&summary);
    let output = registry.render_uncached();

    assert!(output.contains("# TYPE ferrum_mesh_requests_total counter"));
    assert!(output.contains("ferrum_mesh_requests_total{"));
    assert!(output.contains("source_workload=\"frontend\""));
    assert!(output.contains("destination_service=\"payments\""));
    assert!(output.contains("connection_security_policy=\"mutual_tls\""));
    assert!(output.contains("# TYPE ferrum_mesh_request_duration_ms histogram"));
    assert!(output.contains("ferrum_mesh_request_duration_ms_bucket{"));
    assert!(output.contains("le=\"+Inf\""));
}

#[tokio::test]
async fn test_registry_distinguishes_mesh_identity_from_prometheus_observation_marker() {
    let registry = MetricsRegistry::new();

    let mut observation_only = make_summary("plain-proxy", "GET", 200, 12.0, 10.0);
    observation_only.metadata.insert(
        prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA.to_string(),
        "1".to_string(),
    );
    registry.record(&observation_only);
    let observation_output = registry.render_uncached();

    assert!(
        observation_output.contains("ferrum_requests_total{"),
        "ordinary exporter metrics should still record"
    );
    assert!(
        !observation_output.contains("ferrum_mesh_requests_total"),
        "internal observation marker alone must not synthesize mesh RED families"
    );
    assert!(
        !observation_output.contains("ferrum_mesh_request_duration_ms"),
        "internal observation marker alone must not synthesize mesh RED families"
    );

    let mut mesh_summary = make_summary("payments-proxy", "GET", 200, 42.0, 35.0);
    mesh_summary.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.source.namespace".to_string(), "default".to_string()),
        (
            "mesh.destination.workload".to_string(),
            "payments".to_string(),
        ),
        ("mesh.request_protocol".to_string(), "http".to_string()),
        (
            prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA.to_string(),
            "1".to_string(),
        ),
    ]);
    registry.record(&mesh_summary);
    let mesh_output = registry.render_uncached();

    assert!(mesh_output.contains("ferrum_mesh_requests_total{"));
    assert!(mesh_output.contains("source_workload=\"frontend\""));
    assert!(mesh_output.contains("destination_workload=\"payments\""));
    assert!(mesh_output.contains("ferrum_mesh_request_duration_ms_bucket{"));
}

#[tokio::test]
async fn test_registry_renders_mesh_cert_telemetry_metrics() {
    let registry = MetricsRegistry::new();

    prometheus_helpers::record_mesh_cert_expiry_seconds(
        "spiffe://cluster.local/ns/default/sa/prom-test",
        "unit_test",
        3600,
    );
    prometheus_helpers::increment_mesh_cert_rotation_failure(
        "spiffe://cluster.local/ns/default/sa/prom-test",
        "unit_test",
    );
    prometheus_helpers::set_mesh_ca_health("unit_test_ca", true);
    prometheus_helpers::record_mesh_trust_bundle_roots(
        "cluster.local",
        "unit_test",
        &[vec![1, 2, 3]],
    );
    prometheus_helpers::record_mesh_config_received("unit-test-ns");
    prometheus_helpers::increment_mesh_mtls_handshake_failure("unit_test");

    let output = registry.render_uncached();

    assert!(output.contains("# TYPE ferrum_mesh_cert_expiry_seconds gauge"));
    assert!(output.contains("ferrum_mesh_cert_expiry_seconds{"));
    assert!(output.contains("spiffe://cluster.local/ns/default/sa/prom-test"));
    let expiry_line = output
        .lines()
        .find(|line| {
            line.contains("ferrum_mesh_cert_expiry_seconds{")
                && line.contains("spiffe://cluster.local/ns/default/sa/prom-test")
                && line.contains("source=\"unit_test\"")
        })
        .expect("mesh cert expiry metric line");
    let expiry_seconds = expiry_line
        .rsplit_once(' ')
        .and_then(|(_, value)| value.parse::<u64>().ok())
        .expect("expiry seconds value");
    assert!(expiry_seconds <= 3600);
    assert!(expiry_seconds > 3500);
    assert!(output.contains("# TYPE ferrum_mesh_cert_rotation_failures_total counter"));
    assert!(output.contains("ferrum_mesh_cert_rotation_failures_total{"));
    assert!(output.contains("# TYPE ferrum_mesh_ca_health gauge"));
    assert!(output.contains("ferrum_mesh_ca_health{ca_type=\"unit_test_ca\"} 1"));
    assert!(output.contains("# TYPE ferrum_mesh_trust_bundle_version gauge"));
    assert!(output.contains(
        "ferrum_mesh_trust_bundle_version{trust_domain=\"cluster.local\",source=\"unit_test\"} 1"
    ));
    assert!(output.contains("# TYPE ferrum_mesh_config_last_received_timestamp_seconds gauge"));
    assert!(output.contains(
        "ferrum_mesh_config_last_received_timestamp_seconds{namespace=\"unit-test-ns\"}"
    ));
    assert!(output.contains("# TYPE ferrum_mesh_mtls_handshake_failures_total counter"));
    assert!(output.contains("ferrum_mesh_mtls_handshake_failures_total{reason=\"unit_test\"} 1"));
}

#[tokio::test]
async fn test_registry_renders_mesh_inbound_plaintext_allowed_gauge() {
    let registry = MetricsRegistry::new();

    // Dev opt-out posture: the inbound listener was allowed up without
    // enforced mTLS. The gauge is a process-global static shared with other
    // parallel tests, so assert only on this gauge's line immediately after
    // setting it in the same test (no other test writes this static).
    prometheus_helpers::set_mesh_inbound_plaintext_allowed(true);
    let output = registry.render_uncached();
    assert!(output.contains("# TYPE ferrum_mesh_inbound_plaintext_allowed gauge"));
    assert!(output.contains("ferrum_mesh_inbound_plaintext_allowed 1"));
    // Coarse by design: no labels on the series (the downgrade reason stays
    // in the enforcement-site logs).
    assert!(!output.contains("ferrum_mesh_inbound_plaintext_allowed{"));

    // A startup or PeerAuthentication live reload that resolves an
    // mTLS-capable inbound config heals the posture back to 0.
    prometheus_helpers::set_mesh_inbound_plaintext_allowed(false);
    let output = registry.render_uncached();
    assert!(output.contains("ferrum_mesh_inbound_plaintext_allowed 0"));
}

#[tokio::test]
async fn test_registry_renders_node_agent_metrics_when_registered() {
    let registry = MetricsRegistry::new();
    let metrics = Arc::new(NodeAgentMetrics::default());
    metrics.pods_enrolled.fetch_add(3, Ordering::Relaxed);
    metrics.pods_unenrolled.fetch_add(1, Ordering::Relaxed);
    metrics.attach_errors.fetch_add(2, Ordering::Relaxed);
    // T4-B mid-life annotation update counters: distinct values so a
    // regression that swaps applied/failed would be visible in test
    // output. Render needs to include both irrespective of node-agent
    // mode being active in this unit test (the registry treats them as
    // ordinary node-agent counters).
    metrics
        .pod_annotation_updates_applied
        .fetch_add(7, Ordering::Relaxed);
    metrics
        .pod_annotation_updates_failed
        .fetch_add(4, Ordering::Relaxed);
    metrics.record_cni_socket_lifecycle(
        ferrum_edge::ebpf::CniSocketLifecycleReason::OwnershipConflict,
    );
    metrics
        .record_cni_socket_lifecycle(ferrum_edge::ebpf::CniSocketLifecycleReason::OwnershipIoError);

    registry.set_node_agent_metrics(metrics);
    let output = registry.render_uncached();

    assert!(output.contains("# TYPE ferrum_node_agent_pods_enrolled_total counter"));
    assert!(output.contains("ferrum_node_agent_pods_enrolled_total 3"));
    assert!(output.contains("ferrum_node_agent_pods_unenrolled_total 1"));
    assert!(output.contains("ferrum_node_agent_attach_errors_total 2"));
    assert!(
        output.contains("# TYPE ferrum_node_agent_pod_annotation_updates_applied_total counter")
    );
    assert!(output.contains("ferrum_node_agent_pod_annotation_updates_applied_total 7"));
    assert!(
        output.contains("# TYPE ferrum_node_agent_pod_annotation_updates_failed_total counter")
    );
    assert!(output.contains("ferrum_node_agent_pod_annotation_updates_failed_total 4"));
    assert!(output.contains("# TYPE ferrum_node_agent_cni_socket_lifecycle_total counter"));
    assert!(
        output.contains(
            "ferrum_node_agent_cni_socket_lifecycle_total{reason=\"ownership_conflict\"} 1"
        )
    );
    assert!(
        output.contains(
            "ferrum_node_agent_cni_socket_lifecycle_total{reason=\"ownership_io_error\"} 1"
        )
    );
    assert!(output.contains(
        "ferrum_node_agent_cni_socket_lifecycle_total{reason=\"handoff_publication_error\"} 0"
    ));
    assert!(output.contains(
        "ferrum_node_agent_cni_socket_lifecycle_total{reason=\"shutdown_cleanup_error\"} 0"
    ));
    assert!(output.contains("# TYPE ferrum_node_agent_cni_calls_total counter"));
    assert!(
        output.contains("ferrum_node_agent_cni_calls_total{verb=\"gc\",outcome=\"success\"} 0")
    );
    assert!(
        output.contains("ferrum_node_agent_cni_calls_total{verb=\"status\",outcome=\"success\"} 0")
    );
    assert!(
        output.contains("ferrum_node_agent_cni_calls_total{verb=\"add\",outcome=\"success\"} 0")
    );
    assert!(output.contains("# TYPE ferrum_node_agent_capture_state gauge"));
    assert!(output.contains("ferrum_node_agent_capture_state{state=\"starting\"} 1"));
    assert!(output.contains("ferrum_node_agent_capture_state{state=\"ready\"} 0"));
    assert!(output.contains(
        "ferrum_node_agent_ingress_interface_topology{state=\"disabled\",reason=\"disabled\"} 1"
    ));
    assert!(output.contains("ferrum_node_agent_ingress_interface_configured_interfaces 0"));
    assert!(output.contains("ferrum_node_agent_ingress_interface_expected_interfaces 0"));
    assert!(
        output.contains("ferrum_node_agent_ingress_interface_family_required{family=\"ipv4\"} 0")
    );
    // Nominal topology: gauge emitted as 0 with reason=none so dashboards
    // can always pin the expected value.
    assert!(output.contains("# TYPE ferrum_mesh_node_topology_degraded gauge"));
    assert!(output.contains("ferrum_mesh_node_topology_degraded{reason=\"none\"} 0"));
}

#[tokio::test]
async fn test_registry_renders_node_agent_capture_state_condition() {
    let registry = MetricsRegistry::new();
    let metrics = Arc::new(NodeAgentMetrics::default());
    metrics.set_capture_state(ferrum_edge::ebpf::NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED);

    registry.set_node_agent_metrics(metrics);
    let output = registry.render_uncached();

    assert!(output.contains("ferrum_node_agent_capture_state{state=\"partially_attached\"} 1"));
    assert!(output.contains("ferrum_node_agent_capture_state{state=\"ready\"} 0"));
    assert!(output.contains("ferrum_node_agent_capture_state{state=\"unavailable\"} 0"));
}

#[tokio::test]
async fn test_registry_renders_node_agent_capture_state_with_namespace_label() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "ambient-system");
    let metrics = Arc::new(NodeAgentMetrics::default());
    metrics.set_capture_state(ferrum_edge::ebpf::NODE_AGENT_CAPTURE_STATE_READY);

    registry.set_node_agent_metrics(metrics);
    let output = registry.render_uncached();

    assert!(output.contains(
        "ferrum_node_agent_capture_state{state=\"ready\",namespace=\"ambient-system\"} 1"
    ));
    assert!(output.contains(
        "ferrum_node_agent_capture_state{state=\"starting\",namespace=\"ambient-system\"} 0"
    ));
}

#[tokio::test]
async fn test_registry_renders_topology_degraded_gauge_with_reason() {
    let registry = MetricsRegistry::new();
    let metrics = Arc::new(NodeAgentMetrics::default());
    metrics.set_topology_degraded("kernel_too_old");

    registry.set_node_agent_metrics(metrics);
    let output = registry.render_uncached();

    assert!(output.contains("# TYPE ferrum_mesh_node_topology_degraded gauge"));
    assert!(output.contains("ferrum_mesh_node_topology_degraded{reason=\"kernel_too_old\"} 1"));
    // The nominal series must NOT appear when degraded — operators alert
    // on the single emitted series.
    assert!(!output.contains("ferrum_mesh_node_topology_degraded{reason=\"none\"}"));
}

#[tokio::test]
async fn test_registry_omits_topology_degraded_gauge_without_node_agent_metrics() {
    // Non-node-agent processes (database/file/cp/dp/mesh) never register a
    // NodeAgentMetrics handle. The gauge must not appear in their /metrics —
    // it would be a misleading "I am a node agent" signal.
    let registry = MetricsRegistry::new();
    let output = registry.render_uncached();
    assert!(!output.contains("ferrum_mesh_node_topology_degraded"));
}

#[tokio::test]
async fn test_registry_renders_k8s_controller_istio_status_counters() {
    let registry = MetricsRegistry::new();
    registry.configure(3600, 3600, 0, 10_000, "istio-metrics-ns");
    let metrics = Arc::new(ControllerMetrics::new());
    metrics.istio_status_conflicts.store(2, Ordering::Relaxed);
    metrics.istio_status_retries.store(1, Ordering::Relaxed);
    metrics
        .istio_status_retry_exhausted
        .store(3, Ordering::Relaxed);
    metrics.istio_status_recreated.store(4, Ordering::Relaxed);
    metrics.istio_status_not_found.store(5, Ordering::Relaxed);
    metrics.istio_status_unsupported.store(6, Ordering::Relaxed);
    metrics.istio_status_missing_uid.store(7, Ordering::Relaxed);
    metrics.reconciliations.store(11, Ordering::Relaxed);
    metrics.full_syncs.store(12, Ordering::Relaxed);
    metrics.errors.store(13, Ordering::Relaxed);
    metrics.translations_abandoned.store(23, Ordering::Relaxed);
    metrics
        .last_reconcile_duration_ms
        .store(14, Ordering::Relaxed);
    metrics.watch_idle_relists.store(15, Ordering::Relaxed);
    metrics
        .watch_evidence_refresh_relists
        .store(22, Ordering::Relaxed);
    metrics.watch_deletes.store(17, Ordering::Relaxed);
    metrics.config_publications.store(18, Ordering::Relaxed);
    metrics.watch_errors.store(19, Ordering::Relaxed);
    metrics
        .watch_relist_missed_deletes
        .store(20, Ordering::Relaxed);
    metrics
        .watch_relist_missed_adds
        .store(21, Ordering::Relaxed);
    metrics
        .route_status_publications
        .store(16, Ordering::Relaxed);
    metrics
        .last_route_status_publish_latency_ms
        .store(60_020, Ordering::Relaxed);
    registry.set_k8s_controller_metrics(Arc::clone(&metrics));
    drop(metrics);

    let output = registry.render_uncached();
    assert!(output.contains(
        "# HELP ferrum_k8s_controller_istio_status_conflicts_total Istio status JSON Merge Patch 409 conflicts observed while applying Ferrum-owned conditions."
    ));
    assert!(output.contains("# TYPE ferrum_k8s_controller_istio_status_conflicts_total counter"));
    let k8s_controller_families = [
        ("ferrum_k8s_controller_errors_total", "13"),
        ("ferrum_k8s_controller_translations_abandoned_total", "23"),
        ("ferrum_k8s_controller_full_syncs_total", "12"),
        ("ferrum_k8s_controller_istio_status_conflicts_total", "2"),
        ("ferrum_k8s_controller_istio_status_missing_uid_total", "7"),
        ("ferrum_k8s_controller_istio_status_not_found_total", "5"),
        ("ferrum_k8s_controller_istio_status_recreated_total", "4"),
        ("ferrum_k8s_controller_istio_status_retries_total", "1"),
        (
            "ferrum_k8s_controller_istio_status_retry_exhausted_total",
            "3",
        ),
        ("ferrum_k8s_controller_istio_status_unsupported_total", "6"),
        (
            "ferrum_k8s_controller_last_reconcile_duration_milliseconds",
            "14",
        ),
        (
            "ferrum_k8s_controller_last_route_status_publish_latency_milliseconds",
            "60020",
        ),
        ("ferrum_k8s_controller_reconciliations_total", "11"),
        (
            "ferrum_k8s_controller_route_status_publications_total",
            "16",
        ),
        ("ferrum_k8s_controller_watch_idle_relists_total", "15"),
        (
            "ferrum_k8s_controller_watch_evidence_refresh_relists_total",
            "22",
        ),
        ("ferrum_k8s_controller_watch_deletes_total", "17"),
        ("ferrum_k8s_controller_config_publications_total", "18"),
        ("ferrum_k8s_controller_watch_errors_total", "19"),
        (
            "ferrum_k8s_controller_watch_relist_missed_deletes_total",
            "20",
        ),
        ("ferrum_k8s_controller_watch_relist_missed_adds_total", "21"),
    ];
    for (family, value) in k8s_controller_families {
        assert!(
            output.contains(&format!("# HELP {family}")),
            "missing HELP for {family}"
        );
        assert!(
            output.contains(&format!("{family} {value}")),
            "K8s controller family must render unlabeled even with a process namespace configured:\n{output}"
        );
        for line in output.lines() {
            if line.starts_with(family) {
                assert!(
                    !line.contains('{'),
                    "K8s controller family must not carry labels:\n{line}"
                );
            }
        }
    }
    assert!(output.contains(
        "# HELP ferrum_k8s_controller_istio_status_missing_uid_total Istio status writes refused because the planned watch-snapshot UID was missing."
    ));
    assert!(
        !output.contains("uid-"),
        "Istio status CAS counters must not expose object UIDs:\n{output}"
    );
}

#[tokio::test]
async fn test_k8s_controller_istio_status_counters_bypass_render_cache() {
    let registry = MetricsRegistry::new();
    registry.configure(3600, 3600, 0, 10_000, "istio-metrics-ns");
    let metrics = Arc::new(ControllerMetrics::new());
    registry.set_k8s_controller_metrics(Arc::clone(&metrics));
    let first = registry.render();
    assert!(first.contains("ferrum_k8s_controller_istio_status_conflicts_total 0"));
    metrics.istio_status_conflicts.store(9, Ordering::Relaxed);
    let second = registry.render();
    assert!(
        second.contains("ferrum_k8s_controller_istio_status_conflicts_total 9"),
        "live-appended Istio status counters must not stick at the cached zero:\n{second}"
    );
    assert!(
        !second.contains("ferrum_k8s_controller_istio_status_conflicts_total{"),
        "Istio status CAS counters must stay unlabeled when the render cache is bypassed:\n{second}"
    );
}

#[tokio::test]
async fn test_registry_increments_counter_on_repeated_requests() {
    let registry = MetricsRegistry::new();

    for _ in 0..5 {
        let summary = make_summary("proxy-1", "POST", 201, 30.0, 25.0);
        registry.record(&summary);
    }

    let key = CounterKey {
        proxy_id: Arc::from("proxy-1"),
        method: "POST",
        status_code: 201,
        grpc_status: None,
        error_class: None,
    };
    let count = registry.request_counter.get(&key).unwrap();
    assert_eq!(count.value.load(Ordering::Relaxed), 5);
}

/// `ferrum_client_disconnects_total` must open a series when a summary reaches
/// `record()` with `client_disconnected = true`.
///
/// This is the metric end of the HTTP-family disconnect chain: `ProxyBody`
/// classifies the terminal body state, `DeferredTransactionLogger` writes the
/// flag into the summary, and `record()` turns it into this series. Before this
/// test the counter had no coverage at all, so a regression that stopped
/// incrementing it would have rendered an empty family silently.
#[tokio::test]
async fn test_registry_records_client_disconnect_from_summary() {
    let registry = MetricsRegistry::new();

    let mut aborted = make_summary("proxy-1", "GET", 200, 30.0, -1.0);
    aborted.response_streamed = true;
    aborted.client_disconnected = true;
    aborted.body_error_class = Some(ErrorClass::ClientDisconnect);
    registry.record(&aborted);

    let key = ClientDisconnectKey {
        proxy_id: Arc::from("proxy-1"),
    };
    assert_eq!(
        registry
            .client_disconnect_counter
            .get(&key)
            .expect("a client-disconnected summary must open the series")
            .value
            .load(Ordering::Relaxed),
        1
    );

    let output = registry.render_uncached();
    assert!(
        output.contains("ferrum_client_disconnects_total{proxy_id=\"proxy-1\"} 1"),
        "the client-disconnect series must render: {output}"
    );
}

/// Only downstream aborts may open the series. A backend-side body failure is
/// classified into `body_error_class` but leaves `client_disconnected = false`
/// (see `crate::retry::classify_body_error`), so it must not be counted here —
/// otherwise the counter degrades into a generic body-failure signal and
/// double-counts backend resets.
#[tokio::test]
async fn test_registry_ignores_client_disconnect_for_completed_response() {
    let registry = MetricsRegistry::new();

    let mut backend_reset = make_summary("proxy-1", "GET", 200, 30.0, -1.0);
    backend_reset.response_streamed = true;
    backend_reset.client_disconnected = false;
    backend_reset.body_error_class = Some(ErrorClass::ConnectionReset);
    registry.record(&backend_reset);
    registry.record(&make_summary("proxy-1", "GET", 200, 10.0, 8.0));

    assert!(
        registry.client_disconnect_counter.is_empty(),
        "a backend reset and a clean response must both leave the series closed"
    );
    let output = registry.render_uncached();
    assert!(
        !output.contains("ferrum_client_disconnects_total"),
        "an untouched disconnect family must stay out of the exposition: {output}"
    );
}

/// `ClientDisconnectKey` carries `proxy_id` only, so request volume, method,
/// status, and path must all collapse onto a single series per proxy. This is
/// the cardinality bound that lets the counter run on the request path.
#[tokio::test]
async fn test_registry_client_disconnect_counter_is_bounded_by_proxy_id() {
    let registry = MetricsRegistry::new();

    for (proxy_id, method, status) in [
        ("proxy-a", "GET", 200),
        ("proxy-a", "POST", 201),
        ("proxy-a", "DELETE", 503),
        ("proxy-b", "GET", 200),
    ] {
        let mut aborted = make_summary(proxy_id, method, status, 30.0, -1.0);
        aborted.response_streamed = true;
        aborted.client_disconnected = true;
        registry.record(&aborted);
    }

    assert_eq!(
        registry.client_disconnect_counter.len(),
        2,
        "method / status / volume must not fan out the disconnect series"
    );

    let proxy_a = ClientDisconnectKey {
        proxy_id: Arc::from("proxy-a"),
    };
    assert_eq!(
        registry
            .client_disconnect_counter
            .get(&proxy_a)
            .expect("proxy-a must have a disconnect series")
            .value
            .load(Ordering::Relaxed),
        3,
        "all three proxy-a aborts must accumulate on one series"
    );
}

#[tokio::test]
async fn test_registry_renders_mesh_tcp_egress_connection_counter() {
    let registry = MetricsRegistry::new();
    // Two successful HBONE (Ambient) relays, one failed mesh-mTLS (Sidecar) relay.
    registry.record_mesh_tcp_egress_connection("hbone", true);
    registry.record_mesh_tcp_egress_connection("hbone", true);
    registry.record_mesh_tcp_egress_connection("mtls", false);

    let output = registry.render();
    assert!(
        output.contains(
            "ferrum_mesh_tcp_egress_connections_total{transport=\"hbone\",result=\"success\""
        ),
        "hbone success series must render: {output}"
    );
    assert!(
        output.contains(
            "ferrum_mesh_tcp_egress_connections_total{transport=\"mtls\",result=\"failure\""
        ),
        "mtls failure series must render: {output}"
    );

    // The two successful HBONE relays accumulate on one labelled series.
    let key = MeshTcpEgressConnKey {
        transport: "hbone",
        result: "success",
    };
    assert_eq!(
        registry
            .mesh_tcp_egress_connection_counter
            .get(&key)
            .unwrap()
            .value
            .load(Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn test_registry_separate_counters_per_proxy_method_status() {
    let registry = MetricsRegistry::new();

    registry.record(&make_summary("proxy-a", "GET", 200, 10.0, 8.0));
    registry.record(&make_summary("proxy-a", "POST", 200, 10.0, 8.0));
    registry.record(&make_summary("proxy-b", "GET", 200, 10.0, 8.0));
    registry.record(&make_summary("proxy-a", "GET", 500, 10.0, 8.0));

    assert_eq!(
        registry
            .request_counter
            .get(&CounterKey {
                proxy_id: Arc::from("proxy-a"),
                method: "GET",
                status_code: 200,
                grpc_status: None,
                error_class: None,
            })
            .unwrap()
            .value
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        registry
            .request_counter
            .get(&CounterKey {
                proxy_id: Arc::from("proxy-a"),
                method: "POST",
                status_code: 200,
                grpc_status: None,
                error_class: None,
            })
            .unwrap()
            .value
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        registry
            .request_counter
            .get(&CounterKey {
                proxy_id: Arc::from("proxy-b"),
                method: "GET",
                status_code: 200,
                grpc_status: None,
                error_class: None,
            })
            .unwrap()
            .value
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        registry
            .request_counter
            .get(&CounterKey {
                proxy_id: Arc::from("proxy-a"),
                method: "GET",
                status_code: 500,
                grpc_status: None,
                error_class: Some("backend_error"),
            })
            .unwrap()
            .value
            .load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn test_registry_request_duration_histogram() {
    let registry = MetricsRegistry::new();

    // Record a 50ms request — should fall in the <=50 bucket
    registry.record(&make_summary("proxy-hist", "GET", 200, 50.0, 40.0));

    let hist = registry
        .request_duration_buckets
        .get(&Arc::from("proxy-hist") as &Arc<str>)
        .unwrap();
    assert_eq!(hist.count.load(Ordering::Relaxed), 1);

    let sum_bits = hist.sum.load(Ordering::Relaxed);
    let sum = f64::from_bits(sum_bits);
    assert!((sum - 50.0).abs() < 0.001);

    // Default request layout: 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000,
    // 10000, 30000, 60000, 120000, 300000. A 50ms observation is cumulative
    // from le=50 (idx 3) through the last finite bound (idx 14).
    assert_eq!(hist.cumulative_count(0), 0); // le=5
    assert_eq!(hist.cumulative_count(1), 0); // le=10
    assert_eq!(hist.cumulative_count(2), 0); // le=25
    assert_eq!(hist.cumulative_count(3), 1); // le=50
    assert_eq!(hist.cumulative_count(4), 1); // le=100
    assert_eq!(hist.cumulative_count(10), 1); // le=10000
    assert_eq!(hist.cumulative_count(14), 1); // le=300000
}

#[tokio::test]
async fn test_registry_backend_duration_skips_negative_sentinel() {
    let registry = MetricsRegistry::new();

    // Streaming response uses -1.0 sentinel for unknown backend total
    let summary = make_summary("proxy-stream", "GET", 200, 100.0, -1.0);
    registry.record(&summary);

    // Request duration should be recorded
    assert!(
        registry
            .request_duration_buckets
            .contains_key(&Arc::from("proxy-stream") as &Arc<str>)
    );
    // Backend duration should NOT be recorded
    assert!(
        !registry
            .backend_duration_buckets
            .contains_key(&Arc::from("proxy-stream") as &Arc<str>)
    );
}

#[tokio::test]
async fn test_registry_backend_duration_records_positive() {
    let registry = MetricsRegistry::new();

    registry.record(&make_summary("proxy-be", "GET", 200, 100.0, 80.0));

    assert!(
        registry
            .backend_duration_buckets
            .contains_key(&Arc::from("proxy-be") as &Arc<str>)
    );
    let hist = registry
        .backend_duration_buckets
        .get(&Arc::from("proxy-be") as &Arc<str>)
        .unwrap();
    assert_eq!(hist.count.load(Ordering::Relaxed), 1);
    let sum = f64::from_bits(hist.sum.load(Ordering::Relaxed));
    assert!((sum - 80.0).abs() < 0.001);
}

#[tokio::test]
async fn test_registry_unknown_proxy_uses_default_key() {
    let registry = MetricsRegistry::new();

    let mut summary = make_summary("", "GET", 200, 10.0, 5.0);
    summary.proxy_id = None;
    registry.record(&summary);

    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("unknown"),
        method: "GET",
        status_code: 200,
        grpc_status: None,
        error_class: None,
    }));
}

#[tokio::test]
async fn test_registry_render_contains_expected_metrics() {
    let registry = MetricsRegistry::new();
    registry.record(&make_summary("render-test", "GET", 200, 42.0, 35.0));

    let output = registry.render_uncached();

    // Check HELP and TYPE lines
    assert!(output.contains("# HELP ferrum_requests_total"));
    assert!(output.contains("# TYPE ferrum_requests_total counter"));
    assert!(output.contains("# HELP ferrum_request_duration_ms"));
    assert!(output.contains("# TYPE ferrum_request_duration_ms histogram"));
    assert!(output.contains("# HELP ferrum_backend_duration_ms"));
    assert!(output.contains("# TYPE ferrum_backend_duration_ms histogram"));
    assert!(output.contains("# HELP ferrum_rate_limit_exceeded_total"));
    assert!(output.contains("# TYPE ferrum_rate_limit_exceeded_total counter"));
    assert!(output.contains("# HELP ferrum_compression_codec_admitted_total"));
    assert!(output.contains("# TYPE ferrum_compression_codec_admitted_total counter"));
    assert!(output.contains("# HELP ferrum_compression_codec_saturated_total"));
    assert!(output.contains("# TYPE ferrum_compression_codec_saturated_total counter"));
    assert!(output.contains("# HELP ferrum_compression_codec_join_failures_total"));
    assert!(output.contains("# TYPE ferrum_compression_codec_join_failures_total counter"));
    assert!(output.contains("# HELP ferrum_compression_codec_worker_failures_total"));
    assert!(output.contains("# TYPE ferrum_compression_codec_worker_failures_total counter"));
    assert!(output.contains("# HELP ferrum_compression_response_buffer_admitted_total"));
    assert!(output.contains("# TYPE ferrum_compression_response_buffer_admitted_total counter"));
    assert!(output.contains("# HELP ferrum_compression_response_buffer_saturated_total"));
    assert!(output.contains("# TYPE ferrum_compression_response_buffer_saturated_total counter"));

    // Check counter line
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="render-test",method="GET",status_code="200"} 1"#
    ));

    // Check histogram has +Inf bucket
    assert!(
        output.contains(r#"ferrum_request_duration_ms_bucket{proxy_id="render-test",le="+Inf"} 1"#)
    );

    // Check rate limit counter
    assert!(output.contains("ferrum_rate_limit_exceeded_total 0"));
    // request_mirror lifecycle counters render at zero with no attacker-shaped labels.
    assert!(output.contains("# HELP ferrum_request_mirror_dispatched_total"));
    assert!(output.contains("# TYPE ferrum_request_mirror_dispatched_total counter"));
    assert!(output.contains("ferrum_request_mirror_dispatched_total 0"));
    assert!(output.contains("ferrum_request_mirror_completed_total 0"));
    assert!(output.contains("ferrum_request_mirror_request_timeouts_total 0"));
    assert!(output.contains("ferrum_request_mirror_request_failures_total 0"));
    assert!(output.contains("ferrum_request_mirror_drain_timeouts_total 0"));
    assert!(output.contains("ferrum_request_mirror_drain_failures_total 0"));
    assert!(output.contains("ferrum_request_mirror_drain_truncations_total 0"));
    assert!(output.contains("ferrum_request_mirror_cancellations_total 0"));
    assert!(output.contains("ferrum_request_mirror_concurrency_drops_total 0"));
    assert!(output.contains("ferrum_request_mirror_budget_drops_total 0"));
    assert!(!output.contains("ferrum_request_mirror_dispatched_total{"));
}

#[tokio::test]
async fn test_registry_records_hbone_relay_failure_counter() {
    let registry = MetricsRegistry::new();

    let cases = [
        (
            Direction::BackendToClient,
            ErrorClass::ConnectionReset,
            "backend_to_client",
            "connection_reset",
        ),
        (
            Direction::ClientToBackend,
            ErrorClass::ReadWriteTimeout,
            "client_to_backend",
            "read_write_timeout",
        ),
    ];

    for (direction, error_class, _, _) in cases {
        registry.record_hbone_relay_failure("mesh-hbone", direction, error_class);
    }

    for (_, _, direction_label, error_class_label) in cases {
        let key = HboneRelayFailureKey {
            proxy_id: Arc::from("mesh-hbone"),
            direction: direction_label,
            error_class: error_class_label,
        };
        assert!(registry.hbone_relay_failure_counter.contains_key(&key));
        assert_eq!(
            registry
                .hbone_relay_failure_counter
                .get(&key)
                .unwrap()
                .value
                .load(Ordering::Relaxed),
            1
        );
    }

    let output = registry.render_uncached();
    assert!(output.contains("# TYPE ferrum_mesh_hbone_relay_failures_total counter"));
    assert!(output.contains(
        r#"ferrum_mesh_hbone_relay_failures_total{proxy_id="mesh-hbone",direction="backend_to_client",error_class="connection_reset"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_mesh_hbone_relay_failures_total{proxy_id="mesh-hbone",direction="client_to_backend",error_class="read_write_timeout"} 1"#
    ));
}

#[tokio::test]
async fn test_registry_rate_limit_counter() {
    let registry = MetricsRegistry::new();
    assert_eq!(registry.rate_limit_exceeded.load(Ordering::Relaxed), 0);

    registry.record_rate_limit_exceeded();
    registry.record_rate_limit_exceeded();

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_rate_limit_exceeded_total 2"));
}

#[test]
fn request_mirror_lifecycle_counters_are_monotonic_label_safe_and_rendered() {
    let registry = MetricsRegistry::new();
    registry.record_request_mirror_dispatched();
    registry.record_request_mirror_dispatched();
    registry.record_request_mirror_completed();
    registry.record_request_mirror_request_timeout();
    registry.record_request_mirror_request_failure();
    registry.record_request_mirror_drain_timeout();
    registry.record_request_mirror_drain_failure();
    registry.record_request_mirror_drain_truncation();
    registry.record_request_mirror_cancellation();
    registry.record_request_mirror_concurrency_drop();
    registry.record_request_mirror_budget_drop();

    // Second bump of completed proves monotonicity (not a gauge reset).
    registry.record_request_mirror_completed();

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_request_mirror_dispatched_total 2"));
    assert!(output.contains("ferrum_request_mirror_completed_total 2"));
    assert!(output.contains("ferrum_request_mirror_request_timeouts_total 1"));
    assert!(output.contains("ferrum_request_mirror_request_failures_total 1"));
    assert!(output.contains("ferrum_request_mirror_drain_timeouts_total 1"));
    assert!(output.contains("ferrum_request_mirror_drain_failures_total 1"));
    assert!(output.contains("ferrum_request_mirror_drain_truncations_total 1"));
    assert!(output.contains("ferrum_request_mirror_cancellations_total 1"));
    assert!(output.contains("ferrum_request_mirror_concurrency_drops_total 1"));
    assert!(output.contains("ferrum_request_mirror_budget_drops_total 1"));
    // No URLs, header names, plugin IDs, or other high-cardinality labels.
    // Scope the check to the request-mirror family (its HELP, TYPE and sample
    // lines): the render also carries process-static families that other tests
    // in this binary populate concurrently, such as the mesh CUSTOM
    // external-authorization counters, whose HELP text legitimately says
    // "authorization".
    let mirror_lines: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("ferrum_request_mirror_"))
        .collect();
    assert!(
        !mirror_lines.is_empty(),
        "the request-mirror family must be rendered"
    );
    for line in mirror_lines {
        assert!(!line.contains("mirror_host="), "{line}");
        assert!(!line.contains("plugin_id="), "{line}");
        assert!(!line.contains("authorization"), "{line}");
        assert!(!line.contains("http://"), "{line}");
    }
}

#[test]
fn request_mirror_lifecycle_counters_carry_namespace_label_when_configured() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "staging");
    registry.record_request_mirror_dispatched();
    let output = registry.render_uncached();
    assert!(output.contains(r#"ferrum_request_mirror_dispatched_total{namespace="staging"} 1"#));
}

#[test]
fn service_discovery_cursor_and_rejection_counters_are_label_safe_and_rendered() {
    let registry = MetricsRegistry::new();
    registry.record_service_discovery_provider_normalization_rejected();
    registry.record_service_discovery_provider_normalization_rejected();
    registry.record_service_discovery_shared_admission_rejected();
    registry.record_service_discovery_cursor_advance();
    registry.record_service_discovery_cursor_advance();
    registry.record_service_discovery_cursor_advance();
    registry.record_service_discovery_cursor_rollback();
    registry.record_service_discovery_response_oversized();
    registry.record_service_discovery_body_budget_rejected();
    registry.record_service_discovery_malformed_envelope();

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_service_discovery_provider_normalization_rejected_total 2"));
    assert!(output.contains("ferrum_service_discovery_shared_admission_rejected_total 1"));
    assert!(output.contains("ferrum_service_discovery_cursor_advance_total 3"));
    assert!(output.contains("ferrum_service_discovery_cursor_rollback_total 1"));
    assert!(output.contains("ferrum_service_discovery_response_oversized_total 1"));
    assert!(output.contains("ferrum_service_discovery_body_budget_rejected_total 1"));
    assert!(output.contains("ferrum_service_discovery_malformed_envelope_total 1"));
    // No unbounded dimensions: scope the check to these families because unrelated
    // registry metrics legitimately carry labels with the same names.
    for line in output
        .lines()
        .filter(|line| line.starts_with("ferrum_service_discovery_"))
    {
        assert!(
            !line.contains("reason="),
            "service-discovery metric exposed a raw rejection reason: {line}"
        );
        assert!(
            !line.contains("index="),
            "service-discovery metric exposed a raw cursor index: {line}"
        );
        assert!(
            !line.contains("upstream="),
            "service-discovery metric exposed an upstream identity: {line}"
        );
    }
}

#[test]
fn ai_federation_circuit_metrics_are_bounded_and_reload_safe() {
    let registry = MetricsRegistry::new();
    registry.record_ai_federation_circuit_opened();
    registry.record_ai_federation_half_open_probe();
    registry.record_ai_federation_open_skip();
    registry.record_ai_federation_circuit_closed();

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_ai_federation_circuits_open 0"));
    assert!(output.contains("ferrum_ai_federation_circuits_opened_total 1"));
    assert!(output.contains("ferrum_ai_federation_circuits_closed_total 1"));
    assert!(output.contains("ferrum_ai_federation_circuit_half_open_probes_total 1"));
    assert!(output.contains("ferrum_ai_federation_circuit_open_skips_total 1"));
    // The aggregate circuit families stay provider-free; other families in the
    // shared registry (e.g. mesh tracing span drops) may legitimately carry a
    // `provider` label.
    assert!(
        output
            .lines()
            .filter(|line| line.starts_with("ferrum_ai_federation_circuit"))
            .all(|line| !line.contains("provider="))
    );

    registry.record_ai_federation_circuit_opened();
    registry.release_ai_federation_open_circuit();
    let output = registry.render_uncached();
    assert!(output.contains("ferrum_ai_federation_circuits_open 0"));
    assert!(output.contains("ferrum_ai_federation_circuits_opened_total 2"));
    assert!(output.contains("ferrum_ai_federation_circuits_closed_total 1"));
}

/// ai_federation-MUSE-5: the per-provider companions carry the configured
/// provider name, refcount the open gauge across instances sharing a name,
/// remove the gauge entry when it returns to zero, and TTL-evict the counters.
#[test]
fn ai_federation_provider_circuit_metrics_are_labelled_and_released() {
    let registry = MetricsRegistry::new();
    registry.record_ai_federation_provider_circuit_opened("primary");
    registry.record_ai_federation_provider_circuit_opened("primary");
    registry.record_ai_federation_provider_circuit_opened("secondary");

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_ai_federation_provider_circuits_open{provider=\"primary\"} 2"));
    assert!(
        output.contains("ferrum_ai_federation_provider_circuits_open{provider=\"secondary\"} 1")
    );
    assert!(
        output.contains(
            "ferrum_ai_federation_provider_circuits_opened_total{provider=\"primary\"} 2"
        )
    );
    // The aggregate series are independent of the labelled companions.
    assert!(output.contains("ferrum_ai_federation_circuits_open 0"));

    registry.record_ai_federation_provider_circuit_closed("primary");
    registry.release_ai_federation_provider_open_circuit("primary");
    registry.release_ai_federation_provider_open_circuit("secondary");
    // Releasing a provider that never opened is a no-op, not a negative gauge.
    registry.release_ai_federation_provider_open_circuit("never-opened");
    let output = registry.render_uncached();
    assert!(
        !output.contains("ferrum_ai_federation_provider_circuits_open{"),
        "a gauge entry back at zero must be removed: {output}"
    );
    assert!(!output.contains("never-opened"));
    assert!(
        output.contains(
            "ferrum_ai_federation_provider_circuits_closed_total{provider=\"primary\"} 1"
        )
    );
    assert!(
        output.contains(
            "ferrum_ai_federation_provider_circuits_opened_total{provider=\"secondary\"} 1"
        )
    );

    registry.evict_stale(0);
    let output = registry.render_uncached();
    assert!(!output.contains("ferrum_ai_federation_provider_circuits_opened_total"));
    assert!(!output.contains("ferrum_ai_federation_provider_circuits_closed_total"));
}

#[test]
fn udp_amplification_metrics_are_unlabeled_process_counters() {
    let registry = MetricsRegistry::new();
    let output = registry.render_uncached();
    for name in [
        "ferrum_udp_amplification_responses_allowed_total",
        "ferrum_udp_amplification_responses_dropped_total",
        "ferrum_udp_amplification_policy_invalid_total",
        "ferrum_udp_amplification_unlimited_total",
    ] {
        assert!(
            output.contains(&format!("# TYPE {name} counter")),
            "missing unlabeled amplification counter {name}"
        );
        for banned in ["route=", "backend=", "source=", "factor=", "error="] {
            let series: Vec<&str> = output
                .lines()
                .filter(|line| line.starts_with(name) && !line.starts_with('#'))
                .collect();
            for line in series {
                assert!(
                    !line.contains(banned),
                    "amplification metric carried banned label {banned}: {line}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_registry_records_mesh_dns_upstream_id_exhaustion() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "ferrum");

    let initial_output = registry.render_uncached();
    assert!(initial_output.contains("ferrum_mesh_dns_upstream_id_exhaustions_total 0"));
    assert!(!initial_output.contains("ferrum_mesh_dns_upstream_id_exhaustions_total{"));

    registry.record_mesh_dns_upstream_id_exhaustion();
    registry.record_mesh_dns_upstream_id_exhaustion();

    assert_eq!(
        registry
            .mesh_dns_upstream_id_exhaustions
            .load(Ordering::Relaxed),
        2
    );
    let output = registry.render_uncached();
    assert!(output.contains("# TYPE ferrum_mesh_dns_upstream_id_exhaustions_total counter"));
    assert!(output.contains("ferrum_mesh_dns_upstream_id_exhaustions_total 2"));
    assert!(!output.contains("ferrum_mesh_dns_upstream_id_exhaustions_total{"));
}

#[tokio::test]
async fn test_histogram_multiple_observations() {
    let registry = MetricsRegistry::new();

    // Record requests of varying durations
    registry.record(&make_summary("multi", "GET", 200, 3.0, 2.0)); // le=5 bucket
    registry.record(&make_summary("multi", "GET", 200, 150.0, 140.0)); // le=250 bucket
    registry.record(&make_summary("multi", "GET", 200, 3000.0, 2900.0)); // le=5000 bucket

    let hist = registry
        .request_duration_buckets
        .get(&Arc::from("multi") as &Arc<str>)
        .unwrap();
    assert_eq!(hist.count.load(Ordering::Relaxed), 3);

    // le=5: 1 (the 3.0ms request)
    assert_eq!(hist.cumulative_count(0), 1);
    // le=250: 2 (3.0 + 150.0)
    assert_eq!(hist.cumulative_count(5), 2);
    // le=5000: 3 (all three)
    assert_eq!(hist.cumulative_count(9), 3);

    let sum = f64::from_bits(hist.sum.load(Ordering::Relaxed));
    assert!((sum - 3153.0).abs() < 0.01);
}

#[tokio::test]
#[serial(prometheus_global_registry)]
async fn test_plugin_log_hook_records_metrics() {
    // Use a fresh registry via the plugin's log hook
    let config = json!({});
    let plugin = PrometheusMetrics::new(&config, "ferrum").unwrap();

    let summary = make_summary("log-hook-test", "DELETE", 204, 15.0, 10.0);
    plugin.log(&summary).await;

    // The global registry should have the metric
    let registry = global_registry();
    // Note: global registry is shared across tests, so we check our specific key exists
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("log-hook-test"),
        method: "DELETE",
        status_code: 204,
        grpc_status: None,
        error_class: None,
    }));
}

#[tokio::test]
async fn test_registry_gateway_overhead_histogram() {
    let registry = MetricsRegistry::new();

    // Record a request with 3.0ms gateway overhead
    registry.record(&make_summary("proxy-overhead", "GET", 200, 50.0, 40.0));

    assert!(
        registry
            .gateway_overhead_buckets
            .contains_key(&Arc::from("proxy-overhead") as &Arc<str>)
    );
    let hist = registry
        .gateway_overhead_buckets
        .get(&Arc::from("proxy-overhead") as &Arc<str>)
        .unwrap();
    assert_eq!(hist.count.load(Ordering::Relaxed), 1);
    let sum = f64::from_bits(hist.sum.load(Ordering::Relaxed));
    // make_summary sets gateway_overhead_ms = 3.0
    assert!((sum - 3.0).abs() < 0.001);
}

#[tokio::test]
async fn test_registry_skips_streaming_unknown_gateway_overhead() {
    let registry = MetricsRegistry::new();
    let mut summary = make_summary("proxy-stream", "GET", 200, 10_000.0, -1.0);
    summary.response_streamed = true;
    summary.latency_gateway_overhead_ms = -1.0;
    registry.record(&summary);
    assert!(
        !registry
            .gateway_overhead_buckets
            .contains_key(&Arc::from("proxy-stream") as &Arc<str>),
        "unknown gateway overhead sentinel must not enter histograms"
    );
}

#[tokio::test]
async fn test_registry_render_contains_gateway_overhead() {
    let registry = MetricsRegistry::new();
    registry.record(&make_summary("overhead-render", "GET", 200, 42.0, 35.0));

    let output = registry.render_uncached();

    assert!(output.contains("# HELP ferrum_edge_overhead_ms"));
    assert!(output.contains("# TYPE ferrum_edge_overhead_ms histogram"));
    assert!(
        output
            .contains(r#"ferrum_edge_overhead_ms_bucket{proxy_id="overhead-render",le="+Inf"} 1"#)
    );
}

#[tokio::test]
async fn test_render_empty_registry() {
    let registry = MetricsRegistry::new();
    let output = registry.render_uncached();

    // Should still have HELP/TYPE headers and rate limit counter
    assert!(output.contains("# HELP ferrum_requests_total"));
    assert!(output.contains("ferrum_rate_limit_exceeded_total 0"));
    // No actual data lines for counters or histograms
    assert!(!output.contains("proxy_id="));
}

#[tokio::test]
async fn test_registry_render_escapes_prometheus_label_values() {
    let registry = MetricsRegistry::new();
    registry.record(&make_summary(
        "proxy\"line\nslash\\id",
        "PO\"ST",
        200,
        42.0,
        35.0,
    ));
    registry.record_stream(&make_stream_summary("stream\"proxy\nid", "tc\\p"));

    let output = registry.render_uncached();

    assert!(output.contains(
        "ferrum_requests_total{proxy_id=\"proxy\\\"line\\nslash\\\\id\",method=\"OTHER\",status_code=\"200\"} 1"
    ));
    assert!(!output.contains("PO\\\"ST"));
    assert!(output.contains(
        "ferrum_stream_connections_total{proxy_id=\"stream\\\"proxy\\nid\",protocol=\"tc\\\\p\"} 1"
    ));
}

#[tokio::test]
async fn test_evict_stale_removes_old_entries() {
    let registry = MetricsRegistry::new();

    // Flag the disconnect so the `client_disconnect_counter` retain arm is
    // exercised too. Reusing the same proxy/method/status keeps every existing
    // per-map length assertion below unchanged.
    let mut stale_http = make_summary("stale-proxy", "GET", 200, 10.0, 5.0);
    stale_http.client_disconnected = true;
    registry.record(&stale_http);
    registry.record_stream(&make_stream_summary("stale-stream", "tcp"));
    registry.record_ws_session(&make_ws_summary("stale-ws"));
    registry.record_tls_source_refresh("vault", "certificate", "frontend", "success");
    registry.record_mesh_outbound_registry_decision("stale-ns", "backend.test", "admit");
    registry.record_mesh_outbound_registry_stream_decision("stale-ns", "tcp", "deny");

    // All entries exist
    assert_eq!(registry.request_counter.len(), 1);
    assert_eq!(registry.stream_connection_counter.len(), 1);

    // Evict with TTL of 0 nanos — everything is stale
    let evicted = registry.evict_stale(0);
    assert!(evicted > 0);

    // All maps should be empty
    assert!(registry.request_counter.is_empty());
    assert!(registry.request_duration_buckets.is_empty());
    assert!(registry.backend_duration_buckets.is_empty());
    assert!(registry.gateway_overhead_buckets.is_empty());
    assert!(registry.stream_connection_counter.is_empty());
    assert!(registry.stream_duration_buckets.is_empty());
    assert!(registry.ws_session_counter.is_empty());
    assert!(registry.ws_session_duration_buckets.is_empty());
    assert!(registry.ws_bytes_counter.is_empty());
    assert!(registry.ws_frames_counter.is_empty());
    assert!(registry.client_disconnect_counter.is_empty());
    assert!(registry.tls_source_refresh_counter.is_empty());
    assert!(registry.mesh_outbound_registry_decisions.is_empty());
    assert!(registry.mesh_outbound_registry_stream_decisions.is_empty());
}

#[tokio::test]
async fn test_evict_stale_keeps_fresh_entries() {
    let registry = MetricsRegistry::new();

    let mut fresh_http = make_summary("fresh-proxy", "GET", 200, 10.0, 5.0);
    fresh_http.client_disconnected = true;
    registry.record(&fresh_http);
    registry.record_tls_source_refresh("file", "certificate", "admin", "unchanged");
    registry.record_mesh_outbound_registry_decision("fresh-ns", "backend.test", "deny");
    registry.record_mesh_outbound_registry_stream_decision("fresh-ns", "udp", "admit");

    // Evict with a very large TTL — nothing should be evicted
    let evicted = registry.evict_stale(u64::MAX);
    assert_eq!(evicted, 0);

    // Entry should still exist
    assert_eq!(registry.request_counter.len(), 1);
    assert_eq!(registry.client_disconnect_counter.len(), 1);
    assert_eq!(registry.tls_source_refresh_counter.len(), 1);
    assert_eq!(registry.mesh_outbound_registry_decisions.len(), 1);
    assert_eq!(registry.mesh_outbound_registry_stream_decisions.len(), 1);
}

#[tokio::test]
async fn test_render_cache_returns_same_output() {
    let registry = MetricsRegistry::new();
    registry.record(&make_summary("cache-test", "GET", 200, 10.0, 5.0));

    let first = registry.render();
    let second = registry.render();

    // Registry-cached exposition must be stable across scrapes; live
    // NodeWaypoint ADR series are appended outside the cache (issue #3334).
    assert_eq!(
        metrics_without_live_node_waypoint_series(&first),
        metrics_without_live_node_waypoint_series(&second),
        "registry render cache must return stable exposition between scrapes"
    );
    assert!(first.contains("cache-test"));
}

#[tokio::test]
async fn test_render_cache_invalidated_on_new_record() {
    let registry = MetricsRegistry::new();
    // Set min age to 0 so invalidation is immediate (test needs instant invalidation)
    registry.configure(5, 3600, 0, 10_000, "ferrum");
    registry.record(&make_summary("inv-test-1", "GET", 200, 10.0, 5.0));

    let first = registry.render();
    assert!(first.contains("inv-test-1"));

    // Record new data — cache should be invalidated (min age = 0)
    registry.record(&make_summary("inv-test-2", "POST", 201, 20.0, 15.0));

    let second = registry.render();
    assert!(second.contains("inv-test-2"));
}

#[tokio::test]
async fn test_render_cache_not_invalidated_when_young() {
    let registry = MetricsRegistry::new();
    // Set min age high so cache is never invalidated by record()
    registry.configure(5, 3600, 60_000, 10_000, "ferrum");
    registry.record(&make_summary("young-1", "GET", 200, 10.0, 5.0));

    let first = registry.render();
    assert!(first.contains("young-1"));

    // Record new data — cache is too young, should NOT be invalidated
    registry.record(&make_summary("young-2", "POST", 201, 20.0, 15.0));

    let second = registry.render();
    // second should still be cached (young-2 not yet visible)
    assert!(!second.contains("young-2"));
    // But render_uncached should see it
    assert!(registry.render_uncached().contains("young-2"));
}

/// Assert the single sample line for `family` carrying `selector` ends with
/// `expected` (the rendered counter value plus its leading space).
fn assert_sample_value(output: &str, family: &str, selector: &str, expected: &str, why: &str) {
    let prefix = format!("{family}{{");
    let mut matches: Vec<&str> = Vec::new();
    for line in output.lines() {
        if line.starts_with(&prefix) && line.contains(selector) {
            matches.push(line);
        }
    }
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one {family} sample for {selector}:\n{output}"
    );
    assert!(
        matches[0].ends_with(expected),
        "{why}: {}\nfull scrape:\n{output}",
        matches[0]
    );
}

#[tokio::test]
async fn mesh_poll_failure_counters_are_live_across_the_render_cache() {
    // The mesh federation / remote-discovery families are process-static state
    // owned by `prometheus_helpers`, not by the registry, so incrementing them
    // cannot invalidate `render_cache`. While they rode inside the cached body,
    // any scrape within `render_cache_ttl_secs` of a previous scrape replayed
    // stale counters: the multicluster poller partition live gate cut every
    // federation and discovery connection, watched both pollers log real
    // failures, and still read a zero delta off `/metrics`.
    let registry = MetricsRegistry::new();
    // Long TTL and a high invalidation min-age so the cached body is guaranteed
    // to still be warm on the second scrape — the exact condition under which
    // the stale read used to happen.
    registry.configure(300, 3600, 60_000, 10_000, "ferrum");

    let suffix = format!("{}-{}", std::process::id(), line!());
    let trust_domain = format!("cache-{suffix}.example");
    let cluster = format!("cache-{suffix}");
    let td_selector = format!("trust_domain=\"{trust_domain}\"");
    let cluster_selector = format!("cluster=\"{cluster}\"");

    // Prime the cache. Neither family exists for these fresh identities yet.
    let primed = registry.render();
    assert!(
        !primed.contains(&trust_domain) && !primed.contains(&cluster),
        "test identities must be absent before the first failure:\n{primed}"
    );

    prometheus_helpers::increment_mesh_federation_poll_failure(&trust_domain);
    prometheus_helpers::increment_mesh_remote_discovery_poll_failure(&cluster, &trust_domain);

    // Second scrape inside the TTL: the cached body is reused, but the mesh
    // block must be re-rendered from live state.
    let scraped = registry.render();
    assert_sample_value(
        &scraped,
        "ferrum_mesh_federation_poll_failures_total",
        &td_selector,
        " 1",
        "federation poll failure must be visible on a cache-hit scrape",
    );
    assert_sample_value(
        &scraped,
        "ferrum_mesh_remote_discovery_poll_failures_total",
        &cluster_selector,
        " 1",
        "discovery poll failure must be visible on a cache-hit scrape",
    );

    // A second increment must also land rather than being frozen by the cache.
    prometheus_helpers::increment_mesh_federation_poll_failure(&trust_domain);
    let rescraped = registry.render();
    assert_sample_value(
        &rescraped,
        "ferrum_mesh_federation_poll_failures_total",
        &td_selector,
        " 2",
        "successive failures must keep advancing on cache-hit scrapes",
    );
}

#[tokio::test]
async fn test_plugin_config_sets_registry_tunables() {
    let config = serde_json::json!({
        "render_cache_ttl_seconds": 10,
        "stale_entry_ttl_seconds": 7200,
        "cache_invalidation_min_age_ms": 1000,
        "mesh_series_budget_per_family": 2500
    });
    let registry = Arc::new(MetricsRegistry::new());
    let plugin =
        PrometheusMetrics::new_with_registry_for_test(&config, "ferrum", Arc::clone(&registry))
            .unwrap();
    assert_eq!(plugin.name(), "prometheus_metrics");
    assert_eq!(
        registry.mesh_series_budget_per_family_for_test(),
        10_000,
        "construction must not publish tunables before commit"
    );

    plugin.commit_background_tasks();
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 2500);
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 10);
    assert_eq!(registry.stale_entry_ttl_secs_for_test(), 7200);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 1000);
}

#[tokio::test]
async fn test_plugin_config_rejects_unbounded_mesh_series_budget() {
    let err = PrometheusMetrics::new(
        &serde_json::json!({"mesh_series_budget_per_family": 0}),
        "ferrum",
    )
    .err()
    .unwrap_or_else(|| panic!("0 must be rejected — no unlimited mesh series mode"));
    assert!(
        err.contains("mesh_series_budget_per_family"),
        "error should name the field: {err}"
    );
    assert!(
        err.contains("no unlimited mode"),
        "error should reject unlimited mode: {err}"
    );
}

#[tokio::test]
async fn test_plugin_config_saturates_extreme_tunables() {
    let config = serde_json::json!({
        "render_cache_ttl_seconds": u64::MAX,
        "stale_entry_ttl_seconds": u64::MAX,
        "cache_invalidation_min_age_ms": u64::MAX
    });

    let plugin = PrometheusMetrics::new(&config, "ferrum").unwrap();
    assert_eq!(plugin.name(), "prometheus_metrics");
}

#[tokio::test]
async fn test_namespace_label_present_for_default_namespace() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "ferrum");
    registry.record(&make_summary("ns-default", "GET", 200, 10.0, 5.0));

    let output = registry.render_uncached();
    assert!(output.contains(r#"namespace="ferrum""#));
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="ns-default",method="GET",status_code="200",namespace="ferrum"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_request_duration_ms_bucket{proxy_id="ns-default",le="+Inf",namespace="ferrum"} 1"#
    ));
}

#[tokio::test]
async fn test_namespace_label_present_for_non_default_namespace() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "staging");
    registry.record(&make_summary("ns-custom", "POST", 201, 20.0, 15.0));

    let output = registry.render_uncached();
    // Namespace labels are present on all metrics.
    assert!(output.contains(r#"namespace="staging""#));
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="ns-custom",method="POST",status_code="201",namespace="staging"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_request_duration_ms_bucket{proxy_id="ns-custom",le="+Inf",namespace="staging"} 1"#
    ));
    // Rate limit counter should also have namespace label
    assert!(output.contains(r#"ferrum_rate_limit_exceeded_total{namespace="staging"}"#));
}

#[test]
fn test_mesh_metrics_use_distinct_gateway_namespace_label() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "staging");
    let mut summary = make_summary("mesh-namespace", "GET", 200, 10.0, 5.0);
    summary.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        (
            "mesh.source.namespace".to_string(),
            "application".to_string(),
        ),
        (
            "mesh.destination.namespace".to_string(),
            "payments".to_string(),
        ),
    ]);
    registry.record(&summary);
    prometheus_helpers::set_mesh_ca_health("gateway_namespace_test", true);

    let output = registry.render_uncached();
    let red_line = output
        .lines()
        .find(|line| line.starts_with("ferrum_mesh_requests_total{"))
        .expect("mesh RED counter line");
    assert!(red_line.contains(r#"source_namespace="application""#));
    assert!(red_line.contains(r#"destination_namespace="payments""#));
    assert!(red_line.contains(r#"gateway_namespace="staging""#));
    assert!(!red_line.contains(r#",namespace="staging""#));
    assert!(output.contains(
        r#"ferrum_mesh_ca_health{ca_type="gateway_namespace_test",gateway_namespace="staging"} 1"#
    ));
}

#[tokio::test]
async fn workload_metrics_response_code_override_changes_selected_metric_family() {
    let workload_metrics = WorkloadMetrics::new(&json!({
        "metrics": {
            "tag_overrides": [
                {
                    "metric": "REQUEST_COUNT",
                    "name": "response_code",
                    "operation": {"type": "set", "value": "server_error"}
                },
                {
                    "metric": "REQUEST_DURATION",
                    "name": "response_code",
                    "operation": {"type": "rename", "new_name": "response_flags"}
                }
            ]
        }
    }))
    .expect("response_code metric overrides");
    let mut ctx = RequestContext::new("10.0.0.2".to_string(), "GET".to_string(), "/".to_string());
    let mut headers = HashMap::new();
    let result = workload_metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let registry = MetricsRegistry::new();
    let mut summary = make_summary("response-code-override", "GET", 503, 10.0, 5.0);
    summary.metadata = ctx.metadata;
    registry.record(&summary);
    let output = registry.render_uncached();
    let counter = output
        .lines()
        .find(|line| line.starts_with("ferrum_mesh_requests_total{"))
        .expect("mesh request counter");
    let duration = output
        .lines()
        .find(|line| line.starts_with("ferrum_mesh_request_duration_ms_count{"))
        .expect("mesh request duration count");

    assert!(
        counter.contains("response_code=\"server_error\""),
        "{counter}"
    );
    assert!(!duration.contains("response_code="), "{duration}");
    assert!(duration.contains("response_flags=\"503\""), "{duration}");
}

/// Stamp `config`'s workload_metrics metadata onto a fresh request and return
/// it as a summary for `status`.
async fn workload_metrics_summary(config: serde_json::Value, status: u16) -> TransactionSummary {
    let workload_metrics = WorkloadMetrics::new(&config).expect("workload_metrics config");
    let mut ctx = RequestContext::new("10.0.0.2".to_string(), "GET".to_string(), "/".to_string());
    let mut headers = HashMap::new();
    let result = workload_metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    let mut summary = make_summary("response-code-canonical", "GET", status, 10.0, 5.0);
    summary.metadata = ctx.metadata;
    summary
}

fn mesh_family_lines<'a>(output: &'a str, prefix: &str) -> Vec<&'a str> {
    output
        .lines()
        .filter(|line| line.starts_with(prefix))
        .collect()
}

/// workload_metrics-SOL-1: a numeric response-code override equal to the
/// response's own status, literal or `string(response.code)`, renders the
/// same labels as no override, so it must share that series in ONE registry
/// (one sample, combined count) instead of exposing duplicate series.
#[tokio::test]
async fn numeric_response_code_override_shares_the_plain_status_series() {
    let literal = json!({
        "metrics": {"tag_overrides": [
            {"metric": "REQUEST_COUNT", "name": "response_code",
             "operation": {"type": "set", "value": "200"}},
            {"metric": "REQUEST_DURATION", "name": "response_code",
             "operation": {"type": "set", "value": "200"}}
        ]}
    });
    let cel = json!({
        "metrics": {"tag_overrides": [
            {"metric": "REQUEST_COUNT", "name": "response_code",
             "operation": {"type": "set_expr", "cel": "string(response.code)"}},
            {"metric": "REQUEST_DURATION", "name": "response_code",
             "operation": {"type": "set_expr", "cel": "string(response.code)"}}
        ]}
    });
    let registry = MetricsRegistry::new();
    registry.record(&workload_metrics_summary(json!({}), 200).await);
    registry.record(&workload_metrics_summary(literal, 200).await);
    registry.record(&workload_metrics_summary(cel, 200).await);

    let output = registry.render_uncached();
    let counters = mesh_family_lines(&output, "ferrum_mesh_requests_total{");
    assert_eq!(
        counters.len(),
        1,
        "one rendered series, one sample: {counters:?}"
    );
    assert!(
        counters[0].contains("response_code=\"200\""),
        "{}",
        counters[0]
    );
    assert!(counters[0].ends_with(" 3"), "{}", counters[0]);
    let durations = mesh_family_lines(&output, "ferrum_mesh_request_duration_ms_count{");
    assert_eq!(durations.len(), 1, "{durations:?}");
    assert!(durations[0].ends_with(" 3"), "{}", durations[0]);

    // A spelling that renders differently stays a distinct series.
    let padded = json!({
        "metrics": {"tag_overrides": [
            {"metric": "REQUEST_COUNT", "name": "response_code",
             "operation": {"type": "set", "value": "0200"}}
        ]}
    });
    registry.record(&workload_metrics_summary(padded, 200).await);
    let output = registry.render_uncached();
    let counters = mesh_family_lines(&output, "ferrum_mesh_requests_total{");
    assert_eq!(counters.len(), 2, "{counters:?}");
    assert!(
        counters
            .iter()
            .any(|line| line.contains("response_code=\"0200\"") && line.ends_with(" 1")),
        "{counters:?}"
    );
}

/// workload_metrics-SOL-3: workload RED metrics carry the finalized gRPC
/// status as Istio `grpc_response_status`, bounded to the numeric code set,
/// so failing RPCs behind an HTTP 200 no longer merge into the success series.
#[tokio::test]
async fn mesh_request_metrics_split_by_bounded_grpc_response_status() {
    let registry = MetricsRegistry::new();
    for status in ["0", "0", "7", "13", "99", "not-a-status"] {
        let mut summary = workload_metrics_summary(json!({}), 200).await;
        summary
            .metadata
            .insert("request_protocol".to_string(), "grpc".to_string());
        summary
            .metadata
            .insert("grpc_status".to_string(), status.to_string());
        registry.record(&summary);
    }
    // A gRPC request whose terminal status never reached the log is UNKNOWN.
    let mut missing = workload_metrics_summary(json!({}), 200).await;
    missing
        .metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    registry.record(&missing);
    registry.record(&workload_metrics_summary(json!({}), 200).await);

    let output = registry.render_uncached();
    let counters = mesh_family_lines(&output, "ferrum_mesh_requests_total{");
    let count_for = |status: &str| {
        counters
            .iter()
            .find(|line| line.contains(&format!("grpc_response_status=\"{status}\"")))
            .map(|line| line.rsplit(' ').next().unwrap_or_default().to_string())
    };
    assert_eq!(count_for("0").as_deref(), Some("2"), "{counters:?}");
    assert_eq!(count_for("7").as_deref(), Some("1"), "{counters:?}");
    assert_eq!(count_for("13").as_deref(), Some("1"), "{counters:?}");
    // Out-of-range, malformed, and missing statuses are UNKNOWN (2): hostile
    // trailers cannot mint label values.
    assert_eq!(count_for("2").as_deref(), Some("3"), "{counters:?}");
    assert_eq!(
        count_for("").as_deref(),
        Some("1"),
        "plain HTTP: {counters:?}"
    );
    assert_eq!(counters.len(), 5, "{counters:?}");
    assert!(
        !output.contains("grpc_response_status=\"99\"")
            && !output.contains("grpc_response_status=\"not-a-status\""),
        "{output}"
    );
    let durations = mesh_family_lines(&output, "ferrum_mesh_request_duration_ms_count{");
    assert!(
        durations
            .iter()
            .any(|line| line.contains("grpc_response_status=\"13\"") && line.ends_with(" 1")),
        "{durations:?}"
    );

    // TCP families keep Istio's fixed schema: no response code, no gRPC status.
    let stream_metadata = HashMap::from([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.request_protocol".to_string(), "tcp".to_string()),
    ]);
    let stream_key =
        prometheus_helpers::mesh_stream_key_from_metadata(&stream_metadata, "tcp-proxy", None)
            .expect("stream mesh key");
    let stream_labels = prometheus_helpers::mesh_label_fragment(&stream_key, None);
    assert!(
        !stream_labels.contains("grpc_response_status") && !stream_labels.contains("response_code"),
        "{stream_labels}"
    );

    // The label is part of the Telemetry tag-override vocabulary.
    let removed = workload_metrics_summary(
        json!({"metrics": {"tag_overrides": [
            {"name": "grpc_response_status", "operation": {"type": "remove"}}
        ]}}),
        200,
    )
    .await;
    let removed_registry = MetricsRegistry::new();
    removed_registry.record(&removed);
    let removed_output = removed_registry.render_uncached();
    assert!(
        mesh_family_lines(&removed_output, "ferrum_mesh_requests_total{")
            .iter()
            .all(|line| !line.contains("grpc_response_status")),
        "{removed_output}"
    );
}

/// Issue #8057: mesh request and TCP families carry Istio's `reporter` label,
/// set from the mesh direction `workload_metrics` stamps, so the source and
/// destination Sidecars of one call record it in two distinct series instead
/// of one series counted twice. Only an inbound hop is the destination: an
/// outbound hop and a request on a non-mesh listener (a gateway, which Istio
/// also reports as the source) are the source, and the value set is fixed.
#[tokio::test]
async fn mesh_metrics_carry_a_fixed_reporter_from_the_mesh_direction() {
    async fn summary_for(direction: Option<MeshTrafficDirection>) -> TransactionSummary {
        let workload_metrics = WorkloadMetrics::new(&json!({})).expect("workload_metrics config");
        let mut ctx =
            RequestContext::new("10.0.0.2".to_string(), "GET".to_string(), "/".to_string());
        ctx.mesh_direction = direction;
        let mut headers = HashMap::new();
        let result = workload_metrics.before_proxy(&mut ctx, &mut headers).await;
        assert!(matches!(
            result,
            ferrum_edge::plugins::PluginResult::Continue
        ));
        let mut summary = make_summary("reporter", "GET", 200, 10.0, 5.0);
        summary.metadata = ctx.metadata;
        summary
    }

    let registry = MetricsRegistry::new();
    registry.record(&summary_for(Some(MeshTrafficDirection::Outbound)).await);
    registry.record(&summary_for(Some(MeshTrafficDirection::Inbound)).await);
    registry.record(&summary_for(None).await);
    // A plugin-written direction outside the stamped vocabulary cannot mint a
    // third value.
    let mut forged = summary_for(None).await;
    forged
        .metadata
        .insert("mesh.direction".to_string(), "sideways".to_string());
    registry.record(&forged);

    let output = registry.render_uncached();
    let counters = mesh_family_lines(&output, "ferrum_mesh_requests_total{");
    assert_eq!(counters.len(), 2, "{counters:?}");
    for (reporter, count) in [("source", 3), ("destination", 1)] {
        let prefix = format!("ferrum_mesh_requests_total{{reporter=\"{reporter}\",");
        assert!(
            counters
                .iter()
                .any(|line| line.starts_with(&prefix) && line.ends_with(&format!(" {count}"))),
            "{reporter}: {counters:?}"
        );
    }
    let buckets = mesh_family_lines(&output, "ferrum_mesh_request_duration_ms_bucket{");
    assert!(
        buckets.iter().any(|line| line
            .starts_with("ferrum_mesh_request_duration_ms_bucket{reporter=\"destination\",")),
        "{buckets:?}"
    );

    // TCP families take the reporter from the stream's stamped direction too.
    let stream_metadata = HashMap::from([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.direction".to_string(), "inbound".to_string()),
    ]);
    let stream_key =
        prometheus_helpers::mesh_stream_key_from_metadata(&stream_metadata, "tcp-proxy", None)
            .expect("stream mesh key");
    assert_eq!(
        stream_key.reporter,
        prometheus_helpers::MeshReporter::Destination
    );
    assert!(
        prometheus_helpers::mesh_label_fragment(&stream_key, None)
            .starts_with("reporter=\"destination\","),
        "{:?}",
        prometheus_helpers::mesh_label_fragment(&stream_key, None)
    );

    // An EgressGateway's termination listener is inbound, but the gateway
    // forwards to an external destination: Istio reports a gateway as the
    // source, and so does every EgressGateway sample.
    let egress = WorkloadMetrics::new(&json!({"topology": "egress_gateway"}))
        .expect("egress gateway workload_metrics config");
    let mut ctx = RequestContext::new("10.0.0.2".to_string(), "GET".to_string(), "/".to_string());
    ctx.mesh_direction = Some(MeshTrafficDirection::Inbound);
    let mut headers = HashMap::new();
    assert!(matches!(
        egress.before_proxy(&mut ctx, &mut headers).await,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata.get("mesh.topology").map(String::as_str),
        Some("egress_gateway")
    );
    assert_eq!(
        prometheus_helpers::MeshReporter::from_metadata(&ctx.metadata),
        prometheus_helpers::MeshReporter::Source
    );
    let mut egress_stream = stream_metadata.clone();
    egress_stream.insert("mesh.topology".to_string(), "egress_gateway".to_string());
    assert_eq!(
        prometheus_helpers::mesh_stream_key_from_metadata(&egress_stream, "tcp-proxy", None)
            .expect("egress stream mesh key")
            .reporter,
        prometheus_helpers::MeshReporter::Source
    );

    // The label is not part of the Telemetry tag-override vocabulary, so no
    // override can remove, rename, or rewrite it.
    for operation in [
        json!({"type": "remove"}),
        json!({"type": "set", "value": "source"}),
    ] {
        assert!(
            WorkloadMetrics::new(&json!({
                "metrics": {"tag_overrides": [{"name": "reporter", "operation": operation}]}
            }))
            .is_err(),
            "an override naming `reporter` must be refused"
        );
    }
}

#[tokio::test]
async fn mesh_metrics_render_valid_labels_when_all_base_labels_are_removed() {
    let removed_labels = [
        "source_workload",
        "source_namespace",
        "source_principal",
        "source_app",
        "source_service",
        "destination_workload",
        "destination_namespace",
        "destination_principal",
        "destination_app",
        "destination_service",
        "request_protocol",
        "response_code",
        "grpc_response_status",
        "response_flags",
        "connection_security_policy",
    ];
    let tag_overrides = removed_labels
        .into_iter()
        .map(|name| {
            json!({
                "name": name,
                "operation": {"type": "remove"}
            })
        })
        .collect::<Vec<_>>();
    let workload_metrics = WorkloadMetrics::new(&json!({
        "metrics": {"tag_overrides": tag_overrides}
    }))
    .expect("remove every request-duration label");
    let mut ctx = RequestContext::new("10.0.0.2".to_string(), "GET".to_string(), "/".to_string());
    let mut headers = HashMap::new();
    let result = workload_metrics.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));

    let mut summary = make_summary("label-free-histogram", "GET", 200, 42.0, 35.0);
    summary.metadata = ctx.metadata;
    let registry = MetricsRegistry::new();
    registry.record(&summary);

    let output = registry.render_uncached();
    assert!(output.contains("ferrum_mesh_requests_total{reporter=\"source\"} 1"));
    let buckets = output
        .lines()
        .filter(|line| line.starts_with("ferrum_mesh_request_duration_ms_bucket{"))
        .collect::<Vec<_>>();
    assert!(!buckets.is_empty(), "mesh histogram buckets: {output}");
    assert!(
        buckets.iter().all(|line| !line.contains("{,")),
        "buckets must not start with a comma: {buckets:?}"
    );
    assert!(
        buckets.iter().any(|line| line
            .starts_with("ferrum_mesh_request_duration_ms_bucket{reporter=\"source\",le=\"")
            && !line.contains("le=\"+Inf\"")),
        "finite bucket must carry only the fixed reporter and a valid le label: {buckets:?}"
    );
    assert!(
        buckets.iter().any(|line| {
            line.starts_with(
                "ferrum_mesh_request_duration_ms_bucket{reporter=\"source\",le=\"+Inf\"} 1",
            )
        }),
        "+Inf bucket must remain valid: {buckets:?}"
    );
    assert!(output.contains("ferrum_mesh_request_duration_ms_sum{reporter=\"source\"} 42.00"));
    assert!(output.contains("ferrum_mesh_request_duration_ms_count{reporter=\"source\"} 1"));

    registry.configure(5, 3600, 0, 10_000, "mesh-system");
    let namespaced_output = registry.render_uncached();
    assert!(!namespaced_output.contains("{,"), "{namespaced_output}");
    assert!(namespaced_output.contains(
        "ferrum_mesh_requests_total{reporter=\"source\",gateway_namespace=\"mesh-system\"} 1"
    ));
    assert!(namespaced_output.contains(
        "ferrum_mesh_request_duration_ms_bucket{reporter=\"source\",le=\"+Inf\",gateway_namespace=\"mesh-system\"} 1"
    ));
    assert!(
        namespaced_output.contains(
            "ferrum_mesh_request_duration_ms_sum{reporter=\"source\",gateway_namespace=\"mesh-system\"} 42.00"
        )
    );
    assert!(
        namespaced_output
            .contains("ferrum_mesh_request_duration_ms_count{reporter=\"source\",gateway_namespace=\"mesh-system\"} 1")
    );

    let mut labeled_summary = summary.clone();
    labeled_summary
        .metadata
        .remove("mesh.metrics.request_duration.tag_overrides");
    labeled_summary
        .metadata
        .remove("mesh.metrics.request_count.tag_overrides");
    let labeled_registry = MetricsRegistry::new();
    labeled_registry.record(&labeled_summary);
    let labeled_output = labeled_registry.render_uncached();
    let labeled_bucket = labeled_output
        .lines()
        .find(|line| {
            line.starts_with("ferrum_mesh_request_duration_ms_bucket{")
                && !line.contains("le=\"+Inf\"")
        })
        .expect("normally labeled finite bucket");
    assert!(labeled_bucket.contains("source_workload=\"unknown\","));
    assert!(labeled_bucket.contains(",le=\""));
}

#[tokio::test]
async fn test_namespace_label_with_stream_metrics() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 0, 10_000, "prod");

    let summary = StreamTransactionSummary {
        plugin_trigger_decisions: Default::default(),
        proxy_id: "stream-ns".to_string(),
        proxy_lifecycle_generation: None,
        proxy_name: Some("tcp-proxy".to_string()),
        namespace: "prod".to_string(),
        protocol: "tcp".to_string(),
        listen_port: 9090,
        client_ip: "10.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        backend_target: "backend.local:8080".to_string(),
        backend_resolved_ip: None,
        bytes_sent: 1024,
        bytes_received: 2048,
        duration_ms: 500.0,
        connection_error: None,
        error_class: None,
        disconnect_direction: None,
        disconnect_cause: None,
        timestamp_connected: "2026-01-01T00:00:00Z".to_string(),
        timestamp_disconnected: "2026-01-01T00:00:01Z".to_string(),
        sni_hostname: None,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
    };
    registry.record_stream(&summary);

    let output = registry.render_uncached();
    assert!(output.contains(
        r#"ferrum_stream_connections_total{proxy_id="stream-ns",protocol="tcp",namespace="prod"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_stream_duration_ms_bucket{proxy_id="stream-ns",le="+Inf",namespace="prod"} 1"#
    ));
}

/// Finding #78: `mesh_request_key` interns label values, so two calls with the
/// same metadata return `Arc<str>` handles backed by the *same* allocation
/// rather than 11 fresh heap allocations per call. Before interning, every call
/// did `Arc::from(&str)`, so the pointers would differ.
#[test]
fn test_mesh_request_key_interns_repeated_label_values() {
    fn mesh_summary() -> TransactionSummary {
        let mut summary = make_summary("payments-proxy", "GET", 200, 42.0, 35.0);
        summary.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
            ("mesh.source.workload".to_string(), "frontend".to_string()),
            ("mesh.source.namespace".to_string(), "default".to_string()),
            (
                "mesh.destination.workload".to_string(),
                "payments".to_string(),
            ),
            ("mesh.request_protocol".to_string(), "grpc".to_string()),
            (
                "mesh.connection_security_policy".to_string(),
                "mutual_tls".to_string(),
            ),
        ]);
        summary
    }

    let first = prometheus_helpers::mesh_request_key(&mesh_summary())
        .expect("mesh metadata present yields a key");
    let second = prometheus_helpers::mesh_request_key(&mesh_summary())
        .expect("mesh metadata present yields a key");

    // Same interned allocation across calls (present values and defaults alike).
    assert!(
        Arc::ptr_eq(&first.source_workload, &second.source_workload),
        "present label values should be interned to one allocation"
    );
    assert!(Arc::ptr_eq(
        &first.request_protocol,
        &second.request_protocol
    ));
    assert!(Arc::ptr_eq(
        &first.connection_security_policy,
        &second.connection_security_policy
    ));
    // A default-filled field (no `mesh.source.principal` key → "unknown") is
    // also interned across calls.
    assert!(Arc::ptr_eq(
        &first.source_principal,
        &second.source_principal
    ));

    // Sanity: the key still carries the expected values.
    assert_eq!(&*first.source_workload, "frontend");
    assert_eq!(&*first.destination_workload, "payments");
    assert_eq!(&*first.request_protocol, "grpc");
    assert_eq!(&*first.source_principal, "unknown");
}

#[tokio::test]
async fn ai_token_metadata_records_and_renders_bounded_prometheus_families() {
    let plugin = AiTokenMetrics::new(&json!({
        "metadata_prefix": "llm",
        "cost_per_prompt_token": 0.1,
        "cost_per_completion_token": 0.2
    }))
    .unwrap();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/responses".to_string(),
    );
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let body = serde_json::to_vec(&json!({
        "object": "response",
        "model": "must-not-be-a-label",
        "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}
    }))
    .unwrap();
    plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;

    let registry = MetricsRegistry::new();
    registry.configure(0, 3600, 0, 10_000, "tenant-a");
    let mut summary = make_summary("ai-proxy", "POST", 200, 10.0, 8.0);
    summary.ai_usage_export = ctx.authoritative_ai_usage_export();
    summary.metadata = ctx.metadata;
    registry.record(&summary);
    let output = registry.render_uncached();

    assert!(output.contains(
        "ferrum_ai_prompt_tokens_total{proxy_id=\"ai-proxy\",provider=\"openai\",namespace=\"tenant-a\"} 10"
    ));
    assert!(output.contains(
        "ferrum_ai_completion_tokens_total{proxy_id=\"ai-proxy\",provider=\"openai\",namespace=\"tenant-a\"} 5"
    ));
    assert!(output.contains(
        "ferrum_ai_tokens_total{proxy_id=\"ai-proxy\",provider=\"openai\",namespace=\"tenant-a\"} 15"
    ));
    assert!(output.contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"ai-proxy\",provider=\"openai\",namespace=\"tenant-a\"} 2.000000"
    ));
    assert!(!output.contains("must-not-be-a-label"));
}

#[test]
fn federation_provider_aliases_use_bounded_ai_metric_families() {
    let registry = MetricsRegistry::new();
    registry.configure(0, 3600, 0, 10_000, "federation-ns");
    let aliases = [
        ("azure_openai", "openai"),
        ("xai", "openai"),
        ("deepseek", "openai"),
        ("meta_llama", "openai"),
        ("hugging_face", "openai"),
        ("google_gemini", "google"),
        ("google_vertex", "google"),
        ("aws_bedrock", "bedrock"),
    ];

    for (index, (raw_provider, _)) in aliases.iter().enumerate() {
        let mut summary = make_summary(&format!("federation-{index}"), "POST", 200, 1.0, 1.0);
        summary.ai_usage_export = Some(AiUsageExport {
            prefix: Arc::from("ai"),
            provider: raw_provider,
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: Some(1),
            cost: None,
        });
        registry.record(&summary);
    }

    let output = registry.render_uncached();
    for (index, (raw_provider, metric_provider)) in aliases.iter().enumerate() {
        assert!(output.contains(&format!(
            "ferrum_ai_tokens_total{{proxy_id=\"federation-{index}\",provider=\"{metric_provider}\",namespace=\"federation-ns\"}} 1"
        )));
        assert!(!output.contains(&format!("provider=\"{raw_provider}\"")));
    }
}

#[tokio::test]
async fn multiple_ai_token_instances_preserve_one_trusted_cost_without_double_counting() {
    let priced_sparse = AiTokenMetrics::new(&json!({
        "metadata_prefix": "alpha",
        "include_token_details": false,
        "cost_per_prompt_token": 0.1,
        "cost_per_completion_token": 0.2
    }))
    .unwrap();
    let detailed = AiTokenMetrics::new(&json!({"metadata_prefix": "zeta"})).unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let body = br#"{"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}"#;

    let registry = MetricsRegistry::new();
    for (proxy_id, priced_first) in [
        ("multi-ai-priced-first", true),
        ("multi-ai-detailed-first", false),
    ] {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/chat".to_string(),
        );
        ctx.metadata
            .insert("ai_estimated_cost".to_string(), "999.000000".to_string());
        let instances = if priced_first {
            [&priced_sparse, &detailed]
        } else {
            [&detailed, &priced_sparse]
        };
        for instance in instances {
            instance
                .on_response_body(&mut ctx, 200, &mut headers, body)
                .await;
        }

        let export = ctx
            .authoritative_ai_usage_export()
            .expect("built-in instances must retain typed usage provenance");
        assert_eq!(export.prefix.as_ref(), "alpha");
        assert_eq!(export.prompt_tokens, Some(7));
        assert_eq!(export.completion_tokens, Some(3));
        assert_eq!(export.total_tokens, Some(10));
        assert_eq!(
            export.cost.as_ref().map(|cost| cost.microunits),
            Some(1_300_000)
        );

        let mut summary = make_summary(proxy_id, "POST", 200, 1.0, 1.0);
        summary.ai_usage_export = Some(export);
        summary.metadata = ctx.metadata;
        registry.record(&summary);
    }

    let output = registry.render_uncached();
    for proxy_id in ["multi-ai-priced-first", "multi-ai-detailed-first"] {
        assert!(output.contains(&format!(
            "ferrum_ai_prompt_tokens_total{{proxy_id=\"{proxy_id}\",provider=\"openai\"}} 7"
        )));
        assert!(output.contains(&format!(
            "ferrum_ai_completion_tokens_total{{proxy_id=\"{proxy_id}\",provider=\"openai\"}} 3"
        )));
        assert!(output.contains(&format!(
            "ferrum_ai_tokens_total{{proxy_id=\"{proxy_id}\",provider=\"openai\"}} 10"
        )));
        assert!(output.contains(&format!(
            "ferrum_ai_estimated_cost_currency_units_total{{proxy_id=\"{proxy_id}\",provider=\"openai\"}} 1.300000"
        )));
    }
    assert!(!output.contains(" 999.000000"));
    assert!(!output.contains(" 2.600000"));
}

#[test]
fn spoofed_backend_custom_and_malformed_ai_metadata_cannot_export_usage() {
    let registry = MetricsRegistry::new();
    let cases = [
        HashMap::from([
            ("evil_usage_export".to_string(), "v1".to_string()),
            ("evil_provider".to_string(), "attacker-model".to_string()),
            ("evil_total_tokens".to_string(), "10".to_string()),
        ]),
        HashMap::from([
            ("bad_usage_export".to_string(), "v1".to_string()),
            ("bad_provider".to_string(), "openai".to_string()),
            ("bad_prompt_tokens".to_string(), "-1".to_string()),
            ("bad_completion_tokens".to_string(), "1.5".to_string()),
            (
                "bad_total_tokens".to_string(),
                "18446744073709551616".to_string(),
            ),
            ("bad_estimated_cost".to_string(), "NaN".to_string()),
        ]),
        HashMap::from([
            ("ai_usage_export".to_string(), "v1".to_string()),
            ("ai_provider".to_string(), "openai".to_string()),
            ("ai_total_tokens".to_string(), "999".to_string()),
            ("ai_estimated_cost".to_string(), "999.000000".to_string()),
        ]),
        HashMap::from([
            ("serverless_ai_usage_export".to_string(), "v1".to_string()),
            ("serverless_ai_provider".to_string(), "openai".to_string()),
            ("serverless_ai_total_tokens".to_string(), "999".to_string()),
            (
                "serverless_ai_estimated_cost".to_string(),
                "999.000000".to_string(),
            ),
        ]),
        HashMap::from([
            ("custom.export".to_string(), "v1".to_string()),
            ("custom.provider".to_string(), "openai".to_string()),
            ("custom.total_tokens".to_string(), "999".to_string()),
            (
                "custom.estimated_cost".to_string(),
                "999.000000".to_string(),
            ),
        ]),
        HashMap::from([
            ("raw_provider".to_string(), "openai".to_string()),
            ("raw_total_tokens".to_string(), "999".to_string()),
        ]),
    ];
    for (index, metadata) in cases.into_iter().enumerate() {
        let mut summary = make_summary(&format!("malformed-{index}"), "POST", 200, 1.0, 1.0);
        summary.metadata = metadata.into_iter().collect();
        registry.record(&summary);
    }
    let output = registry.render_uncached();
    assert!(!output.contains("ferrum_ai_tokens_total"));
    assert!(!output.contains("ferrum_ai_estimated_cost_currency_units_total"));
}

#[test]
fn ai_usage_recording_is_concurrent_reload_safe_and_invalidates_render_cache() {
    let registry = Arc::new(MetricsRegistry::new());
    registry.configure(3600, 3600, 0, 10_000, "before-reload");
    let metadata = HashMap::from([
        ("ai_provider".to_string(), "anthropic".to_string()),
        ("ai_prompt_tokens".to_string(), "2".to_string()),
        ("ai_completion_tokens".to_string(), "1".to_string()),
        ("ai_total_tokens".to_string(), "3".to_string()),
        ("ai_estimated_cost".to_string(), "0.000001".to_string()),
    ]);

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let registry = Arc::clone(&registry);
            let metadata = metadata.clone();
            scope.spawn(move || {
                for _ in 0..100 {
                    let mut summary = make_summary("concurrent-ai", "POST", 200, 1.0, 1.0);
                    summary.metadata = metadata.clone().into_iter().collect();
                    summary.ai_usage_export = Some(AiUsageExport {
                        prefix: Arc::from("ai"),
                        provider: "anthropic",
                        prompt_tokens: Some(2),
                        completion_tokens: Some(1),
                        total_tokens: Some(3),
                        cost: Some(AiCost {
                            microunits: 1,
                            submicrounits: 0,
                        }),
                    });
                    registry.record(&summary);
                }
            });
        }
    });

    let cached = registry.render();
    assert!(cached.contains(
        "ferrum_ai_tokens_total{proxy_id=\"concurrent-ai\",provider=\"anthropic\",namespace=\"before-reload\"} 2400"
    ));

    registry.configure(3600, 3600, 0, 10_000, "after-reload");
    let reloaded = registry.render();
    assert!(reloaded.contains(
        "ferrum_ai_tokens_total{proxy_id=\"concurrent-ai\",provider=\"anthropic\",namespace=\"after-reload\"} 2400"
    ));
    assert!(!reloaded.contains("namespace=\"before-reload\""));
    assert!(reloaded.contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"concurrent-ai\",provider=\"anthropic\",namespace=\"after-reload\"} 0.000800"
    ));
}

#[tokio::test]
async fn submicro_request_costs_accumulate_before_aggregate_rounding() {
    let plugin = AiTokenMetrics::new(&json!({"cost_per_prompt_token": 0.0000004})).unwrap();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    plugin
        .on_response_body(
            &mut ctx,
            200,
            &mut HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            br#"{"usage":{"prompt_tokens":1,"total_tokens":1}}"#,
        )
        .await;

    // The per-request metadata contract is still six decimals, but the typed
    // export retains the 0.4 micro-unit remainder for aggregate accounting.
    assert_eq!(
        ctx.metadata.get("ai_estimated_cost").map(String::as_str),
        Some("0.000000")
    );
    let usage = ctx
        .authoritative_ai_usage_export()
        .expect("direct usage must carry typed provenance");
    assert_eq!(
        usage.cost,
        Some(AiCost {
            microunits: 0,
            submicrounits: 400_000_000_000,
        })
    );

    let registry = MetricsRegistry::new();
    let mut summary = make_summary("submicro-ai", "POST", 200, 1.0, 1.0);
    summary.ai_usage_export = Some(usage.clone());
    registry.record(&summary);
    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"submicro-ai\",provider=\"openai\"} 0.000000"
    ));

    registry.record(&summary);
    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"submicro-ai\",provider=\"openai\"} 0.000001"
    ));

    for _ in 0..8 {
        let mut summary = make_summary("submicro-ai", "POST", 200, 1.0, 1.0);
        summary.ai_usage_export = Some(usage.clone());
        registry.record(&summary);
    }
    let output = registry.render_uncached();
    assert!(output.contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"submicro-ai\",provider=\"openai\"} 0.000004"
    ));
}

#[test]
fn split_cost_carry_gap_cannot_decrease_rendered_counter() {
    let registry = MetricsRegistry::new();
    let mut summary = make_summary("carry-ai", "POST", 200, 1.0, 1.0);
    summary.ai_usage_export = Some(AiUsageExport {
        prefix: Arc::from("ai"),
        provider: "openai",
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
        cost: Some(AiCost {
            microunits: 0,
            submicrounits: 800_000_000_000,
        }),
    });
    registry.record(&summary);
    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"carry-ai\",provider=\"openai\"} 0.000001"
    ));

    // Deterministically model the split update window: the remainder has
    // wrapped from 0.8 to 0.2 micro-units, but the whole-unit carry has not yet
    // landed. Scrapes must retain the last atomically published rounded value.
    {
        let counter = registry
            .ai_estimated_cost_counter
            .iter()
            .next()
            .expect("cost counter must exist");
        counter
            .submicrounits
            .store(200_000_000_000, Ordering::Relaxed);
    }
    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"carry-ai\",provider=\"openai\"} 0.000001"
    ));

    let counter = registry
        .ai_estimated_cost_counter
        .iter()
        .next()
        .expect("cost counter must exist");
    counter.microunits.store(1, Ordering::Relaxed);
    drop(counter);
    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"carry-ai\",provider=\"openai\"} 0.000001"
    ));
}

#[test]
fn ordinary_request_increment_uses_fetch_add_while_ai_tokens_saturate() {
    let registry = MetricsRegistry::new();
    let summary = make_summary("ordinary-hot-path", "GET", 200, 1.0, 1.0);
    registry.record(&summary);
    {
        let counter = registry
            .request_counter
            .iter()
            .next()
            .expect("request counter must exist");
        counter.value.store(u64::MAX, Ordering::Relaxed);
    }

    registry.record(&summary);

    let counter = registry
        .request_counter
        .iter()
        .next()
        .expect("request counter must exist");
    assert_eq!(
        counter.value.load(Ordering::Relaxed),
        0,
        "ordinary increments must keep the single fetch_add path; saturation is reserved for untrusted token additions"
    );
    drop(counter);

    for total_tokens in [u64::MAX, 1] {
        let mut summary = make_summary("untrusted-ai-total", "POST", 200, 1.0, 1.0);
        summary.ai_usage_export = Some(AiUsageExport {
            prefix: Arc::from("ai"),
            provider: "openai",
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: Some(total_tokens),
            cost: None,
        });
        registry.record(&summary);
    }
    assert!(registry.render_uncached().contains(
        "ferrum_ai_tokens_total{proxy_id=\"untrusted-ai-total\",provider=\"openai\"} 18446744073709551615"
    ));
}

#[test]
fn cumulative_ai_cost_saturates_instead_of_wrapping() {
    let registry = MetricsRegistry::new();
    for cost in [
        AiCost {
            microunits: u64::MAX,
            submicrounits: 0,
        },
        AiCost {
            microunits: 1,
            submicrounits: 999_999_999_999,
        },
    ] {
        let mut summary = make_summary("saturated-ai", "POST", 200, 1.0, 1.0);
        summary.ai_usage_export = Some(AiUsageExport {
            prefix: Arc::from("ai"),
            provider: "openai",
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: None,
            cost: Some(cost),
        });
        registry.record(&summary);
    }

    assert!(registry.render_uncached().contains(
        "ferrum_ai_estimated_cost_currency_units_total{proxy_id=\"saturated-ai\",provider=\"openai\"} 18446744073709.551615"
    ));
}

// --- Cached TLS inventory snapshot freshness (issue #2410) -------------------

const SNAPSHOT_TIMESTAMP_LINE: &str =
    "ferrum_tls_inventory_snapshot_timestamp_seconds{namespace=\"ferrum\"} 1700000000";
const SNAPSHOT_REFRESHED_LINE: &str =
    "ferrum_tls_inventory_snapshot_timestamp_seconds{namespace=\"ferrum\"} 1700000060";
const SNAPSHOT_MAX_AGE_LINE: &str =
    "ferrum_tls_inventory_snapshot_max_age_seconds{namespace=\"ferrum\"} 300";

#[test]
fn tls_inventory_freshness_renders_timestamp_and_configured_bound() {
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 60_000, 10_000, "ferrum");

    registry.set_tls_inventory_freshness(Some((1_700_000_000, 300)));

    let output = registry.render_uncached();
    assert!(
        output.contains(SNAPSHOT_TIMESTAMP_LINE),
        "snapshot collection timestamp must be exported:\n{output}"
    );
    assert!(
        output.contains(SNAPSHOT_MAX_AGE_LINE),
        "configured snapshot bound must be exported:\n{output}"
    );
}

#[test]
fn tls_inventory_freshness_omitted_until_a_snapshot_exists() {
    let registry = MetricsRegistry::new();
    registry.set_tls_inventory_freshness(None);

    let output = registry.render_uncached();
    assert!(
        !output.contains("ferrum_tls_inventory_snapshot_"),
        "no freshness series may be exported before the first snapshot:\n{output}"
    );
}

#[tokio::test]
async fn unchanged_tls_inventory_freshness_preserves_the_render_cache() {
    // Issue #2240 discipline: the scrape path publishes freshness on every
    // request, so an unchanged value must not evict the rendered exposition.
    // A high invalidation min-age keeps `record()` from clearing the cache, so
    // the only candidate invalidation source is the freshness publication.
    let registry = MetricsRegistry::new();
    registry.configure(5, 3600, 60_000, 10_000, "ferrum");
    registry.set_tls_inventory_freshness(Some((1_700_000_000, 300)));

    let first = registry.render();
    assert!(first.contains(SNAPSHOT_TIMESTAMP_LINE));

    registry.record(&make_summary("freshness-hidden", "GET", 200, 10.0, 5.0));
    registry.set_tls_inventory_freshness(Some((1_700_000_000, 300)));
    let cached = registry.render();
    assert!(
        !cached.contains("freshness-hidden"),
        "republishing the same freshness must not evict the render cache:\n{cached}"
    );

    // A real snapshot refresh (new timestamp) does invalidate it.
    registry.set_tls_inventory_freshness(Some((1_700_000_060, 300)));
    let refreshed = registry.render();
    assert!(
        refreshed.contains(SNAPSHOT_REFRESHED_LINE),
        "a newer snapshot must be rendered:\n{refreshed}"
    );
    assert!(
        refreshed.contains("freshness-hidden"),
        "the invalidated cache must also expose the recorded series:\n{refreshed}"
    );
}

#[tokio::test]
async fn http_error_class_label_is_granular_error_class() {
    let registry = MetricsRegistry::new();

    let mut refused = make_summary("obs-http", "GET", 502, 10.0, 8.0);
    refused.error_class = Some(ErrorClass::ConnectionRefused);
    registry.record(&refused);

    let mut dns = make_summary("obs-http", "GET", 502, 10.0, 8.0);
    dns.error_class = Some(ErrorClass::DnsLookupError);
    registry.record(&dns);

    let mut timeout = make_summary("obs-http", "GET", 504, 10.0, 8.0);
    timeout.error_class = Some(ErrorClass::ReadWriteTimeout);
    registry.record(&timeout);

    let backend = make_summary("obs-http", "GET", 503, 10.0, 8.0);
    registry.record(&backend);

    let mut breaker = make_summary("obs-http", "GET", 503, 10.0, 8.0);
    breaker.metadata.insert(
        "rejection_phase".to_string(),
        "circuit_breaker_open".to_string(),
    );
    registry.record(&breaker);

    let mut overload = make_summary("obs-http", "GET", 503, 10.0, 8.0);
    overload
        .metadata
        .insert("rejection_phase".to_string(), "overload".to_string());
    registry.record(&overload);

    let mut stale = make_summary("obs-http", "GET", 503, 10.0, 8.0);
    stale
        .metadata
        .insert("rejection_phase".to_string(), "config_stale".to_string());
    registry.record(&stale);

    let mut concurrency = make_summary("obs-http", "GET", 503, 10.0, 8.0);
    concurrency.metadata.insert(
        "rejection_phase".to_string(),
        "adaptive_concurrency".to_string(),
    );
    registry.record(&concurrency);

    let ok = make_summary("obs-http", "GET", 200, 10.0, 8.0);
    registry.record(&ok);

    for (status, token) in [
        (502, "connection_refused"),
        (502, "dns_lookup_error"),
        (504, "read_write_timeout"),
    ] {
        assert!(
            registry.request_counter.contains_key(&CounterKey {
                proxy_id: Arc::from("obs-http"),
                method: "GET",
                status_code: status,
                grpc_status: None,
                error_class: Some(token),
            }),
            "status {status} must carry error_class={token}"
        );
    }
    // An unclassified backend 5xx carries the same token its
    // `X-Gateway-Error` header advertises, so the series stays selectable.
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: Some("backend_error"),
    }));
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: Some(OBS_CIRCUIT_BREAKER_OPEN),
    }));
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: Some(OBS_OVERLOAD),
    }));
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: Some(OBS_CONFIG_STALE),
    }));
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 503,
        grpc_status: None,
        error_class: Some(OBS_CONCURRENCY_LIMIT),
    }));
    assert!(registry.request_counter.contains_key(&CounterKey {
        proxy_id: Arc::from("obs-http"),
        method: "GET",
        status_code: 200,
        grpc_status: None,
        error_class: None,
    }));

    let output = registry.render_uncached();
    assert!(
        output.contains(
            r#"ferrum_requests_total{proxy_id="obs-http",method="GET",status_code="200"} 1"#
        ),
        "2xx must omit error_class: {output}"
    );
    assert!(
        !output.contains(r#"status_code="200",error_class="#),
        "2xx must not grow an error_class label: {output}"
    );
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="obs-http",method="GET",status_code="502",error_class="dns_lookup_error"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="obs-http",method="GET",status_code="502",error_class="connection_refused"} 1"#
    ));
    assert!(output.contains(
        r#"ferrum_requests_total{proxy_id="obs-http",method="GET",status_code="503",error_class="overload"} 1"#
    ));
    assert!(
        !output.contains(r#"error_class="connection_failure""#),
        "HTTP metrics must not emit the coarse header token: {output}"
    );
}

#[test]
fn http_observability_error_class_set_is_closed() {
    assert_eq!(HTTP_OBSERVABILITY_ERROR_CLASSES.len(), 9);
    let mut seen = std::collections::HashSet::new();
    for token in HTTP_OBSERVABILITY_ERROR_CLASSES {
        assert!(
            seen.insert(*token),
            "HTTP observability tokens must be unique: {token}"
        );
        assert_eq!(intern_http_observability_error_class(token), Some(*token));
    }
    assert!(intern_http_observability_error_class("backend_down").is_none());
    assert!(intern_http_observability_error_class("connection_timeout").is_none());
    assert_eq!(ErrorClass::ALL.len(), 21);
    assert_eq!(HTTP_METRICS_GATEWAY_ERROR_CLASSES.len(), 6);
    assert_eq!(
        ErrorClass::ALL.len() + HTTP_METRICS_GATEWAY_ERROR_CLASSES.len(),
        HTTP_METRICS_ERROR_CLASS_BOUND
    );
    let mut class_seen = std::collections::HashSet::new();
    for class in ErrorClass::ALL {
        assert!(
            class_seen.insert(class.as_str()),
            "ErrorClass::as_str must be unique: {}",
            class.as_str()
        );
        assert_eq!(
            intern_http_metrics_error_class(class.as_str()),
            Some(class.as_str())
        );
    }
    for token in HTTP_METRICS_GATEWAY_ERROR_CLASSES {
        assert_eq!(intern_http_metrics_error_class(token), Some(*token));
    }
    assert!(intern_http_metrics_error_class("connection_failure").is_none());
}

#[tokio::test]
async fn stream_disconnects_label_error_class_when_present() {
    let registry = MetricsRegistry::new();
    let mut summary = make_stream_summary("obs-stream", "tcp");
    summary.error_class = Some(ErrorClass::DnsLookupError);
    registry.record_stream(&summary);

    assert!(
        registry
            .stream_disconnect_counter
            .contains_key(&StreamDisconnectKey {
                proxy_id: Arc::from("obs-stream"),
                protocol: Arc::from("tcp"),
                cause: "unknown",
                direction: "unknown",
                error_class: Some("dns_lookup_error"),
            })
    );
    let output = registry.render_uncached();
    assert!(output.contains(
        r#"ferrum_stream_disconnects_total{proxy_id="obs-stream",protocol="tcp",cause="unknown",direction="unknown",error_class="dns_lookup_error"} 1"#
    ));
}

#[test]
fn test_prometheus_plugin_rejects_schema_customization() {
    for config in [json!({"schema": {}}), json!({"schema_ref": "common"})] {
        let err = PrometheusMetrics::new(&config, "ferrum")
            .err()
            .unwrap_or_else(|| panic!("expected schema customization to fail: {config}"));
        assert!(
            err.contains("`schema` / `schema_ref` is not supported"),
            "unexpected diagnostic for {config}: {err}"
        );
        assert!(
            validate_plugin_config("prometheus_metrics", &config).is_err(),
            "shared admission must reject {config}"
        );
    }
}

#[test]
fn test_prometheus_plugin_accepts_documented_timing_bounds() {
    for config in [
        json!({}),
        json!({"render_cache_ttl_seconds": 0}),
        json!({
            "render_cache_ttl_seconds": u64::MAX,
            "stale_entry_ttl_seconds": u64::MAX,
            "cache_invalidation_min_age_ms": u64::MAX
        }),
        json!({"mesh_series_budget_per_family": 1}),
        json!({"mesh_series_budget_per_family": 1_000_000}),
    ] {
        PrometheusMetrics::new(&config, "ferrum")
            .unwrap_or_else(|err| panic!("constructor must accept {config}: {err}"));
        validate_plugin_config("prometheus_metrics", &config)
            .unwrap_or_else(|err| panic!("shared admission must accept {config}: {err}"));
    }
}

#[test]
fn test_construction_does_not_mutate_live_registry_policy() {
    let registry = Arc::new(MetricsRegistry::new());
    registry.configure(0, 3600, 0, 10_000, "ferrum");
    registry.record(&make_summary("cache-policy", "GET", 200, 10.0, 5.0));
    let first = registry.render();
    assert!(first.contains(
        r#"ferrum_requests_total{proxy_id="cache-policy",method="GET",status_code="200",namespace="ferrum"} 1"#
    ));

    let candidate = json!({
        "render_cache_ttl_seconds": 60,
        "stale_entry_ttl_seconds": 7200,
        "cache_invalidation_min_age_ms": 60_000,
        "mesh_series_budget_per_family": 2500
    });
    let plugin = PrometheusMetrics::new_with_registry_for_test(
        &candidate,
        "other-ns",
        Arc::clone(&registry),
    )
    .expect("valid candidate must construct");
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 0);
    assert_eq!(registry.stale_entry_ttl_secs_for_test(), 3600);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 0);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 10_000);
    assert_eq!(registry.namespace_label_fragment(), ",namespace=\"ferrum\"");

    registry.record(&make_summary("cache-policy", "GET", 200, 10.0, 5.0));
    let second = registry.render();
    assert!(
        second.contains(
            r#"ferrum_requests_total{proxy_id="cache-policy",method="GET",status_code="200",namespace="ferrum"} 2"#
        ),
        "abandoned TTL-60 candidate must not freeze scrapes at the prior count"
    );

    plugin.commit_background_tasks();
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 60);
    assert_eq!(registry.stale_entry_ttl_secs_for_test(), 7200);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 60_000);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 2500);
    assert_eq!(
        registry.namespace_label_fragment(),
        ",namespace=\"other-ns\""
    );
}

#[test]
#[serial(prometheus_global_registry)]
fn test_validate_plugin_config_does_not_publish_registry_tunables() {
    let registry = global_registry();
    let snapshot = snapshot_global_registry_policy();
    registry.configure(0, 3600, 0, 10_000, "ferrum");

    validate_plugin_config(
        "prometheus_metrics",
        &json!({
            "render_cache_ttl_seconds": 60,
            "cache_invalidation_min_age_ms": 60_000,
            "mesh_series_budget_per_family": 4321
        }),
    )
    .expect("Admin/CP validation must accept a well-formed candidate");
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 0);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 0);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 10_000);

    restore_global_registry_policy(&snapshot);
}

fn prometheus_gateway_config(plugin_configs: Vec<PluginConfig>) -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies: vec![super::plugin_utils::make_proxy("p1", "/api", vec![])],
        consumers: vec![],
        plugin_configs,
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

struct RegistryPolicySnapshot {
    render_cache_ttl_secs: u64,
    stale_entry_ttl_secs: u64,
    cache_invalidation_min_age_ms: u64,
    mesh_series_budget_per_family: usize,
    namespace: String,
}

fn snapshot_global_registry_policy() -> RegistryPolicySnapshot {
    let registry = global_registry();
    RegistryPolicySnapshot {
        render_cache_ttl_secs: registry.render_cache_ttl_secs_for_test(),
        stale_entry_ttl_secs: registry.stale_entry_ttl_secs_for_test(),
        cache_invalidation_min_age_ms: registry.cache_invalidation_min_age_ms_for_test(),
        mesh_series_budget_per_family: registry.mesh_series_budget_per_family_for_test(),
        namespace: namespace_from_label_fragment(&registry.namespace_label_fragment()),
    }
}

fn restore_global_registry_policy(snapshot: &RegistryPolicySnapshot) {
    global_registry().configure(
        snapshot.render_cache_ttl_secs,
        snapshot.stale_entry_ttl_secs,
        snapshot.cache_invalidation_min_age_ms,
        snapshot.mesh_series_budget_per_family,
        &snapshot.namespace,
    );
}

fn namespace_from_label_fragment(fragment: &str) -> String {
    fragment
        .strip_prefix(",namespace=\"")
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or("")
        .to_string()
}

fn prometheus_plugin_config(ttl_secs: u64, min_age_ms: u64, budget: u64) -> PluginConfig {
    super::plugin_utils::make_plugin_config_with_json(
        "prom",
        "prometheus_metrics",
        json!({
            "render_cache_ttl_seconds": ttl_secs,
            "cache_invalidation_min_age_ms": min_age_ms,
            "mesh_series_budget_per_family": budget
        }),
        PluginScope::Global,
        None,
    )
}

fn invalid_key_auth_plugin_config() -> PluginConfig {
    super::plugin_utils::make_plugin_config_with_json(
        "invalid-auth",
        "key_auth",
        json!({"unknown_key": 1}),
        PluginScope::Global,
        None,
    )
}

#[test]
#[serial(prometheus_global_registry)]
fn test_rejected_plugin_cache_rebuild_leaves_registry_policy_untouched() {
    let registry = global_registry();
    let snapshot = snapshot_global_registry_policy();
    registry.configure(0, 3600, 0, 10_000, "ferrum");

    let valid = prometheus_gateway_config(vec![prometheus_plugin_config(0, 0, 10_000)]);
    let cache = PluginCache::new(&valid).expect("initial prometheus_metrics cache");
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 0);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 0);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 10_000);

    let mut rejected = valid.clone();
    rejected.plugin_configs = vec![
        prometheus_plugin_config(60, 60_000, 2500),
        invalid_key_auth_plugin_config(),
    ];
    rejected.plugin_configs[0].updated_at = UtcTimestamp::now();
    let err = cache
        .rebuild(&rejected)
        .err()
        .unwrap_or_else(|| panic!("FailClosed sibling must reject the generation"));
    assert!(
        err.contains("key_auth"),
        "rejected rebuild must name the FailClosed sibling: {err}"
    );
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 0);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 0);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 10_000);
    assert_eq!(registry.namespace_label_fragment(), ",namespace=\"ferrum\"");

    let accepted = prometheus_gateway_config(vec![prometheus_plugin_config(60, 500, 2500)]);
    cache
        .rebuild(&accepted)
        .expect("accepted reload must still publish new tunables");
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 60);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 500);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 2500);

    restore_global_registry_policy(&snapshot);
}

#[test]
#[serial(prometheus_global_registry)]
fn test_rejected_plugin_cache_delta_leaves_registry_policy_untouched() {
    let registry = global_registry();
    let snapshot = snapshot_global_registry_policy();
    registry.configure(0, 3600, 0, 10_000, "ferrum");

    let valid = prometheus_gateway_config(vec![prometheus_plugin_config(0, 0, 10_000)]);
    let cache = PluginCache::new(&valid).expect("initial prometheus_metrics cache");

    let mut rejected = valid.clone();
    rejected.plugin_configs = vec![
        prometheus_plugin_config(60, 60_000, 2500),
        invalid_key_auth_plugin_config(),
    ];
    rejected.plugin_configs[0].updated_at = UtcTimestamp::now();
    let delta = ConfigDelta::compute(&valid, &rejected);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&valid, &rejected);
    let err = cache
        .apply_delta(
            &rejected,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .err()
        .unwrap_or_else(|| panic!("incremental reload must reject the FailClosed sibling"));
    assert!(
        err.contains("key_auth"),
        "rejected delta must name the FailClosed sibling: {err}"
    );
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 0);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 0);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 10_000);

    let accepted = prometheus_gateway_config(vec![prometheus_plugin_config(30, 500, 2500)]);
    let accepted_delta = ConfigDelta::compute(&valid, &accepted);
    let accepted_ids = accepted_delta.proxy_ids_needing_plugin_rebuild(&valid, &accepted);
    cache
        .apply_delta(
            &accepted,
            &accepted_ids,
            &accepted_delta.removed_proxy_ids,
            accepted_delta.global_plugin_configs_changed,
        )
        .expect("accepted incremental reload must publish new tunables");
    assert_eq!(registry.render_cache_ttl_secs_for_test(), 30);
    assert_eq!(registry.cache_invalidation_min_age_ms_for_test(), 500);
    assert_eq!(registry.mesh_series_budget_per_family_for_test(), 2500);

    restore_global_registry_policy(&snapshot);
}

#[test]
fn prometheus_metrics_parity_lists_implemented_observation_hooks() {
    const SRC: &str = include_str!("../../../src/plugins/prometheus_metrics.rs");
    const EXECUTION_ORDER: &str = include_str!("../../../docs/plugin_execution_order.md");

    for hook in [
        "async fn on_request_received",
        "async fn on_stream_connect",
        "async fn on_stream_disconnect",
        "async fn on_ws_disconnect",
        "async fn log(",
    ] {
        assert!(
            SRC.contains(hook),
            "prometheus_metrics.rs must implement {hook}"
        );
    }

    let meta =
        builtin_plugin_parity_meta("prometheus_metrics").expect("prometheus_metrics parity meta");
    for phase in [
        "on_request_received",
        "on_stream_connect",
        "log",
        "on_stream_disconnect",
        "on_ws_disconnect",
    ] {
        assert!(
            meta.active_phases.split(", ").any(|listed| listed == phase),
            "parity meta omitted implemented observation hook {phase}: {}",
            meta.active_phases
        );
    }

    let complete_row = EXECUTION_ORDER
        .lines()
        .find(|line| line.contains("| `prometheus_metrics` | 9300 |"))
        .expect("complete-order prometheus_metrics row");
    for phase in [
        "on_request_received",
        "on_stream_connect",
        "log",
        "on_stream_disconnect",
        "on_ws_disconnect",
    ] {
        assert!(
            complete_row.contains(phase),
            "complete-order row omitted {phase}: {complete_row}"
        );
    }

    let stream_section = EXECUTION_ORDER
        .split("| Plugin | `on_stream_connect` | `on_stream_disconnect` | Behavior |")
        .nth(1)
        .expect("stream-hook table");
    let stream_row = stream_section
        .lines()
        .find(|line| line.contains("`prometheus_metrics`"))
        .expect("stream-hook prometheus_metrics row");
    let cols: Vec<_> = stream_row
        .trim()
        .trim_matches('|')
        .split('|')
        .map(str::trim)
        .collect();
    assert!(
        cols.len() >= 3,
        "stream-hook row must have connect/disconnect columns: {stream_row}"
    );
    assert_eq!(
        cols[1], "✓",
        "stream-hook table must mark on_stream_connect: {stream_row}"
    );
    assert_eq!(
        cols[2], "✓",
        "stream-hook table must keep on_stream_disconnect: {stream_row}"
    );
}

// ── Production-launch review fixes (prometheus_metrics SOL-2/3/4, M1/M2/M4/M6) ──

fn scraped_request_count(body: &str, proxy_id: &str) -> u64 {
    let prefix = format!("ferrum_requests_total{{proxy_id=\"{proxy_id}\",");
    body.lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("missing ferrum_requests_total for {proxy_id} in:\n{body}"))
}

fn sample_value(body: &str, prefix: &str) -> Option<u64> {
    body.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|value| value.parse().ok())
}

/// SOL-3 / M1: an established series updates under a shared read guard, so a
/// recorder is never serialized behind another holder of the same series.
/// With the former `entry()` (exclusive write lock) update path this recorder
/// blocks until the guards drop and the bounded wait below fails.
#[test]
fn established_series_updates_do_not_wait_behind_a_shared_read_guard() {
    let registry = Arc::new(MetricsRegistry::new());
    let summary = make_summary("hot-route", "GET", 200, 12.0, 8.0);
    registry.record(&summary);

    let key = CounterKey {
        proxy_id: Arc::from("hot-route"),
        method: "GET",
        status_code: 200,
        grpc_status: None,
        error_class: None,
    };
    let counter_guard = registry
        .request_counter
        .get(&key)
        .expect("established request series");
    let histogram_guard = registry
        .request_duration_buckets
        .get("hot-route")
        .expect("established request-duration series");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let recorder = {
        let registry = Arc::clone(&registry);
        let summary = summary.clone();
        std::thread::spawn(move || {
            registry.record(&summary);
            let _ = done_tx.send(());
        })
    };
    let completed = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .is_ok();
    drop(histogram_guard);
    drop(counter_guard);
    recorder.join().expect("recorder thread");

    assert!(
        completed,
        "recording an established series must not wait for an exclusive shard lock"
    );
    assert_eq!(
        registry
            .request_counter
            .get(&key)
            .expect("request series")
            .value
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        registry
            .request_duration_buckets
            .get("hot-route")
            .expect("request-duration series")
            .count
            .load(Ordering::Relaxed),
        2
    );
}

/// SOL-2 / M3: concurrent cache misses coalesce onto one serialized rebuild,
/// so a slower renderer can never publish an older snapshot over a newer one.
/// Every scrape must serve a value at least as large as any scrape that
/// completed before it started; a decrease would read as a counter reset.
#[test]
fn concurrent_scrapes_never_observe_a_cached_counter_decrease() {
    const THREADS: u64 = 8;
    const ITERATIONS: u64 = 150;

    let registry = Arc::new(MetricsRegistry::new());
    // A long TTL with immediate invalidation: every record invalidates the
    // cache, so the following scrapes race to rebuild and publish it.
    registry.configure(60, 3600, 0, 10_000, "");
    let summary = make_summary("scrape-race", "GET", 200, 1.0, 1.0);
    registry.record(&summary);

    let highest_served = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let scrapers: Vec<_> = (0..THREADS)
        .map(|_| {
            let registry = Arc::clone(&registry);
            let highest_served = Arc::clone(&highest_served);
            let summary = summary.clone();
            std::thread::spawn(move || {
                for _ in 0..ITERATIONS {
                    registry.record(&summary);
                    let floor = highest_served.load(Ordering::SeqCst);
                    let served = scraped_request_count(&registry.render(), "scrape-race");
                    assert!(
                        served >= floor,
                        "a scrape served {served} after an earlier completed scrape served {floor}"
                    );
                    highest_served.fetch_max(served, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for scraper in scrapers {
        scraper.join().expect("scrape thread");
    }

    assert_eq!(
        scraped_request_count(&registry.render_uncached(), "scrape-race"),
        1 + THREADS * ITERATIONS
    );
}

/// M2: histogram storage is non-cumulative (one bucket slot per observation)
/// and the cumulative `le` series is the prefix sum at render. Concurrent
/// observations must still produce exact, monotonic cumulative buckets.
#[test]
fn concurrent_histogram_observations_keep_exact_cumulative_buckets() {
    const THREADS: u64 = 8;
    const PER_THREAD: u64 = 500;
    // le=5, le=250, le=300000 (last finite default bound), and +Inf only.
    const VALUES: [f64; 4] = [3.0, 150.0, 200_000.0, 900_000.0];

    let registry = Arc::new(MetricsRegistry::new());
    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            let registry = Arc::clone(&registry);
            std::thread::spawn(move || {
                for n in 0..PER_THREAD {
                    let value = VALUES[(n % 4) as usize];
                    registry.record(&make_summary("hist-race", "GET", 200, value, -1.0));
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("observer thread");
    }

    let per_value = THREADS * PER_THREAD / 4;
    {
        let hist = registry
            .request_duration_buckets
            .get("hist-race")
            .expect("request-duration series");
        assert_eq!(hist.count.load(Ordering::Relaxed), 4 * per_value);
        assert_eq!(hist.cumulative_count(0), per_value); // le=5
        assert_eq!(hist.cumulative_count(4), per_value); // le=100
        assert_eq!(hist.cumulative_count(5), 2 * per_value); // le=250
        assert_eq!(hist.cumulative_count(13), 2 * per_value); // le=120000
        assert_eq!(hist.cumulative_count(14), 3 * per_value); // le=300000
        let cumulative: Vec<u64> = hist.cumulative_buckets().map(|(_, count)| count).collect();
        assert!(
            cumulative.windows(2).all(|pair| pair[0] <= pair[1]),
            "cumulative buckets must be monotonic: {cumulative:?}"
        );
        let sum = f64::from_bits(hist.sum.load(Ordering::Relaxed));
        let expected_sum = per_value as f64 * VALUES.iter().sum::<f64>();
        assert!(
            (sum - expected_sum).abs() < 0.5,
            "sum {sum} != {expected_sum}"
        );
    }

    let output = registry.render_uncached();
    for (le, expected) in [
        ("5", per_value),
        ("250", 2 * per_value),
        ("300000", 3 * per_value),
        ("+Inf", 4 * per_value),
    ] {
        let prefix =
            format!("ferrum_request_duration_ms_bucket{{proxy_id=\"hist-race\",le=\"{le}\"}}");
        assert_eq!(
            sample_value(&output, &prefix),
            Some(expected),
            "bucket le={le} in:\n{output}"
        );
    }
    assert_eq!(
        sample_value(
            &output,
            "ferrum_request_duration_ms_count{proxy_id=\"hist-race\"}"
        ),
        Some(4 * per_value)
    );
}

/// SOL-4: the default duration layouts extend past the former 10 s ceiling, so
/// long requests and long-lived sessions resolve to a finite bucket instead of
/// saturating `histogram_quantile` at `+Inf`.
#[test]
fn long_requests_and_sessions_land_in_finite_default_buckets() {
    let registry = MetricsRegistry::new();
    registry.record(&make_summary("long-ai", "POST", 200, 90_000.0, 89_000.0));

    let mut stream = make_stream_summary("long-stream", "tcp");
    stream.duration_ms = 600_000.0;
    registry.record_stream(&stream);

    let mut ws = make_ws_summary("long-ws");
    ws.duration_ms = 1_200_000.0;
    registry.record_ws_session(&ws);

    let output = registry.render_uncached();
    assert_eq!(
        sample_value(
            &output,
            "ferrum_request_duration_ms_bucket{proxy_id=\"long-ai\",le=\"60000\"}"
        ),
        Some(0)
    );
    assert_eq!(
        sample_value(
            &output,
            "ferrum_request_duration_ms_bucket{proxy_id=\"long-ai\",le=\"120000\"}"
        ),
        Some(1),
        "a 90 s request must land in a finite bucket:\n{output}"
    );
    assert_eq!(
        sample_value(
            &output,
            "ferrum_stream_duration_ms_bucket{proxy_id=\"long-stream\",le=\"300000\"}"
        ),
        Some(0)
    );
    assert_eq!(
        sample_value(
            &output,
            "ferrum_stream_duration_ms_bucket{proxy_id=\"long-stream\",le=\"900000\"}"
        ),
        Some(1),
        "a 10 min stream must land in a finite bucket:\n{output}"
    );
    let ws_bucket = |le: &str| {
        output
            .lines()
            .find(|line| {
                line.starts_with("ferrum_websocket_session_duration_ms_bucket{proxy_id=\"long-ws\"")
                    && line.contains(&format!(",le=\"{le}\""))
            })
            .and_then(|line| line.rsplit(' ').next())
            .and_then(|value| value.parse::<u64>().ok())
    };
    assert_eq!(ws_bucket("900000"), Some(0));
    assert_eq!(
        ws_bucket("1800000"),
        Some(1),
        "a 20 min WebSocket session must land in a finite bucket:\n{output}"
    );
}

/// SOL-4: bucket layouts are validated at construction (shared admission).
#[test]
fn duration_bucket_config_is_validated() {
    let max_bounds: Vec<u64> = (1..=64).map(|n| n * 10).collect();
    let too_many_bounds: Vec<u64> = (1..=65).map(|n| n * 10).collect();
    for config in [
        json!({"request_duration_buckets_ms": [1]}),
        json!({"request_duration_buckets_ms": [0.5, 1, 2.5, 30000, 600000]}),
        json!({"session_duration_buckets_ms": [1000, 60000, 3600000, 86400000]}),
        json!({ "request_duration_buckets_ms": max_bounds }),
    ] {
        PrometheusMetrics::new(&config, "ferrum")
            .unwrap_or_else(|err| panic!("constructor must accept {config}: {err}"));
        validate_plugin_config("prometheus_metrics", &config)
            .unwrap_or_else(|err| panic!("shared admission must accept {config}: {err}"));
    }

    for (config, needle) in [
        (
            json!({"request_duration_buckets_ms": []}),
            "between 1 and 64",
        ),
        (
            json!({ "request_duration_buckets_ms": too_many_bounds }),
            "between 1 and 64",
        ),
        (
            json!({"request_duration_buckets_ms": 100}),
            "must be an array",
        ),
        (
            json!({"request_duration_buckets_ms": null}),
            "must be an array",
        ),
        (
            json!({"request_duration_buckets_ms": ["100"]}),
            "must be a number",
        ),
        (
            json!({"request_duration_buckets_ms": [0]}),
            "greater than 0",
        ),
        (
            json!({"session_duration_buckets_ms": [-5]}),
            "greater than 0",
        ),
        (
            json!({"request_duration_buckets_ms": [10, 10]}),
            "strictly increasing",
        ),
        (
            json!({"session_duration_buckets_ms": [100, 50]}),
            "strictly increasing",
        ),
    ] {
        let err = PrometheusMetrics::new(&config, "ferrum")
            .err()
            .unwrap_or_else(|| panic!("constructor must reject {config}"));
        assert!(err.contains(needle), "{config}: unexpected error {err}");
        assert!(
            validate_plugin_config("prometheus_metrics", &config).is_err(),
            "shared admission must reject {config}"
        );
    }
}

/// SOL-4: a configured layout is published only on commit, applies to every
/// family it governs, and retires series recorded under the superseded layout
/// (including their mesh series-budget reservation) so no family ever exposes
/// two `le` layouts. Re-committing an identical layout keeps every series.
#[test]
fn custom_duration_buckets_publish_on_commit_and_retire_superseded_series() {
    let registry = Arc::new(MetricsRegistry::new());
    let mut mesh = make_summary("layout-proxy", "GET", 200, 50.0, 40.0);
    mesh.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.source.namespace".to_string(), "default".to_string()),
        (
            "mesh.source.principal".to_string(),
            "spiffe://cluster.local/ns/default/sa/frontend".to_string(),
        ),
        ("mesh.source.app".to_string(), "frontend".to_string()),
        ("mesh.source.service".to_string(), "frontend".to_string()),
        (
            "mesh.destination.workload".to_string(),
            "payments".to_string(),
        ),
        (
            "mesh.destination.namespace".to_string(),
            "default".to_string(),
        ),
        (
            "mesh.destination.service".to_string(),
            "payments".to_string(),
        ),
        ("mesh.request_protocol".to_string(), "http".to_string()),
        (
            "mesh.connection_security_policy".to_string(),
            "mutual_tls".to_string(),
        ),
    ]);
    registry.record(&mesh);
    registry.record_ws_session(&make_ws_summary("layout-ws"));
    assert_eq!(
        registry.mesh_series_live_for_test("REQUEST_DURATION"),
        Some(1)
    );

    let plugin = PrometheusMetrics::new_with_registry_for_test(
        &json!({"request_duration_buckets_ms": [100, 1000]}),
        "ferrum",
        Arc::clone(&registry),
    )
    .expect("valid bucket layout");
    assert_eq!(
        registry.request_duration_buckets_ms_for_test(),
        ferrum_edge::plugins::prometheus_metrics::DEFAULT_REQUEST_DURATION_BUCKETS_MS.to_vec(),
        "construction must not publish the candidate layout"
    );

    plugin.commit_background_tasks();
    assert_eq!(
        registry.request_duration_buckets_ms_for_test(),
        vec![100.0, 1000.0]
    );
    assert_eq!(
        registry.session_duration_buckets_ms_for_test(),
        ferrum_edge::plugins::prometheus_metrics::DEFAULT_SESSION_DURATION_BUCKETS_MS.to_vec(),
        "an unchanged session layout must be left alone"
    );
    assert!(registry.request_duration_buckets.is_empty());
    assert!(registry.backend_duration_buckets.is_empty());
    assert!(registry.gateway_overhead_buckets.is_empty());
    assert!(registry.mesh_request_duration_buckets.is_empty());
    assert_eq!(
        registry.mesh_series_live_for_test("REQUEST_DURATION"),
        Some(0),
        "retired mesh series must release their budget reservation"
    );
    assert_eq!(
        registry.ws_session_duration_buckets.len(),
        1,
        "session-layout series are untouched by a request-layout change"
    );
    assert_eq!(
        registry.request_counter.len(),
        1,
        "counters are not reset by a layout change"
    );

    registry.record(&mesh);
    plugin.commit_background_tasks();
    assert_eq!(
        registry
            .request_duration_buckets
            .get("layout-proxy")
            .expect("re-recorded series")
            .count
            .load(Ordering::Relaxed),
        1,
        "re-committing an identical layout must keep existing series"
    );
    assert_eq!(
        registry.mesh_series_live_for_test("REQUEST_DURATION"),
        Some(1)
    );

    let output = registry.render_uncached();
    assert_eq!(
        sample_value(
            &output,
            "ferrum_request_duration_ms_bucket{proxy_id=\"layout-proxy\",le=\"100\",namespace=\"ferrum\"}"
        ),
        Some(1),
        "{output}"
    );
    assert!(
        !output.contains("ferrum_request_duration_ms_bucket{proxy_id=\"layout-proxy\",le=\"5\""),
        "superseded default buckets must not be rendered:\n{output}"
    );
    let mesh_buckets: Vec<&str> = output
        .lines()
        .filter(|line| line.starts_with("ferrum_mesh_request_duration_ms_bucket{"))
        .collect();
    assert_eq!(
        mesh_buckets.len(),
        3,
        "mesh duration uses the request layout (2 finite + +Inf): {mesh_buckets:?}"
    );
}

/// M4: HTTP-family body bandwidth is exported per proxy for ordinary
/// (non-mesh) traffic; mirror summaries stay excluded.
#[test]
fn http_body_byte_counters_accumulate_per_proxy() {
    let registry = MetricsRegistry::new();
    let mut summary = make_summary("bandwidth", "POST", 200, 10.0, 8.0);
    summary.bytes_sent = 100;
    summary.bytes_received = 2048;
    registry.record(&summary);
    registry.record(&summary);

    let mut mirror = summary.clone();
    mirror.mirror = true;
    registry.record(&mirror);

    let output = registry.render_uncached();
    assert!(output.contains("# TYPE ferrum_request_body_bytes_total counter"));
    assert!(output.contains("# TYPE ferrum_response_body_bytes_total counter"));
    assert_eq!(
        sample_value(
            &output,
            "ferrum_request_body_bytes_total{proxy_id=\"bandwidth\"}"
        ),
        Some(200),
        "{output}"
    );
    assert_eq!(
        sample_value(
            &output,
            "ferrum_response_body_bytes_total{proxy_id=\"bandwidth\"}"
        ),
        Some(4096),
        "{output}"
    );

    registry.evict_stale(0);
    assert!(registry.request_body_bytes_counter.is_empty());
    assert!(registry.response_body_bytes_counter.is_empty());
}

/// M6: requests refused before routing never reach a plugin, so they are
/// counted on a fixed-cardinality family keyed by closed reason and status.
#[test]
fn unmatched_requests_are_counted_by_closed_reason_and_status() {
    use ferrum_edge::diagnostic_ref::{MESH_REGISTRY_ONLY_PHASE, ROUTE_NOT_FOUND_PHASE};
    use ferrum_edge::plugins::prometheus_metrics::UnmatchedRequestKey;

    let registry = MetricsRegistry::new();
    assert!(
        !registry
            .render_uncached()
            .contains("ferrum_unmatched_requests_total"),
        "the family is emitted only once a route miss occurred"
    );
    registry.configure(5, 3600, 0, 10_000, "edge");
    registry.record_unmatched_request(ROUTE_NOT_FOUND_PHASE, 404);
    registry.record_unmatched_request(ROUTE_NOT_FOUND_PHASE, 404);
    registry.record_unmatched_request(MESH_REGISTRY_ONLY_PHASE, 502);
    registry.record_unmatched_request("not-a-routing-phase", 700);

    assert_eq!(registry.unmatched_request_counter.len(), 3);
    assert!(
        registry
            .unmatched_request_counter
            .contains_key(&UnmatchedRequestKey {
                reason: "other",
                status_code: 0,
            }),
        "unknown phases and out-of-range statuses collapse to fixed buckets"
    );

    let output = registry.render_uncached();
    assert!(output.contains("# TYPE ferrum_unmatched_requests_total counter"));
    assert_eq!(
        sample_value(
            &output,
            "ferrum_unmatched_requests_total{reason=\"route_not_found\",status_code=\"404\",namespace=\"edge\"}"
        ),
        Some(2),
        "{output}"
    );
    assert_eq!(
        sample_value(
            &output,
            "ferrum_unmatched_requests_total{reason=\"mesh_registry_only\",status_code=\"502\",namespace=\"edge\"}"
        ),
        Some(1),
        "{output}"
    );
    assert!(
        !output.contains("ferrum_requests_total{proxy_id="),
        "pre-routing rejections must not synthesize per-proxy request series"
    );
}

/// M6: every HTTP-family route miss goes through the shared
/// `diagnostic_ref::record_route_miss` funnel, which counts the rejection
/// before (and independently of) the diagnostic-reference gate.
#[test]
fn route_miss_funnel_counts_unmatched_requests_on_every_listener() {
    const DIAGNOSTIC_REF_SRC: &str = include_str!("../../../src/diagnostic_ref.rs");
    const PROXY_SRC: &str = include_str!("../../../src/proxy/mod.rs");
    const H3_SRC: &str = include_str!("../../../src/http3/server.rs");

    let start = DIAGNOSTIC_REF_SRC
        .find("pub(crate) fn record_route_miss(")
        .expect("record_route_miss funnel");
    let body = &DIAGNOSTIC_REF_SRC[start..];
    let body = &body[..body.find("\n}\n").expect("funnel body end")];
    let counted = body
        .find(".record_unmatched_request(phase, status)")
        .expect("route-miss funnel must count ferrum_unmatched_requests_total");
    let gated = body
        .find("unrouted_rejection_slot(slot)")
        .expect("diagnostic gate");
    assert!(
        counted < gated,
        "the Prometheus count must not depend on diagnostic references being enabled"
    );

    assert!(
        PROXY_SRC
            .matches("crate::diagnostic_ref::record_route_miss(")
            .count()
            >= 2,
        "H1/H2 route-not-found and REGISTRY_ONLY misses must use the shared funnel"
    );
    assert!(
        H3_SRC.contains("crate::diagnostic_ref::record_route_miss("),
        "H3 route misses must use the shared funnel"
    );
}

/// M1 / PR6827-SOL-2: a fresh request context is marked observed through a
/// typed bit; the hook inserts nothing into the metadata map (no owned marker
/// key per request), and the gRPC message scanners read that bit.
#[tokio::test]
async fn request_observation_is_a_typed_flag_without_metadata_insertion() {
    let plugin = PrometheusMetrics::new_with_registry_for_test(
        &json!({}),
        "ferrum",
        Arc::new(MetricsRegistry::new()),
    )
    .expect("default config");

    let mut ctx = RequestContext::new("10.0.0.2".to_string(), "POST".to_string(), "/".to_string());
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    let metadata_before = ctx.metadata.clone();
    assert!(!ctx.prometheus_metrics_observed());
    assert!(!prometheus_helpers::request_observes_grpc_messages(&ctx));

    plugin.on_request_received(&mut ctx).await;
    assert!(ctx.prometheus_metrics_observed());
    assert_eq!(
        ctx.metadata, metadata_before,
        "the request hook must not insert an owned marker into metadata"
    );
    assert!(
        !ctx.metadata
            .contains_key(prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA)
    );
    assert!(prometheus_helpers::request_observes_grpc_messages(&ctx));

    // A metadata marker written by anything else no longer enables scanners
    // for an unobserved request.
    let mut forged =
        RequestContext::new("10.0.0.2".to_string(), "POST".to_string(), "/".to_string());
    forged
        .metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    forged.metadata.insert(
        prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA.to_string(),
        "1".to_string(),
    );
    assert!(!prometheus_helpers::request_observes_grpc_messages(&forged));
}

fn mesh_layout_summary(proxy_id: &str) -> TransactionSummary {
    let mut summary = make_summary(proxy_id, "GET", 200, 50.0, 40.0);
    summary.metadata = ferrum_edge::plugins::MetadataMap::from_iter([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.source.namespace".to_string(), "default".to_string()),
        (
            "mesh.source.principal".to_string(),
            "spiffe://cluster.local/ns/default/sa/frontend".to_string(),
        ),
        ("mesh.source.app".to_string(), "frontend".to_string()),
        ("mesh.source.service".to_string(), "frontend".to_string()),
        (
            "mesh.destination.workload".to_string(),
            "payments".to_string(),
        ),
        (
            "mesh.destination.namespace".to_string(),
            "default".to_string(),
        ),
        (
            "mesh.destination.service".to_string(),
            "payments".to_string(),
        ),
        ("mesh.request_protocol".to_string(), "http".to_string()),
        (
            "mesh.connection_security_policy".to_string(),
            "mutual_tls".to_string(),
        ),
    ]);
    summary
}

/// PR6827-SOL-1: a recorder that captured the request layout before a reload
/// (late recorder) must neither replace a current-layout histogram with the
/// retired layout (losing its observations) nor create a retired-layout series
/// after the retirement sweep. Covers the HTTP and mesh duration families.
#[test]
fn late_recorder_cannot_restore_a_retired_request_layout() {
    const NEW_LAYOUT: [f64; 2] = [100.0, 1000.0];
    let registry = MetricsRegistry::new();
    let summary = mesh_layout_summary("late-http");

    // Recorder A captures the default layout, then is "descheduled".
    let stale = registry.duration_layout_snapshot_for_test();
    // A committed reload publishes the new layout and sweeps the maps.
    registry.configure_duration_buckets(
        &NEW_LAYOUT,
        ferrum_edge::plugins::prometheus_metrics::DEFAULT_SESSION_DURATION_BUCKETS_MS,
    );
    // Recorder B records under the new layout.
    registry.record(&summary);
    // A resumes with its stale capture: same series, then a never-seen proxy.
    registry.record_with_layout_snapshot_for_test(&summary, &stale);
    registry.record_with_layout_snapshot_for_test(&mesh_layout_summary("late-fresh"), &stale);

    for (family, map) in [
        ("request", &registry.request_duration_buckets),
        ("backend", &registry.backend_duration_buckets),
        ("overhead", &registry.gateway_overhead_buckets),
    ] {
        let established = map.get("late-http").expect("established series");
        assert_eq!(
            &*established.boundaries,
            &NEW_LAYOUT[..],
            "{family}: a late recorder must not swap in the retired layout"
        );
        assert_eq!(
            established.count.load(Ordering::Relaxed),
            2,
            "{family}: the current-layout series must keep B's observation"
        );
        drop(established);
        let fresh = map.get("late-fresh").expect("fresh series");
        assert_eq!(
            &*fresh.boundaries,
            &NEW_LAYOUT[..],
            "{family}: a late recorder must not create a retired-layout series"
        );
    }

    assert_eq!(registry.mesh_request_duration_buckets.len(), 1);
    {
        let mesh = registry
            .mesh_request_duration_buckets
            .iter()
            .next()
            .expect("mesh duration series");
        assert_eq!(&*mesh.value().boundaries, &NEW_LAYOUT[..]);
        assert_eq!(mesh.value().count.load(Ordering::Relaxed), 3);
    }
    assert_eq!(
        registry.mesh_series_live_for_test("REQUEST_DURATION"),
        Some(1)
    );

    let output = registry.render_uncached();
    for family in [
        "ferrum_request_duration_ms_bucket",
        "ferrum_backend_duration_ms_bucket",
        "ferrum_edge_overhead_ms_bucket",
        "ferrum_mesh_request_duration_ms_bucket",
    ] {
        assert!(
            !output
                .lines()
                .any(|line| line.starts_with(family) && line.contains("le=\"5\"")),
            "{family} must expose only the published layout:\n{output}"
        );
    }
}

/// PR6827-SOL-1: the same late-recorder fence for the session layout
/// (`ferrum_stream_duration_ms` and `ferrum_websocket_session_duration_ms`).
#[test]
fn late_recorder_cannot_restore_a_retired_session_layout() {
    const NEW_LAYOUT: [f64; 2] = [1000.0, 60000.0];
    let registry = MetricsRegistry::new();
    let stream = make_stream_summary("late-stream", "tcp");
    let ws = make_ws_summary("late-ws");

    let stale = registry.duration_layout_snapshot_for_test();
    registry.configure_duration_buckets(
        ferrum_edge::plugins::prometheus_metrics::DEFAULT_REQUEST_DURATION_BUCKETS_MS,
        &NEW_LAYOUT,
    );
    registry.record_stream(&stream);
    registry.record_ws_session(&ws);
    registry.record_stream_with_layout_snapshot_for_test(&stream, &stale);
    registry.record_ws_session_with_layout_snapshot_for_test(&ws, &stale);
    registry.record_stream_with_layout_snapshot_for_test(
        &make_stream_summary("late-stream-fresh", "tcp"),
        &stale,
    );
    registry
        .record_ws_session_with_layout_snapshot_for_test(&make_ws_summary("late-ws-fresh"), &stale);

    for proxy in ["late-stream", "late-stream-fresh"] {
        let hist = registry
            .stream_duration_buckets
            .get(proxy)
            .expect("stream duration series");
        assert_eq!(&*hist.boundaries, &NEW_LAYOUT[..], "{proxy}");
    }
    assert_eq!(
        registry
            .stream_duration_buckets
            .get("late-stream")
            .expect("stream duration series")
            .count
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(registry.ws_session_duration_buckets.len(), 2);
    for entry in registry.ws_session_duration_buckets.iter() {
        assert_eq!(&*entry.value().boundaries, &NEW_LAYOUT[..]);
        let expected = if &*entry.key().proxy_id == "late-ws" {
            2
        } else {
            1
        };
        assert_eq!(entry.value().count.load(Ordering::Relaxed), expected);
    }
}

/// PR6827-SOL-1: configuration publication is fenced against an in-flight
/// cache rebuild, so a body rendered before a layout or namespace change can
/// never be published after that change's cache invalidation.
#[test]
fn configuration_publication_is_fenced_against_cache_rebuilds() {
    const SRC: &str = include_str!("../../../src/plugins/prometheus_metrics.rs");
    let body_of = |signature: &str| -> &str {
        let start = SRC.find(signature).unwrap_or_else(|| panic!("{signature}"));
        let rest = &SRC[start..];
        &rest[..rest.find("\n    }\n").expect("function end")]
    };
    for signature in [
        "pub fn configure_duration_buckets(",
        "pub fn configure(\n",
        "fn cacheable_body(&self)",
    ] {
        let body = body_of(signature);
        let fenced = body
            .find("self.lock_render_rebuild()")
            .unwrap_or_else(|| panic!("{signature} must take the render rebuild lock"));
        if let Some(invalidate) = body.find("self.render_cache.store(Arc::new(None))") {
            assert!(
                fenced < invalidate,
                "{signature} must invalidate the cache while holding the rebuild lock"
            );
        }
    }
}

/// A render miss walks every series under a lock, so `/metrics` must do it on
/// the blocking pool and not on an async worker shared with the data plane.
/// The document includes the process-wide JWKS families.
#[test]
#[serial(jwks_remote_global_cache)]
fn metrics_document_is_rendered_on_the_blocking_pool() {
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&started);
    // A current-thread runtime starts no thread other than a blocking one.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .on_thread_start(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })
        .build()
        .expect("runtime");
    let registry = Arc::new(MetricsRegistry::new());
    registry.record(&make_summary("off-worker", "GET", 200, 15.0, 10.0));

    let document = runtime
        .block_on(ferrum_edge::_test_support::render_metrics_off_worker_for_test(registry))
        .expect("render task");

    assert!(document.contains("proxy_id=\"off-worker\""), "{document}");
    assert_eq!(started.load(Ordering::SeqCst), 1);
}

/// The handler reaches the registry render only through the off-worker helper.
#[test]
fn metrics_handler_never_renders_inline() {
    const SRC: &str = include_str!("../../../src/admin/mod.rs");
    let helper = SRC
        .find("fn render_metrics_document(")
        .expect("render helper");
    assert_eq!(SRC.matches("registry.render()").count(), 1);
    assert!(SRC[helper..].contains("registry.render()"));
    assert_eq!(SRC.matches("render_metrics_document(").count(), 2);
    // Its one call is inside the blocking task, not before it.
    let off_worker = SRC
        .find("async fn render_metrics_off_worker(")
        .expect("off-worker helper");
    let (before, task) = SRC[off_worker..helper]
        .split_once("tokio::task::spawn_blocking(move || {")
        .expect("blocking task");
    assert!(!before.contains("render_metrics_document("));
    assert!(task.contains("render_metrics_document("));

    // The certificate gauges walk the TLS inventory, so they belong there too.
    let handler = SRC
        .find("if path == \"/metrics\" && method == Method::GET {")
        .expect("handler");
    let handler = &SRC[handler..];
    let handler = &handler[..handler.find("text/plain; version=0.0.4").expect("response")];
    assert!(handler.contains("render_metrics_off_worker("));
    assert!(!handler.contains("refresh_tls_certificate_inventory("));
    assert_eq!(
        SRC.matches("publish_tls_inventory_gauges(registry, source)")
            .count(),
        1
    );
}
