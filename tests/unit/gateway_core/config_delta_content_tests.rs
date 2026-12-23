//! Same-`updated_at` change detection, one serialized field at a time.
//!
//! Every comparison that decides "this row is unchanged" returns early when the
//! two rows are structurally equal. That shortcut is only sound while equality
//! covers every serialized field, so these tests change each serialized leaf of
//! a fully populated row under a reused timestamp and require it to be reported
//! (issue #4965, GHSA-2wrj-vq9m-75jg).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use ferrum_edge::_test_support::{
    projected_dr_dispatch_changed_upstreams_for_test,
    projected_route_proxy_content_changed_for_test,
};
use ferrum_edge::config::types::*;
use ferrum_edge::config_delta::ConfigDelta;
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};

const STAMP: &str = "2026-01-02T03:04:05Z";

/// Identity and timestamps have their own detection; everything else must be
/// covered by the content comparison.
const NOT_CONTENT: &[&str] = &["/id", "/namespace", "/created_at", "/updated_at"];

/// Alternatives for enum-valued leaves. A leaf only needs one candidate that
/// its type accepts, so unrelated spellings are harmless.
const ENUM_VALUES: &[&str] = &[
    "https", "udp", "multi", "stream", "strip", "global", "random", "tcp", "UPGRADE", "absent",
    "all", "grpc", "IPv6", "consul", "retain", "ambient", "DISABLE",
];

fn pointers(value: &Value, prefix: &str, out: &mut Vec<String>) {
    if !prefix.is_empty() {
        out.push(prefix.to_string());
    }
    let escape = |key: &str| key.replace('~', "~0").replace('/', "~1");
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                pointers(child, &format!("{prefix}/{}", escape(key)), out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                pointers(child, &format!("{prefix}/{index}"), out);
            }
        }
        _ => {}
    }
}

fn replacements(value: &Value) -> Vec<Value> {
    let mut out = vec![Value::Null];
    match value {
        Value::Bool(flag) => out.push(json!(!flag)),
        Value::Number(number) => match number.as_u64() {
            Some(number) => out.push(json!(number + 1)),
            None => out.push(json!(number.as_f64().unwrap() + 1.0)),
        },
        Value::String(text) => {
            out.push(json!(format!("{text}x")));
            out.extend(ENUM_VALUES.iter().map(|value| json!(value)));
        }
        Value::Array(items) => {
            out.push(json!([]));
            out.push(Value::Array(
                items.iter().chain(items.first()).cloned().collect(),
            ));
        }
        Value::Object(_) => out.push(json!({})),
        Value::Null => panic!("fixtures must populate every field"),
    }
    out
}

/// Apply every change to every leaf and container of `full`, and hand each
/// document that still deserializes to a different serialized row to `check`.
fn for_each_content_change<T>(full: &Value, mut check: impl FnMut(&str, T))
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    let parsed: T = serde_json::from_value(full.clone()).expect("fixture row");
    let original = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        &original, full,
        "the fixture must list every serialized field"
    );

    // `deny_unknown_fields` names every accepted field, so a field added to the
    // type without extending the fixture fails here.
    let Err(error) = serde_json::from_value::<T>(json!({"__unknown": 1})) else {
        panic!("unknown fields are refused");
    };
    let error = error.to_string();
    let (_, accepted) = error.split_once("expected one of ").expect("field list");
    let accepted: BTreeSet<&str> = accepted.split('`').skip(1).step_by(2).collect();
    let listed: BTreeSet<&str> = full
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(accepted, listed, "the fixture must populate every field");

    let mut paths = Vec::new();
    pointers(full, "", &mut paths);
    for path in paths {
        if NOT_CONTENT.contains(&path.as_str()) {
            continue;
        }
        let mut checked = 0;
        let current = full.pointer(&path).unwrap();
        for replacement in replacements(current) {
            let mut changed = full.clone();
            *changed.pointer_mut(&path).unwrap() = replacement;
            let Ok(row) = serde_json::from_value::<T>(changed) else {
                continue;
            };
            if serde_json::to_value(&row).unwrap() == original {
                continue;
            }
            checked += 1;
            check(&path, row);
        }
        // A container's own required members can refuse every replacement; its
        // leaves are visited separately.
        assert!(
            checked > 0 || current.is_object() || current.is_array(),
            "no accepted change was generated for {path}"
        );
    }
}

fn consumer_document() -> Value {
    json!({
        "labels": {"team": "payments"},
        "id": "c1",
        "username": "alice",
        "namespace": "ferrum",
        "custom_id": "crm-1",
        "credentials": {
            "keyauth": [{"key": "test-key-0123456789"}],
            "jwt": [{"secret": "test-secret-0123456789-0123456789"}]
        },
        "acl_groups": ["readers"],
        "created_at": STAMP,
        "updated_at": STAMP
    })
}

fn plugin_config_document() -> Value {
    json!({
        "labels": {"team": "payments"},
        "id": "pc1",
        "plugin_name": "rate_limiting",
        "namespace": "ferrum",
        "config": {"limit": 1.5, "burst": 7, "nested": {"on": true, "list": ["a"]}},
        "scope": "proxy",
        "proxy_id": "p1",
        "enabled": true,
        "priority_override": 10,
        "trigger": {"when": {"match": {"method": ["POST"]}}},
        "api_spec_id": "spec-1",
        "created_at": STAMP,
        "updated_at": STAMP
    })
}

// The two large fixtures are parsed: `json!` recurses past the crate limit.
fn proxy_document() -> Value {
    serde_json::from_str(
        r#"{
        "labels": {"team": "payments"},
        "id": "p1",
        "name": "orders",
        "namespace": "ferrum",
        "hosts": ["orders.example.test"],
        "listen_path": "/orders",
        "backend_scheme": "http",
        "backend_host": "backend.example.test",
        "backend_port": 8080,
        "backend_path": "/v1",
        "strip_listen_path": true,
        "preserve_host_header": false,
        "allow_path_parameters": false,
        "backend_connect_timeout_ms": 5000,
        "backend_read_timeout_ms": 30000,
        "backend_write_timeout_ms": 30000,
        "backend_tls_client_cert_path": "/tls/client.pem",
        "backend_tls_client_key_path": "/tls/client.key",
        "backend_tls_verify_server_cert": true,
        "backend_tls_server_ca_cert_path": "/tls/ca.pem",
        "dns_override": "127.0.0.1",
        "dns_cache_ttl_seconds": 30,
        "auth_mode": "single",
        "plugins": [{"plugin_config_id": "pc1"}],
        "pool_idle_timeout_seconds": 60,
        "pool_enable_http_keep_alive": true,
        "pool_enable_http2": true,
        "pool_tcp_keepalive_seconds": 60,
        "pool_http2_keep_alive_interval_seconds": 30,
        "pool_http2_keep_alive_timeout_seconds": 10,
        "pool_http2_initial_stream_window_size": 65535,
        "pool_http2_initial_connection_window_size": 65535,
        "pool_http2_adaptive_window": false,
        "pool_http2_max_frame_size": 16384,
        "pool_http2_max_concurrent_streams": 100,
        "pool_http3_connections_per_backend": 2,
        "upstream_id": "u1",
        "upstream_subset": "stable",
        "api_spec_id": "spec-1",
        "circuit_breaker": {
            "failure_threshold": 5,
            "success_threshold": 3,
            "timeout_seconds": 30,
            "failure_status_codes": [500],
            "half_open_max_requests": 1,
            "trip_on_connection_errors": true
        },
        "retry": {
            "max_retries": 2,
            "retryable_status_codes": [502],
            "retryable_methods": ["GET"],
            "backoff": {"exponential": {"base_ms": 100, "max_ms": 1000}},
            "retry_on_connect_failure": true
        },
        "response_body_mode": "buffer",
        "listen_port": 9000,
        "frontend_tls": false,
        "passthrough": false,
        "udp_idle_timeout_seconds": 60,
        "udp_max_response_amplification_factor": 2.5,
        "tcp_idle_timeout_seconds": 300,
        "stream_proxy_protocol": true,
        "backend_proxy_protocol": "v2",
        "stream_match": {"arms": [{
            "source_labels": {"app": "client"},
            "source_namespace": "apps",
            "source_subnets": ["10.0.0.0/8"],
            "destination_subnets": ["10.1.0.0/16"],
            "gateways": ["mesh"]
        }]},
        "websocket_idle_timeout_seconds": 300,
        "websocket_permessage_deflate": "passthrough",
        "allowed_methods": ["GET"],
        "allowed_ws_origins": ["https://app.example.test"],
        "created_at": "2026-01-02T03:04:05Z",
        "updated_at": "2026-01-02T03:04:05Z"
    }"#,
    )
    .expect("fixture document")
}

fn upstream_document() -> Value {
    let passive = json!({
        "unhealthy_status_codes": [500],
        "unhealthy_threshold": 3,
        "unhealthy_window_seconds": 30,
        "healthy_after_seconds": 30,
        "max_ejection_percent": 50,
        "min_health_percent": 20,
        "consecutive_error_mode": true,
        "consecutive_5xx_ejection_disabled": true,
        "consecutive_gateway_errors": 4,
        "consecutive_local_origin_failures": 5,
        "split_external_local_origin_errors": true
    });
    let locality = json!({
        "enabled": true,
        "distribute": [{"from": "us/a", "to": {"us/a": 80}}],
        "failover": [{"from": "us", "to": "eu"}],
        "failover_priority": ["topology.istio.io/network"]
    });
    let mut document: Value = serde_json::from_str(
        r#"{
        "labels": {"team": "payments"},
        "id": "u1",
        "name": "orders",
        "namespace": "ferrum",
        "targets": [{
            "host": "backend.example.test",
            "port": 8080,
            "weight": 10,
            "tags": {"zone": "a"},
            "locality": "us/a",
            "path": "/v1"
        }],
        "algorithm": "consistent_hashing",
        "hash_on": "cookie:session",
        "hash_on_cookie_config": {
            "path": "/",
            "ttl_seconds": 3600,
            "session_cookie": true,
            "domain": "example.test",
            "http_only": true,
            "secure": true,
            "same_site": "Lax"
        },
        "health_checks": {
            "active": {
                "http_path": "/health",
                "interval_seconds": 10,
                "timeout_ms": 5000,
                "healthy_threshold": 3,
                "unhealthy_threshold": 3,
                "healthy_status_codes": [200],
                "use_tls": false,
                "probe_type": "http",
                "udp_probe_payload": "ping",
                "grpc_service_name": "orders"
            },
            "passive": null
        },
        "service_discovery": {
            "provider": "kubernetes",
            "dns_sd": {"service_name": "_http._tcp.example.test", "poll_interval_seconds": 30},
            "kubernetes": {
                "address_type": "IPv4",
                "namespace": "default",
                "service_name": "orders",
                "port_name": "http",
                "label_selector": "app=orders",
                "poll_interval_seconds": 30
            },
            "consul": {
                "address": "http://consul.example.test:8500",
                "service_name": "orders",
                "datacenter": "dc1",
                "tag": "v1",
                "healthy_only": true,
                "token": "test-token",
                "poll_interval_seconds": 30
            },
            "mesh": {
                "service_name": "orders",
                "namespace": "apps",
                "port": 8080,
                "poll_interval_seconds": 30,
                "topology": "sidecar"
            },
            "default_weight": 1,
            "max_stale_seconds": 300,
            "stale_policy": "withdraw"
        },
        "subsets": [{
            "name": "stable",
            "labels": {"version": "v1"},
            "traffic_policy": {
                "load_balancer_algorithm": "round_robin",
                "hash_on": "ip",
                "connect_timeout_ms": 1000,
                "h2_upgrade_policy": "DEFAULT",
                "max_retries": 2,
                "http1_max_pending_requests": 10,
                "http_idle_timeout_ms": 1000,
                "http2_max_requests": 100,
                "h2_max_concurrent_streams": 100,
                "passive_health_check": null
            }
        }],
        "port_overrides": {"8080": {
            "connect_timeout_ms": 1000,
            "algorithm": "round_robin",
            "hash_on": "ip",
            "passive_health_check": null,
            "locality_lb_setting": null,
            "max_connections": 10,
            "tcp_keepalive": {"time_seconds": 60, "interval_seconds": 10, "probes": 3},
            "tcp_idle_timeout_seconds": 300,
            "http_idle_timeout_ms": 1000,
            "http2_max_requests": 100,
            "h2_max_concurrent_streams": 100,
            "tls": {
                "client_cert_path": "/tls/client.pem",
                "client_key_path": "/tls/client.key",
                "server_ca_cert_path": "/tls/ca.pem",
                "verify_server_cert": true,
                "sni": "orders.example.test",
                "san_allow_list": ["orders.example.test"]
            },
            "h2_upgrade_policy": "DEFAULT",
            "max_retries": 2,
            "http1_max_pending_requests": 10
        }},
        "source_locality": "us/a",
        "source_labels": {"app": "client"},
        "locality_lb_strict": true,
        "locality_lb_setting": null,
        "backend_tls_client_cert_path": "/tls/client.pem",
        "backend_tls_client_key_path": "/tls/client.key",
        "backend_tls_verify_server_cert": true,
        "backend_tls_server_ca_cert_path": "/tls/ca.pem",
        "backend_tls_sni": "orders.example.test",
        "backend_tls_san_allow_list": ["orders.example.test"],
        "api_spec_id": "spec-1",
        "created_at": "2026-01-02T03:04:05Z",
        "updated_at": "2026-01-02T03:04:05Z"
    }"#,
    )
    .expect("fixture document");
    for path in [
        "/health_checks/passive",
        "/subsets/0/traffic_policy/passive_health_check",
        "/port_overrides/8080/passive_health_check",
    ] {
        *document.pointer_mut(path).unwrap() = passive.clone();
    }
    for path in [
        "/locality_lb_setting",
        "/port_overrides/8080/locality_lb_setting",
    ] {
        *document.pointer_mut(path).unwrap() = locality.clone();
    }
    document
}

fn row<T: serde::de::DeserializeOwned>(document: &Value) -> T {
    serde_json::from_value(document.clone()).expect("fixture row")
}

fn stream_proxy(mut proxy: Proxy) -> Proxy {
    proxy.dispatch_kind = DispatchKind::TcpRaw;
    proxy
}

fn with_proxy(proxy: Proxy) -> GatewayConfig {
    GatewayConfig {
        proxies: vec![proxy],
        ..Default::default()
    }
}

fn with_upstream(upstream: Upstream) -> GatewayConfig {
    GatewayConfig {
        upstreams: vec![upstream],
        ..Default::default()
    }
}

#[test]
fn every_consumer_field_change_under_a_reused_timestamp_is_reported() {
    let document = consumer_document();
    let old = GatewayConfig {
        consumers: vec![row(&document)],
        ..Default::default()
    };
    assert!(ConfigDelta::compute(&old, &old.clone()).is_empty());
    for_each_content_change(&document, |path, consumer: Consumer| {
        let new = GatewayConfig {
            consumers: vec![consumer],
            ..Default::default()
        };
        let delta = ConfigDelta::compute(&old, &new);
        assert_eq!(delta.modified_consumers.len(), 1, "{path}");
    });
}

#[test]
fn every_plugin_config_field_change_under_a_reused_timestamp_is_reported() {
    let document = plugin_config_document();
    let old = GatewayConfig {
        plugin_configs: vec![row(&document)],
        ..Default::default()
    };
    assert!(ConfigDelta::compute(&old, &old.clone()).is_empty());
    for_each_content_change(&document, |path, plugin_config: PluginConfig| {
        let new = GatewayConfig {
            plugin_configs: vec![plugin_config],
            ..Default::default()
        };
        let delta = ConfigDelta::compute(&old, &new);
        assert_eq!(delta.modified_plugin_configs.len(), 1, "{path}");
    });
}

#[test]
fn every_stream_proxy_field_change_under_a_reused_timestamp_is_reported() {
    let document = proxy_document();
    let old = with_proxy(stream_proxy(row(&document)));
    assert!(ConfigDelta::compute(&old, &old.clone()).is_empty());
    for_each_content_change(&document, |path, proxy: Proxy| {
        let delta = ConfigDelta::compute(&old, &with_proxy(stream_proxy(proxy)));
        // Junction-table membership is reported separately, never as a row edit.
        let association = path.starts_with("/plugins");
        assert_eq!(
            delta.modified_proxies.len(),
            usize::from(!association),
            "{path}"
        );
        assert_eq!(
            delta.plugin_association_changed_proxy_ids.len(),
            usize::from(association),
            "{path}"
        );
    });
}

#[test]
fn every_http_proxy_field_change_under_a_reused_timestamp_rebuilds_routes() {
    let document = proxy_document();
    let old = with_proxy(row(&document));
    assert!(!projected_route_proxy_content_changed_for_test(
        &old,
        &old.clone()
    ));
    for_each_content_change(&document, |path, proxy: Proxy| {
        assert!(
            projected_route_proxy_content_changed_for_test(&old, &with_proxy(proxy)),
            "{path}"
        );
    });
}

#[test]
fn every_upstream_field_change_under_a_reused_timestamp_rebuilds_its_balancer() {
    let document = upstream_document();
    let old = with_upstream(row(&document));
    assert!(projected_dr_dispatch_changed_upstreams_for_test(&old, &old.clone()).is_empty());
    for_each_content_change(&document, |path, upstream: Upstream| {
        let changed =
            projected_dr_dispatch_changed_upstreams_for_test(&old, &with_upstream(upstream));
        assert_eq!(changed.len(), 1, "{path}");
    });
}

/// Rows that are structurally different but carry the same content must stay
/// unreported: "not equal" only means the full comparison has to run.
#[test]
fn structural_differences_without_a_content_change_are_not_reported() {
    let later = UtcTimestamp::now();
    let mut proxy: Proxy = row(&proxy_document());
    proxy.udp_max_response_amplification_factor = Some(f32::NAN);
    let mut touched = proxy.clone();
    touched.created_at = later;
    assert_ne!(proxy, touched);
    assert!(!projected_route_proxy_content_changed_for_test(
        &with_proxy(proxy.clone()),
        &with_proxy(touched.clone())
    ));

    // The serialized comparison treats both zeros as equal, and so does `==`.
    let zero = |factor: f32| {
        let mut proxy = proxy.clone();
        proxy.udp_max_response_amplification_factor = Some(factor);
        with_proxy(proxy)
    };
    assert_eq!(serde_json::json!(0.0_f32), serde_json::json!(-0.0_f32));
    assert!(!projected_route_proxy_content_changed_for_test(
        &zero(0.0),
        &zero(-0.0)
    ));

    // Projected state on a stream proxy has its own detection path.
    touched.resolved_tls.sni = Some("other.example.test".to_string());
    touched.dispatch_port_overrides = Some(HashMap::from([(
        8080,
        ResolvedPortOverride {
            max_connections: Some(1),
            ..Default::default()
        },
    )]));
    let delta = ConfigDelta::compute(
        &with_proxy(stream_proxy(proxy)),
        &with_proxy(stream_proxy(touched)),
    );
    assert!(delta.modified_proxies.is_empty());

    let upstream: Upstream = row(&upstream_document());
    let mut touched = upstream.clone();
    touched.created_at = later;
    touched.updated_at = later;
    assert_ne!(upstream, touched);
    assert!(
        projected_dr_dispatch_changed_upstreams_for_test(
            &with_upstream(upstream),
            &with_upstream(touched)
        )
        .is_empty()
    );
}

/// DestinationRule projections are `#[serde(skip)]`, so only the explicit
/// comparisons see them.
#[test]
fn projected_state_changes_still_rebuild_routes_and_balancers() {
    let proxy: Proxy = row(&proxy_document());
    let old = with_proxy(proxy.clone());
    let policy = ResolvedPortOverride {
        max_connections: Some(1),
        ..Default::default()
    };
    let changes: [fn(&mut Proxy, ResolvedPortOverride); 3] = [
        |proxy, _| proxy.resolved_tls.sni = Some("other.example.test".to_string()),
        |proxy, policy| proxy.dispatch_port_overrides = Some(HashMap::from([(8080, policy)])),
        |proxy, policy| proxy.dispatch_port_override_fallback = Some(policy),
    ];
    for change in changes {
        let mut changed = proxy.clone();
        change(&mut changed, policy.clone());
        assert!(projected_route_proxy_content_changed_for_test(
            &old,
            &with_proxy(changed)
        ));
    }

    let upstream: Upstream = row(&upstream_document());
    let old = with_upstream(upstream.clone());
    let changes: [fn(&mut Upstream); 3] = [
        |upstream| upstream.targets[0].service_port_policy_key = Some(80),
        |upstream| {
            upstream.dispatch_port_override_fallback = Some(UpstreamPortOverride {
                max_retries: Some(1),
                ..Default::default()
            })
        },
        |upstream| {
            upstream.resolved_subset_tls.insert(
                "stable".to_string(),
                ResolvedSubsetTrafficPolicy {
                    max_retries: Some(1),
                    ..Default::default()
                },
            );
        },
    ];
    for change in changes {
        let mut changed = upstream.clone();
        change(&mut changed);
        assert_eq!(
            projected_dr_dispatch_changed_upstreams_for_test(&old, &with_upstream(changed)).len(),
            1
        );
    }
}

/// A delta computed before the publication lock may only be published when the
/// configuration it was computed against is still the live one.
#[test]
fn prospective_delta_is_recomputed_when_the_base_was_replaced() {
    let consumer: Consumer = row(&consumer_document());
    let base = Arc::new(GatewayConfig {
        consumers: vec![consumer.clone()],
        ..Default::default()
    });
    let mut rotated = consumer.clone();
    rotated.credentials.insert(
        "keyauth".to_string(),
        json!([{"key": "rotated-test-key-0123456789"}]),
    );
    let candidate = GatewayConfig {
        consumers: vec![consumer],
        ..Default::default()
    };
    // The candidate changes nothing against its base, but a concurrent writer
    // published a rotated key that the candidate rolls back.
    let concurrent = Arc::new(GatewayConfig {
        consumers: vec![rotated],
        ..Default::default()
    });
    let prospective = || Some(ConfigDelta::compute(&base, &candidate));

    let delta = ConfigDelta::reuse_or_compute(prospective(), &base, &concurrent, &candidate);
    assert_eq!(delta.modified_consumers.len(), 1);
    let delta = ConfigDelta::reuse_or_compute(prospective(), &base, &base, &candidate);
    assert!(delta.is_empty());

    // An equal configuration in another allocation is not proof of identity,
    // and no prospective delta means the candidate was replaced.
    let equal_base = Arc::new((*base).clone());
    let marker = || {
        Some(ConfigDelta::compute(
            &base,
            &GatewayConfig {
                consumers: Vec::new(),
                ..Default::default()
            },
        ))
    };
    let delta = ConfigDelta::reuse_or_compute(marker(), &base, &equal_base, &candidate);
    assert!(delta.is_empty());
    let delta = ConfigDelta::reuse_or_compute(None, &base, &base, &candidate);
    assert!(delta.is_empty());
    let delta = ConfigDelta::reuse_or_compute(marker(), &base, &base, &candidate);
    assert_eq!(delta.removed_consumer_ids.len(), 1);
}
