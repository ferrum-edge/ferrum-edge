//! Tests for TCP/UDP stream proxy configuration types and validation.

use ferrum_edge::config::types::{
    ActiveHealthCheck, AuthMode, BackendProxyProtocol, BackendScheme, BackendTlsConfig,
    DispatchKind, GatewayConfig, HealthProbeType, MAX_TCP_IDLE_TIMEOUT, Proxy, Upstream,
};
use ferrum_edge::proxy::stream_match::{
    MAX_STREAM_MATCH_ARMS, StreamMatchArm, StreamMatchCriteria,
};
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::BTreeMap;

fn make_stream_proxy(id: &str, scheme: BackendScheme, port: u16) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        hosts: vec![],
        listen_path: None,
        backend_scheme: Some(scheme),
        dispatch_kind: DispatchKind::from(scheme),
        backend_host: "localhost".into(),
        backend_port: 5432,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: 30000,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: Default::default(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: AuthMode::Single,
        plugins: vec![],

        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        pool_http1_max_pending_requests: None,
        upstream_id: None,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: Default::default(),
        listen_port: Some(port),
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        tcp_idle_timeout_seconds: Some(300),
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters: false,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        pending_limit_scope: None,
    }
}

fn make_http_proxy(id: &str, listen_path: &str) -> Proxy {
    Proxy {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        name: None,
        hosts: vec![],
        listen_path: Some(listen_path.to_string()),
        backend_scheme: Some(BackendScheme::Http),
        dispatch_kind: DispatchKind::from(BackendScheme::Http),
        backend_host: "localhost".into(),
        backend_port: 3000,
        backend_path: None,
        strip_listen_path: true,
        preserve_host_header: false,
        backend_connect_timeout_ms: 5000,
        backend_read_timeout_ms: 30000,
        backend_write_timeout_ms: 30000,
        backend_tls_client_cert_path: None,
        backend_tls_client_key_path: None,
        backend_tls_verify_server_cert: true,
        backend_tls_server_ca_cert_path: None,
        resolved_tls: Default::default(),
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        dns_override: None,
        dns_cache_ttl_seconds: None,
        auth_mode: AuthMode::Single,
        plugins: vec![],

        pool_idle_timeout_seconds: None,
        pool_enable_http_keep_alive: None,
        pool_enable_http2: None,
        pool_tcp_keepalive_seconds: None,
        pool_http2_keep_alive_interval_seconds: None,
        pool_http2_keep_alive_timeout_seconds: None,
        pool_http2_initial_stream_window_size: None,
        pool_http2_initial_connection_window_size: None,
        pool_http2_adaptive_window: None,
        pool_http2_max_frame_size: None,
        pool_http2_max_concurrent_streams: None,
        pool_http3_connections_per_backend: None,
        h2_upgrade_policy: None,
        pool_http1_max_pending_requests: None,
        upstream_id: None,
        upstream_subset: None,
        api_spec_id: None,
        circuit_breaker: None,
        retry: None,
        response_body_mode: Default::default(),
        listen_port: None,
        frontend_tls: false,
        passthrough: false,
        udp_idle_timeout_seconds: 60,
        tcp_idle_timeout_seconds: Some(300),
        websocket_idle_timeout_seconds: None,
        websocket_permessage_deflate: Default::default(),
        allow_path_parameters: false,
        allowed_methods: None,
        allowed_ws_origins: vec![],
        udp_max_response_amplification_factor: None,
        stream_proxy_protocol: None,
        backend_proxy_protocol: None,
        stream_match: None,
        compiled_stream_match: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
        pending_limit_scope: None,
    }
}

fn test_config(proxies: Vec<Proxy>) -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs: vec![],
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

fn add_stream_match(proxy: &mut Proxy) {
    proxy.stream_match = Some(StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_subnets: vec!["10.0.0.0/8".to_string()],
            ..Default::default()
        }],
    });
}

// --- BackendScheme helper method tests ---

#[test]
fn test_is_stream() {
    assert!(BackendScheme::Tcp.is_stream());
    assert!(BackendScheme::Tcps.is_stream());
    assert!(BackendScheme::Udp.is_stream());
    assert!(BackendScheme::Dtls.is_stream());
    assert!(!BackendScheme::Http.is_stream());
    assert!(!BackendScheme::Https.is_stream());
}

#[test]
fn test_is_udp() {
    assert!(BackendScheme::Udp.is_udp());
    assert!(BackendScheme::Dtls.is_udp());
    assert!(!BackendScheme::Tcp.is_udp());
    assert!(!BackendScheme::Tcps.is_udp());
    assert!(!BackendScheme::Http.is_udp());
}

#[test]
fn test_is_tls_backend() {
    assert!(BackendScheme::Tcps.is_tls_backend());
    assert!(BackendScheme::Dtls.is_tls_backend());
    assert!(!BackendScheme::Tcp.is_tls_backend());
    assert!(!BackendScheme::Udp.is_tls_backend());
    assert!(!BackendScheme::Http.is_tls_backend());
}

// --- BackendScheme serialization tests ---

#[test]
fn test_backend_scheme_display() {
    assert_eq!(BackendScheme::Tcp.to_string(), "tcp");
    assert_eq!(BackendScheme::Tcps.to_string(), "tcps");
    assert_eq!(BackendScheme::Udp.to_string(), "udp");
    assert_eq!(BackendScheme::Dtls.to_string(), "dtls");
}

#[test]
fn test_backend_scheme_serde_roundtrip() {
    for scheme in [
        BackendScheme::Tcp,
        BackendScheme::Tcps,
        BackendScheme::Udp,
        BackendScheme::Dtls,
    ] {
        let json = serde_json::to_string(&scheme).unwrap();
        let parsed: BackendScheme = serde_json::from_str(&json).unwrap();
        assert_eq!(scheme, parsed);
    }
}

#[test]
fn test_tcps_serde_name() {
    let json = r#""tcps""#;
    let scheme: BackendScheme = serde_json::from_str(json).unwrap();
    assert_eq!(scheme, BackendScheme::Tcps);
}

// --- Stream proxy validation tests ---

#[test]
fn test_validate_stream_proxy_valid() {
    let config = test_config(vec![
        make_stream_proxy("tcp1", BackendScheme::Tcp, 5432),
        make_stream_proxy("udp1", BackendScheme::Udp, 5353),
    ]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_validate_stream_proxy_missing_listen_port() {
    let mut proxy = make_stream_proxy("tcp1", BackendScheme::Tcp, 5432);
    proxy.listen_port = None;
    let config = test_config(vec![proxy]);
    let err = config.validate_stream_proxies().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("must have a listen_port"));
}

#[test]
fn test_validate_stream_proxy_duplicate_port() {
    let config = test_config(vec![
        make_stream_proxy("tcp1", BackendScheme::Tcp, 5432),
        make_stream_proxy("tcp2", BackendScheme::Tcps, 5432),
    ]);
    let err = config.validate_stream_proxies().unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("Duplicate listen_port"));
}

#[test]
fn test_shared_l4_listener_rejects_incompatible_listener_behavior() {
    let mut matched = make_stream_proxy("matched", BackendScheme::Tcp, 5432);
    add_stream_match(&mut matched);
    let mut different_scheme = make_stream_proxy("different-scheme", BackendScheme::Tcps, 5432);
    let errors = test_config(vec![matched.clone(), different_scheme.clone()])
        .validate_stream_proxies()
        .unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("mixes backend schemes"))
    );

    different_scheme = make_stream_proxy("different-frontend", BackendScheme::Tcp, 5432);
    different_scheme.frontend_tls = true;
    let errors = test_config(vec![matched, different_scheme])
        .validate_stream_proxies()
        .unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("mixes frontend_tls"))
    );

    let mut tls_matched = make_stream_proxy("tls-matched", BackendScheme::Tcps, 5432);
    add_stream_match(&mut tls_matched);
    tls_matched.resolved_tls = BackendTlsConfig::default_verify();
    let mut different_tls = make_stream_proxy("different-tls", BackendScheme::Tcps, 5432);
    different_tls.resolved_tls = BackendTlsConfig::default_verify();
    different_tls.resolved_tls.server_ca_cert_path = Some("/different/ca.pem".to_string());
    let errors = test_config(vec![tls_matched, different_tls])
        .validate_stream_proxies()
        .unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("mixes backend TLS listener settings"))
    );
}

/// A `listen_port` without a `listen_path` fits a stream proxy and a host-only
/// HTTP proxy, so the gateway must ask for the scheme instead of guessing.
#[test]
fn test_listen_port_without_listen_path_needs_an_explicit_scheme() {
    for hosts in [vec![], vec!["api.example.com".to_string()]] {
        let mut proxy = make_stream_proxy("port-only", BackendScheme::Tcp, 5432);
        proxy.hosts = hosts;
        proxy.backend_scheme = None;
        proxy.normalize_fields();
        assert_eq!(proxy.backend_scheme, None);
        let errors = proxy.validate_fields().unwrap_err();
        assert!(
            errors.iter().any(|error| {
                error.contains("must set backend_scheme explicitly")
                    && error.contains("http, https for an HTTP proxy")
            }),
            "{errors:?}"
        );
    }
}

/// The `https` default of a port-scoped HTTP proxy would ignore what a
/// stream-only field asks for, so the gateway must ask for the scheme.
#[test]
fn test_listen_port_with_a_stream_only_field_needs_an_explicit_scheme() {
    let mut port_scoped = make_stream_proxy("port-scoped", BackendScheme::Tcp, 18443);
    port_scoped.backend_scheme = None;
    port_scoped.listen_path = Some("/api".to_string());
    port_scoped.tcp_idle_timeout_seconds = None;

    let mut without_stream_field = port_scoped.clone();
    without_stream_field.normalize_fields();
    assert_eq!(
        without_stream_field.backend_scheme,
        Some(BackendScheme::Https)
    );
    without_stream_field.validate_fields().unwrap();

    type FieldMutation = (&'static str, fn(&mut Proxy));
    let stream_only_fields: [FieldMutation; 8] = [
        ("frontend_tls", |proxy| proxy.frontend_tls = true),
        ("passthrough", |proxy| proxy.passthrough = true),
        ("stream_proxy_protocol", |proxy| {
            proxy.stream_proxy_protocol = Some(true);
        }),
        ("backend_proxy_protocol", |proxy| {
            proxy.backend_proxy_protocol = Some(BackendProxyProtocol::V2);
        }),
        ("stream_match", |proxy| {
            proxy.stream_match = Some(StreamMatchCriteria::default());
        }),
        ("tcp_idle_timeout_seconds", |proxy| {
            proxy.tcp_idle_timeout_seconds = Some(30);
        }),
        ("udp_idle_timeout_seconds", |proxy| {
            proxy.udp_idle_timeout_seconds = 30;
        }),
        ("udp_max_response_amplification_factor", |proxy| {
            proxy.udp_max_response_amplification_factor = Some(2.0);
        }),
    ];
    for (field, set) in stream_only_fields {
        let mut proxy = port_scoped.clone();
        set(&mut proxy);
        proxy.normalize_fields();
        assert_eq!(proxy.backend_scheme, None, "{field}");
        let errors = proxy.validate_fields().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("must set backend_scheme explicitly")),
            "{field}: {errors:?}"
        );
    }
}

#[test]
fn test_stream_match_is_rejected_for_unimplemented_datagram_path() {
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let mut proxy = make_stream_proxy("datagram-match", scheme, 5353);
        add_stream_match(&mut proxy);
        let errors = proxy.validate_fields().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("only valid for tcp/tcps")),
            "{scheme} must not silently ignore stream_match: {errors:?}"
        );
    }
}

#[test]
fn test_direct_stream_match_rejects_invalid_kubernetes_identity_fields() {
    let invalid_arms = [
        StreamMatchArm {
            source_labels: BTreeMap::from([("bad key".to_string(), "ok".to_string())]),
            ..Default::default()
        },
        StreamMatchArm {
            source_labels: BTreeMap::from([("app".to_string(), "bad/value".to_string())]),
            ..Default::default()
        },
        StreamMatchArm {
            source_namespace: Some("Team_A".to_string()),
            ..Default::default()
        },
        StreamMatchArm {
            gateways: vec!["ingress".to_string()],
            ..Default::default()
        },
        StreamMatchArm {
            gateways: vec!["team-a/Bad_Name".to_string()],
            ..Default::default()
        },
        StreamMatchArm {
            source_subnets: vec!["10.0.0.0/999".to_string()],
            ..Default::default()
        },
    ];

    for arm in invalid_arms {
        let mut proxy = make_stream_proxy("invalid-direct-match", BackendScheme::Tcp, 5432);
        proxy.stream_match = Some(StreamMatchCriteria { arms: vec![arm] });
        let errors = proxy.validate_fields().unwrap_err();
        assert!(
            errors.iter().any(|error| error.contains("stream_match")),
            "direct config must reject invalid matcher fields: {errors:?}"
        );
    }
}

#[test]
fn test_direct_stream_match_accepts_empty_kubernetes_label_value() {
    let mut proxy = make_stream_proxy("empty-label-value", BackendScheme::Tcp, 5432);
    proxy.stream_match = Some(StreamMatchCriteria {
        arms: vec![StreamMatchArm {
            source_labels: BTreeMap::from([("app.kubernetes.io/name".to_string(), String::new())]),
            ..Default::default()
        }],
    });
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_direct_stream_match_enforces_public_arm_bound() {
    let mut proxy = make_stream_proxy("too-many-arms", BackendScheme::Tcp, 5432);
    proxy.stream_match = Some(StreamMatchCriteria {
        arms: (0..=MAX_STREAM_MATCH_ARMS)
            .map(|_| StreamMatchArm {
                gateways: vec!["mesh".to_string()],
                ..Default::default()
            })
            .collect(),
    });
    let errors = proxy.validate_fields().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("at most") && error.contains("arms"))
    );
}

#[test]
fn test_validate_http_proxy_with_listen_port_allowed() {
    let mut proxy = make_http_proxy("http1", "/api");
    proxy.listen_port = Some(8080);
    let config = test_config(vec![proxy]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_validate_mixed_http_and_stream_proxies() {
    let config = test_config(vec![
        make_http_proxy("http1", "/api"),
        make_stream_proxy("tcp1", BackendScheme::Tcp, 5432),
        make_stream_proxy("udp1", BackendScheme::Udp, 5353),
    ]);
    assert!(config.validate_stream_proxies().is_ok());
}

// --- Gateway port conflict validation ---

#[test]
fn test_validate_stream_proxy_no_gateway_port_conflicts() {
    let reserved: std::collections::HashSet<u16> = [8000, 8443, 9000, 9443].into();
    let config = test_config(vec![
        make_stream_proxy("tcp1", BackendScheme::Tcp, 5432),
        make_stream_proxy("udp1", BackendScheme::Udp, 5353),
    ]);
    assert!(
        config
            .validate_stream_proxy_port_conflicts(&reserved)
            .is_ok()
    );
}

#[test]
fn test_validate_stream_proxy_conflicts_with_proxy_http_port() {
    let reserved: std::collections::HashSet<u16> = [8000, 8443, 9000, 9443].into();
    let config = test_config(vec![make_stream_proxy("tcp1", BackendScheme::Tcp, 8000)]);
    let err = config
        .validate_stream_proxy_port_conflicts(&reserved)
        .unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("conflicts with a gateway reserved port"));
    assert!(err[0].contains("8000"));
}

#[test]
fn test_validate_stream_proxy_conflicts_with_admin_port() {
    let reserved: std::collections::HashSet<u16> = [8000, 8443, 9000, 9443].into();
    let config = test_config(vec![make_stream_proxy("udp1", BackendScheme::Udp, 9000)]);
    let err = config
        .validate_stream_proxy_port_conflicts(&reserved)
        .unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("9000"));
}

#[test]
fn test_validate_stream_proxy_multiple_gateway_conflicts() {
    let reserved: std::collections::HashSet<u16> = [8000, 8443, 9000, 9443].into();
    let config = test_config(vec![
        make_stream_proxy("tcp1", BackendScheme::Tcp, 8000),
        make_stream_proxy("tcp2", BackendScheme::Tcps, 9443),
    ]);
    let err = config
        .validate_stream_proxy_port_conflicts(&reserved)
        .unwrap_err();
    assert_eq!(err.len(), 2);
}

#[test]
fn test_validate_http_proxy_ignored_for_port_conflicts() {
    // HTTP proxies don't have listen_port, so they should not trigger conflicts
    let reserved: std::collections::HashSet<u16> = [8000, 8443, 9000, 9443].into();
    let config = test_config(vec![make_http_proxy("http1", "/api")]);
    assert!(
        config
            .validate_stream_proxy_port_conflicts(&reserved)
            .is_ok()
    );
}

// --- Proxy struct deserialization with stream fields ---
//
// Stream proxies now route on listen_port and must NOT set listen_path. The
// deserializer no longer requires listen_path to be present (it is Option<_>
// with serde(default)); stream proxy fixtures simply omit the field entirely.

#[test]
fn test_tcp_proxy_yaml_deserialization() {
    let yaml = r#"
id: "tcp-proxy-1"
backend_scheme: tcp
backend_host: "db.example.com"
backend_port: 5432
listen_port: 15432
frontend_tls: true
udp_idle_timeout_seconds: 30
"#;
    let proxy: Proxy = serde_yaml::from_str(yaml).unwrap();
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Tcp));
    assert_eq!(proxy.listen_path, None);
    assert_eq!(proxy.listen_port, Some(15432));
    assert!(proxy.frontend_tls);
    assert_eq!(proxy.udp_idle_timeout_seconds, 30);
}

#[test]
fn test_udp_proxy_json_deserialization() {
    let json = r#"{
        "id": "udp-proxy-1",
        "backend_scheme": "udp",
        "backend_host": "dns.example.com",
        "backend_port": 53,
        "listen_port": 10053,
        "udp_idle_timeout_seconds": 120
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Udp));
    assert_eq!(proxy.listen_path, None);
    assert_eq!(proxy.listen_port, Some(10053));
    assert_eq!(proxy.udp_idle_timeout_seconds, 120);
    assert!(!proxy.frontend_tls);
}

#[test]
fn test_stream_proxy_defaults() {
    let json = r#"{
        "id": "tcp1",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.listen_path, None);
    assert_eq!(proxy.listen_port, None);
    assert!(!proxy.frontend_tls);
    assert_eq!(proxy.udp_idle_timeout_seconds, 60);
}

// --- TCP idle timeout tests ---

#[test]
fn test_tcp_idle_timeout_default_is_none() {
    let json = r#"{
        "id": "tcp1",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.tcp_idle_timeout_seconds, None);
}

#[test]
fn test_tcp_idle_timeout_explicit_value() {
    let json = r#"{
        "id": "tcp2",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432,
        "tcp_idle_timeout_seconds": 600
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.tcp_idle_timeout_seconds, Some(600));
}

#[test]
fn test_tcp_idle_timeout_zero_is_disabled() {
    let json = r#"{
        "id": "tcp3",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432,
        "tcp_idle_timeout_seconds": 0
    }"#;
    let proxy: Proxy = serde_json::from_str(json).unwrap();
    assert_eq!(proxy.tcp_idle_timeout_seconds, Some(0));
    // Validation should accept 0 (disabled)
    if let Err(errors) = proxy.validate_fields() {
        assert!(
            !errors.iter().any(|e| e.contains("tcp_idle_timeout")),
            "tcp_idle_timeout_seconds: 0 should be valid (disabled), got errors: {:?}",
            errors
        );
    }
}

#[test]
fn test_tcp_idle_timeout_max_is_valid() {
    let json = format!(
        r#"{{
        "id": "tcp4",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432,
        "tcp_idle_timeout_seconds": {}
    }}"#,
        MAX_TCP_IDLE_TIMEOUT
    );
    let proxy: Proxy = serde_json::from_str(&json).unwrap();
    assert_eq!(proxy.tcp_idle_timeout_seconds, Some(MAX_TCP_IDLE_TIMEOUT));
    if let Err(errors) = proxy.validate_fields() {
        assert!(
            !errors.iter().any(|e| e.contains("tcp_idle_timeout")),
            "tcp_idle_timeout_seconds at max should be valid, got errors: {:?}",
            errors
        );
    }
}

#[test]
fn test_tcp_idle_timeout_over_max_is_rejected() {
    let json = format!(
        r#"{{
        "id": "tcp5",
        "backend_scheme": "tcp",
        "backend_host": "localhost",
        "backend_port": 5432,
        "tcp_idle_timeout_seconds": {}
    }}"#,
        MAX_TCP_IDLE_TIMEOUT + 1
    );
    let proxy: Proxy = serde_json::from_str(&json).unwrap();
    let result = proxy.validate_fields();
    assert!(
        matches!(&result, Err(errors) if errors.iter().any(|e| e.contains("tcp_idle_timeout_seconds"))),
        "tcp_idle_timeout_seconds above max should fail validation, got: {:?}",
        result
    );
}

// --- HealthProbeType tests ---

#[test]
fn test_health_probe_type_default() {
    assert_eq!(HealthProbeType::default(), HealthProbeType::Http);
}

#[test]
fn test_health_probe_type_serde() {
    let tcp: HealthProbeType = serde_json::from_str(r#""tcp""#).unwrap();
    assert_eq!(tcp, HealthProbeType::Tcp);
    let udp: HealthProbeType = serde_json::from_str(r#""udp""#).unwrap();
    assert_eq!(udp, HealthProbeType::Udp);
}

#[test]
fn test_active_health_check_with_probe_type() {
    let json = r#"{
        "probe_type": "tcp",
        "interval_seconds": 5,
        "timeout_ms": 2000,
        "healthy_threshold": 2,
        "unhealthy_threshold": 3
    }"#;
    let hc: ActiveHealthCheck = serde_json::from_str(json).unwrap();
    assert_eq!(hc.probe_type, HealthProbeType::Tcp);
    assert_eq!(hc.interval_seconds, 5);
    assert!(hc.udp_probe_payload.is_none());
}

#[test]
fn test_active_health_check_udp_probe_payload() {
    let json = r#"{
        "probe_type": "udp",
        "udp_probe_payload": "deadbeef"
    }"#;
    let hc: ActiveHealthCheck = serde_json::from_str(json).unwrap();
    assert_eq!(hc.probe_type, HealthProbeType::Udp);
    assert_eq!(hc.udp_probe_payload, Some("deadbeef".to_string()));
}

// --- Passthrough mode tests ---

#[test]
fn test_passthrough_default_false() {
    let yaml = r#"
id: "tcp-pass-1"
backend_scheme: tcp
backend_host: "db.example.com"
backend_port: 5432
listen_port: 15432
"#;
    let proxy: Proxy = serde_yaml::from_str(yaml).unwrap();
    assert!(!proxy.passthrough);
}

#[test]
fn test_passthrough_valid_tcp() {
    let mut proxy = make_stream_proxy("tcp-pass", BackendScheme::Tcp, 15432);
    proxy.passthrough = true;
    proxy.frontend_tls = false;
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_passthrough_valid_udp() {
    let mut proxy = make_stream_proxy("udp-pass", BackendScheme::Udp, 10053);
    proxy.passthrough = true;
    proxy.frontend_tls = false;
    assert!(proxy.validate_fields().is_ok());
}

#[test]
fn test_passthrough_rejected_on_http_proxy() {
    let mut proxy = make_http_proxy("http-pass", "/api");
    proxy.passthrough = true;
    let result = proxy.validate_fields();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("passthrough is only supported for stream proxies"))
    );
}

#[test]
fn test_passthrough_and_frontend_tls_mutually_exclusive() {
    let mut proxy = make_stream_proxy("tcp-both", BackendScheme::Tcp, 15432);
    proxy.passthrough = true;
    proxy.frontend_tls = true;
    let result = proxy.validate_fields();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("passthrough and frontend_tls are mutually exclusive"))
    );
}

#[test]
fn test_passthrough_rejects_backend_tls_fields() {
    let mut proxy = make_stream_proxy("tcp-pass-tls", BackendScheme::Tcps, 15432);
    proxy.passthrough = true;
    proxy.backend_tls_client_cert_path = Some("/tmp/cert.pem".to_string());
    proxy.backend_tls_client_key_path = Some("/tmp/key.pem".to_string());
    let result = proxy.validate_fields();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(errors.iter().any(|e| {
        e.contains("backend_tls_client_cert_path cannot be set when passthrough is true")
    }));
}

#[test]
fn test_passthrough_yaml_deserialization() {
    let yaml = r#"
id: "tcp-pass-yaml"
backend_scheme: tcp
backend_host: "db.internal"
backend_port: 5432
listen_port: 15432
passthrough: true
"#;
    let proxy: Proxy = serde_yaml::from_str(yaml).unwrap();
    assert!(proxy.passthrough);
    assert!(!proxy.frontend_tls);
    assert_eq!(proxy.backend_scheme, Some(BackendScheme::Tcp));
}

// --- SNI-based port sharing tests ---

#[test]
fn test_passthrough_port_sharing_allowed() {
    let mut p1 = make_stream_proxy("pt-a", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["a.example.com".to_string()];

    let mut p2 = make_stream_proxy("pt-b", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec!["b.example.com".to_string()];

    let config = test_config(vec![p1, p2]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_passthrough_shared_listener_rejects_mixed_scheme() {
    let mut plain = make_stream_proxy("pt-plain", BackendScheme::Tcp, 8444);
    plain.passthrough = true;
    plain.hosts = vec!["a.example.com".to_string()];

    let mut tls_scheme = make_stream_proxy("pt-tcps", BackendScheme::Tcps, 8444);
    tls_scheme.passthrough = true;
    tls_scheme.hosts = vec!["b.example.com".to_string()];

    let errors = test_config(vec![plain, tls_scheme])
        .validate_stream_proxies()
        .unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("mixes backend schemes"))
    );
}

/// Issue #3264: an empty-`hosts` candidate is the group's DEFAULT route, not a
/// competing claim on every hostname. The runtime tier ladder puts it strictly
/// behind every exact and wildcard host, and `catch_all_count` already caps it
/// at one — so treating it as an "overlap" made both the documented third tier
/// and that cap unreachable in validated shared config.
#[test]
fn test_passthrough_port_sharing_with_catchall() {
    let mut p1 = make_stream_proxy("pt-specific", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["specific.example.com".to_string()];

    let mut p2 = make_stream_proxy("pt-catchall", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec![]; // catch-all / default route

    let config = test_config(vec![p1, p2]);
    assert!(
        config.validate_stream_proxies().is_ok(),
        "exactly one default route may coexist with named SNI routes: {:?}",
        config.validate_stream_proxies()
    );
}

#[test]
fn test_passthrough_port_sharing_rejected_for_non_passthrough() {
    let mut p1 = make_stream_proxy("pt", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["a.example.com".to_string()];

    let p2 = make_stream_proxy("non-pt", BackendScheme::Tcp, 8444);
    // p2.passthrough is false by default

    let config = test_config(vec![p1, p2]);
    let result = config.validate_stream_proxies();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("mixes passthrough and non-passthrough proxies"))
    );
}

#[test]
fn test_passthrough_port_sharing_overlapping_hosts_rejected() {
    let mut p1 = make_stream_proxy("pt-a", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["shared.example.com".to_string()];

    let mut p2 = make_stream_proxy("pt-b", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec!["shared.example.com".to_string()]; // overlaps with p1

    let config = test_config(vec![p1, p2]);
    let result = config.validate_stream_proxies();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(errors.iter().any(|e| e.contains("overlapping hosts")));
}

#[test]
fn test_passthrough_overlapping_hosts_with_l4_match_preserve_order() {
    let mut first = make_stream_proxy("pt-first", BackendScheme::Tcp, 8444);
    first.passthrough = true;
    first.hosts = vec!["*.example.com".to_string()];
    add_stream_match(&mut first);

    let mut second = make_stream_proxy("pt-second", BackendScheme::Tcp, 8444);
    second.passthrough = true;
    second.hosts = vec!["secure.example.com".to_string()];
    add_stream_match(&mut second);

    let config = test_config(vec![first, second]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_passthrough_port_sharing_mixed_stream_proxy_protocol_rejected() {
    // The PROXY header is parsed before the TLS ClientHello, so SNI-based
    // proxy resolution cannot vary the decision per proxy: every proxy
    // sharing a listener port must agree on stream_proxy_protocol.
    let mut p1 = make_stream_proxy("pt-pp", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["a.example.com".to_string()];
    p1.stream_proxy_protocol = Some(true);

    let mut p2 = make_stream_proxy("pt-no-pp", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec!["b.example.com".to_string()];

    let config = test_config(vec![p1, p2]);
    let errors = config.validate_stream_proxies().unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("mixes stream_proxy_protocol")),
        "expected mixed stream_proxy_protocol rejection, got: {errors:?}"
    );
}

#[test]
fn test_passthrough_port_sharing_uniform_stream_proxy_protocol_accepted() {
    let mut p1 = make_stream_proxy("pt-pp-a", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["a.example.com".to_string()];
    p1.stream_proxy_protocol = Some(true);

    let mut p2 = make_stream_proxy("pt-pp-b", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec!["b.example.com".to_string()];
    p2.stream_proxy_protocol = Some(true);

    let config = test_config(vec![p1, p2]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_udp_and_dtls_proxies_accept_stream_proxy_protocol() {
    // Issue #3289: full-config validation (the reload path) must admit the
    // per-datagram client-address envelope on udp/dtls, not just the
    // connection header on tcp/tcps.
    let mut udp = make_stream_proxy("udp-dgram-meta", BackendScheme::Udp, 8553);
    udp.stream_proxy_protocol = Some(true);
    let mut dtls = make_stream_proxy("dtls-dgram-meta", BackendScheme::Dtls, 8554);
    dtls.stream_proxy_protocol = Some(true);

    let config = test_config(vec![udp, dtls]);
    assert!(
        config.validate_stream_proxies().is_ok(),
        "udp/dtls must accept stream_proxy_protocol: {:?}",
        config.validate_stream_proxies()
    );
}

#[test]
fn test_http_proxy_still_rejects_stream_proxy_protocol() {
    // HTTP-family proxies share the global HTTP/HTTPS listeners, so a
    // per-proxy flag cannot decide how a listener reads its first bytes. The
    // field must stay a validation error rather than becoming silently inert,
    // and the diagnostic must point at the listener-level setting (#5768).
    let mut http = make_stream_proxy("http-pp", BackendScheme::Https, 8555);
    http.listen_port = None;
    http.listen_path = Some("/api".to_string());
    http.hosts = vec!["api.example.com".to_string()];
    http.dispatch_kind = DispatchKind::HttpsPool;
    http.stream_proxy_protocol = Some(true);

    let config = test_config(vec![http]);
    let errors = config
        .validate_stream_proxies()
        .expect_err("HTTP-family proxies must reject stream_proxy_protocol");
    assert!(
        errors.iter().any(|e| e.contains("stream_proxy_protocol")),
        "expected a stream_proxy_protocol rejection, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP")),
        "the rejection must name the listener-level setting, got: {errors:?}"
    );
}

#[test]
fn test_passthrough_port_sharing_wildcard_hosts() {
    let mut p1 = make_stream_proxy("pt-wild", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec!["*.example.com".to_string()];

    let mut p2 = make_stream_proxy("pt-other", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec!["other.org".to_string()];

    let config = test_config(vec![p1, p2]);
    assert!(config.validate_stream_proxies().is_ok());
}

#[test]
fn test_passthrough_port_sharing_two_catchalls_rejected() {
    let mut p1 = make_stream_proxy("pt-a", BackendScheme::Tcp, 8444);
    p1.passthrough = true;
    p1.hosts = vec![];

    let mut p2 = make_stream_proxy("pt-b", BackendScheme::Tcp, 8444);
    p2.passthrough = true;
    p2.hosts = vec![];

    let config = test_config(vec![p1, p2]);
    let result = config.validate_stream_proxies();
    assert!(result.is_err());
    let errors = result.unwrap_err();
    assert!(errors.iter().any(|e| e.contains("at most one catch-all")));
}

// ── Issue #3264: general opaque-TLS SNI routing outside passthrough ──────────

/// Two ordinary `tcp` listeners distinguished only by SNI now form one shared
/// SNI-routed listener. Before #3264 this was rejected outright ("all proxies
/// sharing a port must have passthrough: true"), so a plain opaque TLS fanout
/// could not be expressed at all.
#[test]
fn opaque_tcp_listeners_may_share_a_port_when_distinguished_by_sni() {
    let mut a = make_stream_proxy("tenant-a", BackendScheme::Tcp, 8443);
    a.hosts = vec!["tenant-a.example.com".to_string()];
    let mut b = make_stream_proxy("tenant-b", BackendScheme::Tcp, 8443);
    b.hosts = vec!["tenant-b.example.com".to_string()];

    let config = test_config(vec![a, b]);
    assert!(
        config.validate_stream_proxies().is_ok(),
        "SNI-distinguished opaque tcp listeners must share a port: {:?}",
        config.validate_stream_proxies()
    );
}

/// The SNI group's uniqueness rules apply to ordinary `tcp` listeners exactly
/// as they do to passthrough ones: one hostname, one owner.
#[test]
fn opaque_tcp_sni_group_rejects_overlapping_hosts() {
    let mut a = make_stream_proxy("tenant-a", BackendScheme::Tcp, 8443);
    a.hosts = vec!["shared.example.com".to_string()];
    let mut b = make_stream_proxy("tenant-b", BackendScheme::Tcp, 8443);
    b.hosts = vec!["shared.example.com".to_string()];

    let errors = test_config(vec![a, b])
        .validate_stream_proxies()
        .expect_err("one hostname must not have two owners");
    assert!(errors.iter().any(|e| e.contains("overlapping hosts")));
}

/// A wildcard route and an exact route below it are NOT a conflict — the tier
/// ladder resolves them deterministically (exact beats wildcard).
#[test]
fn opaque_tcp_sni_group_allows_wildcard_plus_exact_and_one_catch_all() {
    let mut wild = make_stream_proxy("wild", BackendScheme::Tcp, 8443);
    wild.hosts = vec!["*.example.com".to_string()];
    let mut catch_all = make_stream_proxy("catch-all", BackendScheme::Tcp, 8443);
    catch_all.hosts = vec![];
    let mut other = make_stream_proxy("other", BackendScheme::Tcp, 8443);
    other.hosts = vec!["other.org".to_string()];

    let config = test_config(vec![wild, catch_all, other]);
    assert!(
        config.validate_stream_proxies().is_ok(),
        "{:?}",
        config.validate_stream_proxies()
    );
}

#[test]
fn opaque_tcp_sni_group_rejects_two_catch_alls() {
    let mut named = make_stream_proxy("named", BackendScheme::Tcp, 8443);
    named.hosts = vec!["a.example.com".to_string()];
    let first = make_stream_proxy("catch-all-1", BackendScheme::Tcp, 8443);
    let second = make_stream_proxy("catch-all-2", BackendScheme::Tcp, 8443);

    let errors = test_config(vec![named, first, second])
        .validate_stream_proxies()
        .expect_err("a port must not have two default routes");
    assert!(errors.iter().any(|e| e.contains("at most one catch-all")));
}

/// A shared listener socket is built from one representative before any route
/// is selected, so passthrough must be homogeneous on the port.
#[test]
fn shared_sni_port_rejects_mixed_passthrough() {
    let mut pt = make_stream_proxy("pt", BackendScheme::Tcp, 8443);
    pt.passthrough = true;
    pt.hosts = vec!["a.example.com".to_string()];
    let mut plain = make_stream_proxy("plain", BackendScheme::Tcp, 8443);
    plain.hosts = vec!["b.example.com".to_string()];

    let errors = test_config(vec![pt, plain])
        .validate_stream_proxies()
        .expect_err("mixed passthrough on one port must be rejected");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("mixes passthrough and non-passthrough proxies"))
    );
}

/// Terminating-TLS stream listeners (`tcp` / `tcps` with `frontend_tls: true`)
/// peek the ClientHello SNI non-destructively before `TlsAcceptor::accept()`,
/// route by `hosts`, and verify post-handshake `server_name()`, so `hosts` is
/// a genuine enforceable predicate (e.g. Gateway API `TLSRoute` Terminate mode).
#[test]
fn hosts_on_a_terminating_stream_listener_is_accepted_and_shared_homogeneously() {
    let mut a = make_stream_proxy("tls-term-a", BackendScheme::Tcp, 8443);
    a.frontend_tls = true;
    a.hosts = vec!["a.example.com".to_string()];

    let mut b = make_stream_proxy("tls-term-b", BackendScheme::Tcp, 8443);
    b.frontend_tls = true;
    b.hosts = vec!["b.example.com".to_string()];

    assert!(
        test_config(vec![a.clone()])
            .validate_stream_proxies()
            .is_ok(),
        "single terminating TLS stream proxy with hosts must be accepted"
    );
    assert!(
        test_config(vec![a.clone(), b.clone()])
            .validate_stream_proxies()
            .is_ok(),
        "homogeneous terminating TLS SNI group must be accepted"
    );

    // Mixing terminating and plain TCP on one port must still be rejected.
    let mut plain = make_stream_proxy("plain-b", BackendScheme::Tcp, 8443);
    plain.hosts = vec!["b.example.com".to_string()];
    let errors = test_config(vec![a.clone(), plain])
        .validate_stream_proxies()
        .expect_err("mixed frontend_tls on one port must be rejected");
    assert!(
        errors.iter().any(|e| e.contains("mixes frontend_tls")),
        "{errors:?}"
    );

    // Mixing terminating and passthrough on one port must still be rejected.
    let mut pt = make_stream_proxy("pt-b", BackendScheme::Tcp, 8443);
    pt.passthrough = true;
    pt.hosts = vec!["b.example.com".to_string()];
    let errors = test_config(vec![a, pt])
        .validate_stream_proxies()
        .expect_err("mixed passthrough and terminating TLS on one port must be rejected");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("mixes passthrough and non-passthrough")),
        "{errors:?}"
    );
}

#[test]
fn hosts_on_a_backend_tls_originating_stream_listener_is_rejected() {
    let mut originating = make_stream_proxy("tcps", BackendScheme::Tcps, 8443);
    originating.hosts = vec!["a.example.com".to_string()];

    let errors = test_config(vec![originating])
        .validate_stream_proxies()
        .expect_err("tcps re-originates TLS, so hosts is not a route predicate");
    assert!(
        errors.iter().any(|e| e.contains("cannot route by SNI")),
        "{errors:?}"
    );
}

#[test]
fn hosts_on_a_non_passthrough_udp_listener_is_rejected() {
    let mut udp = make_stream_proxy("udp", BackendScheme::Udp, 8443);
    udp.hosts = vec!["a.example.com".to_string()];

    let errors = test_config(vec![udp])
        .validate_stream_proxies()
        .expect_err("a non-passthrough UDP listener has no ClientHello to peek");
    assert!(
        errors.iter().any(|e| e.contains("cannot route by SNI")),
        "{errors:?}"
    );
}

/// DTLS passthrough keeps using `hosts` for SNI routing (it peeks the DTLS
/// ClientHello), so the new rejection must not catch it.
#[test]
fn hosts_on_a_dtls_passthrough_listener_stays_valid() {
    let mut a = make_stream_proxy("dtls-a", BackendScheme::Dtls, 8443);
    a.passthrough = true;
    a.hosts = vec!["a.example.com".to_string()];
    let mut b = make_stream_proxy("dtls-b", BackendScheme::Dtls, 8443);
    b.passthrough = true;
    b.hosts = vec!["b.example.com".to_string()];

    let config = test_config(vec![a, b]);
    assert!(
        config.validate_stream_proxies().is_ok(),
        "{:?}",
        config.validate_stream_proxies()
    );
}

/// Two plain `tcp` listeners with neither hosts nor stream_match remain a plain
/// duplicate-port error: nothing distinguishes them.
#[test]
fn opaque_tcp_listeners_without_hosts_or_stream_match_still_conflict() {
    let errors = test_config(vec![
        make_stream_proxy("a", BackendScheme::Tcp, 8443),
        make_stream_proxy("b", BackendScheme::Tcp, 8443),
    ])
    .validate_stream_proxies()
    .expect_err("indistinguishable listeners must not share a port");
    assert!(errors.iter().any(|e| e.contains("Duplicate listen_port")));
}

/// `joins_opaque_tls_sni_plane` is the single predicate shared by validation and
/// listener grouping. Lock its truth table so the two cannot drift apart.
#[test]
fn opaque_tls_sni_plane_membership_truth_table() {
    let plain = make_stream_proxy("plain", BackendScheme::Tcp, 8443);
    assert!(plain.joins_opaque_tls_sni_plane());

    let mut terminating = make_stream_proxy("term", BackendScheme::Tcp, 8443);
    terminating.frontend_tls = true;
    assert!(!terminating.joins_opaque_tls_sni_plane());
    assert!(terminating.joins_terminating_tls_sni_plane());
    assert!(terminating.joins_tls_sni_plane());

    let originating = make_stream_proxy("tcps", BackendScheme::Tcps, 8443);
    assert!(!originating.joins_opaque_tls_sni_plane());
    assert!(!originating.joins_terminating_tls_sni_plane());
    assert!(!originating.joins_tls_sni_plane());

    let mut terminating_tcps = make_stream_proxy("term-tcps", BackendScheme::Tcps, 8443);
    terminating_tcps.frontend_tls = true;
    assert!(!terminating_tcps.joins_opaque_tls_sni_plane());
    assert!(terminating_tcps.joins_terminating_tls_sni_plane());
    assert!(terminating_tcps.joins_tls_sni_plane());

    let udp = make_stream_proxy("udp", BackendScheme::Udp, 8443);
    assert!(!udp.joins_opaque_tls_sni_plane());
    assert!(!udp.joins_terminating_tls_sni_plane());
    assert!(!udp.joins_tls_sni_plane());

    let mut udp_passthrough = make_stream_proxy("udp-pt", BackendScheme::Dtls, 8443);
    udp_passthrough.passthrough = true;
    assert!(
        udp_passthrough.joins_opaque_tls_sni_plane(),
        "DTLS passthrough peeks its own ClientHello and stays on the plane"
    );
}

/// The SNI conflict rule is tier-aware: only a tie INSIDE one tier is
/// ambiguous. Cross-tier pairs (exact under a wildcard, anything above the
/// catch-all) are resolved deterministically by the runtime ladder, so
/// rejecting them made the wildcard and default tiers unconfigurable.
#[test]
fn sni_conflict_rejection_is_tier_aware() {
    let case = |a: Vec<&str>, b: Vec<&str>| {
        let mut first = make_stream_proxy("first", BackendScheme::Tcp, 8443);
        first.hosts = a.into_iter().map(String::from).collect();
        let mut second = make_stream_proxy("second", BackendScheme::Tcp, 8443);
        second.hosts = b.into_iter().map(String::from).collect();
        test_config(vec![first, second])
            .validate_stream_proxies()
            .err()
            .map(|errors| errors.iter().any(|e| e.contains("overlapping hosts")))
            .unwrap_or(false)
    };

    // Same tier, same claim → ambiguous.
    assert!(case(vec!["a.example.com"], vec!["a.example.com"]));
    assert!(case(vec!["*.example.com"], vec!["*.example.com"]));
    // Nested wildcards can both match `x.a.example.com`.
    assert!(case(vec!["*.example.com"], vec!["*.a.example.com"]));
    assert!(case(vec!["*.a.example.com"], vec!["*.example.com"]));

    // Different tiers → deterministic, so allowed.
    assert!(!case(vec!["api.example.com"], vec!["*.example.com"]));
    assert!(!case(vec!["*.example.com"], vec!["api.example.com"]));
    assert!(!case(vec!["api.example.com"], vec![]));
    assert!(!case(vec![], vec!["api.example.com"]));

    // Unrelated names never conflict.
    assert!(!case(vec!["a.example.com"], vec!["b.example.com"]));
    assert!(!case(vec!["*.foo.com"], vec!["*.bar.com"]));
}

// ── A stream proxy on an upstream that the mesh discovers ─────────────

fn stream_proxy_on(id: &str, scheme: BackendScheme, port: u16, upstream_id: &str) -> Proxy {
    let mut proxy = make_stream_proxy(id, scheme, port);
    proxy.upstream_id = Some(upstream_id.into());
    proxy
}

fn upstream_discovered_by(id: &str, namespace: &str, discovery: serde_json::Value) -> Upstream {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "namespace": namespace,
        "targets": [],
        "service_discovery": discovery,
    }))
    .expect("upstream fixture")
}

#[test]
fn stream_proxies_on_mesh_discovery_are_found_and_still_load() {
    let namespace = ferrum_edge::config::types::default_namespace();
    let mesh = serde_json::json!({
        "provider": "mesh", "mesh": { "service_name": "orders", "port": 8080 }
    });
    let kubernetes = serde_json::json!({
        "provider": "kubernetes", "kubernetes": { "service_name": "orders", "port_name": "tcp" }
    });
    let mut http = make_stream_proxy("http", BackendScheme::Http, 0);
    http.listen_port = None;
    http.listen_path = Some("/orders".into());
    http.upstream_id = Some("meshed".into());
    let config = GatewayConfig {
        proxies: vec![
            stream_proxy_on("tcp", BackendScheme::Tcp, 7001, "meshed"),
            stream_proxy_on("tcps", BackendScheme::Tcps, 7002, "meshed"),
            stream_proxy_on("udp", BackendScheme::Udp, 7003, "meshed"),
            stream_proxy_on("dtls", BackendScheme::Dtls, 7004, "meshed"),
            stream_proxy_on("other-provider", BackendScheme::Tcp, 7005, "pods"),
            stream_proxy_on("same-id-elsewhere", BackendScheme::Tcp, 7006, "elsewhere"),
            make_stream_proxy("no-upstream", BackendScheme::Tcp, 7007),
            http,
        ],
        upstreams: vec![
            upstream_discovered_by("meshed", &namespace, mesh.clone()),
            upstream_discovered_by("pods", &namespace, kubernetes.clone()),
            upstream_discovered_by("elsewhere", &namespace, kubernetes),
            upstream_discovered_by("elsewhere", "other-namespace", mesh),
        ],
        ..Default::default()
    };

    let found: Vec<(&str, &str)> = config
        .stream_proxies_on_mesh_discovery()
        .into_iter()
        .map(|(proxy, upstream)| (proxy.id.as_str(), upstream.id.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("tcp", "meshed"),
            ("tcps", "meshed"),
            ("udp", "meshed"),
            ("dtls", "meshed"),
        ]
    );

    // The finding is a warning: one such proxy does not refuse a configuration.
    assert_eq!(config.validate_all_fields(30), Ok(()));
    assert_eq!(config.validate_upstream_references(), Ok(()));
    assert_eq!(config.validate_stream_proxies(), Ok(()));
}
